"""Runtime probe shipped into the verification sandbox as ``pyspector_probe.py``.

Purpose
    * ``wrap(sink_id, file, line, call, arg_index, arg_keyword)(func)(*args, **kwargs)`` is what the
      instrumented project calls instead of ``func(*args, **kwargs)``.  It records one JSONL event for
      the planned sink (argument digest plus whether the dangerous argument carries one of this run's
      canary tokens) and then delegates.
    * ``install_audit_hook()`` (called from the generated ``sitecustomize.py``) installs a
      ``sys.addaudithook`` that records corroborating low-level events (``os.system``,
      ``subprocess.Popen``, ``open``, ``socket.connect``, ``exec``/``compile``, ``import``,
      ``os.symlink/mkdir/remove/rename`` ...) tagged with the caller's ``file:line``.

Invariants (this file is copied verbatim into untrusted sandboxes, so it must stay self-contained)
    * stdlib only, Python 3.8+ syntax and behaviour, no import of ``pyspector``.
    * The proxy is exception transparent and never changes the call result: it returns whatever
      ``func(*args, **kwargs)`` returns (an awaitable is returned untouched, never awaited) and lets
      every exception of ``func`` propagate.  Recording problems are swallowed; they can never raise
      into the application and never block (HTTP delivery runs in a bounded background queue).
    * Raw argument data is never written: only a sha256 digest, the length and which canary tokens
      occurred.  Audit events additionally carry a short (<=160 char) preview for corroboration.
    * Records are single ``os.write`` calls on an ``O_APPEND`` descriptor (atomic per record).
    * When neither ``PYSPECTOR_PROBE_OUT`` nor ``PYSPECTOR_PROBE_URL`` is set the proxy only delegates;
      when ``PYSPECTOR_PROBE_PLAN`` is unset the audit hook is not installed.

Environment
    ``PYSPECTOR_PROBE_PLAN``  path of plan.json (canary tokens, root, audit settings); re-read when its
                              mtime changes so a sandbox may add canaries while the app runs
    ``PYSPECTOR_PROBE_CANARIES`` optional path of a JSON list of extra canary tokens, re-read when it changes
                              (for sandboxes whose plan.json is baked into a read-only image)
    ``PYSPECTOR_PROBE_OUT``   JSONL event file
    ``PYSPECTOR_PROBE_URL``   optional HTTP endpoint receiving each record as a JSON POST (best effort)
    ``PYSPECTOR_RUN_ID``      copied into every record
    ``PYSPECTOR_PROBE_ROOT``  project root inside the sandbox (to relativise audit event paths)
"""
from __future__ import annotations

import atexit
import hashlib
import json
import os
import sys
import threading
import time

__all__ = ["wrap", "passthrough", "install_audit_hook", "record_sink", "flush", "carried_tokens", "VERSION"]

VERSION = 1

_ENV_PLAN = "PYSPECTOR_PROBE_PLAN"
_ENV_CANARIES = "PYSPECTOR_PROBE_CANARIES"
_ENV_OUT = "PYSPECTOR_PROBE_OUT"
_ENV_URL = "PYSPECTOR_PROBE_URL"
_ENV_RUN = "PYSPECTOR_RUN_ID"
_ENV_ROOT = "PYSPECTOR_PROBE_ROOT"

_MAX_DEPTH = 4
_MAX_NODES = 600
_MAX_CHARS = 1 << 20
_PREVIEW = 160

_tls = threading.local()
_seq_lock = threading.Lock()
_seq = [0]


# --------------------------------------------------------------------------------------------
# plan / state
# --------------------------------------------------------------------------------------------

class _Plan:
    """Lazily loaded plan.json (+ optional canary overlay file); reloaded when a file changes (mtime/size)."""

    def __init__(self):
        self._path = None
        self._stamp = None
        self._extra_path = None
        self._extra_stamp = None
        self._plan_tokens = ()
        self._extra_tokens = ()
        self.canaries = ()
        self._bytes = ()
        self.root = None
        self.shifts = {}
        self.audit_max = 5000

    def _combine(self):
        toks = list(self._plan_tokens)
        for t in self._extra_tokens:
            if t not in toks:
                toks.append(t)
        self.canaries = tuple(toks)
        self._bytes = tuple(t.encode("utf-8", "replace") for t in toks)

    def _refresh_extra(self):
        path = os.environ.get(_ENV_CANARIES)
        if not path:
            if self._extra_tokens:
                self._extra_tokens = ()
                self._combine()
            return
        try:
            st = os.stat(path)
            stamp = (st.st_mtime_ns, st.st_size)
        except OSError:
            return
        if path == self._extra_path and stamp == self._extra_stamp:
            return
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            return
        if not isinstance(data, list):
            return
        self._extra_path, self._extra_stamp = path, stamp
        self._extra_tokens = tuple(str(t) for t in data if str(t))
        self._combine()

    def refresh(self):
        self._refresh_plan()
        self._refresh_extra()

    def _refresh_plan(self):
        path = os.environ.get(_ENV_PLAN)
        if not path:
            self._plan_tokens = ()
            self._combine()
            return
        try:
            st = os.stat(path)
            stamp = (st.st_mtime_ns, st.st_size)
        except OSError:
            return
        if path == self._path and stamp == self._stamp:
            return
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception:
            return
        self._path, self._stamp = path, stamp
        self._plan_tokens = tuple(str(t) for t in (data.get("canaries") or []) if str(t))
        self._combine()
        self.root = data.get("root")
        shifts = data.get("line_shifts")
        self.shifts = dict(shifts) if isinstance(shifts, dict) else {}
        try:
            self.audit_max = int((data.get("audit") or {}).get("max_events", 5000))
        except Exception:
            self.audit_max = 5000

    def tokens(self):
        self.refresh()
        return self.canaries, self._bytes


_plan = _Plan()


def _next_seq():
    with _seq_lock:
        _seq[0] += 1
        return _seq[0]


# --------------------------------------------------------------------------------------------
# canary detection
# --------------------------------------------------------------------------------------------

class _Budget:
    __slots__ = ("nodes", "chars")

    def __init__(self):
        self.nodes = _MAX_NODES
        self.chars = _MAX_CHARS


def _note(t, found, ops, under):
    if t not in found:
        found.append(t)
    if under and ops is not None and t not in ops:
        ops.append(t)


def _scan(obj, toks, tokb, found, budget, depth, ops=None, under=False):
    """Record in ``found`` every token that occurs in ``obj`` (str/bytes/repr, through containers), and in
    ``ops`` (when given) those whose nearest mapping key starts with ``$``: a query operator applied to the value
    itself (``{"name": {"$ne": token}}``, ``{"$in": [token]}``), which a plain string carrying the token never is,
    nor a value the application nests in an operator of its own (``[{"$match": {"name": token}}]``).

    Only exact builtin container types are traversed, via their C-level iterators, so lazy objects
    (generators, ORM querysets, custom ``__iter__``) are never consumed or triggered.
    """
    if budget.nodes <= 0 or budget.chars <= 0:
        return
    budget.nodes -= 1
    if isinstance(obj, str):
        budget.chars -= len(obj)
        text = obj if type(obj) is str else str.__getitem__(obj, slice(None))
        for t in toks:
            if t in text:
                _note(t, found, ops, under)
        return
    if isinstance(obj, (bytes, bytearray)):
        data = bytes(obj[:_MAX_CHARS]) if not isinstance(obj, bytes) else obj
        budget.chars -= len(data)
        for t, b in zip(toks, tokb):
            if b in data:
                _note(t, found, ops, under)
        return
    if obj is None or isinstance(obj, (bool, int, float, complex)):
        try:
            text = str(obj)
        except Exception:
            return
        for t in toks:
            if t in text:
                _note(t, found, ops, under)
        return
    if depth < _MAX_DEPTH:
        try:
            if isinstance(obj, dict):
                for k, v in list(dict.items(obj))[:_MAX_NODES]:
                    _scan(k, toks, tokb, found, budget, depth + 1)
                    operator = type(k) is str and k.startswith("$")
                    _scan(v, toks, tokb, found, budget, depth + 1, ops, operator)
                return
            if isinstance(obj, (list, tuple)):
                it = list.__iter__(obj) if isinstance(obj, list) else tuple.__iter__(obj)
                for i, item in enumerate(it):
                    if i >= _MAX_NODES:
                        break
                    _scan(item, toks, tokb, found, budget, depth + 1, ops, under)
                return
            if isinstance(obj, (set, frozenset)):
                base = set if isinstance(obj, set) else frozenset
                for i, item in enumerate(base.__iter__(obj)):
                    if i >= _MAX_NODES:
                        break
                    _scan(item, toks, tokb, found, budget, depth + 1)
                return
        except Exception:
            return
    try:
        text = repr(obj)[:_MAX_CHARS]
    except Exception:
        return
    budget.chars -= len(text)
    for t in toks:
        if t not in found and t in text:
            found.append(t)


def carried_tokens(objs, toks=None, tokb=None, ops=None):
    """Tokens (from the plan unless given) that occur in any of ``objs``; looks through containers.  ``ops``
    (a list) receives those found under a ``$`` query-operator key."""
    if toks is None:
        toks, tokb = _plan.tokens()
    found = []
    if not toks:
        return found
    budget = _Budget()
    for o in objs:
        _scan(o, toks, tokb, found, budget, 0, ops)
    return found


def _digest(objs):
    try:
        text = repr(objs)
    except Exception:
        text = "<unrepr>"
    raw = text[:_MAX_CHARS].encode("utf-8", "backslashreplace")
    return hashlib.sha256(raw).hexdigest(), len(text)


# --------------------------------------------------------------------------------------------
# sinks: file + optional HTTP delivery
# --------------------------------------------------------------------------------------------

_fd_lock = threading.Lock()
_fd_state = {"pid": None, "path": None, "fd": None}


def _out_fd(path):
    pid = os.getpid()
    with _fd_lock:
        if _fd_state["pid"] == pid and _fd_state["path"] == path and _fd_state["fd"] is not None:
            return _fd_state["fd"]
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags, 0o644)
        _fd_state.update(pid=pid, path=path, fd=fd)
        return fd


def _write_file(line):
    path = os.environ.get(_ENV_OUT)
    if not path:
        return
    try:
        os.write(_out_fd(path), line)
    except OSError:
        with _fd_lock:
            _fd_state["fd"] = None
        try:  # the descriptor may have been closed by the app; reopen once
            os.write(_out_fd(path), line)
        except OSError:
            pass


class _Poster:
    """Bounded best-effort HTTP delivery on a daemon thread; drops when full, never blocks the app."""

    def __init__(self):
        self._lock = threading.Lock()
        self._queue = None
        self._pid = None
        self._thread = None

    def _ensure(self):
        pid = os.getpid()
        with self._lock:
            if self._pid != pid or self._thread is None or not self._thread.is_alive():
                import queue
                self._queue = queue.Queue(maxsize=1000)
                self._pid = pid
                self._thread = threading.Thread(target=self._run, args=(self._queue,),
                                                name="pyspector-probe-post", daemon=True)
                self._thread.start()
            return self._queue

    def put(self, url, payload):
        try:
            self._ensure().put_nowait((url, payload))
        except Exception:
            pass

    def _run(self, q):
        _tls.busy = True  # never record our own network/file activity
        _tls.poster = True
        import urllib.request
        while True:
            item = q.get()
            if item is None:
                q.task_done()
                return
            url, payload = item
            try:
                req = urllib.request.Request(url, data=payload, method="POST",
                                             headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=1.0).read(0)
            except Exception:
                pass
            finally:
                q.task_done()

    def flush(self, timeout):
        q = self._queue
        if q is None or self._pid != os.getpid():
            return
        deadline = time.time() + timeout
        while time.time() < deadline and getattr(q, "unfinished_tasks", 0):
            time.sleep(0.01)


_poster = _Poster()


def flush(timeout=0.5):
    """Wait (bounded) for queued HTTP deliveries."""
    try:
        _poster.flush(timeout)
    except Exception:
        pass


atexit.register(flush, 0.5)


def _emit(record):
    try:
        data = json.dumps(record, separators=(",", ":"), ensure_ascii=True, default=str)
    except Exception:
        return
    _write_file((data + "\n").encode("ascii"))
    url = os.environ.get(_ENV_URL)
    if url:
        _poster.put(url, data.encode("ascii"))


def _enabled():
    return bool(os.environ.get(_ENV_OUT) or os.environ.get(_ENV_URL))


# --------------------------------------------------------------------------------------------
# sink proxy
# --------------------------------------------------------------------------------------------

def record_sink(meta, func, args, kwargs):
    """Record one observation of the planned sink ``meta`` for the call ``func(*args, **kwargs)``."""
    sink_id, file, line, call, arg_index, arg_keyword = meta[:6]
    selected = []
    kind = "args"
    if arg_keyword is not None and arg_keyword in kwargs:
        selected.append(kwargs[arg_keyword])
        kind = "keyword"
    if arg_index is not None and 0 <= arg_index < len(args):
        selected.append(args[arg_index])
        kind = "arg"
    if arg_index is None and arg_keyword is None:
        receiver = getattr(func, "__self__", None)
        if receiver is not None and not isinstance(receiver, type(sys)):
            selected.append(receiver)
            kind = "receiver+args"
        selected.extend(args)
        selected.extend(kwargs.values())
    toks, tokb = _plan.tokens()
    operators = []
    found = carried_tokens(selected, toks, tokb, operators) if toks else []
    digest, length = _digest(selected)
    _emit({
        "v": VERSION, "kind": "sink", "seq": _next_seq(), "ts": time.time(),
        "run_id": os.environ.get(_ENV_RUN, ""), "pid": os.getpid(), "tid": threading.get_ident(),
        "sink_id": sink_id, "file": file, "line": line, "call": call,
        "arg_index": arg_index, "arg_keyword": arg_keyword, "arg_kind": kind,
        "digest": digest, "arg_len": length,
        "carries_canary": bool(found), "canaries": found, "operator_canaries": operators,
    })


def record_result(meta, result):
    """One ``sink-result`` record: the tokens the planned call's return value carries (a decoder that returned the
    attacker's claims).  An awaitable is never awaited, so its value is not seen."""
    if hasattr(result, "__await__"):
        return
    toks, tokb = _plan.tokens()
    found = carried_tokens([result], toks, tokb) if toks else []
    sink_id, file, line, call = meta[0], meta[1], meta[2], meta[3]
    _emit({
        "v": VERSION, "kind": "sink-result", "seq": _next_seq(), "ts": time.time(),
        "run_id": os.environ.get(_ENV_RUN, ""), "pid": os.getpid(), "tid": threading.get_ident(),
        "sink_id": sink_id, "file": file, "line": line, "call": call,
        "carries_canary": bool(found), "canaries": found,
    })


def _make_proxy(meta, func):
    def __pyspector_call__(*args, **kwargs):
        if _enabled() and not getattr(_tls, "busy", False):
            _tls.busy = True
            try:
                record_sink(meta, func, args, kwargs)
            except Exception:
                pass
            finally:
                _tls.busy = False
            # dynamic extent of the planned sink: audit events raised while the wrapped call runs on this
            # thread are tagged ``in_sink`` so an effect can be attributed to THIS call and no other
            previous = getattr(_tls, "sink", None)
            _tls.sink = meta[0]
            try:
                result = func(*args, **kwargs)
            finally:
                _tls.sink = previous
            if len(meta) > 6 and meta[6]:
                try:
                    record_result(meta, result)
                except Exception:
                    pass
            return result
        return func(*args, **kwargs)
    return __pyspector_call__


def _logging_proxy_factory():
    """Variant of the proxy whose code object claims logging's own file name.

    ``logging.Logger.findCaller`` skips frames from its own source file; giving the proxy frame that
    file name keeps ``%(filename)s``/``%(lineno)d``/``%(funcName)s`` of wrapped ``logger.info(...)``
    calls identical to the uninstrumented program.  Falls back to the plain proxy on any problem.
    """
    try:
        import logging
        import types
        srcfile = getattr(logging, "_srcfile", None)
        if not srcfile or not hasattr(types.CodeType, "replace"):
            return None
        probe = _make_proxy((None,) * 6, None)
        code = probe.__code__.replace(co_filename=srcfile)
        free = code.co_freevars  # ('func', 'meta') in definition order of the closure

        def factory(meta, func):
            cells = {"meta": meta, "func": func}
            closure = tuple(_make_cell(cells[name]) for name in free)
            return types.FunctionType(code, globals(), "__pyspector_call__", None, closure)
        return factory
    except Exception:
        return None


def _make_cell(value):
    """A real closure cell holding ``value`` (``types.CellType(value)`` needs Python 3.8+ only for the
    constructor argument, so build the cell through a closure instead)."""
    def get():
        return value
    return get.__closure__[0]


_logging_factory = [False, None]


def _is_logging_callable(func):
    try:
        return (getattr(func, "__module__", None) == "logging"
                or getattr(getattr(func, "__self__", None), "__module__", None) == "logging")
    except Exception:
        return False


def _proxy_for(meta, func):
    if _is_logging_callable(func):
        if not _logging_factory[0]:
            _logging_factory[0] = True
            _logging_factory[1] = _logging_proxy_factory()
        if _logging_factory[1] is not None:
            try:
                return _logging_factory[1](meta, func)
            except Exception:
                pass
    return _make_proxy(meta, func)


def wrap(sink_id, file, line, call, arg_index=None, arg_keyword=None, result=False):
    """Return ``decorate`` such that ``wrap(...)(f)(*a, **kw)`` records the planned sink and calls ``f`` (and, with
    ``result``, the tokens its return value carries)."""
    meta = (sink_id, file, line, call, arg_index, arg_keyword, bool(result))

    def decorate(func):
        return _proxy_for(meta, func)
    return decorate


def passthrough(value):
    """``value`` unchanged: an instrumented assignment sink (``container[key] = value``) becomes
    ``container[key] = wrap(...)(passthrough)(value)``, so the wrapper records the assigned value."""
    return value


# --------------------------------------------------------------------------------------------
# audit hook corroboration
# --------------------------------------------------------------------------------------------

_AUDIT_EVENTS = frozenset((
    "os.system", "subprocess.Popen", "open", "socket.connect", "exec", "compile", "import",
    "os.symlink", "os.mkdir", "os.remove", "os.rename", "os.rmdir", "os.exec", "os.posix_spawn",
    "pickle.find_class", "shutil.rmtree",
))

_installed = [False]
_audit_count = [0]
_site_dirs = [None]


def _stdlib_dirs():
    if _site_dirs[0] is None:
        dirs = []
        try:
            import sysconfig
            for key in ("stdlib", "platstdlib"):
                p = sysconfig.get_paths().get(key)
                if p:
                    dirs.append(os.path.normcase(os.path.realpath(p)) + os.sep)
        except Exception:
            pass
        _site_dirs[0] = tuple(dict.fromkeys(dirs))
    return _site_dirs[0]


_stdlib_cache = {}


def _is_stdlib_file(filename):
    hit = _stdlib_cache.get(filename)
    if hit is None:
        hit = _stdlib_cache[filename] = _is_stdlib_file_uncached(filename)
    return hit


def _is_stdlib_file_uncached(filename):
    if not filename or filename.startswith("<"):
        return True
    norm = os.path.normcase(os.path.realpath(filename)) if os.path.isabs(filename) else os.path.normcase(filename)
    for d in _stdlib_dirs():
        if norm.startswith(d):
            rest = norm[len(d):]
            if "site-packages" in rest or "dist-packages" in rest:
                return False
            return True
    return False


_PROBE_FILE = os.path.normcase(os.path.abspath(__file__)) if "__file__" in globals() else ""


def _relativise(path):
    root = os.environ.get(_ENV_ROOT) or _plan.root
    try:
        ap = os.path.abspath(path)
        for base in (root, os.getcwd()):
            if base:
                b = os.path.abspath(base)
                if ap == b or ap.startswith(b.rstrip(os.sep) + os.sep):
                    return os.path.relpath(ap, b).replace(os.sep, "/")
    except Exception:
        pass
    return str(path).replace(os.sep, "/")


def _user_frames(limit=8):
    """Frames outside the probe and the stdlib, innermost first; plus whether an import was in flight."""
    frames = []
    importing = False
    f = sys._getframe(2)
    while f is not None:
        fn = f.f_code.co_filename
        if fn.startswith("<frozen importlib") or "importlib" + os.sep in fn:
            importing = True
        elif os.path.normcase(os.path.abspath(fn)) != _PROBE_FILE and not _is_stdlib_file(fn):
            if len(frames) < limit:
                frames.append((fn, f.f_lineno))
        f = f.f_back
    return frames, importing


def _original_line(rel, line):
    """Map a line of the instrumented file back to the original file (an import line may have been
    inserted by the instrumenter; ``line_shifts[rel] = [old_line_pushed_down, delta]``)."""
    shift = _plan.shifts.get(rel)
    try:
        if shift and line >= int(shift[0]) + int(shift[1]):
            return line - int(shift[1])
    except Exception:
        pass
    return line


def _preview(event, args):
    try:
        if event == "os.system":
            text = args[0]
        elif event == "subprocess.Popen":
            text = "%s %r cwd=%s" % (args[0], args[1], args[2])
        elif event == "open":
            text = "%s mode=%s" % (args[0], args[1])
        elif event == "compile":
            text = "filename=%s" % (args[1] if len(args) > 1 else "?")
        elif event == "exec":
            text = "<code %s>" % getattr(args[0], "co_name", "?")
        elif event == "import":
            text = args[0]
        elif event == "pickle.find_class":
            text = "%s.%s" % (args[0], args[1])
        else:
            text = " ".join(str(a) for a in args[:2])
        if isinstance(text, bytes):
            text = text.decode("utf-8", "replace")
        return str(text)[:_PREVIEW]
    except Exception:
        return ""


def _audit_objects(event, args):
    if event == "exec":
        code = args[0] if args else None
        consts = getattr(code, "co_consts", ()) or ()
        return [c for c in consts if isinstance(c, (str, bytes))][:100]
    if event == "compile":
        return [args[0]] if args else []
    if event == "import":
        return [args[0]] if args else []
    if event == "subprocess.Popen":
        return list(args[:2])
    return list(args)


def _hook(event, args):
    if event not in _AUDIT_EVENTS or getattr(_tls, "busy", False):
        return
    _tls.busy = True
    try:
        if _audit_count[0] >= _plan.audit_max:
            return
        if event == "open":
            out = os.environ.get(_ENV_OUT)
            if args and out and isinstance(args[0], (str, bytes, os.PathLike)):
                try:
                    if os.path.abspath(os.fsdecode(args[0])) == os.path.abspath(out):
                        return
                except Exception:
                    pass
        frames, importing = _user_frames()
        if not frames or (importing and event in ("open", "compile", "exec")):
            return
        _audit_count[0] += 1
        fn, line = frames[0]
        rel = _relativise(fn)
        line = _original_line(rel, line)
        toks, tokb = _plan.tokens()
        found = carried_tokens(_audit_objects(event, args), toks, tokb) if toks else []
        _emit({
            "v": VERSION, "kind": "audit", "seq": _next_seq(), "ts": time.time(),
            "run_id": os.environ.get(_ENV_RUN, ""), "pid": os.getpid(), "tid": threading.get_ident(),
            "event": event, "file": rel, "line": line, "in_sink": getattr(_tls, "sink", None),
            "stack": ["%s:%d" % (_relativise(a), b) for a, b in frames],
            "arg": _preview(event, args),
            "carries_canary": bool(found), "canaries": found,
        })
    except Exception:
        pass
    finally:
        _tls.busy = False


def install_audit_hook():
    """Install the corroboration audit hook once per process (no-op without a plan or on old Pythons)."""
    if _installed[0] or not os.environ.get(_ENV_PLAN) or not hasattr(sys, "addaudithook"):
        return False
    try:
        _plan.refresh()
        sys.addaudithook(_hook)
        _installed[0] = True
        return True
    except Exception:
        return False
