//! Rendering of the `rust-semantic-v1` JSON carried by `Issue.semantic_json`.
//!
//! Shape (ARCHITECTURE section 3.1):
//! ```text
//! { "v": 1, "kind": "taint|ast|pattern",
//!   "function":  {name, qualname, class, line, end_line, is_async, decorators[], params[]},
//!   "source":    {expression, kind, name, line, col, end_line, end_col}        (null without a source)
//!   "sink":      {call, arg_index, arg_keyword, arg_expression, receiver, arg_tainted,
//!                 line, col, end_line, end_col, arg_line, arg_col, arg_end_line, arg_end_col},
//!   "trace":     [{kind, file, line, col, end_line, end_col, function, expression, note}],
//!   "flow_shape": "...",
//!   "framework": {name, evidence[], route{path, methods[], decorator, handler}, auth{required, mechanisms[], evidence[]}},
//!   "inputs":    {names[{name, location, required, default}], encoding} }
//! ```
//! Invariants: object keys are emitted in sorted order (serde_json `Map` is a BTreeMap), so equal
//! findings render to byte-identical JSON; file paths are exactly the `file_path` the caller passed
//! to `run_scan`; lines are 1-based and columns are UTF-8 byte offsets like Python's `ast`.

use super::astutil::{call_name, children, dotted_name, subscript_name};
use super::frameworks::EntryInfo;
use super::index::{FileIndex, FuncInfo, SemIndex};
use super::sources::encoding_of_kind;
use super::spans::{bounded, Span};
use super::trace::{Chain, Shape, Step, StepKind};
use crate::ast_parser::AstNode;
use serde_json::{json, Map, Value};

/// Maximum number of trace entries rendered (middle steps are elided beyond this).
pub const MAX_RENDERED_STEPS: usize = 24;

/// How the sink call receives the tainted value.
pub struct SinkSite<'a> {
    /// The `Call` node (or the `JoinedStr` for f-string sinks).
    pub node: &'a AstNode,
    pub fstring: bool,
    /// Dangerous argument / receiver expression.
    pub arg: Option<&'a AstNode>,
    pub arg_index: Option<usize>,
    pub arg_keyword: Option<String>,
    pub receiver: bool,
    pub arg_tainted: bool,
    pub shape: Shape,
}

pub struct TaintFinding<'a> {
    pub file: usize,
    /// Address of the enclosing `FunctionDef` node.
    pub func_ptr: usize,
    pub sink: SinkSite<'a>,
    pub chain: Option<Chain>,
}

fn span_json(prefix: &str, s: Span, m: &mut Map<String, Value>) {
    let k = |suffix: &str| if prefix.is_empty() { suffix.to_string() } else { format!("{}_{}", prefix, suffix) };
    m.insert(k("line"), json!(s.line));
    m.insert(k("col"), json!(s.col));
    m.insert(k("end_line"), json!(s.end_line));
    m.insert(k("end_col"), json!(s.end_col));
}

fn node_span(n: &AstNode) -> Span {
    let s = Span::of(n);
    if Span::has_end(n) {
        s
    } else {
        // no end information: degrade to a one-character span at the start
        Span { line: s.line, col: s.col, end_line: s.line, end_col: s.col }
    }
}

fn text_of(file: &FileIndex, node: &AstNode) -> String {
    bounded(file.text(node).trim())
}

pub fn function_json(file: &FileIndex, f: &FuncInfo) -> Value {
    let class = f.class.map(|c| file.classes[c].qualname.clone());
    json!({
        "name": f.name,
        "qualname": f.qualname,
        "class": class,
        "line": f.span.line,
        "end_line": f.span.end_line,
        "is_async": f.is_async,
        "decorators": file.decorator_texts(f),
        "params": file.param_names(f),
    })
}

pub fn framework_json(entry: Option<&EntryInfo>) -> Value {
    let e = match entry {
        Some(e) => e,
        None => {
            return json!({
                "name": Value::Null, "evidence": [], "route": Value::Null,
                "auth": {"required": Value::Null, "mechanisms": [], "evidence": []},
            })
        }
    };
    let route = e.route.as_ref().map(|r| {
        json!({
            "path": r.path,
            "methods": r.methods,
            "decorator": r.decorator,
            "handler": r.handler,
        })
    });
    let mut out = json!({
        "name": e.framework,
        "evidence": e.evidence,
        "route": route,
        "auth": {"required": e.auth.required, "mechanisms": e.auth.mechanisms, "evidence": e.auth.evidence},
    });
    // an MCP tool: the server object and the tool (only then, so every other payload stays as it was)
    if let (Some(m), Some(map)) = (&e.mcp, out.as_object_mut()) {
        map.insert("mcp".into(), json!({"server": m.server, "name": m.name, "tool": m.tool, "api": m.api}));
    }
    if let (Some(ev), Some(m)) = (&e.socket, out.as_object_mut()) {
        m.insert("socketio".into(), json!({"event": ev.event, "namespace": ev.namespace}));
    }
    // an Odoo model's search override: the model, the field its domain callback compares, the method
    if let (Some(o), Some(m)) = (&e.odoo, out.as_object_mut()) {
        m.insert("odoo".into(), json!({"model": o.model, "field": o.field, "method": o.method}));
    }
    // an Odoo controller route: how it is called, as its decorator declares
    if let (Some(r), Some(m)) = (&e.odoo_route, out.as_object_mut()) {
        m.insert("odoo_route".into(), json!({"type": r.kind, "auth": r.auth, "csrf": r.csrf, "paths": r.paths,
                                              "kwarg": r.kwarg}));
    }
    out
}

fn inputs_json(entry: Option<&EntryInfo>, encoding: &str, tainted_name: Option<&str>) -> Value {
    let names: Vec<Value> = entry
        .map(|e| {
            e.inputs
                .iter()
                .map(|i| {
                    json!({
                        "name": i.name,
                        "location": i.location,
                        "required": i.required,
                        "default": i.default,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let mut m = Map::new();
    m.insert("names".into(), Value::Array(names));
    m.insert("encoding".into(), json!(encoding));
    if let Some(t) = tainted_name {
        m.insert("tainted".into(), json!(t));
    }
    Value::Object(m)
}

/// Mapping accessors whose first string argument is the key that is read (`form.get("cmd")`).
const KEYED_ACCESSORS: [&str; 6] = ["get", "getlist", "getall", "getone", "pop", "setdefault"];

/// Methods of strings, bytes, mappings and readers: *calling* one is not reading a member (field/key).
const PLAIN_METHODS: [&str; 30] = [
    "decode", "encode", "strip", "lstrip", "rstrip", "lower", "upper", "split", "splitlines", "items", "keys", "values", "copy",
    "to_dict", "read", "readline", "readlines", "format", "join", "startswith", "endswith", "replace", "title", "next",
    "read_chunk", "text", "json", "release", "capitalize", "rsplit",
];

/// First string literal argument of a call written right after the callee (`("job")`).
fn leading_string_arg(after_callee: &str) -> Option<String> {
    let rest = after_callee.strip_prefix('(')?.trim_start();
    let quote = rest.chars().next().filter(|c| *c == '"' || *c == '\'')?;
    let body = &rest[1..];
    body.find(quote).map(|e| body[..e].to_string())
}

/// First `<param>.<member>` / `<param>["key"]` / `<param>.get("key")` access in `text` (identifier
/// boundaries respected): a field or key of the value, never a plain method such as `.decode()`.
pub fn first_member_access(text: &str, param: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut from = 0;
    while let Some(pos) = text[from..].find(param) {
        let start = from + pos;
        let end = start + param.len();
        let before_ok = start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_' || bytes[start - 1] == b'.');
        let after = &text[end..];
        if before_ok {
            if let Some(rest) = after.strip_prefix('.') {
                let ident: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                if !ident.is_empty() {
                    if KEYED_ACCESSORS.contains(&ident.as_str()) {
                        if let Some(key) = leading_string_arg(&rest[ident.len()..]) {
                            return Some(key);
                        }
                    } else if !(PLAIN_METHODS.contains(&ident.as_str()) && rest[ident.len()..].starts_with('(')) {
                        // a field or key (`job.command`); calling a plain method (`body.decode()`) is not one
                        return Some(ident);
                    }
                }
            } else if after.starts_with("[\"") || after.starts_with("['") {
                let quote = after.as_bytes()[1] as char;
                let rest = &after[2..];
                if let Some(e) = rest.find(quote) {
                    return Some(rest[..e].to_string());
                }
            }
        }
        from = end;
    }
    None
}

fn resolve_source(sem: &SemIndex, chain: &Chain, sink_arg: Option<&str>) -> (Value, &'static str, Option<String>) {
    let steps = chain.steps();
    let step: &Step = steps.iter().find(|s| s.kind == StepKind::Source).copied().unwrap_or(steps[0]);
    let file = sem.index(step.file as usize);
    let mut expression = bounded(file.span_text(step.span).trim());
    let mut kind: Option<&'static str> = step.src.as_ref().and_then(|t| t.kind);
    let mut name: Option<String> = step.src.as_ref().and_then(|t| t.name.as_ref().map(|n| n.to_string()));
    if kind.is_none() {
        // handler parameter: its location comes from the route context
        let param = name.take();
        let entry = file.func_by_ptr(step.func).map(|(fi, _)| sem.entry_info(step.file as usize, fi));
        let mut wire: Option<String> = None;
        kind = Some(match (&entry, &param) {
            (Some(e), Some(p)) => match e.params.get(p) {
                Some(pi) => {
                    wire = pi.wire_name.clone();
                    pi.kind
                }
                None if e.request_param.as_deref() == Some(p.as_str()) => "http-any",
                None => {
                    if e.socket.is_some() {
                        "socket-event"
                    } else if e.is_entry {
                        "http-any"
                    } else {
                        "unknown"
                    }
                }
            },
            _ => "unknown",
        });
        if let Some(p) = &param {
            // the parameter itself, without its annotation/default (`job: Job` -> `job`)
            expression = p.clone();
        }
        // the arguments object of the low-level MCP server's `call_tool` handler: the argument that is read
        let mcp_arguments = kind == Some("mcp")
            && entry.as_ref().and_then(|e| e.mcp.as_ref()).map_or(false, |m| m.api == "lowlevel");
        // the `**kw` of an Odoo controller route: the request parameter that is read
        let odoo_kwarg = param.is_some()
            && entry.as_ref().and_then(|e| e.odoo_route.as_ref()).map_or(false, |r| r.kwarg.as_deref() == param.as_deref());
        // a pydantic/JSON body model or the data of a Socket.IO event: the attacker controls the *field* that
        // reaches the sink; the `**kwargs` of a Django view: the URL keyword that is read
        if kind == Some("http-json")
            || kind == Some("socket-event")
            || (kind == Some("http-path") && param.as_deref() == Some("kwargs"))
            || mcp_arguments
            || odoo_kwarg
        {
            if let Some(p) = &param {
                let mut member: Option<String> = None;
                for s in steps.iter().skip(1) {
                    let f = sem.index(s.file as usize);
                    member = first_member_access(f.span_text(s.span), p);
                    if member.is_some() {
                        break;
                    }
                }
                if member.is_none() {
                    member = sink_arg.and_then(|t| first_member_access(t, p));
                }
                name = member;
            }
        }
        if name.is_none() {
            name = wire.or(param);
        }
    }
    // `payload = await request.json()` ... `payload["expr"]`: the key read from the bound variable
    if name.is_none() {
        let bind = steps.iter().position(|s| s.kind == StepKind::Assign && s.var.is_some());
        if let Some((bind, var)) = bind.and_then(|i| steps[i].var.clone().map(|v| (i, v))) {
            let mut member: Option<String> = None;
            // everything after the binding statement: later assignments (`cmd = data["cmd"]`) and the
            // sink argument
            for s in steps.iter().skip(bind + 1) {
                let f = sem.index(s.file as usize);
                if let Some(m) = first_member_access(f.span_text(s.span), &var) {
                    member = Some(m);
                    break;
                }
            }
            if member.is_none() {
                member = sink_arg.and_then(|t| first_member_access(t, &var));
            }
            name = member;
        }
    }
    let kind = kind.unwrap_or("unknown");
    let mut m = Map::new();
    m.insert("expression".into(), json!(expression));
    m.insert("kind".into(), json!(kind));
    m.insert("name".into(), json!(name));
    span_json("", step.span, &mut m);
    (Value::Object(m), kind, name)
}

fn trace_json(sem: &SemIndex, chain: &Chain, sink_node: &AstNode, sink_file: usize, sink_func_ptr: usize, sink_note: &str) -> Value {
    let steps = chain.steps();
    let mut out: Vec<Value> = Vec::with_capacity(steps.len() + 1);
    let render = |s: &Step| -> Value {
        let file = sem.index(s.file as usize);
        let function = file.func_by_ptr(s.func).map(|(_, f)| f.qualname.clone());
        let mut m = Map::new();
        m.insert("kind".into(), json!(s.kind.as_str()));
        m.insert("file".into(), json!(sem.file(s.file as usize).file_path));
        span_json("", s.span, &mut m);
        m.insert("function".into(), json!(function));
        m.insert("expression".into(), json!(bounded(file.span_text(s.span).trim())));
        m.insert("note".into(), json!(&*s.note));
        Value::Object(m)
    };
    if steps.len() > MAX_RENDERED_STEPS {
        let head = MAX_RENDERED_STEPS / 3;
        let tail = MAX_RENDERED_STEPS - head - 1;
        for s in &steps[..head] {
            out.push(render(s));
        }
        let elided = steps.len() - head - tail;
        let mut m = Map::new();
        m.insert("kind".into(), json!("assign"));
        m.insert("note".into(), json!(format!("{} intermediate steps elided", elided)));
        out.push(Value::Object(m));
        for s in &steps[steps.len() - tail..] {
            out.push(render(s));
        }
    } else {
        for s in &steps {
            out.push(render(s));
        }
    }
    let file = sem.index(sink_file);
    let function = file.func_by_ptr(sink_func_ptr).map(|(_, f)| f.qualname.clone());
    let mut m = Map::new();
    m.insert("kind".into(), json!("sink"));
    m.insert("file".into(), json!(sem.file(sink_file).file_path));
    span_json("", node_span(sink_node), &mut m);
    m.insert("function".into(), json!(function));
    m.insert("expression".into(), json!(text_of(file, sink_node)));
    m.insert("note".into(), json!(sink_note));
    out.push(Value::Object(m));
    Value::Array(out)
}

fn sink_json(file: &FileIndex, s: &SinkSite) -> Value {
    let mut m = Map::new();
    let call = if s.fstring {
        "f-string".to_string()
    } else if s.node.node_type == "Subscript" {
        subscript_name(s.node)      // an assignment sink: `response.headers["Access-Control-Allow-Origin"]`
    } else {
        call_name(s.node)
    };
    m.insert("call".into(), json!(call));
    m.insert("arg_index".into(), json!(s.arg_index));
    m.insert("arg_keyword".into(), json!(s.arg_keyword));
    m.insert("arg_expression".into(), json!(s.arg.map(|a| text_of(file, a)).unwrap_or_default()));
    m.insert("receiver".into(), json!(s.receiver));
    m.insert("arg_tainted".into(), json!(s.arg_tainted));
    span_json("", node_span(s.node), &mut m);
    match s.arg {
        Some(a) => span_json("arg", node_span(a), &mut m),
        None => {
            for k in ["arg_line", "arg_col", "arg_end_line", "arg_end_col"] {
                m.insert(k.into(), Value::Null);
            }
        }
    }
    Value::Object(m)
}

/// Encoding of the request implied by the source kind (and the route methods for `http-any`).
fn encoding_for(kind: &str, entry: Option<&EntryInfo>) -> &'static str {
    let enc = encoding_of_kind(kind);
    if enc != "unknown" {
        return enc;
    }
    if kind == "mcp" || kind == "odoo-rpc" {
        // a tool's arguments travel as the JSON object of a `tools/call` request, a search domain as the JSON-RPC
        // parameters of a model method
        return "json";
    }
    if kind == "http-any" {
        if let Some(r) = entry.and_then(|e| e.route.as_ref()) {
            if !r.methods.is_empty() && r.methods.iter().all(|m| matches!(m.as_str(), "GET" | "HEAD" | "DELETE" | "OPTIONS")) {
                return "query";
            }
            if r.methods.iter().any(|m| matches!(m.as_str(), "POST" | "PUT" | "PATCH")) {
                return "form";
            }
        }
    }
    "unknown"
}

/// Shape of a flow, given the dangerous argument and the chain that produced the taint.
pub fn final_shape(arg_shape: Shape, chain: Option<&Chain>) -> Shape {
    let mut shape = arg_shape;
    if matches!(shape, Shape::Direct | Shape::Unknown) {
        if let Some(c) = chain {
            let steps = c.steps();
            // how the tainted value was embedded into the variable that reaches the sink
            if let Some(embed) = steps.iter().rev().find(|s| s.kind == StepKind::Assign && !matches!(s.shape, Shape::Direct | Shape::Unknown)) {
                shape = embed.shape;
            } else if steps.iter().any(|s| matches!(s.kind, StepKind::Param) && !s.req_obj && steps.first().map_or(false, |r| !std::ptr::eq(*r, *s)))
                || steps.iter().any(|s| s.kind == StepKind::CallArg)
            {
                shape = Shape::WrapperCall;
            } else if arg_shape == Shape::Unknown {
                shape = Shape::Direct;
            }
        } else if arg_shape == Shape::Unknown {
            shape = Shape::Unknown;
        }
    }
    shape
}

/// Framework/route context of a finding: the HTTP entry point the taint comes from. For an
/// interprocedural flow that is the first function along the chain (source side first) that is a
/// recognised entry point; otherwise the function that contains the sink.
fn pick_entry(sem: &SemIndex, sink_file: usize, sink_func_ptr: usize, chain: Option<&Chain>) -> Option<std::sync::Arc<EntryInfo>> {
    if let Some(c) = chain {
        let mut seen: Vec<(u32, usize)> = Vec::new();
        for s in c.steps() {
            if s.func == 0 || seen.contains(&(s.file, s.func)) {
                continue;
            }
            seen.push((s.file, s.func));
            if let Some((fi, _)) = sem.index(s.file as usize).func_by_ptr(s.func) {
                let e = sem.entry_info(s.file as usize, fi);
                if e.is_entry {
                    return Some(e);
                }
            }
        }
    }
    sem.index(sink_file).func_by_ptr(sink_func_ptr).map(|(fi, _)| sem.entry_info(sink_file, fi))
}

/// Render the payload of a taint-engine finding.
pub fn taint_payload(sem: &SemIndex, t: &TaintFinding) -> String {
    // a chain mentioning a file the index does not know (cannot happen for scanned files) is dropped
    let chain: Option<Chain> = t.chain.clone().filter(|c| c.steps().iter().all(|s| (s.file as usize) < sem.files.len()));
    let file = sem.index(t.file);
    let func = file.func_by_ptr(t.func_ptr);
    let function = func.map(|(_, f)| function_json(file, f)).unwrap_or(Value::Null);
    let entry = pick_entry(sem, t.file, t.func_ptr, chain.as_ref());

    let (source, kind, name): (Value, &str, Option<String>) = match &chain {
        Some(c) => {
            let arg_text = t.sink.arg.map(|a| text_of(file, a));
            let (v, k, n) = resolve_source(sem, c, arg_text.as_deref());
            (v, k, n)
        }
        None => (Value::Null, "unknown", None),
    };
    let shape = final_shape(t.sink.shape, chain.as_ref());
    let note = if t.sink.fstring {
        "tainted value interpolated into an f-string".to_string()
    } else if t.sink.node.node_type == "Subscript" {
        "tainted value assigned to the subscript".to_string()
    } else if t.sink.receiver {
        "tainted receiver of the sink call".to_string()
    } else if let Some(k) = &t.sink.arg_keyword {
        format!("tainted keyword argument `{}` of the sink call", k)
    } else {
        match t.sink.arg_index {
            Some(i) => format!("tainted argument {} of the sink call", i),
            None => "tainted argument of the sink call".to_string(),
        }
    };
    let trace = match &chain {
        Some(c) => trace_json(sem, c, t.sink.node, t.file, t.func_ptr, &note),
        None => Value::Array(vec![]),
    };
    let payload = json!({
        "v": 1,
        "kind": "taint",
        "function": function,
        "source": source,
        "sink": sink_json(file, &t.sink),
        "trace": trace,
        "flow_shape": shape.as_str(),
        "framework": framework_json(entry.as_deref()),
        "inputs": inputs_json(entry.as_deref(), encoding_for(kind, entry.as_deref()), name.as_deref()),
    });
    payload.to_string()
}

// ---------------------------------------------------------------------------------------------
// AST / pattern issues
// ---------------------------------------------------------------------------------------------

/// Taint hint for an AST/pattern finding, computed by the taint engine's probe pass.
#[derive(Clone)]
pub struct ProbeHit {
    pub arg_index: usize,
    pub chain: Option<Chain>,
    pub func_ptr: usize,
}

/// Calls whose first character is on `line`, outermost first (source order), found by a
/// span-pruned walk of the statements that cover the line.
pub fn calls_on_line<'a>(root: &'a AstNode, line: u32) -> Vec<&'a AstNode> {
    fn rec<'a>(n: &'a AstNode, line: i64, out: &mut Vec<&'a AstNode>) {
        let covers = n.lineno < 0 || n.end_lineno < 0 || (n.lineno as i64 <= line && line <= n.end_lineno as i64);
        if !covers {
            return;
        }
        if n.node_type == "Call" && n.lineno as i64 == line {
            out.push(n);
        }
        for list in n.children.values() {
            for c in list {
                rec(c, line, out);
            }
        }
    }
    let mut out = Vec::new();
    rec(root, line as i64, &mut out);
    super::astutil::sort_by_position(&mut out);
    out
}

/// First non-constant positional argument of a call (index, node).
pub fn first_dynamic_arg(call: &AstNode) -> Option<(usize, &AstNode)> {
    children(call, "args").iter().enumerate().find(|(_, a)| !matches!(a.node_type.as_str(), "Constant")).or_else(|| children(call, "args").iter().enumerate().next())
}

/// Select the call an AST/pattern finding is about.
///
/// `matches` is the rule's own predicate (AST pattern for AST rules, regex on the call text for
/// pattern rules). The innermost matching call wins (a regex for `eval(` also matches the wrapping
/// `str(eval(x))`); with no match and exactly one call on the line that call is used.
pub fn pick_call<'a>(file: &FileIndex<'a>, line: u32, matches: &dyn Fn(&AstNode, &str) -> bool) -> Option<&'a AstNode> {
    let root = file.file.ast.as_ref()?;
    let calls = calls_on_line(root, line);
    let mut hit: Option<&AstNode> = None;
    for c in &calls {
        let text = file.text(c);
        if matches(c, text) {
            let better = match hit {
                None => true,
                Some(h) => {
                    let (hs, cs) = (Span::of(h), Span::of(c));
                    // smaller (inner) span wins
                    (cs.end_line - cs.line, cs.end_col.saturating_sub(cs.col)) < (hs.end_line - hs.line, hs.end_col.saturating_sub(hs.col))
                }
            };
            if better {
                hit = Some(c);
            }
        }
    }
    hit.or_else(|| if calls.len() == 1 { calls.first().copied() } else { None })
}

/// Payload for findings in files the semantic index does not know (non-Python files, files whose
/// AST failed to parse, paths that differ from the ones passed to `run_scan`).
pub fn minimal_payload(kind: &str) -> String {
    json!({
        "v": 1,
        "kind": kind,
        "function": Value::Null,
        "source": Value::Null,
        "sink": Value::Null,
        "trace": [],
        "flow_shape": "unknown",
        "framework": framework_json(None),
        "inputs": inputs_json(None, "unknown", None),
    })
    .to_string()
}

/// Payload for an AST (`kind == "ast"`) or regex-pattern (`kind == "pattern"`) finding.
///
/// `target` is the matched node (AST rules) when known; `probe` carries taint evidence.
pub fn static_payload(sem: &SemIndex, file_idx: usize, line: u32, kind: &str, target: Option<&AstNode>, probe: Option<&ProbeHit>) -> String {
    let file = sem.index(file_idx);
    let func = file.enclosing_func(line);
    let function = func.map(|(_, f)| function_json(file, f)).unwrap_or(Value::Null);

    let node: Option<&AstNode> = target;
    let mut sink = Value::Null;
    let mut chain: Option<Chain> = None;
    let mut shape = Shape::Unknown;
    let mut func_ptr = func.map(|(_, f)| f.node as *const AstNode as usize).unwrap_or(0);
    if let Some(n) = node {
        let is_call = n.node_type == "Call";
        let (arg_index, arg): (Option<usize>, Option<&AstNode>) = if is_call {
            match probe {
                Some(p) => (Some(p.arg_index), children(n, "args").get(p.arg_index)),
                None => match first_dynamic_arg(n) {
                    Some((i, a)) => (Some(i), Some(a)),
                    None => (None, None),
                },
            }
        } else {
            (None, None)
        };
        let site = SinkSite { node: n, fstring: false, arg, arg_index, arg_keyword: None, receiver: false, arg_tainted: probe.is_some(), shape: Shape::Unknown };
        sink = sink_json(file, &site);
        if let Some(p) = probe {
            chain = p.chain.clone().filter(|c| c.steps().iter().all(|s| (s.file as usize) < sem.files.len()));
            if p.func_ptr != 0 {
                func_ptr = p.func_ptr;
            }
            if let Some(a) = arg {
                shape = final_shape(super::flow::shape_of(a, &|_| false), chain.as_ref());
            }
        } else if let Some(a) = arg {
            shape = super::flow::shape_of(a, &|_| false);
            if matches!(shape, Shape::Direct) {
                shape = Shape::Unknown;
            }
        }
        if !is_call {
            // non-call node (e.g. `open(...).read` attribute): describe the node itself
            if let Some(obj) = sink.as_object_mut() {
                obj.insert("call".into(), json!(dotted_name(n).unwrap_or_else(|| text_of(file, n))));
            }
        }
    }
    let entry = pick_entry(sem, file_idx, func_ptr, chain.as_ref());
    let sink_arg_text: Option<String> = node.and_then(|n| match probe {
        Some(p) => children(n, "args").get(p.arg_index).map(|a| text_of(file, a)),
        None => None,
    });
    let (source, src_kind, src_name): (Value, &str, Option<String>) = match &chain {
        Some(c) => resolve_source(sem, c, sink_arg_text.as_deref()),
        None => (Value::Null, "unknown", None),
    };
    let trace = match (&chain, node) {
        (Some(c), Some(n)) => trace_json(sem, c, n, file_idx, func_ptr, "dangerous argument of the matched call"),
        _ => Value::Array(vec![]),
    };
    // when the source is unknown we still list the request inputs of the enclosing handler
    let payload = json!({
        "v": 1,
        "kind": kind,
        "function": function,
        "source": source,
        "sink": sink,
        "trace": trace,
        "flow_shape": shape.as_str(),
        "framework": framework_json(entry.as_deref()),
        "inputs": inputs_json(entry.as_deref(), encoding_for(src_kind, entry.as_deref()), src_name.as_deref()),
    });
    payload.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_access_finds_field_or_key_with_boundaries() {
        assert_eq!(first_member_access("subprocess.run(job.command, shell=True)", "job").as_deref(), Some("command"));
        assert_eq!(first_member_access("x = data[\"cmd\"] + 1", "data").as_deref(), Some("cmd"));
        assert_eq!(first_member_access("os.system(myjob.command)", "job"), None);
        assert_eq!(first_member_access("os.system(cmd)", "job"), None);
        assert_eq!(first_member_access("a = item['name']", "item").as_deref(), Some("name"));
        // mapping accessors name the key, plain methods name nothing
        assert_eq!(first_member_access("os.system(jar.get(\"job\"))", "jar").as_deref(), Some("job"));
        assert_eq!(first_member_access("x = form.getlist('cmd')", "form").as_deref(), Some("cmd"));
        assert_eq!(first_member_access("os.system(body.decode())", "body"), None);
        // an attribute that shares its name with a plain method is still a field
        assert_eq!(first_member_access("os.system(job.title)", "job").as_deref(), Some("title"));
        assert_eq!(first_member_access("y = body.strip(); z = body['k']", "body").as_deref(), Some("k"));
        assert_eq!(first_member_access("x = jar.get(name)", "jar"), None);
    }

    #[test]
    fn final_shape_prefers_the_embedding_assign() {
        let sp = Span { line: 1, col: 0, end_line: 1, end_col: 1 };
        let mut assign = Step::new(StepKind::Assign, 0, 0, sp, "");
        assign.shape = Shape::Concat;
        let c = Chain::new(Step::new(StepKind::Source, 0, 0, sp, "")).push(assign);
        assert_eq!(final_shape(Shape::Direct, Some(&c)), Shape::Concat);
        assert_eq!(final_shape(Shape::FString, Some(&c)), Shape::FString);
        let plain = Chain::new(Step::new(StepKind::Source, 0, 0, sp, ""));
        assert_eq!(final_shape(Shape::Direct, Some(&plain)), Shape::Direct);
    }
}
