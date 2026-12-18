"""Canary tokens and numeric operands for oracles.

Purpose
    Every verification run plants FRESH, unguessable values in requests (a marker the probe looks for in
    the dangerous sink argument; operands whose product only an evaluator can produce; canary file
    names; callback URLs) so evidence cannot be produced by a pre-existing value or by a replayed
    answer.

Invariants
    * ``CanaryFactory()`` draws from :mod:`secrets`; ``CanaryFactory(seed=...)`` is a deterministic
      stream (SHA-256 counter mode) for tests - same seed, same call sequence, same values.
    * Tokens/markers are lowercase ``[a-z0-9]`` starting with a letter: inert and unchanged in shell,
      SQL (identifier/literal), HTML (text/attribute), URL (path/query) and JSON/regex contexts, so
      transport encoders do not mangle them.
    * Numeric operands are two DISTINCT primes of 3-4 digits (101..9973), their product has 5-8 digits
      and is never one of the operands; the expression ``a*b`` is the canary the sink argument carries
      (``tokens``), the product is the value to look for in the response.
    * The factory remembers every token it issued (``issued``) so one list feeds
      ``prepare_probe(canaries=...)``.
"""
from __future__ import annotations

import hashlib
import posixpath
import re
import secrets
from dataclasses import dataclass
from typing import List, Optional, Sequence, Union
from urllib.parse import quote

SAFE_MARKER_RE = re.compile(r"^[a-z][a-z0-9]{5,63}$")

_MIN_PRIME = 101
_MAX_PRIME = 9973


def _primes(lo: int, hi: int) -> List[int]:
    sieve = bytearray([1]) * (hi + 1)
    sieve[0:2] = b"\x00\x00"
    for i in range(2, int(hi ** 0.5) + 1):
        if sieve[i]:
            sieve[i * i::i] = bytearray(len(sieve[i * i::i]))
    return [n for n in range(lo, hi + 1) if sieve[n]]


_PRIMES = _primes(_MIN_PRIME, _MAX_PRIME)


def is_safe_marker(value: str) -> bool:
    """True if ``value`` is inert in shell/SQL/HTML/URL contexts (lowercase alphanumerics, letter first)."""
    return bool(SAFE_MARKER_RE.match(value or ""))


@dataclass(frozen=True)
class Canary:
    """One fresh token."""

    token: str
    label: str = "canary"

    def __str__(self) -> str:
        return self.token

    def in_text(self, text: Union[str, bytes, None]) -> bool:
        if text is None:
            return False
        if isinstance(text, bytes):
            return self.token.encode("ascii") in text
        return self.token in text


@dataclass(frozen=True)
class NumericOperands:
    """Operands for arithmetic oracles (eval, SSTI): the evaluator must multiply them."""

    a: int
    b: int

    @property
    def product(self) -> int:
        return self.a * self.b

    @property
    def expression(self) -> str:
        return "%d*%d" % (self.a, self.b)

    @property
    def tokens(self) -> List[str]:
        """What a sink argument carries when the expression is injected."""
        return [self.expression]

    def in_text(self, text: Union[str, bytes, None]) -> bool:
        """True if the PRODUCT occurs as a standalone number in ``text`` (not part of a longer number)."""
        if text is None:
            return False
        if isinstance(text, bytes):
            text = text.decode("utf-8", "replace")
        return re.search(r"(?<![0-9])%d(?![0-9])" % self.product, text) is not None

    def echoes_expression(self, text: Union[str, bytes, None]) -> bool:
        """True if ``text`` merely reflects the unevaluated ``a*b`` (so the product is not proof)."""
        if text is None:
            return False
        if isinstance(text, bytes):
            text = text.decode("utf-8", "replace")
        return self.expression in re.sub(r"\s+", "", text)


@dataclass(frozen=True)
class NumericCanary:
    """A fresh number stored where the attacker cannot read it, and the two thresholds that tell it apart: a search
    for values above ``above`` matches it, one for values above ``below`` does not.  The thresholds are what the
    attacker's request carries to the sink, so they are its tokens (decimal digits: a domain condition compares a
    number, and the probe finds its digits in the sink argument however the number is written, ``734917351.0``)."""

    value: int
    margin: int = 1

    @property
    def above(self) -> int:
        """A threshold the canary is above (``value > above``)."""
        return self.value - self.margin

    @property
    def below(self) -> int:
        """A threshold the canary is not above (``value > below`` is false)."""
        return self.value + self.margin

    @property
    def tokens(self) -> List[str]:
        return [str(self.above), str(self.below)]


class CanaryFactory:
    """Fresh tokens per run; deterministic with ``seed`` (tests)."""

    def __init__(self, seed: Union[None, int, str, bytes] = None, *, prefix: str = "pys") -> None:
        if not is_safe_marker(prefix + "0" * 6):
            raise ValueError("prefix must be lowercase alphanumeric starting with a letter: %r" % (prefix,))
        self._seed = None if seed is None else (seed if isinstance(seed, bytes) else str(seed).encode("utf-8"))
        self._counter = 0
        self._prefix = prefix
        self._issued: List[str] = []

    # -- randomness ---------------------------------------------------------------------------
    def _bytes(self, n: int) -> bytes:
        if self._seed is None:
            return secrets.token_bytes(n)
        out = b""
        while len(out) < n:
            out += hashlib.sha256(self._seed + b"|" + str(self._counter).encode("ascii")).digest()
            self._counter += 1
        return out[:n]

    def _below(self, n: int) -> int:
        if self._seed is None:
            return secrets.randbelow(n)
        # rejection sampling over 8 bytes keeps the stream unbiased
        limit = (1 << 64) - ((1 << 64) % n)
        while True:
            v = int.from_bytes(self._bytes(8), "big")
            if v < limit:
                return v % n

    # -- tokens -------------------------------------------------------------------------------
    @property
    def issued(self) -> List[str]:
        """Every token/marker/expression handed out so far (feed to ``prepare_probe``)."""
        return list(self._issued)

    def adopt(self, tokens: Sequence[str]) -> None:
        """Register tokens a plan already carries as this run's, so the probe watches for them: a replay keeps the
        values no text replacement of the plan reaches (an integer threshold), on its own fresh app."""
        for token in tokens:
            if token and token not in self._issued:
                self._issued.append(str(token))

    def token(self, label: str = "canary", nbytes: int = 8) -> Canary:
        """A fresh marker: ``<prefix><hex>`` (``nbytes`` of entropy, 8 = 64 bits)."""
        if nbytes < 4:
            raise ValueError("nbytes must be >= 4")
        value = self._prefix + self._bytes(nbytes).hex()
        self._issued.append(value)
        return Canary(value, label)

    def marker(self, label: str = "marker") -> str:
        """A fresh string marker safe in shell/SQL/HTML/URL contexts."""
        return self.token(label).token

    def operands(self) -> NumericOperands:
        """Two distinct 3-4 digit primes; the expression is registered as an issued token."""
        a = _PRIMES[self._below(len(_PRIMES))]
        b = a
        while b == a:
            b = _PRIMES[self._below(len(_PRIMES))]
        ops = NumericOperands(a, b)
        self._issued.extend(ops.tokens)
        return ops

    def numeric(self, digits: int = 9) -> NumericCanary:
        """A fresh ``digits``-digit canary number (nine fit any integer column: below 2**31) and its thresholds, which
        are registered as issued tokens."""
        if not 6 <= digits <= 9:
            raise ValueError("digits must be between 6 and 9")
        low = 10 ** (digits - 1)
        canary = NumericCanary(low + 1 + self._below(9 * low - 2))
        self._issued.extend(canary.tokens)
        return canary

    # -- files / urls -------------------------------------------------------------------------
    def file_name(self, label: str = "canary", suffix: str = ".txt") -> str:
        """A fresh canary file BASE name, e.g. ``pys1f2e..._canary.txt``."""
        base = self.token(label).token
        return "%s_%s%s" % (base, re.sub(r"[^a-z0-9]", "", label.lower()) or "canary", suffix)

    def file_path(self, directory: str, label: str = "canary", suffix: str = ".txt") -> str:
        """Canary file under ``directory`` (POSIX join: the sandbox is Linux even on a Windows host)."""
        if not directory:
            raise ValueError("directory is required")
        return posixpath.join(directory, self.file_name(label, suffix))

    def callback_url(self, base_url: str, path: str = "cb", token: Optional[Canary] = None) -> str:
        """``<base>/<path>/<token>`` - the oracle listener records the token it receives."""
        tok = token or self.token("callback")
        return "%s/%s/%s" % (base_url.rstrip("/"), quote(path.strip("/"), safe="/"), tok.token)

    def callback_host(self, host: str, port: Optional[int] = None) -> str:
        """``host[:port]`` for payloads that need only an authority (SSRF host fields, redirects)."""
        return host if port is None else "%s:%d" % (host, int(port))


def token_from_callback_path(path: str, base_path: str = "cb") -> Optional[str]:
    """Extract the token from a request path produced by ``callback_url`` (None if it is not one)."""
    m = re.match(r"^/%s/([a-z][a-z0-9]{5,63})(?:[/?].*)?$" % re.escape(base_path.strip("/")), path or "")
    return m.group(1) if m else None
