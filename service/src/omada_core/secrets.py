"""Write-only secrets: which keys hold one, masking for responses and logs, scrubbing of free text."""

import hashlib
import hmac
import json
import os
import re
from typing import Any

MASK = "***"
# fail closed: any of these in the joined lower-case name marks a secret
_TOKENS = ("pass", "psk", "pwd", "secret", "private", "token", "cred")
# known non-secrets (joined lower-case names): references, settings containers, flags, addresses
_NOT_SECRET = {"ppskprofile", "ppskprofiles", "ppskprofileid", "psksetting", "ppsksetting", "versionpsk",
               "encryptionpsk", "gikrekeypskenable", "passthrough", "bypass", "privateip", "omadasitekey",
               "wirelessppsk", "ppsk"}  # "ppsk": the list of PPSK entries (name, vlan, psk); each `psk` is masked
_SALT = os.urandom(16)  # per process: fingerprints compare within a run but cannot be brute-forced offline
MIN_SCRUB = 3


def is_secret_key(key: Any) -> bool:
    """Fail closed: a name containing pass, psk, pwd, secret, private, token or cred, or ending in `key`, except
    public keys and the known non-secrets in _NOT_SECRET (ppsk_profile, versionPsk, ...)."""
    name = re.sub(r"[^a-z0-9]", "", str(key).lower())
    if not name or name in _NOT_SECRET:
        return False
    if name.endswith(("publickey", "pubkey")):
        return False
    return name.endswith("key") or any(t in name for t in _TOKENS)


class _KeyMatcher:
    """`SECRET_KEY.search(name)` as a regex-like facade over is_secret_key."""

    @staticmethod
    def search(key: Any) -> bool:
        return is_secret_key(key)


SECRET_KEY = _KeyMatcher()


def fingerprint(value: Any) -> str:
    """Short salted hash: shows that a secret changed (or not) without revealing it."""
    raw = json.dumps(value, sort_keys=True, default=str).encode()
    return hmac.new(_SALT, raw, hashlib.sha256).hexdigest()[:8]


def _hide(value: Any, fp: bool) -> str:
    return f"{MASK}{fingerprint(value)}" if fp else MASK


def mask(value: Any, fp: bool = False) -> Any:
    """Copy of `value` with every secret-named key's value replaced by MASK (+ fingerprint when `fp`)."""
    if isinstance(value, dict):
        return {k: _hide(v, fp) if v is not None and is_secret_key(k) else mask(v, fp) for k, v in value.items()}
    if isinstance(value, list):
        return [mask(v, fp) for v in value]
    return value


def secret_values(value: Any) -> set[str]:
    """Strings found under secret-named keys (any depth)."""
    found: set[str] = set()

    def walk(v: Any, secret: bool) -> None:
        if isinstance(v, dict):
            for k, x in v.items():
                walk(x, secret or is_secret_key(k))
        elif isinstance(v, (list, tuple)):
            for x in v:
                walk(x, secret)
        elif secret and v is not None and not isinstance(v, bool):
            found.add(str(v))

    walk(value, False)
    return found


def scrub(text: str, secrets: "set[str] | frozenset[str]") -> str:
    """Replace known secret values in free text (longest first); multi-line ones also line by line."""
    known = set(secrets)
    for s in secrets:
        if "\n" in s:
            known |= {line.strip() for line in s.splitlines()}
    for s in sorted((s for s in known if len(s) >= MIN_SCRUB), key=len, reverse=True):
        text = text.replace(s, MASK)
    return text


# `key:` at the start of a YAML line (after list dashes); plain, double- or single-quoted key
_YAML_KEY = re.compile(r"""^(\s*(?:-\s+)*)("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s#{\[\]"'-][^#]*?)\s*:(?=\s|$)""")
# `key:` inside a flow mapping ({a: 1, key: v})
_FLOW_KEY = re.compile(r"""[{,]\s*("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s{},:\[\]"']+)\s*:(?=\s)""")
_BLOCK = re.compile(r"[|>][0-9+-]*\s*(#.*)?$")  # block scalar indicator: the value follows on the next lines
_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _unquote(key: str) -> str:
    return key[1:-1] if len(key) > 1 and key[0] == key[-1] and key[0] in "\"'" else key


def _flow_secret(line: str, start: int) -> int | None:
    """Column of the value of the first secret key of a flow mapping in `line` (from `start`)."""
    for m in _FLOW_KEY.finditer(line, start):
        if is_secret_key(_unquote(m.group(1))):
            return m.end() + len(line[m.end():]) - len(line[m.end():].lstrip())
    return None


def secret_spans(text: str) -> dict[int, int]:
    """1-based line -> column from which the line shows a secret value (by key, not by value): the value of a
    secret key, every deeper-indented line below it (block scalars, multi-line and nested values) and flow
    mappings from their first secret key on. Comments are left alone."""
    spans: dict[int, int] = {}
    open_at: int | None = None  # key column of a secret value that may continue on the next lines
    for no, line in enumerate(text.split("\n"), 1):
        body = line.lstrip(" ")
        indent = len(line) - len(body)
        if open_at is not None:
            if not body.strip() or indent > open_at:
                if body.strip():
                    spans[no] = indent
                continue
            open_at = None
        if body.startswith("#"):
            continue
        m = _YAML_KEY.match(line)
        if m and is_secret_key(_unquote(m.group(2).strip())):
            rest = line[m.end():]
            value = rest.lstrip()
            if value and not value.startswith("#") and not _BLOCK.match(value):
                spans[no] = m.end() + len(rest) - len(value)
            open_at = len(m.group(1))
            continue
        col = _flow_secret(line, m.end() if m else 0)
        if col is not None:
            spans[no] = col
    return spans


def _mask_from(line: str, col: int) -> str:
    """`line` with everything from `col` replaced by MASK (keeping an opening quote)."""
    q = line[col:col + 1]
    return line[:col] + (q + MASK + q if q in ("'", '"') else MASK)


def redact_diff(diff: str, texts: "Any") -> str:
    """Mask secret values in a unified diff of YAML files by key (see secret_spans). `texts(path)` gives the
    (old, new) text of a file as named in the diff header, or None when unknown: then every changed or context
    line of the file is masked (fail closed)."""
    out = []
    spans: tuple[dict[int, int], dict[int, int]] | None = None
    old_no = new_no = old_left = new_left = 0
    path, full = None, False
    for line in diff.split("\n"):
        if old_left <= 0 and new_left <= 0:
            if line.startswith("+++ "):
                p = line[4:]
                path = p[2:] if p.startswith("b/") else (path if p == "/dev/null" else p)
            elif line.startswith("--- "):
                p = line[4:]
                path = p[2:] if p.startswith("a/") else None
            elif line.startswith("diff "):
                path, spans = None, None
            m = _HUNK.match(line)
            if m:
                if spans is None:
                    got = texts(path) if path else None
                    spans = (secret_spans(got[0]), secret_spans(got[1])) if got else ({}, {})
                    full = got is None
                old_no, new_no = int(m.group(1)), int(m.group(3))
                old_left = 1 if m.group(2) is None else int(m.group(2))
                new_left = 1 if m.group(4) is None else int(m.group(4))
            out.append(line)
            continue
        tag, rest = line[:1], line[1:]
        col = None
        if tag in (" ", "-"):
            col = spans[0].get(old_no)
        if tag in (" ", "+"):
            c = spans[1].get(new_no)
            col = c if col is None else (col if c is None else min(col, c))
        if full and tag in (" ", "-", "+"):
            col = 0
        if col is not None:
            line = tag + _mask_from(rest, col)
        if tag in (" ", "-"):
            old_no, old_left = old_no + 1, old_left - 1
        if tag in (" ", "+"):
            new_no, new_left = new_no + 1, new_left - 1
        out.append(line)
    return "\n".join(out)


def scrub_obj(value: Any, secrets: "set[str] | frozenset[str]") -> Any:
    """scrub() over every string of nested dicts/lists (keys included)."""
    if isinstance(value, str):
        return scrub(value, secrets)
    if isinstance(value, dict):
        return {scrub_obj(k, secrets): scrub_obj(v, secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_obj(v, secrets) for v in value]
    return value
