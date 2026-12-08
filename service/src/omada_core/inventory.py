"""Ansible-style inventory (group_vars/all/*.yml) loading and round-trip editing."""

import hashlib
import io
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ruamel.yaml import YAML
from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.error import CommentMark, YAMLError
from ruamel.yaml.tokens import CommentToken

from .changes import InventoryError

VARS_DIR = os.path.join("group_vars", "all")


def _yaml() -> YAML:
    y = YAML()  # round-trip: keeps comments, order and quoting
    y.preserve_quotes = True
    y.indent(mapping=2, sequence=4, offset=2)
    y.width = 4096
    return y


class Inventory:
    """Merged top-level vars of group_vars/all; remembers which file owns which key.

    Values are taken verbatim (no Jinja rendering, no vault decryption); keys using templates are not
    supported by the service. Files encrypted with ansible-vault are skipped.
    """

    def __init__(self, root: str):
        self.root = Path(root)
        self.vars: dict[str, Any] = {}
        self.owner: dict[str, Path] = {}
        self.reload()

    def files(self) -> list[Path]:
        d = self.root / VARS_DIR
        return sorted(p for p in d.iterdir() if p.suffix in (".yml", ".yaml") and p.is_file())

    def reload(self) -> None:
        self.vars, self.owner = {}, {}
        for path in self.files():
            text = path.read_text()
            if text.startswith("$ANSIBLE_VAULT"):
                continue  # encrypted with ansible-vault; set what the service needs in its config instead
            try:
                data = _yaml().load(text) or {}
            except YAMLError as e:
                raise InventoryError(f"{path.name}: invalid YAML: {e}") from e
            if not isinstance(data, dict):
                raise InventoryError(f"{path.name}: top level must be a mapping")
            for k, v in data.items():
                self.vars[k] = v
                self.owner[k] = path

    def get(self, key: str, default: Any = None) -> Any:
        return self.vars.get(key, default)

    def file_for(self, key: str, fallback: str) -> Path:
        return self.owner.get(key, self.root / VARS_DIR / fallback)

    def digest(self, keys: list[str]) -> str:
        """Hash of the files holding `keys`, used as an optimistic lock between plan and apply."""
        h = hashlib.sha256()
        for path in sorted(set(self.owner[k] for k in keys if k in self.owner)):
            h.update(path.name.encode())
            h.update(path.read_bytes())
        return h.hexdigest()

    def edit_list(self, key: str, fallback_file: str, fn: Callable[[list[Any]], None]) -> Path:
        """Load the owning file round-trip, let `fn` mutate the list under `key`, write it back."""
        path = self.file_for(key, fallback_file)
        y = _yaml()
        data = y.load(path.read_text()) if path.exists() else None
        if data is None:
            data = y.load(f"---\n{key}: []\n")
        if data.get(key) is None:
            data[key] = CommentedSeq()
        _edit_seq_keeping_comments(data, key, fn)
        buf = io.StringIO()
        y.dump(data, buf)
        text = buf.getvalue()
        if not text.startswith("---"):
            text = "---\n" + text
        _check_dump(path, text, key, data[key])
        tmp = path.with_name("." + path.name + ".tmp")
        tmp.write_text(text)
        os.replace(str(tmp), str(path))
        self.reload()
        return path


# ruamel stores the comment block above list item N+1 as a post-comment of item N's last scalar,
# and the block above item 0 on the parent key. Re-attach those blocks by item, not by position,
# so deleting/appending items does not shift comments onto the wrong rule.

def _tail_slot(node: Any) -> tuple[dict[Any, list], Any, int] | None:
    if isinstance(node, CommentedMap) and len(node):
        k = list(node.keys())[-1]
        if isinstance(node[k], (CommentedMap, CommentedSeq)) and len(node[k]):
            return _tail_slot(node[k])
        return node.ca.items, k, 2
    if isinstance(node, CommentedSeq) and len(node):
        i = len(node) - 1
        if isinstance(node[i], (CommentedMap, CommentedSeq)) and len(node[i]):
            return _tail_slot(node[i])
        return node.ca.items, i, 0
    return None


def _get_tail(node: Any) -> str | None:
    slot = _tail_slot(node)
    if slot is None:
        return None
    items, k, pos = slot
    tok = (items.get(k) or [None] * 4)[pos]
    if tok is None:
        return None
    items[k][pos] = None
    return tok.value[1:] if tok.value.startswith("\n") else tok.value


def _set_tail(node: Any, text: str | None) -> None:
    slot = _tail_slot(node)
    if slot is None or text is None:
        return
    items, k, pos = slot
    entry = items.setdefault(k, [None] * 4)
    while len(entry) < 4:
        entry.append(None)
    entry[pos] = CommentToken("\n" + text, CommentMark(0), None)


def _edit_seq_keeping_comments(data: Any, key: str, fn: Callable[[list[Any]], None]) -> None:
    seq = data[key]
    before = list(seq)
    # headers[i] = comment block above item i (i > 0); trailer = block after the last item
    headers: dict[int, str | None] = {}
    tails = [_get_tail(item) for item in before]
    for i in range(1, len(before)):
        headers[id(before[i])] = tails[i - 1]
    trailer = tails[-1] if tails else None
    first_id = id(before[0]) if before else None
    fn(seq)
    after = list(seq)
    if not before:
        seq.fa.set_block_style()  # an emptied list is stored as `[]`
    elif not after:
        # nothing left to hang comments on: drop the item headers, keep what followed the list
        seq.ca.comment = seq.ca.end = None
        if key in data.ca.items:
            data.ca.items[key][3] = None
        if trailer is not None:
            _comment_after_key(data, key, CommentToken(trailer, CommentMark(0), None))
        return
    for i, item in enumerate(after):
        if not isinstance(item, CommentedMap):
            item = seq[i] = CommentedMap(item)
            after[i] = item
        if i + 1 < len(after):
            nxt = after[i + 1]
            # a new item (or one moved up from position 0) gets a blank line above it
            _set_tail(item, headers.get(id(nxt), "\n") if id(nxt) != first_id else "\n")
        else:
            _set_tail(item, trailer if trailer is not None else None)
    if before and after and id(after[0]) != first_id:
        # the first item was removed: its header (on the parent key) now belongs to nothing;
        # promote the new first item's own header in its place
        new_head = headers.get(id(after[0]))
        text = (new_head or "").strip("\n")
        toks = [CommentToken(text.strip() + "\n", CommentMark(_indent(text)), None)] if text else None
        seq.ca.comment = [None, toks] if toks else None
        data.ca.items.setdefault(key, [None] * 4)[3] = toks


def _comment_after_key(data: Any, key: str, token: CommentToken) -> None:
    keys = list(data.keys())
    i = keys.index(key) + 1
    if i == len(keys):
        data.ca.end = [token] + (data.ca.end or [])
        return
    entry = data.ca.items.setdefault(keys[i], [None] * 4)
    entry[1] = [token] + (entry[1] or [])


def _check_dump(path: Path, text: str, key: str, value: Any) -> None:
    """Never replace a file with something that does not read back as intended."""
    try:
        ok = plain(_yaml().load(text)[key]) == plain(value)
    except (YAMLError, KeyError, TypeError):
        ok = False
    if not ok:
        raise InventoryError(f"{path.name}: the edit would corrupt the file; edit it by hand")


def _indent(text: str) -> int:
    return len(text) - len(text.lstrip(" "))


def plain(value: Any) -> Any:
    """ruamel containers -> plain python (for JSON responses and the core mapping)."""
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [plain(v) for v in value]
    if isinstance(value, str):
        return str(value)
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return float(value)
    return value


def controller_settings(inv: Inventory, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    o = overrides or {}
    s = {
        "url": o.get("url") or inv.get("omada_controller_url"),
        "username": o.get("username") or inv.get("omada_username"),
        "password": o.get("password") or inv.get("omada_password"),
        "site": o.get("site") or inv.get("omada_site"),
        "verify_ssl": o.get("verify_ssl", inv.get("verify_ssl", True)),
    }
    missing = [k for k, v in s.items() if v in (None, "")]
    if missing:
        raise InventoryError(f"controller settings missing: {', '.join(missing)}")
    opaque = [k for k, v in s.items() if not isinstance(v, (str, bool)) or "{{" in str(v)]
    if opaque:
        raise InventoryError(f"controller settings {', '.join(opaque)} are templates or vault values in the "
                             "inventory; set them under controller: in the service config")
    s["verify_ssl"] = bool(s["verify_ssl"])
    return {k: plain(v) for k, v in s.items()}
