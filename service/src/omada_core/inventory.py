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
from .secrets import secret_values

VARS_DIR = os.path.join("group_vars", "all")


def _parse(text: str, name: str) -> Any:
    """Load YAML round-trip; an error names only the file and position (never content, it may hold a secret)."""
    try:
        return _yaml().load(text)
    except Exception as e:  # noqa: BLE001 - YAMLError and ruamel's other parse errors
        mark = getattr(e, "problem_mark", None) or getattr(e, "context_mark", None)
        where = f" at line {mark.line + 1}, column {mark.column + 1}" if mark is not None else ""
        raise InventoryError(f"{name}: invalid YAML{where}") from None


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
        # strings under secret keys of every state loaded so far (for scrubbing; swapped, never mutated)
        self.secrets: frozenset[str] = frozenset()
        self.reload()

    def files(self) -> list[Path]:
        d = self.root / VARS_DIR
        return sorted(p for p in d.iterdir() if p.suffix in (".yml", ".yaml") and p.is_file())

    def _read(self, path: Path) -> str:
        return path.read_text()

    def reload(self) -> None:
        """Read the files; the new state replaces the old one at once (readers never see a partial one)."""
        vars_, owner = {}, {}
        for path in self.files():
            text = self._read(path)
            if text.startswith("$ANSIBLE_VAULT"):
                continue  # encrypted with ansible-vault; set what the service needs in its config instead
            data = _parse(text, path.name) or {}
            if not isinstance(data, dict):
                raise InventoryError(f"{path.name}: top level must be a mapping")
            for k, v in data.items():
                vars_[k] = v
                owner[k] = path
        self.secrets = self.secrets | secret_values(plain(vars_))
        self.vars, self.owner = vars_, owner

    def get(self, key: str, default: Any = None) -> Any:
        return self.vars.get(key, default)

    def file_for(self, key: str, fallback: str) -> Path:
        return self.owner.get(key, self.root / VARS_DIR / fallback)

    def digest(self, keys: list[str]) -> str:
        """Hash of the files holding `keys`, used as an optimistic lock between plan and apply."""
        h = hashlib.sha256()
        for path in sorted(set(self.owner[k] for k in keys if k in self.owner)):
            h.update(path.name.encode())
            h.update(self._read(path).encode())
        return h.hexdigest()

    def edit_list(self, key: str, fallback_file: str, fn: Callable[[list[Any]], None]) -> Path:
        """Load the owning file round-trip, let `fn` mutate the list under `key`, write it back."""
        path = self.file_for(key, fallback_file)
        y = _yaml()
        data = _parse(path.read_text(), path.name) if path.exists() else None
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

    def edit_map(self, key: str, fallback_file: str, fn: Callable[[CommentedMap], None]) -> Path:
        """Like edit_list for a mapping under `key` (created when missing)."""
        path = self.file_for(key, fallback_file)
        data = _load_file(path)

        def edit(d: CommentedMap) -> None:
            if d.get(key) is None:
                d[key] = CommentedMap()
            elif not isinstance(d[key], CommentedMap):
                raise InventoryError(f"{path.name}: {key} must be a mapping")
            _edit_map_keeping_comments(d[key], fn, d, key)

        _edit_map_keeping_comments(data, edit)
        self._write(path, data)
        return path

    def remove_key(self, key: str) -> Path:
        """Remove a top-level key from its file, keeping the comments around it."""
        path = self.owner[key]
        data = _load_file(path)
        _edit_map_keeping_comments(data, lambda d: d.pop(key))
        self._write(path, data)
        return path

    def _write(self, path: Path, data: CommentedMap) -> None:
        buf = io.StringIO()
        _yaml().dump(data, buf)
        text = buf.getvalue() if len(data) else "---\n"
        if not text.startswith("---"):
            text = "---\n" + text
        try:
            ok = plain(_yaml().load(text) or {}) == plain(data)
        except YAMLError:
            ok = False
        if not ok:
            raise InventoryError(f"{path.name}: the edit would corrupt the file; edit it by hand")
        tmp = path.with_name("." + path.name + ".tmp")
        tmp.write_text(text)
        os.replace(str(tmp), str(path))
        self.reload()


def _load_file(path: Path) -> CommentedMap:
    data = _parse(path.read_text(), path.name) if path.exists() else None
    if data is None:
        data = CommentedMap()
    if not isinstance(data, CommentedMap):
        raise InventoryError(f"{path.name}: top level must be a mapping")
    return data


# ruamel stores the comment block above list item N+1 as a post-comment of item N's last scalar,
# and the block above item 0 on the parent key. Re-attach those blocks by item, not by position,
# so deleting/appending items does not shift comments onto the wrong rule.

def _block(v: Any) -> bool:
    """A non-empty block-style container (comments after a flow one hang on its key, not inside it)."""
    return isinstance(v, (CommentedMap, CommentedSeq)) and bool(len(v)) and not v.fa.flow_style()


def _tail_slot(node: Any) -> tuple[dict[Any, list], Any, int] | None:
    if isinstance(node, CommentedMap) and len(node):
        k = list(node.keys())[-1]
        if _block(node[k]):
            return _tail_slot(node[k])
        return node.ca.items, k, 2
    if isinstance(node, CommentedSeq) and len(node):
        i = len(node) - 1
        if _block(node[i]):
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
    # after a flow-style value ruamel keeps the block above the next item as that item's pre-comment
    pre: dict[int, Any] = {}
    for i, item in enumerate(before):
        entry = seq.ca.items.get(i)
        if entry and len(entry) > 1 and entry[1]:
            pre[id(item)], entry[1] = entry[1], None
    fn(seq)
    after = list(seq)
    for i, item in enumerate(after):
        if id(item) in pre:
            seq.ca.items.setdefault(i, [None] * 4)[1] = pre[id(item)]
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


# In a mapping, the comment block above key N+1 is a post-comment of key N's value (its last scalar when the
# value is a container), after the eol comment of that scalar. Keep eol comments on their key and the blocks
# above keys with the key below them.

def _key_slot(m: CommentedMap, k: Any) -> tuple[dict[Any, list], Any, int]:
    v = m[k]
    if _block(v):
        return _tail_slot(v)  # type: ignore[return-value]
    return m.ca.items, k, 2


def _take(slot: tuple[dict[Any, list], Any, int]) -> tuple[str, str, Any] | None:
    """Detach the post-comment at `slot`: (eol comment, block below, mark)."""
    items, k, pos = slot
    entry = items.get(k)
    tok = entry[pos] if entry and len(entry) > pos else None
    if tok is None:
        return None
    entry[pos] = None
    eol, _, below = tok.value.partition("\n")
    return eol, below, tok.start_mark


def _put(slot: tuple[dict[Any, list], Any, int], eol: str, below: str | None, mark: Any) -> None:
    items, k, pos = slot
    entry = items.setdefault(k, [None] * 4)
    while len(entry) < 4:
        entry.append(None)
    if entry[pos] is not None:  # nested mappings share the slot of their last scalar: combine
        old_eol, _, old_below = entry[pos].value.partition("\n")
        if not eol:
            eol, mark = old_eol, entry[pos].start_mark
        below = old_below + (below or "")
    text = eol + "\n" + (below or "")
    entry[pos] = None if text == "\n" else CommentToken(text, mark if eol and mark else CommentMark(0), None)


def _edit_map_keeping_comments(m: CommentedMap, fn: Callable[[CommentedMap], Any],
                               parent: Any = None, pkey: Any = None) -> None:
    """Let `fn` mutate `m` (`parent[pkey]`, or the document when parent is None), keeping comments by key."""
    before = list(m.keys())
    taken = {k: _take(_key_slot(m, k)) for k in before}
    below = {k: t[1] if t else None for k, t in taken.items()}
    headers = {before[i]: below[before[i - 1]] for i in range(1, len(before))}
    trailer = below[before[-1]] if before else None
    first = before[0] if before else None
    fn(m)
    after = list(m.keys())
    if not before and parent is not None:
        m.fa.set_block_style()  # an empty mapping is stored as `{}`
    if not after:
        if parent is not None:
            m.ca.comment = None
            if pkey in parent.ca.items:
                parent.ca.items[pkey][3] = None
            if trailer:
                _comment_after_key(parent, pkey, CommentToken(trailer, CommentMark(0), None))
        return
    for i, k in enumerate(after):
        eol, _, mark = taken.get(k) or ("", None, None)
        nxt = headers.get(after[i + 1]) if i + 1 < len(after) else trailer
        _put(_key_slot(m, k), eol, nxt, mark)
    if before and first not in m:
        # the first key was removed: its header goes, the new first key's header moves up in its place
        text = (headers.get(after[0]) or "").strip("\n")
        toks = [CommentToken(text.strip() + "\n", CommentMark(_indent(text)), None)] if text else None
        if parent is None:
            if toks:  # the document: keep the file header, add the key's header (with its blank lines) below it
                head = (m.ca.comment or [None, None])[1] or []
                raw = headers[after[0]] or ""
                if head and (head[-1].value == "\n" or head[-1].value.endswith("\n\n")):
                    raw = raw.lstrip("\n")  # one blank line is enough
                m.ca.comment = [None, head + [CommentToken(raw, CommentMark(0), None)]]
        else:
            m.ca.comment = [None, toks] if toks else None
            if isinstance(parent, CommentedMap):
                parent.ca.items.setdefault(pkey, [None] * 4)[3] = toks


def merge_map(m: CommentedMap, new: dict[str, Any], style: Callable[[str, Any, Any], Any],
              order: tuple[str, ...] = (), parent: Any = None, pkey: Any = None) -> None:
    """Make `m` equal `new` in place: unchanged values keep their nodes (and comments), nested mappings and
    lists of mappings are merged (list items matched by `name`, else by position), new keys follow `order`.
    `style(key, value, old)` makes the YAML scalar of a new value."""
    rank = {k: i for i, k in enumerate(order)}

    def fn(m: CommentedMap) -> None:
        for k in [k for k in m if k not in new]:
            del m[k]
        for k, v in new.items():
            if k not in m:
                r = rank.get(k, len(rank))
                pos = next((i for i, x in enumerate(m) if rank.get(x, len(rank)) > r), len(m))
                m.insert(pos, k, _node(k, v, None, style))
            elif plain(m[k]) != v:
                old = m[k]
                if isinstance(old, CommentedMap) and isinstance(v, dict):
                    merge_map(old, v, style, (), m, k)
                elif isinstance(old, CommentedSeq) and isinstance(v, list):
                    _merge_seq(m, k, v, style)
                else:
                    m[k] = _node(k, v, old, style)

    _edit_map_keeping_comments(m, fn, parent, pkey)


def _merge_seq(parent: CommentedMap, key: str, new: list[Any], style: Callable[[str, Any, Any], Any]) -> None:
    seq = parent[key]
    maps = all(isinstance(x, dict) for x in new) and all(isinstance(x, CommentedMap) for x in seq)
    named = maps and all("name" in x for x in new)

    def fn(seq: CommentedSeq) -> None:
        olds = list(seq)
        by_name = {plain(o.get("name")): o for o in olds} if named else {}
        used: set[int] = set()
        out = []
        for i, v in enumerate(new):
            o = by_name.get(v.get("name")) if named else (olds[i] if i < len(olds) else None)
            if o is None or id(o) in used:
                out.append(_node(key, v, None, style))
                continue
            used.add(id(o))
            if plain(o) == v:
                out.append(o)
            elif isinstance(o, CommentedMap) and isinstance(v, dict):
                merge_map(o, v, style)
                out.append(o)
            else:
                out.append(_node(key, v, o, style))
        while len(seq):
            del seq[-1]
        for x in out:
            seq.append(x)

    if maps and new:
        _edit_seq_keeping_comments(parent, key, fn)
    else:
        fn(seq)


def _node(key: str, value: Any, old: Any, style: Callable[[str, Any, Any], Any]) -> Any:
    if isinstance(value, dict):
        return CommentedMap((k, _node(k, v, None, style)) for k, v in value.items())
    if isinstance(value, list):
        return CommentedSeq(_node(key, v, None, style) for v in value)
    return style(key, value, old)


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


class HeadInventory(Inventory):
    """The inventory as committed at git HEAD (read with `git show`, the working copy is not touched). Read-only."""

    def __init__(self, root: str, git: Any):
        self.git = git
        super().__init__(root)

    def files(self) -> list[Path]:
        names = self.git.head_files(self.root / VARS_DIR)
        return sorted(p for p in (self.git.root / n for n in names) if p.suffix in (".yml", ".yaml"))

    def _read(self, path: Path) -> str:
        return self.git.head_text(self.git._rel(path))

    def edit_list(self, *args: Any, **kwargs: Any) -> Path:
        raise InventoryError("the HEAD inventory is read-only")

    edit_map = remove_key = edit_list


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
