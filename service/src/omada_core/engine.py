"""Edit -> plan -> apply -> commit workflow over the YAML inventory (service side)."""

import json
import os
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ruamel.yaml.comments import CommentedSeq
from ruamel.yaml.nodes import ScalarNode
from ruamel.yaml.resolver import VersionedResolver
from ruamel.yaml.scalarstring import DoubleQuotedScalarString, ScalarString

from . import dhcp
from . import firewall as fw
from . import ip_groups as ipg
from . import live
from . import multicast as mc
from . import port_forward as pf
from . import ppsk_profiles as ppsk
from . import switch_ports as swp
from . import vlans
from . import wifi_ssids as wifi
from .changes import ApplyError, DanglingReference, InventoryError
from .client import OmadaClient, OmadaError
from .gitops import Git, GitError
from .inventory import (HeadInventory, Inventory, commented, controller_settings, merge_map, plain,
                        refuse_templates)
from .resource import RESOURCES_KEY, ApplyContext, Collection, Ref, Resource, Singleton, ordered
from .secrets import MASK, is_secret_key, mask, redact_diff, scrub, scrub_obj, secret_values

PLAN_TTL = 15 * 60
STATE_FILE = "omada-api-state.json"  # in the git dir
CLEANUP_KEY = "omada_auto_cleanup"
# Registered in site.yml role order; planning and applying follow `requires` (see resource.ordered).
RESOURCES: list[Resource] = [vlans.Vlans(), dhcp.Reservations(), ppsk.PpskProfiles(), wifi.WifiSsids(), ipg.IpGroups(), ipg.IpPortGroups(), fw.AclRules(),
                              mc.Multicast(), pf.PortForwards(), swp.SwitchPorts()]
# Inventory lists the service edits.
COLLECTIONS: dict[str, Collection] = {c.key: c for c in (vlans.COLLECTION, dhcp.COLLECTION, ppsk.COLLECTION, wifi.COLLECTION, ipg.IP_COLLECTION, ipg.PORT_COLLECTION,
                                                           fw.COLLECTION, pf.COLLECTION, swp.COLLECTION)}
# Inventory mappings the service edits (one object per key).
SINGLETONS: dict[str, Singleton] = {mc.SINGLETON.key: mc.SINGLETON}


class ConflictError(RuntimeError):
    """Plan is stale (inventory or controller changed since it was made)."""


class GuardError(RuntimeError):
    pass


class NotFoundError(KeyError):
    pass


def _restore_secrets(new: Any, old: Any, keep_omitted: bool = False) -> Any:
    """A masked secret (as reads return it) keeps the stored value; so do secrets omitted from nested mappings.
    A nested None removes the key (a secret too). List items are matched like inventory._merge_seq does: by name
    when all are named mappings, else by position. Raises InventoryError for a mask with nothing stored behind it."""
    if isinstance(new, dict):
        prev = old if isinstance(old, dict) else {}
        out = {}
        for k, v in new.items():
            if v is None:
                continue  # explicit removal; never restored below
            if is_secret_key(k) and isinstance(v, str) and v.startswith(MASK):
                if prev.get(k) is None:
                    raise InventoryError(f"{k}: {MASK!r} stands for a stored secret and there is none; send the value")
                out[k] = prev[k]
            else:
                out[k] = _restore_secrets(v, prev.get(k), True)
        if keep_omitted:
            out.update({k: v for k, v in prev.items() if k not in new and is_secret_key(k) and v is not None})
        return out
    if isinstance(new, list):
        olds = old if isinstance(old, list) else []
        named = (all(isinstance(v, dict) and "name" in v for v in new)
                 and all(isinstance(o, dict) for o in olds))
        if named:
            by_name = {o.get("name"): o for o in olds}
            return [_restore_secrets(v, by_name.get(v["name"]), True) for v in new]
        return [_restore_secrets(v, olds[i] if i < len(olds) else None, True) for i, v in enumerate(new)]
    return new


def _unmask(fields: dict[str, Any], existing: Any) -> dict[str, Any]:
    """_restore_secrets over a patch; a top-level None (remove the key) stays, nested ones remove nested keys."""
    restored = _restore_secrets({k: v for k, v in fields.items() if v is not None}, existing)
    return {k: None if v is None else restored[k] for k, v in fields.items()}


_RESOLVER11 = VersionedResolver(version=(1, 1))


def _yaml11_ambiguous(value: str) -> bool:
    return _RESOLVER11.resolve(ScalarNode, value, (True, False)) != "tag:yaml.org,2002:str"


def _styled(coll: Collection | Singleton, key: str, value: Any, old: Any) -> Any:
    """Keep the quoting style of the replaced value; new strings are double-quoted (inventory style)."""
    if isinstance(value, list):
        seq = commented([_styled(coll, key, v, None) for v in value])
        if isinstance(old, CommentedSeq) and old.fa.flow_style() and not any(isinstance(v, (dict, list)) for v in value):
            seq.fa.set_flow_style()  # keep `[a, b]` lists as they were written
        return seq
    if isinstance(value, dict):  # a ruamel mapping, so comments below it stay below it
        return commented({k: _styled(coll, k, v, (old or {}).get(k) if isinstance(old, dict) else None)
                          for k, v in value.items()})
    if not isinstance(value, str):
        return value
    if key in coll.unquoted:
        # plain unless YAML 1.1 (Ansible) would read something else than a string: yes, off, null, 1:20, 012, ...
        return DoubleQuotedScalarString(value) if _yaml11_ambiguous(value) else value
    if isinstance(old, ScalarString):
        return type(old)(value)
    return DoubleQuotedScalarString(value)


class Engine:
    def __init__(self, inventory_dir: str, controller: dict[str, Any] | None = None,
                 guards: dict[str, Any] | None = None, git: Git | None = None,
                 client_factory: Callable[[dict[str, Any]], OmadaClient] | None = None,
                 resources: list[Resource] | None = None, collections: dict[str, Collection] | None = None,
                 singletons: dict[str, Singleton] | None = None):
        # default: the module registries
        self._resources, self._collections, self._singletons = resources, collections, singletons
        self.inv = Inventory(inventory_dir)
        self.controller_overrides = controller or {}
        self.guards = guards or {}
        self.git = git
        self.client_factory = client_factory or (lambda s: OmadaClient(
            s["url"], s["username"], s["password"], s["site"], s["verify_ssl"]))
        self.lock = threading.RLock()
        # held while plan / apply / live reads are logged in to the controller; edits do not need it
        self.controller_lock = threading.Lock()
        self.live = live.Snapshots(inventory_dir, self.controller_overrides, self.client_factory, self.controller_lock)
        self.plans: dict[str, dict[str, Any]] = {}
        # file -> created by this service; persisted so discard/apply still work after a restart
        self.touched: dict[Path, bool] = self._load_touched()
        self.audit_hook: Callable[[str, str, Any], None] | None = None  # (action, outcome, detail)
        ordered(self.resources)  # fail early on a broken registry
        self._check_registry()

    @property
    def resources(self) -> list[Resource]:
        return RESOURCES if self._resources is None else self._resources

    @property
    def collections(self) -> dict[str, Collection]:
        return COLLECTIONS if self._collections is None else self._collections

    @property
    def singletons(self) -> dict[str, Singleton]:
        return SINGLETONS if self._singletons is None else self._singletons

    def _editables(self) -> list[Collection | Singleton]:
        return [*self.collections.values(), *self.singletons.values()]

    def _check_registry(self) -> None:
        both = set(self.collections) & set(self.singletons)
        if both:
            raise ValueError(f"registered as collection and singleton: {', '.join(sorted(both))}")
        for c in self._editables():
            for ref in c.refs:
                for t in ref.targets:
                    if t not in self.collections:
                        raise ValueError(f"{c.key}: {ref.field} refers to {t!r}, which is not a collection")
                if not ref.by:
                    raise ValueError(f"{c.key}: {ref.field} names no field to refer by")
            if isinstance(c, Collection) and c.positioned and c.scope and c.scope not in c.keys:
                raise ValueError(f"{c.key}: scope {c.scope!r} is not one of its keys")

    def _emit(self, action: str, outcome: str, detail: Any = None) -> None:
        if self.audit_hook:
            self.audit_hook(action, outcome, self.scrub_obj(detail))

    # -- state ---------------------------------------------------------------

    def _load_touched(self) -> dict[Path, bool]:
        if not self.git:
            return {}
        state = self.git.git_path(STATE_FILE)
        if not state.exists():
            return {}
        return {self.git.root / rel: created for rel, created in json.loads(state.read_text()).items()}

    def _save_touched(self) -> None:
        if not self.git:
            return
        state = self.git.git_path(STATE_FILE)
        tmp = state.with_name(state.name + ".tmp")
        tmp.write_text(json.dumps({os.path.relpath(p, self.git.root): c for p, c in self.touched.items()}))
        os.replace(tmp, state)

    def _prune_touched(self) -> None:
        """Forget files that are clean again (committed or reverted by hand)."""
        if self.git and self.touched:
            dirty = set(self.git.dirty(sorted(self.touched)))
            self.touched = {p: c for p, c in self.touched.items() if p in dirty}
            self._save_touched()

    def _edit(self, coll: Collection | Singleton, write: Callable[[], Any]) -> Path:
        """Run `write` (an Inventory edit of coll's file), tracking the file for pending/discard/commit."""
        self._prune_touched()
        path = self.inv.file_for(coll.key, coll.file).resolve()
        known = path in self.touched
        if not known:
            self.touched[path] = not path.exists()
            self._save_touched()  # before the write, so a crash cannot lose track of it
        try:
            write()
        except Exception:
            if not known:
                del self.touched[path]
                self._save_touched()
            raise
        return path

    # -- read ----------------------------------------------------------------

    def _keys(self) -> list[str]:
        """Inventory keys that decide the desired state (the digest covers their files)."""
        keys = {k for r in self.resources for k in r.reads} | {CLEANUP_KEY}
        for c in self._editables():
            keys |= {c.key} | {t for ref in c.refs for t in ref.targets}
        return sorted(keys)

    def _view(self, inv: Inventory | None = None, **override: Any) -> dict[str, Any]:
        inv = inv or self.inv
        view = {k: plain(inv.get(k)) for k in self._keys()}
        view.update(override)
        return view

    def _collection(self, key: str) -> Collection:
        if key not in self.collections:
            raise NotFoundError(f"unknown collection {key!r}")
        return self.collections[key]

    def list_items(self, key: str) -> list[dict[str, Any]]:
        self._collection(key)
        with self.lock:
            self.inv.reload()
            return mask(plain(self.inv.get(key) or []))

    def scrub(self, text: str, extra: set[str] | None = None) -> str:
        """Hide secret values known from the inventory and the controller settings in free text."""
        return scrub(text, self._known_secrets(extra))

    def scrub_obj(self, value: Any) -> Any:
        """scrub() over the strings of nested dicts/lists (audit records, error bodies)."""
        return scrub_obj(value, self._known_secrets())

    def _known_secrets(self, extra: set[str] | None = None) -> set[str]:
        # inv.secrets is swapped as a whole by reload(): no lock needed
        known = set(self.inv.secrets) | secret_values(self.controller_overrides) | (extra or set())
        pw = self.controller_overrides.get("password")
        return known | ({pw} if isinstance(pw, str) else set())

    def live_ports(self, name: str) -> list[dict[str, Any]]:
        """Current port settings of the switch device `name`."""
        def read(client: Any, devices: list[dict[str, Any]]) -> list[dict[str, Any]]:
            if not any(d.get("name") == name for d in devices):
                raise NotFoundError("device not found")
            mac = swp.switch_macs([{"name": name}], devices)[name]
            return swp.current(client, mac, devices)

        return self.live.run(read)

    def set_switch_ports(self, name: str, ports: list[dict[str, Any]]) -> dict[str, Any]:
        """Merge `ports` by port number into the switch's entry: a field set to None is no longer managed,
        `remove` drops the port."""
        with self.lock:
            self.inv.reload()
            items = plain(self.inv.get(swp.KEY) or [])
            entry = next((e for e in items if isinstance(e, dict) and e.get("name") == name), {})
            merged = {p["port"]: dict(p) for p in swp.validate([{"name": name, "ports": entry.get("ports") or []}])
                      [0]["ports"]}
            for patch in ports:
                number = patch["port"]
                if patch.get("remove"):
                    if merged.pop(number, None) is None:
                        raise InventoryError(f"port {number} is not listed")
                    continue
                port = merged.setdefault(number, {"port": number})
                for k, v in patch.items():
                    if k == "remove":
                        continue
                    if v is None:
                        port.pop(k, None)
                    else:
                        port[k] = v
            order = {k: i for i, k in enumerate(swp.PORT_KEYS)}
            new = [{k: merged[n][k] for k in sorted(merged[n], key=order.__getitem__)} for n in sorted(merged)]
            return self.upsert(swp.KEY, name, {"ports": new})

    def pending(self) -> dict[str, Any]:
        """Uncommitted inventory changes (git diff of the managed files)."""
        with self.lock:
            if not self.git:
                return {"files": [], "diff": ""}
            files = self._managed_files()
            git = self.git
            known = {git.rel(p): p for p in files}

            def texts(rel: str) -> tuple[str, str] | None:
                if rel not in known:
                    return None  # masked as a whole
                try:
                    old = git.head_text(rel)
                except GitError:
                    old = ""
                path = known[rel]
                return old, path.read_text() if path.exists() else ""

            # by key first; then known values (removed or replaced secrets are only in HEAD)
            diff = redact_diff(git.diff(files), texts)
            head = secret_values(plain(self._head_inventory().vars))
            return {"files": [str(p) for p in git.dirty(files)], "diff": self.scrub(diff, head)}

    def _managed_files(self) -> list[Path]:
        files = {self.inv.owner[k].resolve() for k in self._keys() if k in self.inv.owner}
        files |= {self.inv.file_for(c.key, c.file).resolve() for c in self._editables()}
        return sorted(files | set(self.touched))

    # -- edit ----------------------------------------------------------------

    def _check(self, key: str, items: list[dict[str, Any]], guards: bool = True) -> None:
        """Validate every resource that reads `key` as if it held `items`."""
        view = self._view(**{key: items})
        bad = [v for r in self.resources if key in r.reads for v in r.check(view, self.guards)]
        if bad and guards:
            raise GuardError("; ".join(bad))

    @staticmethod
    def _refs_of(obj: dict[str, Any], field: str) -> list[str]:
        """Names at a (dotted) field; lists on the way are walked item by item."""
        vals: list[Any] = [obj]
        for part in field.split("."):
            nxt: list[Any] = []
            for v in vals:
                x = v.get(part) if isinstance(v, dict) else None
                if x is not None:
                    nxt += x if isinstance(x, list) else [x]
            vals = nxt
        return [str(v) for v in vals if v is not None]

    def _label(self, key: str) -> str:
        c = self.collections.get(key) or self.singletons.get(key)
        return (c.label if c else "") or key

    @staticmethod
    def _objects(coll: Collection | Singleton, inv_view: dict[str, Any]) -> list[dict[str, Any]]:
        v = inv_view.get(coll.key)
        if isinstance(coll, Singleton):
            return [v] if isinstance(v, dict) else []
        return [o for o in v or [] if isinstance(o, dict)]

    def _who(self, coll: Collection | Singleton, obj: dict[str, Any]) -> str:
        label = self._label(coll.key)
        if isinstance(coll, Singleton):
            return label
        return f"{label} {obj.get('name')!r}" + (f" ({coll.scope_of(obj)})" if coll.scope else "")

    def _check_outgoing(self, coll: Collection | Singleton, obj: dict[str, Any],
                        inv_view: dict[str, Any]) -> list[str]:
        """References of one object to names that do not exist."""
        errors = []
        for ref in coll.refs:
            known = {i for t in ref.targets for o in inv_view.get(t) or [] if isinstance(o, dict)
                     for i in ref.idents(o)}
            for v in self._refs_of(obj, ref.field):
                if v not in known and v not in ref.literals:  # the name is not echoed: it may be any input
                    errors.append(f"{self._who(coll, obj)}: {ref.field} refers to an unknown "
                                  f"{' or '.join(self._label(t) for t in ref.targets)}")
        return errors

    def _check_incoming(self, key: str, name: str, inv_view: dict[str, Any],
                        lost: Callable[[Ref], set[str]] | None = None) -> list[str]:
        """Objects (of collections and singletons) that still refer to `name` in `key`, by any of its
        identifiers (see Ref.by). `lost(ref)`: the identifiers that go away (an edit of the object);
        default: all of those of the object(s) `name` in inv_view."""
        errors = []
        targets = [o for o in inv_view.get(key) or [] if isinstance(o, dict) and o.get("name") == name]
        for coll in self._editables():
            for ref in coll.refs:
                if key not in ref.targets:
                    continue
                gone = lost(ref) if lost else {i for o in targets for i in ref.idents(o)} | {name}
                gone -= set(ref.literals)
                for o in self._objects(coll, inv_view):
                    if (coll.key, o.get("name")) != (key, name) and gone & set(self._refs_of(o, ref.field)):
                        errors.append(f"{self._who(coll, o)} ({ref.field})")
        return errors

    def _dangling(self, inv_view: dict[str, Any]) -> list[str]:
        """Every dangling reference of the inventory (plan time catches hand edits)."""
        return [e for c in self._editables() for o in self._objects(c, inv_view)
                for e in self._check_outgoing(c, o, inv_view)]

    def _identity(self, coll: Collection, name: str, scope: str | None) -> Callable[[Any], bool]:
        """Matcher of the object (name, and the scope for scoped collections)."""
        if not coll.scope:
            if scope is not None:
                raise InventoryError(f"{self._label(coll.key)}s have no scope")
            return lambda r: isinstance(r, dict) and r.get("name") == name
        if not scope:
            raise InventoryError(f"{coll.scope} is required")
        scope = scope.lower()
        return lambda r: isinstance(r, dict) and r.get("name") == name and coll.scope_of(r) == scope

    def _position(self, coll: Collection, items: list[Any], obj: dict[str, Any], position: str) -> int:
        """Index in `items` (the list without `obj`) where `obj` goes: first, last, before:<name> or after:<name>,
        relative to the objects of its scope."""
        scope = coll.scope_of(obj)
        mine = [i for i, r in enumerate(items) if isinstance(r, dict) and coll.scope_of(r) == scope]
        kind, _, other = position.partition(":")
        if position == "first":
            return mine[0] if mine else len(items)
        if position == "last":
            return mine[-1] + 1 if mine else len(items)
        if kind not in ("before", "after") or not other:
            raise InventoryError("position must be first, last, before:<name> or after:<name>")
        if other == obj.get("name"):
            raise InventoryError("position refers to the object itself")
        at = next((i for i in mine if items[i].get("name") == other), None)
        if at is None:  # not echoed: input
            where = f" with {coll.scope} {scope}" if coll.scope else ""
            raise InventoryError(f"position refers to an unknown {self._label(coll.key)}{where}")
        return at if kind == "before" else at + 1

    def upsert(self, key: str, name: str, fields: dict[str, Any], scope: str | None = None,
               position: str | None = None) -> dict[str, Any]:
        """Create or patch an object; a field set to None is removed. Scoped collections need `scope`;
        positioned ones need `position` for a new object (for an existing one it moves it)."""
        coll = self._collection(key)
        if not name:
            raise InventoryError("name is required")
        if position is not None and not coll.positioned:
            raise InventoryError(f"{self._label(key)}s have no order; position is not supported")
        refuse_templates({"name": name, **({coll.scope: scope} if coll.scope and scope else {}), **fields},
                         ("name", *coll.keys))
        same = self._identity(coll, name, scope)
        fields = dict(fields)
        if fields.pop("name", name) != name:
            raise InventoryError("renaming is not supported; create the new object and delete the old one "
                                 "(a delete is refused while others refer to it)")
        with self.lock:
            self.inv.reload()
            items = plain(self.inv.get(key) or [])
            existing = next((r for r in items if same(r)), None)
            if coll.scope and coll.scope in fields:
                new_scope = fields.pop(coll.scope)
                if new_scope is None or str(new_scope).lower() != str(scope).lower():
                    raise InventoryError(f"{coll.scope} cannot be changed; create the new object and delete the old one")
            if existing is None and coll.positioned and position is None:
                raise InventoryError("position is required for a new object: first, last, before:<name> or after:<name>")
            fields = _unmask(fields, existing)
            merged = dict(existing or {"name": name, **({coll.scope: str(scope).lower()} if coll.scope else {}),
                                       **coll.defaults})
            for k, v in fields.items():
                if v is None:
                    merged.pop(k, None)
                else:
                    merged[k] = v
                    if k in coll.exclusive:
                        merged.pop(coll.exclusive[k], None)
            rest = [r for r in items if not same(r)]
            if position is not None:
                at = self._position(coll, rest, merged, position)
            elif existing is not None:
                at = items.index(existing)
            else:
                at = len(rest)
            after = rest[:at] + [merged] + rest[at:]
            try:
                refs = self._check_outgoing(coll, merged, self._view(**{key: after}))
                if existing is not None:  # an identifier (e.g. a VLAN id) must not change under its referrers
                    refs += self._check_incoming(key, name, self._view(**{key: after}), lambda ref: (
                        ref.idents(existing) - ref.idents(merged)))
                if refs:
                    raise DanglingReference("; ".join(refs))
                self._check(key, after)
            except (InventoryError, GuardError) as e:
                if existing is None:  # the name is still request input: not echoed (see scrub)
                    e.args = tuple(a.replace(repr(name), "(new)") if isinstance(a, str) else a for a in e.args)
                raise

            def mutate(seq: list[Any]) -> None:
                item = next((x for x in seq if same(x)), None)
                if item is None:
                    order = {k: i for i, k in enumerate(coll.keys)}
                    item = {k: _styled(coll, k, merged[k], None)
                            for k in sorted(merged, key=lambda k: order.get(k, len(order)))}
                else:
                    for k in list(item.keys()):
                        if k not in merged:
                            del item[k]
                    for k, v in merged.items():
                        if k not in item or plain(item[k]) != v:
                            item[k] = _styled(coll, k, v, item.get(k))
                    if position is None:
                        return
                    seq.remove(item)
                seq.insert(at, item)

            path = self._edit(coll, lambda: self.inv.edit_list(key, coll.file, mutate))
            return {"action": "updated" if existing else "created", "file": path.name, "item": mask(merged)}

    def move(self, key: str, name: str, position: str, scope: str | None = None) -> dict[str, Any]:
        """Move an object of a positioned collection (first, last, before:<name>, after:<name>)."""
        coll = self._collection(key)
        if not coll.positioned:
            raise InventoryError(f"{self._label(key)}s have no order")
        same = self._identity(coll, name, scope)
        with self.lock:
            self.inv.reload()
            items = plain(self.inv.get(key) or [])
            existing = next((r for r in items if same(r)), None)
            if existing is None:
                raise NotFoundError(f"{self._label(key)} not found")
            rest = [r for r in items if not same(r)]
            at = self._position(coll, rest, existing, position)
            path = self.inv.file_for(key, coll.file)
            if at != items.index(existing):
                self._check(key, rest[:at] + [existing] + rest[at:], guards=False)

                def mutate(seq: list[Any]) -> None:
                    item = next(x for x in seq if same(x))
                    seq.remove(item)
                    seq.insert(at, item)

                path = self._edit(coll, lambda: self.inv.edit_list(key, coll.file, mutate))
            return {"action": "moved", "file": path.name, "name": name}

    def delete(self, key: str, name: str, scope: str | None = None) -> dict[str, Any]:
        coll = self._collection(key)
        same = self._identity(coll, name, scope)
        with self.lock:
            self.inv.reload()
            items = plain(self.inv.get(key) or [])
            if not any(same(r) for r in items):
                raise NotFoundError(f"{self._label(key)} not found")
            used = self._check_incoming(key, name, self._view())
            if used:
                raise DanglingReference(f"{self._label(key)} {name!r} is still referenced by {', '.join(used)}")
            # a removal cannot break a guard, but can leave a dangling reference the resources know of
            self._check(key, [r for r in items if not same(r)], guards=False)

            def mutate(seq: list[Any]) -> None:
                for i, item in enumerate(seq):
                    if same(item):
                        del seq[i]
                        return

            path = self._edit(coll, lambda: self.inv.edit_list(key, coll.file, mutate))
            return {"action": "deleted", "file": path.name, "name": name}

    # -- singletons ----------------------------------------------------------

    def _singleton(self, key: str) -> Singleton:
        if key not in self.singletons:
            raise NotFoundError(f"unknown singleton {key!r}")
        return self.singletons[key]

    def get_object(self, key: str) -> dict[str, Any]:
        """The mapping under `key` (secrets masked); {} when the key is not set."""
        self._singleton(key)
        with self.lock:
            self.inv.reload()
            value = plain(self.inv.get(key))
            return mask(value) if isinstance(value, dict) else {}

    def set_object(self, key: str, fields: dict[str, Any], replace: bool = False) -> dict[str, Any]:
        """Patch the mapping (a field set to None is removed), or replace it: then omitted secrets are kept
        (write-only; remove one with None). Nested values are replaced as a whole, keeping their secrets."""
        s = self._singleton(key)
        refuse_templates(fields, s.keys)
        with self.lock:
            self.inv.reload()
            existing = plain(self.inv.get(key))
            if existing is not None and not isinstance(existing, dict):
                raise InventoryError(f"{key} is not a mapping in the inventory; fix it by hand")
            fields = _unmask(dict(fields), existing)
            if existing is None:
                merged = dict(s.defaults)
            elif replace:
                merged = {k: v for k, v in existing.items() if is_secret_key(k) and v is not None}
            else:
                merged = dict(existing)
            for k, v in fields.items():
                if v is None:
                    merged.pop(k, None)
                else:
                    merged[k] = v
                    if k in s.exclusive:
                        merged.pop(s.exclusive[k], None)
            refs = self._check_outgoing(s, merged, self._view(**{key: merged}))
            if refs:
                raise DanglingReference("; ".join(refs))
            self._check(key, merged)  # type: ignore[arg-type]

            def mutate(m: Any) -> None:
                merge_map(m, merged, lambda k, v, old: _styled(s, k, v, old), s.keys)

            path = self._edit(s, lambda: self.inv.edit_map(key, s.file, mutate))
            return {"action": "created" if existing is None else "updated", "file": path.name, "item": mask(merged)}

    def reset_object(self, key: str) -> dict[str, Any]:
        """Remove the key from the inventory (the resource then treats it as not configured)."""
        s = self._singleton(key)
        with self.lock:
            self.inv.reload()
            if key not in self.inv.owner:
                raise NotFoundError(f"{self._label(key)} is not set")
            self._check(key, None, guards=False)  # type: ignore[arg-type]
            path = self._edit(s, lambda: self.inv.remove_key(key))
            return {"action": "deleted", "file": path.name}

    def discard(self) -> dict[str, Any]:
        """Revert uncommitted changes of files this service edited."""
        with self.lock:
            self._prune_touched()
            created = {p for p, c in self.touched.items() if c}
            restored = self.git.restore(sorted(self.touched), created) if self.git else []
            self.touched.clear()
            self._save_touched()
            self.inv.reload()
            return {"restored": restored}

    # -- plan / apply --------------------------------------------------------

    def _compute(self, client: OmadaClient, inv: Inventory, only: set[str] | None = None,
                 cleanup: bool | None = None) -> dict[str, Any]:
        """Plan every resource (or those named in `only`); `cleanup` overrides omada_auto_cleanup."""
        view = self._view(inv)
        dangling = self._dangling(view)
        view[RESOURCES_KEY] = [r.name for r in self.resources]  # dependents plan against VLANs created by the plan
        if dangling:
            raise DanglingReference("; ".join(dangling))
        cleanup = bool(view[CLEANUP_KEY]) if cleanup is None else cleanup
        changes, violations, warnings = [], [], []
        for r in ordered(self.resources):
            if only is not None and r.name not in only:
                continue
            c, v = r.plan(client, view, self.guards, cleanup)
            changes += c
            violations += v
            warn = getattr(r, "warnings", None)  # optional: non-blocking findings
            if warn is not None:
                warnings += warn(view)
        return {"changes": changes, "violations": violations, "warnings": warnings}

    def _make_plan(self, inv: Inventory, source: str) -> dict[str, Any]:
        settings = controller_settings(inv, self.controller_overrides)
        digest = inv.digest(self._keys())
        with self.client_factory(settings) as client:
            result = self._compute(client, inv)
        now = time.time()
        self.plans = {k: v for k, v in self.plans.items() if now - v["created"] < PLAN_TTL}
        plan = {
            "id": uuid.uuid4().hex[:12],
            "created": now,
            "source": source,
            "digest": digest,
            "resources": [r.name for r in ordered(self.resources)],
            "changes": [c.to_dict() for c in result["changes"]],
            "violations": result["violations"],
            "warnings": result["warnings"],
            "pending_files": self.pending()["files"] if source == "working" else [],
        }
        self.plans[plan["id"]] = plan
        return plan

    def _head_inventory(self) -> HeadInventory:
        if not self.git:
            raise GuardError("rollback needs git; it is disabled")
        return HeadInventory(str(self.inv.root), self.git)

    def plan(self) -> dict[str, Any]:
        """Plan the working copy of the inventory against the controller."""
        with self.lock, self.controller_lock:
            self.inv.reload()
            return self._make_plan(self.inv, "working")

    def rollback_plan(self) -> dict[str, Any]:
        """Plan the inventory as committed at git HEAD against the controller (restores the last applied state).
        The working copy is left alone; apply it like any plan. Differences the controller has from HEAD show up."""
        with self.lock, self.controller_lock:
            return self._make_plan(self._head_inventory(), "head")

    def _phases(self) -> list[tuple[Resource, bool]]:
        """(resource, deletes_only): creates/updates in dependency order (with the deletes of resources that
        order them themselves), then the other deletes in reverse order."""
        order = ordered(self.resources)
        inline = {r.name for r in order if getattr(r, "inline_deletes", False)}
        return [(r, False) for r in order] + [(r, True) for r in reversed(order) if r.name not in inline]

    def _run_changes(self, client: OmadaClient, changes: list[Any], rollback: bool = False) -> list[dict[str, Any]]:
        ctx = ApplyContext(client, self.resources, rollback)
        inline = {r.name for r in self.resources if getattr(r, "inline_deletes", False)}
        applied: list[dict[str, Any]] = []
        for r, deletes in self._phases():
            mine = [c for c in changes if c.resource == r.name and (r.name in inline or (c.action == "delete") == deletes)]
            if not mine:
                continue
            try:
                applied += r.apply(client, mine, ctx)
            except ApplyError as e:
                raise ApplyError(e.cause, applied + e.applied, e.failed, uncertain=e.uncertain) from e
            except Exception as e:
                # unknown which of the phase's changes happened: all of them are uncertain
                cause = e if isinstance(e, OmadaError) else OmadaError(f"{type(e).__name__}: {e}")
                raise ApplyError(cause, applied, mine[0].to_dict(), uncertain=[c.to_dict() for c in mine]) from e
            finally:
                ctx.invalidate(r.name)
        return applied

    def apply(self, plan_id: str, message: str | None = None) -> dict[str, Any]:
        with self.lock, self.controller_lock:
            plan = self.plans.get(plan_id)
            if plan is None or time.time() - plan["created"] >= PLAN_TTL:
                raise NotFoundError("plan not found or expired")
            try:
                return self._apply(plan, message)
            finally:
                self.plans.pop(plan_id, None)  # a plan is used once, whatever happened

    def _apply(self, plan: dict[str, Any], message: str | None) -> dict[str, Any]:
        if plan["violations"]:
            raise GuardError("; ".join(plan["violations"]))
        head = plan["source"] == "head"
        if head:
            inv: Inventory = self._head_inventory()
        else:
            self.inv.reload()
            inv = self.inv
        if inv.digest(self._keys()) != plan["digest"]:
            raise ConflictError(("the committed inventory (HEAD)" if head else "inventory") +
                                " changed since the plan was made; plan again")
        settings = controller_settings(inv, self.controller_overrides)
        started = time.time()
        failure: ApplyError | None = None
        with self.client_factory(settings) as client:
            fresh = self._compute(client, inv)
            if [c.to_dict() for c in fresh["changes"]] != plan["changes"]:
                raise ConflictError("controller state changed since the plan was made; plan again")
            if fresh["violations"]:  # guards may depend on controller state outside the changes
                raise GuardError("; ".join(fresh["violations"]))
            try:
                applied = self._run_changes(client, fresh["changes"])
            except ApplyError as e:
                failure = e
        if failure is not None:
            # the controller changed; nothing is committed. A failed rollback is never retried.
            rollback = None if head else self._auto_rollback(failure)
            raise ApplyError(failure.cause, failure.applied, failure.failed, rollback, failure.uncertain) from failure
        result = {"plan_id": plan["id"], "source": plan["source"], "applied": applied,
                  "duration_s": round(time.time() - started, 3)}
        result["git"] = ({"committed": False, "reason": "rollback restores the committed state"}
                         if head else self._commit(applied, message))
        return result

    def _auto_rollback(self, failure: ApplyError) -> dict[str, Any]:
        """Restore the objects the failed apply touched (applied, or possibly partly written) to git HEAD.
        Nothing else changes: other differences from HEAD (hand edits applied but not committed, objects the
        apply never touched) stay, and a delete only undoes a create of the failed apply. Exception: the order of
        an ordered scope (firewall rules of one acl_type) is restored to HEAD when the apply touched a rule of it,
        which may also move untouched rules. Never raises."""
        out: dict[str, Any] = {"status": "failed", "applied": [], "failed": None, "error": None, "warnings": []}
        touched = failure.applied + failure.uncertain

        def keys(cs: list[dict[str, Any]]) -> set[tuple[str, str, str]]:
            # by name and by controller id: a HEAD change may name the object differently (cleanup uses the
            # controller's name, a device may have been renamed)
            return ({(c["resource"], "name", c["name"]) for c in cs}
                    | {(c["resource"], "id", c["id"]) for c in cs if c.get("id")})

        scope = keys(touched)

        def reorders(c: Any) -> bool:
            # a reorder is named by its scope (e.g. the acl_type); in scope when an object of it was touched
            return c.action == "reorder" and any(
                t["resource"] == c.resource and t["name"].startswith(c.name + "/") for t in touched)

        created = keys([c for c in touched if c["action"] == "create"])
        resources = {c["resource"] for c in touched}
        try:
            if not self.git:
                out.update(status="unavailable", error="git is disabled, nothing to roll back to")
            else:
                head = self._head_inventory()
                missing = sorted({k for r in self.resources if r.name in resources for k in r.reads
                                  if k in self.inv.owner and k not in head.owner})
                if missing:
                    out["error"] = (f"the committed inventory (HEAD) has no {', '.join(missing)}; not rolled back "
                                    "automatically (review a manual rollback plan)")
                else:
                    settings = controller_settings(head, self.controller_overrides)
                    with self.client_factory(settings) as client:
                        # cleanup on: undo a create even when HEAD has omada_auto_cleanup off
                        result = self._compute(client, head, only=resources, cleanup=True)
                        changes = [c for c in result["changes"] if (keys([c.to_dict()]) & scope or reorders(c))
                                   and (c.action != "delete" or keys([c.to_dict()]) & created)]
                        if result["violations"]:
                            out["error"] = ("the committed inventory violates guards: "
                                            + "; ".join(result["violations"]))
                        else:
                            try:
                                out["applied"] = self._run_changes(client, changes, rollback=True)
                                out["status"] = "success"
                            except ApplyError as e:
                                out.update(applied=e.applied, failed=e.failed, error=str(e))
                            # objects HEAD cannot remove (e.g. IPv6 groups are never deleted): reported, the
                            # status stays
                            view = self._view(head)
                            for r in self.resources:
                                hook = getattr(r, "rollback_leftovers", None)
                                mine = [c for c in touched if c["resource"] == r.name and c["action"] == "create"]
                                if hook is not None and mine:
                                    out["warnings"] += hook(view, mine)
        except Exception as e:  # noqa: BLE001 - the original failure is what the caller must see
            out["error"] = f"{type(e).__name__}: {e}"
        if out["error"]:
            out["error"] = self.scrub(out["error"])
        out["warnings"] = [self.scrub(w) for w in out["warnings"]]
        self._emit("auto_rollback", "ok" if out["status"] == "success" else "error",
                   {k: out[k] for k in ("status", "error", "warnings")} | {"applied": [(c["action"], c["name"]) for c in out["applied"]],
                                                                "failed": out["failed"] and out["failed"]["name"]})
        return out

    def _commit(self, applied: list[dict[str, Any]], message: str | None) -> dict[str, Any]:
        if not self.git:
            return {"committed": False, "reason": "git disabled"}
        self._prune_touched()
        files = sorted(self.touched)
        try:
            res = self.git.commit(files, message or self._message(applied))
        except GitError as e:
            # the controller is already changed; keep `touched` so the next apply retries the commit
            return {"committed": False, "error": self.scrub(str(e))}
        self.touched.clear()
        self._save_touched()
        untouched = [p for p in self.git.dirty(self._managed_files()) if p not in files]
        if untouched:
            names = ", ".join(p.name for p in untouched)
            res["warning"] = f"applied uncommitted changes not made by this service: {names}"
        return res

    @staticmethod
    def _message(applied: list[dict[str, Any]]) -> str:
        if not applied:
            return "omada: update inventory"
        by_res: dict[str, list[str]] = {}
        for c in applied:
            by_res.setdefault(c["resource"], []).append(f"{c['action']} {c['name']}")
        return "omada: " + "; ".join(f"{r} {', '.join(parts)}" for r, parts in by_res.items())
