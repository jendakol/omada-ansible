"""Edit -> plan -> apply -> commit workflow over the YAML inventory (service side)."""

import json
import os
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ruamel.yaml.scalarstring import DoubleQuotedScalarString, ScalarString

from . import dhcp
from . import port_forward as pf
from .changes import ApplyError, DanglingReference, InventoryError
from .client import OmadaClient, OmadaError
from .gitops import Git, GitError
from .inventory import HeadInventory, Inventory, controller_settings, merge_map, plain
from .resource import ApplyContext, Collection, Resource, Singleton, ordered
from .secrets import MASK, is_secret_key, mask, redact_diff, scrub, scrub_obj, secret_values

PLAN_TTL = 15 * 60
STATE_FILE = "omada-api-state.json"  # in the git dir
CLEANUP_KEY = "omada_auto_cleanup"
# Registered in site.yml role order; planning and applying follow `requires` (see resource.ordered).
RESOURCES: list[Resource] = [dhcp.Reservations(), pf.PortForwards()]
# Inventory lists the service edits.
COLLECTIONS: dict[str, Collection] = {c.key: c for c in (dhcp.COLLECTION, pf.COLLECTION)}
# Inventory mappings the service edits (one object per key).
SINGLETONS: dict[str, Singleton] = {}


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


def _styled(coll: Collection | Singleton, key: str, value: Any, old: Any) -> Any:
    """Keep the quoting style of the replaced value; new strings are double-quoted (inventory style)."""
    if isinstance(value, list):
        return [_styled(coll, key, v, None) for v in value]
    if not isinstance(value, str) or key in coll.unquoted:
        return value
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
                if ref.target not in self.collections:
                    raise ValueError(f"{c.key}: {ref.field} refers to {ref.target!r}, which is not a collection")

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
            keys |= {c.key} | {ref.target for ref in c.refs}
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
        return label if isinstance(coll, Singleton) else f"{label} {obj.get('name')!r}"

    def _check_outgoing(self, coll: Collection | Singleton, obj: dict[str, Any],
                        inv_view: dict[str, Any]) -> list[str]:
        """References of one object to names that do not exist."""
        errors = []
        for ref in coll.refs:
            known = {o.get("name") for o in inv_view.get(ref.target) or []}
            for v in self._refs_of(obj, ref.field):
                if v not in known:  # the name is not echoed: it may be any input
                    errors.append(f"{self._who(coll, obj)}: {ref.field} refers to an unknown "
                                  f"{self._label(ref.target)}")
        return errors

    def _check_incoming(self, key: str, name: str, inv_view: dict[str, Any]) -> list[str]:
        """Objects (of collections and singletons) that still refer to `name` in `key`."""
        errors = []
        for coll in self._editables():
            for ref in coll.refs:
                if ref.target != key:
                    continue
                for o in self._objects(coll, inv_view):
                    if (coll.key, o.get("name")) != (key, name) and name in self._refs_of(o, ref.field):
                        errors.append(f"{self._who(coll, o)} ({ref.field})")
        return errors

    def _dangling(self, inv_view: dict[str, Any]) -> list[str]:
        """Every dangling reference of the inventory (plan time catches hand edits)."""
        return [e for c in self._editables() for o in self._objects(c, inv_view)
                for e in self._check_outgoing(c, o, inv_view)]

    def upsert(self, key: str, name: str, fields: dict[str, Any]) -> dict[str, Any]:
        """Create or patch an object; a field set to None is removed."""
        coll = self._collection(key)
        if not name:
            raise InventoryError("name is required")
        fields = dict(fields)
        if fields.pop("name", name) != name:
            raise InventoryError("renaming is not supported; create the new object and delete the old one "
                                 "(a delete is refused while others refer to it)")
        with self.lock:
            self.inv.reload()
            items = plain(self.inv.get(key) or [])
            existing = next((r for r in items if r.get("name") == name), None)
            fields = _unmask(fields, existing)
            merged = dict(existing or {"name": name, **coll.defaults})
            for k, v in fields.items():
                if v is None:
                    merged.pop(k, None)
                else:
                    merged[k] = v
                    if k in coll.exclusive:
                        merged.pop(coll.exclusive[k], None)
            after = [merged if r.get("name") == name else r for r in items] + ([] if existing else [merged])
            try:
                refs = self._check_outgoing(coll, merged, self._view(**{key: after}))
                if refs:
                    raise DanglingReference("; ".join(refs))
                self._check(key, after)
            except (InventoryError, GuardError) as e:
                if existing is None:  # the name is still request input: not echoed (see scrub)
                    e.args = tuple(a.replace(repr(name), "(new)") if isinstance(a, str) else a for a in e.args)
                raise

            def mutate(seq: list[Any]) -> None:
                for item in seq:
                    if item.get("name") == name:
                        for k in list(item.keys()):
                            if k not in merged:
                                del item[k]
                        for k, v in merged.items():
                            if k not in item or plain(item[k]) != v:
                                item[k] = _styled(coll, k, v, item.get(k))
                        return
                order = {k: i for i, k in enumerate(coll.keys)}
                seq.append({k: _styled(coll, k, merged[k], None)
                            for k in sorted(merged, key=lambda k: order.get(k, len(order)))})

            path = self._edit(coll, lambda: self.inv.edit_list(key, coll.file, mutate))
            return {"action": "updated" if existing else "created", "file": path.name, "item": mask(merged)}

    def delete(self, key: str, name: str) -> dict[str, Any]:
        coll = self._collection(key)
        with self.lock:
            self.inv.reload()
            items = plain(self.inv.get(key) or [])
            if not any(r.get("name") == name for r in items):
                raise NotFoundError(f"{self._label(key)} not found")
            used = self._check_incoming(key, name, self._view())
            if used:
                raise DanglingReference(f"{self._label(key)} {name!r} is still referenced by {', '.join(used)}")
            # a removal cannot break a guard, but can leave a dangling reference the resources know of
            self._check(key, [r for r in items if r.get("name") != name], guards=False)

            def mutate(seq: list[Any]) -> None:
                for i, item in enumerate(seq):
                    if item.get("name") == name:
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
        if dangling:
            raise DanglingReference("; ".join(dangling))
        cleanup = bool(view[CLEANUP_KEY]) if cleanup is None else cleanup
        changes, violations = [], []
        for r in ordered(self.resources):
            if only is not None and r.name not in only:
                continue
            c, v = r.plan(client, view, self.guards, cleanup)
            changes += c
            violations += v
        return {"changes": changes, "violations": violations}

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
        with self.lock:
            self.inv.reload()
            return self._make_plan(self.inv, "working")

    def rollback_plan(self) -> dict[str, Any]:
        """Plan the inventory as committed at git HEAD against the controller (restores the last applied state).
        The working copy is left alone; apply it like any plan. Differences the controller has from HEAD show up."""
        with self.lock:
            return self._make_plan(self._head_inventory(), "head")

    def _phases(self) -> list[tuple[Resource, bool]]:
        """(resource, deletes_only): creates/updates in dependency order (with the deletes of resources that
        order them themselves), then the other deletes in reverse order."""
        order = ordered(self.resources)
        inline = {r.name for r in order if getattr(r, "inline_deletes", False)}
        return [(r, False) for r in order] + [(r, True) for r in reversed(order) if r.name not in inline]

    def _run_changes(self, client: OmadaClient, changes: list[Any]) -> list[dict[str, Any]]:
        ctx = ApplyContext(client, self.resources)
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
        with self.lock:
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
        apply never touched) stay, and a delete only undoes a create of the failed apply. Never raises."""
        out: dict[str, Any] = {"status": "failed", "applied": [], "failed": None, "error": None}
        touched = failure.applied + failure.uncertain

        def keys(cs: list[dict[str, Any]]) -> set[tuple[str, str, str]]:
            # by name and by controller id: a HEAD change may name the object differently (cleanup uses the
            # controller's name, a device may have been renamed)
            return ({(c["resource"], "name", c["name"]) for c in cs}
                    | {(c["resource"], "id", c["id"]) for c in cs if c.get("id")})

        scope = keys(touched)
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
                        changes = [c for c in result["changes"] if keys([c.to_dict()]) & scope
                                   and (c.action != "delete" or keys([c.to_dict()]) & created)]
                        if result["violations"]:
                            out["error"] = ("the committed inventory violates guards: "
                                            + "; ".join(result["violations"]))
                        else:
                            try:
                                out["applied"] = self._run_changes(client, changes)
                                out["status"] = "success"
                            except ApplyError as e:
                                out.update(applied=e.applied, failed=e.failed, error=str(e))
        except Exception as e:  # noqa: BLE001 - the original failure is what the caller must see
            out["error"] = f"{type(e).__name__}: {e}"
        if out["error"]:
            out["error"] = self.scrub(out["error"])
        self._emit("auto_rollback", "ok" if out["status"] == "success" else "error",
                   {k: out[k] for k in ("status", "error")} | {"applied": [(c["action"], c["name"]) for c in out["applied"]],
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
