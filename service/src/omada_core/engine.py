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

from . import port_forward as pf
from .changes import InventoryError
from .client import OmadaClient
from .gitops import Git, GitError
from .inventory import Inventory, controller_settings, plain

PLAN_TTL = 15 * 60
PF_FILE = "nat_port_forward.yml"
STATE_FILE = "omada-api-state.json"  # in the git dir
# Keys whose files decide the port_forward desired state (plan/apply lock on their content).
PF_KEYS = [pf.INVENTORY_KEY, "devices", "omada_auto_cleanup"]


class ConflictError(RuntimeError):
    """Plan is stale (inventory or controller changed since it was made)."""


class GuardError(RuntimeError):
    pass


class NotFoundError(KeyError):
    pass


def _styled(key: str, value: Any, old: Any) -> Any:
    """Keep the quoting style of the replaced value; new strings are double-quoted (inventory style)."""
    if isinstance(value, list):
        return [_styled(key, v, None) for v in value]
    if not isinstance(value, str) or key == "protocol":
        return value
    if isinstance(old, ScalarString):
        return type(old)(value)
    return DoubleQuotedScalarString(value)


class Engine:
    def __init__(self, inventory_dir: str, controller: dict[str, Any] | None = None,
                 guards: dict[str, Any] | None = None, git: Git | None = None,
                 client_factory: Callable[[dict[str, Any]], OmadaClient] | None = None):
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

    def _edit(self, key: str, fallback_file: str, fn: Callable[[list[Any]], None]) -> Path:
        self._prune_touched()
        path = self.inv.file_for(key, fallback_file).resolve()
        known = path in self.touched
        if not known:
            self.touched[path] = not path.exists()
            self._save_touched()  # before the write, so a crash cannot lose track of it
        try:
            self.inv.edit_list(key, fallback_file, fn)
        except Exception:
            if not known:
                del self.touched[path]
                self._save_touched()
            raise
        return path

    # -- read ----------------------------------------------------------------

    def _pf_allowed(self) -> list[Any] | None:
        return (self.guards.get("port_forward") or {}).get("allowed_external_ports")

    def list_port_forwards(self) -> list[dict[str, Any]]:
        with self.lock:
            self.inv.reload()
            return plain(self.inv.get(pf.INVENTORY_KEY) or [])

    def pending(self) -> dict[str, Any]:
        """Uncommitted inventory changes (git diff of the managed files)."""
        with self.lock:
            files = self._managed_files()
            return {"files": [str(p) for p in (self.git.dirty(files) if self.git else [])],
                    "diff": self.git.diff(files) if self.git else ""}

    def _managed_files(self) -> list[Path]:
        return sorted(set(self.inv.file_for(k, PF_FILE).resolve() for k in PF_KEYS) | set(self.touched))

    # -- edit ----------------------------------------------------------------

    def _check_rules(self, rules: list[dict[str, Any]]) -> None:
        desired = pf.validate_rules(rules, plain(self.inv.get("devices")))
        bad = pf.guard_violations(desired, self._pf_allowed())
        if bad:
            raise GuardError("; ".join(bad))

    def upsert_port_forward(self, name: str, fields: dict[str, Any]) -> dict[str, Any]:
        """Create or patch a rule; a field set to None is removed."""
        if not name:
            raise InventoryError("name is required")
        fields = dict(fields)
        fields.pop("name", None)
        with self.lock:
            self.inv.reload()
            rules = plain(self.inv.get(pf.INVENTORY_KEY) or [])
            existing = next((r for r in rules if r.get("name") == name), None)
            merged = dict(existing or {"name": name, "enabled": True, "protocol": "tcp"})
            for k, v in fields.items():
                if v is None:
                    merged.pop(k, None)
                else:
                    merged[k] = v
                    if k in pf.EXCLUSIVE:
                        merged.pop(pf.EXCLUSIVE[k], None)
            self._check_rules([merged if r.get("name") == name else r for r in rules]
                              + ([] if existing else [merged]))

            def mutate(seq: list[Any]) -> None:
                for item in seq:
                    if item.get("name") == name:
                        for k in list(item.keys()):
                            if k not in merged:
                                del item[k]
                        for k, v in merged.items():
                            if k not in item or plain(item[k]) != v:
                                item[k] = _styled(k, v, item.get(k))
                        return
                order = {k: i for i, k in enumerate(pf.RULE_KEYS)}
                seq.append({k: _styled(k, merged[k], None) for k in sorted(merged, key=lambda k: order.get(k, 99))})

            path = self._edit(pf.INVENTORY_KEY, PF_FILE, mutate)
            return {"action": "updated" if existing else "created", "file": path.name, "rule": merged}

    def delete_port_forward(self, name: str) -> dict[str, Any]:
        with self.lock:
            self.inv.reload()
            rules = plain(self.inv.get(pf.INVENTORY_KEY) or [])
            if not any(r.get("name") == name for r in rules):
                raise NotFoundError(name)

            def mutate(seq: list[Any]) -> None:
                for i, item in enumerate(seq):
                    if item.get("name") == name:
                        del seq[i]
                        return

            path = self._edit(pf.INVENTORY_KEY, PF_FILE, mutate)
            return {"action": "deleted", "file": path.name, "name": name}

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

    def _compute(self, client: OmadaClient) -> dict[str, Any]:
        state = pf.fetch(client)
        desired = pf.desired_state(plain(self.inv.get(pf.INVENTORY_KEY)), plain(self.inv.get("devices")),
                                   state["wan"])
        changes = pf.diff(desired, state["live"], bool(self.inv.get("omada_auto_cleanup", False)))
        return {"changes": changes, "violations": pf.guard_violations(desired, self._pf_allowed())}

    def plan(self) -> dict[str, Any]:
        with self.lock:
            self.inv.reload()
            settings = controller_settings(self.inv, self.controller_overrides)
            digest = self.inv.digest(PF_KEYS)
            with self.client_factory(settings) as client:
                result = self._compute(client)
            now = time.time()
            self.plans = {k: v for k, v in self.plans.items() if now - v["created"] < PLAN_TTL}
            plan = {
                "id": uuid.uuid4().hex[:12],
                "created": now,
                "digest": digest,
                "resources": [pf.RESOURCE],
                "changes": [c.to_dict() for c in result["changes"]],
                "violations": result["violations"],
                "pending_files": self.pending()["files"],
            }
            self.plans[plan["id"]] = plan
            return plan

    def apply(self, plan_id: str, message: str | None = None) -> dict[str, Any]:
        with self.lock:
            plan = self.plans.get(plan_id)
            if plan is None or time.time() - plan["created"] >= PLAN_TTL:
                raise NotFoundError(f"plan {plan_id} not found or expired")
            if plan["violations"]:
                raise GuardError("; ".join(plan["violations"]))
            self.inv.reload()
            if self.inv.digest(PF_KEYS) != plan["digest"]:
                raise ConflictError("inventory changed since the plan was made; plan again")
            settings = controller_settings(self.inv, self.controller_overrides)
            started = time.time()
            with self.client_factory(settings) as client:
                fresh = self._compute(client)
                if [c.to_dict() for c in fresh["changes"]] != plan["changes"]:
                    raise ConflictError("controller state changed since the plan was made; plan again")
                try:
                    applied = pf.apply(client, fresh["changes"])
                except pf.ApplyError:
                    del self.plans[plan_id]  # the controller changed; nothing is committed
                    raise
            del self.plans[plan_id]
            result = {"plan_id": plan_id, "applied": applied, "duration_s": round(time.time() - started, 3)}
            result["git"] = self._commit(applied, message)
            return result

    def _commit(self, applied: list[dict[str, Any]], message: str | None) -> dict[str, Any]:
        if not self.git:
            return {"committed": False, "reason": "git disabled"}
        self._prune_touched()
        files = sorted(self.touched)
        try:
            res = self.git.commit(files, message or self._message(applied))
        except GitError as e:
            # the controller is already changed; keep `touched` so the next apply retries the commit
            return {"committed": False, "error": str(e)}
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
            return "omada: update port forwarding inventory"
        parts = [f"{c['action']} {c['name']}" for c in applied]
        return "omada: port_forward " + ", ".join(parts)
