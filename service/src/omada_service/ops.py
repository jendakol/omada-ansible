"""Operations shared by REST and MCP: scope check + audit around the engine."""

import contextvars
import ipaddress
import json
import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from omada_core.changes import ApplyError
from omada_core.dhcp import normalize_mac
from omada_core.engine import Engine
from omada_core.secrets import mask

from .config import Token

log = logging.getLogger("omada_api")
current_token: contextvars.ContextVar[Token | None] = contextvars.ContextVar("current_token", default=None)


class ScopeError(PermissionError):
    pass


class PortForwardFields(BaseModel):
    """Inventory fields of a port forward rule; omitted = unchanged, null = remove the key."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    external_port: str | None = Field(None, description="Port or range on the WAN side, e.g. '443' or '8000-8010'")
    forward_port: str | None = Field(None, description="Port or range on the internal host")
    protocol: str | None = Field(None, description="tcp | udp | both")
    forward_device: str | None = Field(None, description="Device name from the devices registry")
    forward_ip: str | None = Field(None, description="Internal IP (alternative to forward_device)")
    wan_interfaces: list[str] | None = Field(None, description="WAN port names; omitted = all active WANs")
    wan_interface: str | None = None
    description: str | None = None

    @field_validator("external_port", "forward_port", mode="before")
    @classmethod
    def _port_str(cls, v: Any) -> Any:
        return str(v) if isinstance(v, int) else v


class DeviceFields(BaseModel):
    """Inventory fields of a device; omitted = unchanged, null = remove the key."""

    model_config = ConfigDict(extra="forbid")

    mac: str | None = Field(None, description="MAC address; stored as AA-BB-CC-DD-EE-FF")
    network: str | None = Field(None, description="Network (VLAN) name on the controller")
    type: str | None = Field(None, description="wifi | wired")
    ip: str | None = Field(None, description="Reserved IPv4 address; with network it creates a DHCP reservation")
    hostname: str | None = Field(None, description="Client name on the controller; defaults to the device name")
    description: str | None = None

    @field_validator("mac")
    @classmethod
    def _mac(cls, v: str | None) -> str | None:
        return None if v is None else normalize_mac(v)

    @field_validator("ip")
    @classmethod
    def _ip(cls, v: str | None) -> str | None:
        try:
            return None if v is None else str(ipaddress.IPv4Address(v))
        except ValueError:
            raise ValueError("invalid IPv4 address") from None  # ipaddress echoes the input


@dataclass(frozen=True)
class SingletonApi:
    """REST + MCP of a singleton (one mapping under an inventory key): GET/PUT/PATCH/DELETE `path` and the MCP
    tools get_<tool>, set_<tool> (replace=true for PUT), reset_<tool>. Registered in SINGLETONS."""

    key: str                  # engine singleton key (engine.SINGLETONS)
    path: str                 # REST path, e.g. "/wireguard"
    tool: str                 # operation id / MCP tool suffix, e.g. "wireguard"
    label: str                # in descriptions, e.g. "WireGuard VPN"
    fields: type[BaseModel]   # request model: all fields optional, extra="forbid", secrets WRITE_ONLY
    model: type[BaseModel]    # response model (schemas.py), without secret fields
    description: str = ""     # added to the REST and MCP descriptions


SINGLETONS: list[SingletonApi] = []


class Ops:
    def __init__(self, engine: Engine, audit_path: str | None = None):
        self.engine = engine
        self.audit_path = audit_path
        self._audit_lock = threading.Lock()
        if isinstance(engine, Engine):
            engine.audit_hook = self._engine_event

    def _audit(self, who: str, action: str, args: dict[str, Any], outcome: str, detail: Any = None) -> None:
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "token": who, "action": action, "args": mask(args),
               "outcome": outcome}
        if detail is not None:
            rec["detail"] = self.scrub_obj(mask(detail))
        line = json.dumps(rec, default=str)
        log.info(line)
        if self.audit_path:
            with self._audit_lock, open(self.audit_path, "a") as f:
                f.write(line + "\n")

    def _engine_event(self, action: str, outcome: str, detail: Any) -> None:
        """Audit record for something the engine did on its own (the automatic rollback)."""
        tok = current_token.get()
        self._audit(tok.name if tok else "-", action, {}, outcome, detail)

    def scrub(self, text: str) -> str:
        return self.engine.scrub(text) if self.engine else text

    def scrub_obj(self, value: Any) -> Any:
        return self.engine.scrub_obj(value) if self.engine else value

    def require(self, scope: str, action: str, args: dict[str, Any] | None = None) -> Token:
        """The current token if it has `scope`; else audits the denial and raises ScopeError."""
        tok = current_token.get()
        if tok is None or scope not in tok.scopes:
            self._audit(tok.name if tok else "-", action, args or {}, "denied")
            raise ScopeError(f"token lacks the {scope} scope")
        return tok

    def _run(self, scope: str, action: str, args: dict[str, Any], fn: Callable[[], Any], audit: bool = True) -> Any:
        tok = self.require(scope, action, args)
        try:
            result = fn()
        except Exception as e:
            if audit:
                self._audit(tok.name, action, args, "error", _failure(e))
            raise
        if audit:
            self._audit(tok.name, action, args, "ok", _summary(result))
        return result

    def list_items(self, action: str, key: str) -> list[dict[str, Any]]:
        return self._run("read", action, {}, lambda: self.engine.list_items(key), audit=False)

    def pending(self) -> dict[str, Any]:
        return self._run("read", "pending", {}, self.engine.pending, audit=False)

    def upsert(self, action: str, key: str, name: str, fields: BaseModel) -> dict[str, Any]:
        patch = fields.model_dump(exclude_unset=True)
        return self._run("edit", action, {"name": name, "fields": patch},
                         lambda: self.engine.upsert(key, name, patch))

    def delete(self, action: str, key: str, name: str) -> dict[str, Any]:
        return self._run("edit", action, {"name": name}, lambda: self.engine.delete(key, name))

    def get_object(self, action: str, key: str) -> dict[str, Any]:
        return self._run("read", action, {}, lambda: self.engine.get_object(key), audit=False)

    def set_object(self, action: str, key: str, fields: BaseModel, replace: bool = False) -> dict[str, Any]:
        patch = fields.model_dump(exclude_unset=True)
        return self._run("edit", action, {"fields": patch, "replace": replace},
                         lambda: self.engine.set_object(key, patch, replace))

    def reset_object(self, action: str, key: str) -> dict[str, Any]:
        return self._run("edit", action, {}, lambda: self.engine.reset_object(key))

    def discard(self) -> dict[str, Any]:
        return self._run("edit", "discard", {}, self.engine.discard)

    def plan(self) -> dict[str, Any]:
        return self._run("read", "plan", {}, self.engine.plan)

    def rollback(self) -> dict[str, Any]:
        """Plan restoring the controller to the inventory at git HEAD (apply it with apply)."""
        return self._run("read", "rollback", {}, self.engine.rollback_plan)

    def apply(self, plan_id: str, message: str | None = None) -> dict[str, Any]:
        return self._run("apply", "apply", {"plan_id": plan_id, "message": message},
                         lambda: self.engine.apply(plan_id, message))


def _failure(e: Exception) -> Any:
    """Audit detail of a failed operation; a failed apply also records what was applied and the rollback."""
    text = f"{type(e).__name__}: {e}"
    if not isinstance(e, ApplyError):
        return text
    names = lambda items: [(c["action"], c["name"]) for c in items or []]  # noqa: E731
    rb = e.rollback and {"status": e.rollback["status"], "applied": names(e.rollback["applied"]),
                         "failed": e.rollback["failed"] and e.rollback["failed"]["name"], "error": e.rollback["error"]}
    return {"error": text, "applied": names(e.applied), "failed": e.failed["name"], "rollback": rb}


def _summary(result: Any) -> Any:
    if isinstance(result, dict):
        if "applied" in result:
            return {"applied": [(c["action"], c["name"]) for c in result["applied"]], "git": result.get("git"),
                    "source": result.get("source")}
        if "changes" in result:
            return {"plan_id": result["id"], "source": result.get("source"),
                    "changes": [(c["action"], c["name"]) for c in result["changes"]]}
        return {k: v for k, v in result.items() if k in ("action", "file", "name", "restored")}
    return None
