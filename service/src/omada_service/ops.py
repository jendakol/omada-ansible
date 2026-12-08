"""Operations shared by REST and MCP: scope check + audit around the engine."""

import contextvars
import json
import logging
import threading
import time
from collections.abc import Callable
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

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


class Ops:
    def __init__(self, engine: Engine, audit_path: str | None = None):
        self.engine = engine
        self.audit_path = audit_path
        self._audit_lock = threading.Lock()

    def _audit(self, who: str, action: str, args: dict[str, Any], outcome: str, detail: Any = None) -> None:
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "token": who, "action": action, "args": mask(args),
               "outcome": outcome}
        if detail is not None:
            rec["detail"] = detail
        line = json.dumps(rec, default=str)
        log.info(line)
        if self.audit_path:
            with self._audit_lock, open(self.audit_path, "a") as f:
                f.write(line + "\n")

    def _run(self, scope: str, action: str, args: dict[str, Any], fn: Callable[[], Any], audit: bool = True) -> Any:
        tok = current_token.get()
        if tok is None or scope not in tok.scopes:
            self._audit(tok.name if tok else "-", action, args, "denied")
            raise ScopeError(f"token lacks scope {scope!r}")
        try:
            result = fn()
        except Exception as e:
            if audit:
                self._audit(tok.name, action, args, "error", f"{type(e).__name__}: {e}")
            raise
        if audit:
            self._audit(tok.name, action, args, "ok", _summary(result))
        return result

    def list_port_forwards(self) -> list[dict[str, Any]]:
        return self._run("read", "list_port_forwards", {}, self.engine.list_port_forwards, audit=False)

    def pending(self) -> dict[str, Any]:
        return self._run("read", "pending", {}, self.engine.pending, audit=False)

    def set_port_forward(self, name: str, fields: PortForwardFields) -> dict[str, Any]:
        patch = fields.model_dump(exclude_unset=True)
        return self._run("edit", "set_port_forward", {"name": name, "fields": patch},
                         lambda: self.engine.upsert_port_forward(name, patch))

    def delete_port_forward(self, name: str) -> dict[str, Any]:
        return self._run("edit", "delete_port_forward", {"name": name},
                         lambda: self.engine.delete_port_forward(name))

    def discard(self) -> dict[str, Any]:
        return self._run("edit", "discard", {}, self.engine.discard)

    def plan(self) -> dict[str, Any]:
        return self._run("read", "plan", {}, self.engine.plan)

    def apply(self, plan_id: str, message: str | None = None) -> dict[str, Any]:
        return self._run("apply", "apply", {"plan_id": plan_id, "message": message},
                         lambda: self.engine.apply(plan_id, message))


def _summary(result: Any) -> Any:
    if isinstance(result, dict):
        if "applied" in result:
            return {"applied": [(c["action"], c["name"]) for c in result["applied"]], "git": result.get("git")}
        if "changes" in result:
            return {"plan_id": result["id"], "changes": [(c["action"], c["name"]) for c in result["changes"]]}
        return {k: v for k, v in result.items() if k in ("action", "file", "name", "restored")}
    return None
