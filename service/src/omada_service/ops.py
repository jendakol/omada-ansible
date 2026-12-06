"""Operations shared by REST and MCP: scope check + audit around the engine."""
from __future__ import annotations

import contextvars
import json
import logging
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

from omada_core.engine import Engine

from .config import Token

log = logging.getLogger("omada_api")
current_token = contextvars.ContextVar("current_token", default=None)  # type: contextvars.ContextVar[Optional[Token]]


class ScopeError(PermissionError):
    pass


class PortForwardFields(BaseModel):
    """Inventory fields of a port forward rule; omitted = unchanged, null = remove the key."""

    enabled: Optional[bool] = None
    external_port: Optional[str] = Field(None, description="Port or range on the WAN side, e.g. '443' or '8000-8010'")
    forward_port: Optional[str] = Field(None, description="Port or range on the internal host")
    protocol: Optional[str] = Field(None, description="tcp | udp | both")
    forward_device: Optional[str] = Field(None, description="Device name from the devices registry")
    forward_ip: Optional[str] = Field(None, description="Internal IP (alternative to forward_device)")
    wan_interfaces: Optional[List[str]] = Field(None, description="WAN port names; omitted = all active WANs")
    wan_interface: Optional[str] = None
    description: Optional[str] = None

    @field_validator("external_port", "forward_port", mode="before")
    @classmethod
    def _port_str(cls, v: Any) -> Any:
        return str(v) if isinstance(v, int) else v


class Ops(object):
    def __init__(self, engine: Engine, audit_path: Optional[str] = None):
        self.engine = engine
        self.audit_path = audit_path
        self._audit_lock = threading.Lock()

    def _audit(self, who: str, action: str, args: Dict[str, Any], outcome: str, detail: Any = None) -> None:
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "token": who, "action": action, "args": args,
               "outcome": outcome}
        if detail is not None:
            rec["detail"] = detail
        line = json.dumps(rec, default=str)
        log.info(line)
        if self.audit_path:
            with self._audit_lock, open(self.audit_path, "a") as f:
                f.write(line + "\n")

    def _run(self, scope: str, action: str, args: Dict[str, Any], fn: Callable[[], Any], audit: bool = True) -> Any:
        tok = current_token.get()
        if tok is None or scope not in tok.scopes:
            self._audit(tok.name if tok else "-", action, args, "denied")
            raise ScopeError("token lacks scope %r" % scope)
        try:
            result = fn()
        except Exception as e:
            if audit:
                self._audit(tok.name, action, args, "error", "%s: %s" % (type(e).__name__, e))
            raise
        if audit:
            self._audit(tok.name, action, args, "ok", _summary(result))
        return result

    def list_port_forwards(self) -> List[Dict[str, Any]]:
        return self._run("read", "list_port_forwards", {}, self.engine.list_port_forwards, audit=False)

    def pending(self) -> Dict[str, Any]:
        return self._run("read", "pending", {}, self.engine.pending, audit=False)

    def set_port_forward(self, name: str, fields: PortForwardFields) -> Dict[str, Any]:
        patch = fields.model_dump(exclude_unset=True)
        return self._run("edit", "set_port_forward", {"name": name, "fields": patch},
                         lambda: self.engine.upsert_port_forward(name, patch))

    def delete_port_forward(self, name: str) -> Dict[str, Any]:
        return self._run("edit", "delete_port_forward", {"name": name},
                         lambda: self.engine.delete_port_forward(name))

    def discard(self) -> Dict[str, Any]:
        return self._run("edit", "discard", {}, self.engine.discard)

    def plan(self) -> Dict[str, Any]:
        return self._run("read", "plan", {}, self.engine.plan)

    def apply(self, plan_id: str, message: Optional[str] = None) -> Dict[str, Any]:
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
