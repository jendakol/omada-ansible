"""omada-api: REST (/api/v1) + MCP (/mcp) over the YAML inventory."""
from __future__ import annotations

import contextlib
import json
import logging
from typing import Any, Dict, List, Optional

import anyio
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel

from omada_core.changes import InventoryError
from omada_core.client import OmadaError
from omada_core.engine import ConflictError, Engine, GuardError, NotFoundError
from omada_core.gitops import Git, GitError

from . import config as cfg
from .ops import Ops, PortForwardFields, ScopeError, current_token

MCP_INSTRUCTIONS = """Edits the Omada network inventory (YAML in git) and applies it to the controller.
Workflow: change rules with set_port_forward / delete_port_forward (this only edits YAML),
review with pending_changes, then plan, show the plan to the user, and apply(plan_id).
Apply pushes to the live router and commits the edited files to git; discard_changes reverts edits."""

ERRORS = [
    (ScopeError, 403), (NotFoundError, 404), (ConflictError, 409), (GuardError, 422),
    (InventoryError, 422), (OmadaError, 502), (GitError, 500),
]


class ApplyRequest(BaseModel):
    plan_id: str
    message: Optional[str] = None


class AuthMiddleware(object):
    """Bearer token check for /api and /mcp; sets current_token for scope checks."""

    def __init__(self, app: Any, conf: cfg.Config):
        self.app = app
        self.conf = conf

    async def __call__(self, scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http" or not scope["path"].startswith(("/api/", "/mcp")):
            return await self.app(scope, receive, send)
        headers = dict(scope.get("headers") or [])
        auth = headers.get(b"authorization", b"").decode()
        tok = self.conf.authenticate(auth[7:]) if auth.lower().startswith("bearer ") else None
        if tok is None:
            body = json.dumps({"detail": "unauthorized"}).encode()
            await send({"type": "http.response.start", "status": 401,
                        "headers": [(b"content-type", b"application/json"), (b"www-authenticate", b"Bearer")]})
            await send({"type": "http.response.body", "body": body})
            return
        reset = current_token.set(tok)
        try:
            await self.app(scope, receive, send)
        finally:
            current_token.reset(reset)


def build_mcp(ops: Ops) -> MCPServer:
    mcp = MCPServer("omada-api", instructions=MCP_INSTRUCTIONS)

    async def run(fn: Any, *args: Any) -> Any:
        try:
            return await anyio.to_thread.run_sync(fn, *args)
        except tuple(e for e, _ in ERRORS) as e:
            raise ToolError("%s: %s" % (type(e).__name__, str(e).strip("'\""))) from e

    @mcp.tool()
    async def list_port_forwards() -> List[Dict[str, Any]]:
        """List NAT port forwarding rules as defined in the inventory (YAML)."""
        return await run(ops.list_port_forwards)

    @mcp.tool()
    async def set_port_forward(name: str, enabled: Optional[bool] = None, external_port: Optional[str] = None,
                               forward_port: Optional[str] = None, protocol: Optional[str] = None,
                               forward_device: Optional[str] = None, forward_ip: Optional[str] = None,
                               wan_interfaces: Optional[List[str]] = None, description: Optional[str] = None,
                               remove: Optional[List[str]] = None) -> Dict[str, Any]:
        """Create or update a port forwarding rule in the inventory (YAML only, nothing is applied).

        Only the given fields change. `remove` lists field names to delete from the rule.
        protocol: tcp | udp | both. Use forward_device (device registry name) or forward_ip.
        wan_interfaces omitted = all active WANs. New external ports may be refused by the allowlist guard.
        """
        given = {k: v for k, v in dict(enabled=enabled, external_port=external_port, forward_port=forward_port,
                                       protocol=protocol, forward_device=forward_device, forward_ip=forward_ip,
                                       wan_interfaces=wan_interfaces, description=description).items()
                 if v is not None}
        for k in remove or []:
            given[k] = None
        return await run(ops.set_port_forward, name, PortForwardFields(**given))

    @mcp.tool()
    async def delete_port_forward(name: str) -> Dict[str, Any]:
        """Remove a port forwarding rule from the inventory (YAML only; apply deletes it on the controller)."""
        return await run(ops.delete_port_forward, name)

    @mcp.tool()
    async def pending_changes() -> Dict[str, Any]:
        """Uncommitted inventory edits as a git diff."""
        return await run(ops.pending)

    @mcp.tool()
    async def discard_changes() -> Dict[str, Any]:
        """Revert uncommitted inventory files edited through this service (git checkout)."""
        return await run(ops.discard)

    @mcp.tool()
    async def plan() -> Dict[str, Any]:
        """Compare the inventory with the live controller and return the planned changes and a plan_id.
        Read-only. Show the changes to the user before calling apply."""
        return await run(ops.plan)

    @mcp.tool()
    async def apply(plan_id: str, message: Optional[str] = None) -> Dict[str, Any]:
        """Apply a plan to the live controller, then commit the edited inventory files (no push).
        Fails with a conflict if the inventory or the controller changed since the plan."""
        return await run(ops.apply, plan_id, message)

    return mcp


def create_app(conf: Optional[cfg.Config] = None, engine: Optional[Engine] = None) -> Any:
    conf = conf or cfg.load()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if engine is None:
        git = Git(conf.inventory_dir, conf.git_author_name, conf.git_author_email) if conf.git_enabled else None
        engine = Engine(conf.inventory_dir, conf.controller, conf.guards, git)
    ops = Ops(engine, conf.audit_log)
    mcp = build_mcp(ops)
    mcp_app = mcp.streamable_http_app(streamable_http_path="/mcp", stateless_http=True, json_response=True,
                                      host="0.0.0.0")

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> Any:
        async with mcp.session_manager.run():
            yield

    app = FastAPI(title="omada-api", lifespan=lifespan)
    for exc, code in ERRORS:
        def handler(_: Request, e: Exception, code: int = code) -> JSONResponse:
            return JSONResponse({"detail": str(e).strip("'\"")}, status_code=code)
        app.add_exception_handler(exc, handler)

    @app.get("/health")
    def health() -> Dict[str, str]:
        return {"status": "ok"}

    @app.get("/api/v1/port-forwards")
    def list_port_forwards() -> List[Dict[str, Any]]:
        return ops.list_port_forwards()

    @app.get("/api/v1/port-forwards/{name}")
    def get_port_forward(name: str) -> Dict[str, Any]:
        for r in ops.list_port_forwards():
            if r.get("name") == name:
                return r
        raise HTTPException(404, "port forward %r not found" % name)

    @app.patch("/api/v1/port-forwards/{name}")
    def set_port_forward(name: str, fields: PortForwardFields) -> Dict[str, Any]:
        return ops.set_port_forward(name, fields)

    @app.delete("/api/v1/port-forwards/{name}")
    def delete_port_forward(name: str) -> Dict[str, Any]:
        return ops.delete_port_forward(name)

    @app.get("/api/v1/pending")
    def pending() -> Dict[str, Any]:
        return ops.pending()

    @app.post("/api/v1/discard")
    def discard() -> Dict[str, Any]:
        return ops.discard()

    @app.post("/api/v1/plan")
    def plan() -> Dict[str, Any]:
        return ops.plan()

    @app.post("/api/v1/apply")
    def apply(req: ApplyRequest) -> Dict[str, Any]:
        return ops.apply(req.plan_id, req.message)

    app.router.routes.extend(mcp_app.routes)
    return AuthMiddleware(app, conf)


def main() -> None:
    import os

    import uvicorn

    uvicorn.run(create_app(), host=os.environ.get("HOST", "0.0.0.0"), port=int(os.environ.get("PORT", "8080")),
                log_level="info")


if __name__ == "__main__":
    main()
