"""omada-api: REST (/api/v1) + MCP (/mcp) over the YAML inventory."""

import contextlib
import json
import logging
from typing import Any

import anyio
from fastapi import APIRouter, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.utilities.func_metadata import ArgModelBase
from pydantic import BaseModel, Field

from omada_core.client import OmadaError
from omada_core.changes import ApplyError, InventoryError
from omada_core.engine import ConflictError, Engine, GuardError, NotFoundError
from omada_core.gitops import Git, GitError
from omada_core.dhcp import DEVICES_KEY as DEV
from omada_core.port_forward import INVENTORY_KEY as PF

from . import __version__
from . import config as cfg
from . import schemas as sch
from .ops import DeviceFields, Ops, PortForwardFields, ScopeError, current_token

MCP_INSTRUCTIONS = """Edits the Omada network inventory (YAML in git) and applies it to the controller.
Workflow: change port forwards (set_port_forward / delete_port_forward) or devices and their DHCP
reservations (set_device / delete_device); this only edits YAML,
review with pending_changes, then plan, show the plan to the user, and apply(plan_id).
Apply pushes to the live router and commits the edited files to git; discard_changes reverts edits."""

API_PREFIX = "/api/v1"

# The SDK silently drops unknown tool arguments; a typo must fail instead of "updating" nothing.
ArgModelBase.model_config["extra"] = "forbid"

ERRORS = [
    (ScopeError, 403), (NotFoundError, 404), (ConflictError, 409), (GuardError, 422),
    (InventoryError, 422), (OmadaError, 502), (GitError, 500),
]


API_DESCRIPTION = """Edits the Omada network inventory (YAML in git) and applies it to the controller.

Workflow: edit resources (YAML only) → `GET /pending` (git diff) → `POST /plan` → review → `POST /apply` with the
plan id (pushes to the controller, then commits the edited files; never pushes to a git remote).
`POST /discard` reverts edits that were not applied.

Every `/api` request needs `Authorization: Bearer <token>`; each operation names the token scope it needs
(read, edit or apply). Secrets such as passwords are write-only: they are accepted but never returned."""

ERROR_TEXT = {
    401: "Missing or invalid token", 403: "The token lacks the required scope", 404: "Unknown object or plan",
    409: "Stale plan: the inventory or the controller changed since it was made", 422: "Invalid input or guard violation",
    500: "Git error", 502: "Controller error",
}


def op(scope: str, text: str, *errors: int) -> dict[str, Any]:
    """Route options: scope and error responses in the OpenAPI schema; responses keep only keys that are set."""
    return {
        "description": f"{text}\n\nRequired scope: `{scope}`.",
        "responses": {c: {"model": sch.Error, "description": ERROR_TEXT[c]} for c in (401, 403, *errors)},
        "openapi_extra": {"security": [{"bearer": []}], "x-required-scope": scope},
        "response_model_exclude_unset": True,
    }


class ApplyRequest(BaseModel):
    plan_id: str = Field(description="id of a plan from POST /plan")
    message: str | None = Field(None, description="Commit message; generated when omitted")


class AuthMiddleware:
    """Bearer token check for /api and /mcp; sets current_token for scope checks."""

    def __init__(self, app: Any, conf: cfg.Config):
        self.app = app
        self.conf = conf

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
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
            raise ToolError(f"{type(e).__name__}: {str(e).strip('\'"')}") from e

    @mcp.tool()
    async def list_port_forwards() -> list[dict[str, Any]]:
        """List NAT port forwarding rules as defined in the inventory (YAML)."""
        return await run(ops.list_items, "list_port_forwards", PF)

    @mcp.tool()
    async def set_port_forward(name: str, enabled: bool | None = None, external_port: str | None = None,
                               forward_port: str | None = None, protocol: str | None = None,
                               forward_device: str | None = None, forward_ip: str | None = None,
                               wan_interfaces: list[str] | None = None, description: str | None = None,
                               remove: list[str] | None = None) -> dict[str, Any]:
        """Create or update a port forwarding rule in the inventory (YAML only, nothing is applied).

        Only the given fields change. `remove` lists field names to delete from the rule.
        protocol: tcp | udp | both. Use forward_device (device registry name) or forward_ip.
        wan_interfaces omitted = all active WANs. New external ports may be refused by the allowlist guard.
        """
        fields = _fields(PortForwardFields, remove, enabled=enabled, external_port=external_port,
                         forward_port=forward_port, protocol=protocol, forward_device=forward_device,
                         forward_ip=forward_ip, wan_interfaces=wan_interfaces, description=description)
        return await run(ops.upsert, "set_port_forward", PF, name, fields)

    @mcp.tool()
    async def delete_port_forward(name: str) -> dict[str, Any]:
        """Remove a port forwarding rule from the inventory (YAML only; apply deletes it on the controller)."""
        return await run(ops.delete, "delete_port_forward", PF, name)

    @mcp.tool()
    async def list_devices() -> list[dict[str, Any]]:
        """List devices of the inventory registry (YAML). Devices with ip + network get a DHCP reservation."""
        return await run(ops.list_items, "list_devices", DEV)

    @mcp.tool()
    async def set_device(name: str, mac: str | None = None, network: str | None = None, type: str | None = None,
                         ip: str | None = None, hostname: str | None = None, description: str | None = None,
                         remove: list[str] | None = None) -> dict[str, Any]:
        """Create or update a device in the inventory (YAML only, nothing is applied).

        Only the given fields change. `remove` lists field names to delete from the device.
        ip + network (a network name on the controller) give the device a DHCP reservation; removing ip drops it.
        hostname is the client name on the controller (default: the device name). type: wifi | wired.
        """
        fields = _fields(DeviceFields, remove, mac=mac, network=network, type=type, ip=ip, hostname=hostname,
                         description=description)
        return await run(ops.upsert, "set_device", DEV, name, fields)

    @mcp.tool()
    async def delete_device(name: str) -> dict[str, Any]:
        """Remove a device from the inventory (YAML only; apply deletes its DHCP reservation).
        Refused while a port forward refers to it."""
        return await run(ops.delete, "delete_device", DEV, name)

    @mcp.tool()
    async def pending_changes() -> dict[str, Any]:
        """Uncommitted inventory edits as a git diff."""
        return await run(ops.pending)

    @mcp.tool()
    async def discard_changes() -> dict[str, Any]:
        """Revert uncommitted inventory files edited through this service (git checkout)."""
        return await run(ops.discard)

    @mcp.tool()
    async def plan() -> dict[str, Any]:
        """Compare the inventory with the live controller and return the planned changes and a plan_id.
        Read-only. Show the changes to the user before calling apply."""
        return await run(ops.plan)

    @mcp.tool()
    async def apply(plan_id: str, message: str | None = None) -> dict[str, Any]:
        """Apply a plan to the live controller, then commit the edited inventory files (no push).
        Fails with a conflict if the inventory or the controller changed since the plan."""
        return await run(ops.apply, plan_id, message)

    return mcp


def _fields(model: type[BaseModel], remove: list[str] | None, **given: Any) -> BaseModel:
    """MCP arguments -> patch model: None = unchanged, names in `remove` = delete the key."""
    unknown = sorted(set(remove or []) - set(model.model_fields))
    if unknown:
        raise ToolError(f"unknown field(s) in remove: {', '.join(unknown)}")
    patch = {k: v for k, v in given.items() if v is not None}
    patch.update(dict.fromkeys(remove or []))
    try:
        return model(**patch)
    except ValueError as e:
        raise ToolError(str(e)) from e


def _finish_schema(schema: dict[str, Any]) -> None:
    """Adjust the cached OpenAPI schema: security scheme, and the API prefix as the server URL."""
    schema["components"]["securitySchemes"] = {
        "bearer": {"type": "http", "scheme": "bearer", "description": "API token from the service configuration"}}
    schema["servers"] = [{"url": API_PREFIX}]
    paths = {}
    for path, item in schema["paths"].items():
        if not path.startswith(API_PREFIX + "/"):
            item = {"servers": [{"url": "/"}], **item}
        paths[path.removeprefix(API_PREFIX)] = item
    schema["paths"] = paths


def create_app(conf: cfg.Config | None = None, engine: Engine | None = None) -> Any:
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

    app = FastAPI(title="omada-api", version=__version__, description=API_DESCRIPTION, lifespan=lifespan,
                  generate_unique_id_function=lambda route: route.name)
    api = APIRouter(prefix=API_PREFIX)
    for exc, code in ERRORS:
        def handler(_: Request, e: Exception, code: int = code) -> JSONResponse:
            return JSONResponse({"detail": str(e).strip("'\"")}, status_code=code)
        app.add_exception_handler(exc, handler)

    def apply_failed(_: Request, e: ApplyError) -> JSONResponse:
        return JSONResponse({"detail": str(e), "applied": e.applied, "failed": e.failed}, status_code=502)
    app.add_exception_handler(ApplyError, apply_failed)

    @app.get("/health", response_model=sch.Health)
    def health() -> dict[str, str]:
        """Liveness; no token needed."""
        return {"status": "ok"}

    @api.get("/port-forwards", response_model=list[sch.PortForward],
             **op("read", "Port forward rules as defined in the inventory."))
    def list_port_forwards() -> list[dict[str, Any]]:
        return ops.list_items("list_port_forwards", PF)

    @api.get("/port-forwards/{name:path}", response_model=sch.PortForward,
             **op("read", "One port forward rule from the inventory.", 404))
    def get_port_forward(name: str) -> dict[str, Any]:
        for r in ops.list_items("get_port_forward", PF):
            if r.get("name") == name:
                return r
        raise HTTPException(404, f"port forward {name!r} not found")

    @api.patch("/port-forwards/{name:path}", response_model=sch.PortForwardEdit,
               **op("edit", "Create or patch a rule in the inventory (nothing is applied). Omitted fields stay, "
                            "`null` removes a field.", 422))
    def set_port_forward(name: str, fields: PortForwardFields) -> dict[str, Any]:
        return ops.upsert("set_port_forward", PF, name, fields)

    @api.delete("/port-forwards/{name:path}", response_model=sch.PortForwardEdit,
                **op("edit", "Remove a rule from the inventory; apply deletes it on the controller.", 404))
    def delete_port_forward(name: str) -> dict[str, Any]:
        return ops.delete("delete_port_forward", PF, name)

    @api.get("/devices", response_model=list[sch.Device],
             **op("read", "Devices of the inventory registry. Devices with ip + network get a DHCP reservation."))
    def list_devices() -> list[dict[str, Any]]:
        return ops.list_items("list_devices", DEV)

    @api.get("/devices/{name:path}", response_model=sch.Device,
             **op("read", "One device from the inventory.", 404))
    def get_device(name: str) -> dict[str, Any]:
        for d in ops.list_items("get_device", DEV):
            if d.get("name") == name:
                return d
        raise HTTPException(404, f"device {name!r} not found")

    @api.patch("/devices/{name:path}", response_model=sch.DeviceEdit,
               **op("edit", "Create or patch a device in the inventory (nothing is applied). Omitted fields stay, "
                            "`null` removes a field. ip + network give the device a DHCP reservation.", 422))
    def set_device(name: str, fields: DeviceFields) -> dict[str, Any]:
        return ops.upsert("set_device", DEV, name, fields)

    @api.delete("/devices/{name:path}", response_model=sch.DeviceEdit,
                **op("edit", "Remove a device from the inventory; apply deletes its DHCP reservation. Refused while "
                             "a port forward refers to it.", 404, 422))
    def delete_device(name: str) -> dict[str, Any]:
        return ops.delete("delete_device", DEV, name)

    @api.get("/pending", response_model=sch.Pending,
             **op("read", "Uncommitted inventory edits as a git diff.", 500))
    def pending() -> dict[str, Any]:
        return ops.pending()

    @api.post("/discard", response_model=sch.Discarded,
              **op("edit", "Revert uncommitted inventory files edited through this service.", 500))
    def discard() -> dict[str, Any]:
        return ops.discard()

    @api.post("/plan", response_model=sch.Plan,
              **op("read", "Compare the inventory with the live controller. Read-only; returns the changes and a "
                           "plan id for apply.", 422, 502))
    def plan() -> dict[str, Any]:
        return ops.plan()

    apply_op = op("apply", "Apply a plan to the controller, then commit the edited inventory files (no push). "
                           "Refused when the inventory or the controller changed since the plan.",
                  404, 409, 422, 502)
    apply_op["responses"][502] = {"model": sch.ApplyFailure, "description": "Controller error; if a write failed "
                                  "part way, `applied` lists what was changed and nothing is committed"}

    @api.post("/apply", response_model=sch.ApplyResult, **apply_op)
    def apply(req: ApplyRequest) -> dict[str, Any]:
        return ops.apply(req.plan_id, req.message)

    app.include_router(api)
    _finish_schema(app.openapi())
    app.router.routes.extend(mcp_app.routes)
    return AuthMiddleware(app, conf)


def main() -> None:
    import os

    import uvicorn

    uvicorn.run(create_app(), host=os.environ.get("HOST", "0.0.0.0"), port=int(os.environ.get("PORT", "8080")),
                log_level="info")


if __name__ == "__main__":
    main()
