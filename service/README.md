# omada_core + omada-api

Fast path for changing the Omada setup without waiting for a full Ansible run.

- **`omada_core`**: a Python library that talks to the controller API v2 in **one session**: it fetches live
  state once, diffs it with the inventory, and writes only what differs.
  The Ansible modules (`playbooks/roles/*/library`) use it too, so the logic is shared.
  The parts Ansible imports (`client`, `changes`, resource modules) depend only on `requests`.
  Requires Python 3.13+; Ansible runs in the [`runner/`](../runner/Dockerfile) image.
- **`omada-api`**: a Docker service exposing the same operations as a **REST API** (`/api/v1`) and an
  **MCP server** (`/mcp`, streamable HTTP).

The YAML inventory in git remains the **source of truth**. The API edits the YAML (preserving comments and
formatting), and `apply` pushes it to the controller and commits the edited files. Direct controller edits would be
wiped by `omada_auto_cleanup` anyway.

Covered resources: **DHCP reservations** (from the device registry) and **port forwarding**. Other resources still
go through the Ansible roles.

## Workflow

```
set/delete (edit YAML) ─► pending (git diff) ─► plan (live diff, plan_id) ─► apply(plan_id) ─► git commit
                                     └────────── discard (git checkout of edited files)
```

- `plan` is read-only. It returns the changes (`create` / `update` with field diffs / `delete`) and guard violations.
- `apply` refuses with **409** when the inventory files or the controller changed since the plan (hash of the
  inventory files + a fresh diff must match), so you always apply exactly what you reviewed.
  Plans expire after 15 minutes.
- Resources are applied in the order of `site.yml` (DHCP, then port forwarding). Port forwards: create/update
  first, then deletes. DHCP: deletes first (they free IPs), then updates, then creates. The YAML is committed **only after a successful apply**, with
  `git commit --only -- <files>`, so other staged or dirty files in the repo are left alone. It never pushes.
- Only files edited through the service are committed (and reverted by `discard`). The list survives restarts in
  `omada-api-state.json` inside the git dir. `discard` also removes a file the service created.
  A failed commit is reported in the apply result and retried by the next apply. If the plan included other
  uncommitted inventory edits, the response carries a warning.
- If a controller write fails part way, apply returns 502 with `applied` (already on the controller) and `failed`;
  nothing is committed. Plan again to finish, or edit the inventory back and apply.
- Edits, plan and apply are serialized by one lock (single process).

## REST API

All `/api/*` and `/mcp` requests need `Authorization: Bearer <token>`.

| Method | Path | Scope | |
|---|---|---|---|
| GET | `/health` | – | liveness |
| GET | `/api/v1/port-forwards` | read | rules from YAML |
| GET | `/api/v1/port-forwards/{name}` | read | |
| PATCH | `/api/v1/port-forwards/{name}` | edit | create or patch; `null` removes a key |
| DELETE | `/api/v1/port-forwards/{name}` | edit | |
| GET | `/api/v1/devices` | read | device registry from YAML |
| GET | `/api/v1/devices/{name}` | read | |
| PATCH | `/api/v1/devices/{name}` | edit | create or patch; `null` removes a key |
| DELETE | `/api/v1/devices/{name}` | edit | refused while a port forward uses the device |
| GET | `/api/v1/pending` | read | uncommitted inventory diff |
| POST | `/api/v1/discard` | edit | revert files edited through the service |
| POST | `/api/v1/plan` | read | |
| POST | `/api/v1/apply` | apply | `{"plan_id": "...", "message": "optional commit message"}` |

Paths in the schema are relative to its server URL `/api/v1` (`/health` is at the root).

OpenAPI: [`openapi.yaml`](openapi.yaml) (the same schema is served as JSON at `/openapi.json`, with Swagger UI at `/docs`;
neither needs a token). It lists the required scope of each operation (`x-required-scope`) and the error responses.
Secrets such as passwords are write-only: request models mark them `writeOnly`, responses never include them.
After changing the API, regenerate the file: `UPDATE_OPENAPI=1 pytest tests/test_service.py` (the unit tests fail
while it is stale).

Errors: 401 no or invalid token, 403 missing scope, 404 unknown object or plan, 409 stale plan, 422 invalid input
or guard, 502 controller error.
Unknown fields are rejected. A name may contain `/`.

```bash
H="Authorization: Bearer $TOKEN"
curl -s -X PATCH -H "$H" -H 'Content-Type: application/json' \
  -d '{"external_port":"443","forward_port":"8443","forward_device":"server-01"}' \
  localhost:8014/api/v1/port-forwards/web
PLAN=$(curl -s -X POST -H "$H" localhost:8014/api/v1/plan)
echo "$PLAN"   # review
curl -s -X POST -H "$H" -H 'Content-Type: application/json' \
  -d "{\"plan_id\": \"$(echo "$PLAN" | jq -r .id)\"}" localhost:8014/api/v1/apply
```

## MCP

Tools: `list_port_forwards`, `set_port_forward`, `delete_port_forward`, `list_devices`, `set_device`,
`delete_device`, `pending_changes`, `discard_changes`, `plan`, `apply`. These are the same operations, scopes and audit as REST.

```bash
claude mcp add --transport http omada http://127.0.0.1:8014/mcp --header "Authorization: Bearer $TOKEN"
```

## DHCP reservations

The service edits the device registry (`devices`); the reservations follow from it, as in the `dhcp_reservations`
role:

- a device with `ip` and `network` gets a reservation; `clientName` is its `hostname`, or else its name;
- the reservation is identified by the MAC (stored as `AA-BB-CC-DD-EE-FF`; the API accepts colons and lower case);
- a network in the hand-written `dhcp_reservations` map replaces the generated list of that network. The service
  reads the map but does not edit it;
- with `omada_auto_cleanup`, an IP change is a delete + create (so two devices can swap IPs), and reservations
  of unknown MACs are deleted. Without cleanup, an IP change is an update and nothing is deleted. When no device
  has a reservation, the controller's reservations are left alone;
- a duplicate MAC or IP, an unknown network or a network without a DHCP range fails the plan (not the edit, so a
  swap can be made in two edits).

## Guards

- `guards.port_forward.allowed_external_ports`: enabled rules may only use these external ports. It is checked on
  edit and again on plan/apply, so hand edits are caught too. The Ansible role has the same guard via
  `omada_port_forward_allowed_external_ports`.
- Rules are validated on edit: required fields, ports 1-65535 (ranges ascending), IPv4 address, protocol,
  known `forward_device`, exclusive keys. Plan and the Ansible role apply the same checks.
- Devices are validated on edit: MAC format, IPv4 address, unique names; see DHCP reservations for the rest.

## Audit

Every edit, plan and apply (including errors and denied requests) is logged as one JSON line to stdout and to
`audit_log`.

## Configuration and deployment

See [`examples/service/omada-api.yml.example`](../examples/service/omada-api.yml.example) and
[`examples/service/omada-api_recreate.sh`](../examples/service/omada-api_recreate.sh).

- Mount the whole git repository of the inventory at the same path, read-write, and run the container as the repo
  owner (`--user uid:gid`).
- Controller credentials come from the inventory (`00_controller.yml`) unless overridden in `controller:`.
  The service does not render Jinja or decrypt ansible-vault: files encrypted as a whole are skipped, and
  settings that are templates or `!vault` values must be set in `controller:`.
- The audit log masks values of secret-named fields (password, psk, key, ...).
- Bind to `127.0.0.1` (or a private Docker network). Tokens are the only authentication.

## Development

End-to-end tests against a real controller (throwaway one in Docker): `./tests/e2e.sh`, see
[`tests/README.md`](../tests/README.md#end-to-end-tests-of-omada-api).

Adding a resource type (see `omada_core/resource.py`):

- a `Resource` (check, plan, apply; `reads` lists the inventory keys it depends on) in `engine.RESOURCES`, in
  dependency order; plan and apply cover all resources at once, and one apply failure reports what every earlier
  resource already applied;
- each inventory list the service edits as a `Collection` in `engine.COLLECTIONS`; an edit re-validates every
  resource that reads that list (deleting a device a port forward uses is refused);
- thin REST handlers and MCP tools in `app.py` calling `Ops`, a request model in `ops.py`, response models in
  `schemas.py`, and an entry in `tests/e2e/resources.py`.

```bash
cd service
python3 -m venv .venv && .venv/bin/pip install -e '.[service,test]'
.venv/bin/pytest
```

The tests use an in-memory fake controller and a throwaway git repo. `tests/test_guards.py` holds the rules for
new resources: scopes match the schema, every REST operation has an MCP tool, responses carry no secrets.
