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

Covered resources: **VLANs / networks**, **PPSK profiles**, **Wi-Fi SSIDs**, **DHCP reservations** (from the device registry), **IP / IP-Port groups**,
**firewall ACL rules** (gateway, switch, EAP; including their order), **mDNS forwarding** and **port forwarding**.
Other resources still go through the Ansible roles.

## Workflow

```
set/delete (edit YAML) ─► pending (git diff) ─► plan (live diff, plan_id) ─► apply(plan_id) ─► git commit
                                     └────────── discard (git checkout of edited files)
```

- `plan` is read-only. It returns the changes (`create` / `update` with field diffs / `delete`, and `reorder` of
  an ACL type with the rule order before and after), guard `violations` (they block apply) and `warnings` (they
  do not; e.g. a LAN-to-LAN firewall rule without its EAP/switch counterpart).
- `apply` refuses with **409** when the inventory files or the controller changed since the plan (hash of the
  inventory files + a fresh diff must match), so you always apply exactly what you reviewed.
  Plans expire after 15 minutes.
- Resources are applied in dependency order (see Apply order below); within a resource port forwards do
  create/update first, then deletes, and DHCP deletes first (they free IPs), then updates, then creates; firewall
  rules are updated, created, then reordered. IP group deletes wait for the deferred delete phase (after the ACL
  deletes, which run before them).
  The YAML is committed **only after a successful apply**, with
  `git commit --only -- <files>`, so other staged or dirty files in the repo are left alone. It never pushes.
- Only files edited through the service are committed (and reverted by `discard`). The list survives restarts in
  `omada-api-state.json` inside the git dir. `discard` also removes a file the service created.
  A failed commit is reported in the apply result and retried by the next apply. If the plan included other
  uncommitted inventory edits, the response carries a warning.
- If a controller write fails part way, apply returns 502 with `applied` (already on the controller) and `failed`;
  nothing is committed. The service then rolls the touched objects back automatically (see Rollback). Edit and apply
  again. A plan is used once: it is gone after any apply attempt, failed or not.
- Edits, plan, apply and rollback are serialized by one lock (single process); requests wait for each other.

## Apply order

A `Resource` declares `requires` (names of the resources whose objects it refers to). The engine sorts the
registry topologically (ties keep the registration order, which is the order of the `site.yml` roles: vlans,
dhcp_reservations, ppsk_profiles, wifi, ip_groups, firewall_policies, multicast_services, wireguard,
port_forward, then switch_ports, which has no role; a cycle or unknown name fails at start-up) and applies in two phases:

1. creates and updates in that order, so the referenced objects exist before their referrers;
2. deletes in the reverse order, so a referrer (ACL, SSID, ...) has changed or gone before what it referred to.

`inline_deletes = True` keeps a resource's deletes in phase 1, inside its own `apply` (DHCP: an IP change is delete +
create and the delete must come first so two devices can swap IPs). A resource that another one `requires` cannot
have it (its deletes would run before the referrers let go; refused at start-up).
Plans keep references as names. A resource resolves the controller id at apply time with
`ctx.id_of("<resource>", "<name>")` (`ApplyContext`): the ids come from the resource's `ids(client) -> {name: id}`
(read again after each resource has been applied, so objects created earlier in the same apply are found) and from
`ctx.remember(...)`. An unknown name fails that change like a failed write.
Networks of dependents (dhcp, firewall) are resolved at plan time with `resource.networks_for_plan(live, inv)`: the
controller's networks plus the inventory VLANs the plan creates (matched by VLAN id; a missing one gets the id
placeholder `new:vlans:<name>` and the inventory DHCP range, default .1 - .254). Apply resolves the placeholder with
`resource.resolve_id(value, ctx)` -> `ctx.id_of("vlans", name)`; `vlans` provides `ids()` (read again after its phase,
so created networks are found) and is in the `requires` of dhcp and firewall. VLAN deletes therefore run last.

## Rollback

When an apply fails part way, the engine restores **the objects that apply touched** to the inventory **as
committed at git HEAD** (read with `git show`; the working copy, the stash and the index are not touched). Touched
are the applied changes, the failed one (it may have been written before the error) and, when a resource fails with
an unexpected error (not a failed write), every change of that resource's phase. Only those resources are planned
against HEAD, and only changes of those objects are applied; a delete only undoes a create of the failed apply.
Other differences from HEAD stay as they are: hand edits applied but not committed, controller drift, objects
`omada_auto_cleanup` would remove. One exception: when the apply touched a firewall rule, HEAD's `reorder` of that
`acl_type` is applied too (a deleted rule comes back at its HEAD position), which may also move rules the apply
did not touch; rules of HEAD that are missing on the controller and were not touched are skipped by that reorder. If HEAD lacks an inventory key a touched resource reads (e.g. its file was
never committed) the rollback is not attempted. The error (502) carries `rollback`: `status` (`success`: the
touched objects match HEAD; `failed`: they may be partly changed, or the rollback was not attempted; `unavailable`:
git is disabled), the `applied` and `failed` rollback changes, an `error` and `warnings`: changes of the failed
apply the rollback cannot undo, which `status` does not cover (an IPv6 group it created stays, because IPv6 groups
are never deleted automatically; remove it by hand). The edits stay in the working copy, so
fix the cause and apply again, or `discard`. A rollback that fails is reported, not retried, and a rollback plan
applied by hand that fails is not rolled back again. The HEAD plan of the touched resources is checked against the
guards; if HEAD violates them the rollback is not attempted (`failed`, with the reason).

By hand: `POST /rollback` (MCP `rollback`, scope `read`) returns a plan of the **whole** inventory at HEAD with
`source: "head"`; whatever the controller has different from HEAD (drift, uncommitted edits that were applied,
cleanup per HEAD's `omada_auto_cleanup`) shows up as its changes. Review it, then `POST /apply` with its id (scope
`apply`). The same checks apply (15 minutes, guards, 409 when the controller or the committed inventory files changed
since the plan), nothing is committed and `source` of the result is `head`.

Audit: the failed `apply` record lists applied, failed and the rollback outcome, and the automatic rollback has its
own `auto_rollback` record; `rollback` (the plan) and the following `apply` are logged as usual.

## REST API

All `/api/*` and `/mcp` requests need `Authorization: Bearer <token>`.

| Method | Path | Scope | |
|---|---|---|---|
| GET | `/health` | – | liveness |
| GET | `/api/v1/port-forwards` | read | rules from YAML |
| GET | `/api/v1/port-forwards/{name}` | read | |
| PATCH | `/api/v1/port-forwards/{name}` | edit | create or patch; `null` removes a key |
| DELETE | `/api/v1/port-forwards/{name}` | edit | |
| GET | `/api/v1/vlans` | read | VLANs from YAML |
| GET | `/api/v1/vlans/{name}` | read | |
| PATCH | `/api/v1/vlans/{name}` | edit | create (needs `id`, `subnet`) or patch; `null` removes a key |
| DELETE | `/api/v1/vlans/{name}` | edit | refused while a device or a firewall rule refers to it |
| GET | `/api/v1/ppsk-profiles` | read | PPSK profiles from YAML (passwords never returned) |
| GET | `/api/v1/ppsk-profiles/{name}` | read | |
| PATCH | `/api/v1/ppsk-profiles/{name}` | edit | create or patch; `entries` is replaced as a whole, an entry without `psk` keeps its password |
| DELETE | `/api/v1/ppsk-profiles/{name}` | edit | |
| GET | `/api/v1/wifi-ssids` | read | SSIDs from YAML (passwords never returned) |
| GET | `/api/v1/wifi-ssids/{name}` | read | |
| PATCH | `/api/v1/wifi-ssids/{name}` | edit | create (needs `password` or `ppsk_profile`) or patch; an omitted `password` keeps the stored one |
| DELETE | `/api/v1/wifi-ssids/{name}` | edit | |
| GET | `/api/v1/switch-ports` | read | managed switch ports from YAML |
| GET | `/api/v1/switch-ports/{name}` | read | `name` is the switch device |
| PATCH | `/api/v1/switch-ports/{name}` | edit | `ports` are merged by number; `null` stops managing a field, `remove: true` a port |
| DELETE | `/api/v1/switch-ports/{name}` | edit | stop managing; no port changes |
| GET | `/api/v1/devices` | read | device registry from YAML |
| GET | `/api/v1/devices/{name}` | read | |
| PATCH | `/api/v1/devices/{name}` | edit | create or patch; `null` removes a key |
| DELETE | `/api/v1/devices/{name}` | edit | refused while a port forward, an IP group or a switch port set refers to the device |
| GET | `/api/v1/ip-groups` | read | IP groups from YAML |
| GET | `/api/v1/ip-groups/{name}` | read | |
| PATCH | `/api/v1/ip-groups/{name}` | edit | create or patch; `null` removes a key; lists are replaced whole |
| DELETE | `/api/v1/ip-groups/{name}` | edit | |
| GET | `/api/v1/ip-port-groups` | read | IP-Port groups from YAML |
| GET | `/api/v1/ip-port-groups/{name}` | read | |
| PATCH | `/api/v1/ip-port-groups/{name}` | edit | create or patch |
| DELETE | `/api/v1/ip-port-groups/{name}` | edit | |
| GET | `/api/v1/firewall-rules` | read | ACL rules from YAML (per `acl_type` in evaluation order) |
| GET | `/api/v1/firewall-rules/{acl_type}/{name}` | read | |
| PATCH | `/api/v1/firewall-rules/{acl_type}/{name}` | edit | create or patch; a new rule needs `position` |
| POST | `/api/v1/firewall-rules/{acl_type}/{name}/move` | edit | `{"position": "first"}` (or `last`, `before:<name>`, `after:<name>`) |
| DELETE | `/api/v1/firewall-rules/{acl_type}/{name}` | edit | |
| GET | `/api/v1/multicast-forwarding` | read | the `multicast_forwarding` mapping from YAML (`{}` when not set) |
| PUT | `/api/v1/multicast-forwarding` | edit | replace the mapping (omitted fields are removed) |
| PATCH | `/api/v1/multicast-forwarding` | edit | create or patch; `null` removes a key; lists are replaced whole |
| DELETE | `/api/v1/multicast-forwarding` | edit | remove the key from the YAML (the controller's rule stays) |
| GET | `/api/v1/live/devices` | read | adopted and pending devices on the controller |
| GET | `/api/v1/live/clients?scope=all\|online\|offline` | read | clients and where they are connected |
| GET | `/api/v1/live/unknown` | read | devices and clients whose MAC no inventory device has |
| GET | `/api/v1/live/ports?switch=<name>` | read | current port settings of a switch (not cached) |
| GET | `/api/v1/pending` | read | uncommitted inventory diff |
| POST | `/api/v1/discard` | edit | revert files edited through the service |
| POST | `/api/v1/plan` | read | |
| POST | `/api/v1/rollback` | read | plan restoring the inventory at git HEAD; apply it with `/apply` |
| POST | `/api/v1/apply` | apply | `{"plan_id": "...", "message": "optional commit message"}` |

Paths in the schema are relative to its server URL `/api/v1` (`/health` is at the root).

OpenAPI: [`openapi.yaml`](openapi.yaml) (the same schema is served as JSON at `/openapi.json`, with Swagger UI at `/docs`;
neither needs a token). It lists the required scope of each operation (`x-required-scope`) and the error responses.
Secrets such as passwords are write-only: request models mark them `writeOnly`, responses never include them.
After changing the API, regenerate the file: `UPDATE_OPENAPI=1 pytest tests/test_service.py` (the unit tests fail
while it is stale).

Errors: 401 no or invalid token, 403 missing scope (checked before the body is validated), 404 unknown object or
plan, 409 stale plan, 422 invalid input or guard, 502 controller error, 503 live read during a plan or apply. Error texts never quote request input: a
422 for the request body lists location and error type only, and messages name the field, not the value
(network names and raw group ids that fail the plan are counted, not listed).
Unknown fields are rejected (the Ansible roles ignore unknown keys in the YAML; the service refuses them in edits
and in the plan). A name may contain `/`.

Jinja markers (`{{`, `{%`, `{#`) are refused (422) in every value an edit writes (names, scopes, descriptions,
list items, nested values and keys, REST and MCP alike): Ansible would evaluate them when it loads the inventory.
Values already in the files (e.g. vault lookups written by hand) are left alone. Strings of fields written without
quotes (`devices`, `acl_type`, `protocols`, ...) are quoted when YAML 1.1, which Ansible uses, would read them as
something else (`yes`, `off`, `null`, `~`, `1:20`, `012`, dates, ...).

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

Tools: `list_vlans`, `set_vlan`, `delete_vlan`, `list_ppsk_profiles`, `set_ppsk_profile`, `delete_ppsk_profile`, `list_wifi_ssids`, `set_wifi_ssid`, `delete_wifi_ssid`, `list_port_forwards`, `set_port_forward`, `delete_port_forward`, `list_devices`, `set_device`,
`delete_device`, `list_ip_groups`, `set_ip_group`, `delete_ip_group`, `list_ip_port_groups`, `set_ip_port_group`,
`delete_ip_port_group`, `list_firewall_rules`, `set_firewall_rule`, `move_firewall_rule`, `delete_firewall_rule`,
`get_multicast_forwarding`, `set_multicast_forwarding` (`replace=true` = PUT), `reset_multicast_forwarding`,
`list_switch_ports`, `set_switch_ports`, `delete_switch_ports`,
`list_live_devices`, `list_live_clients`, `list_unknown_devices`, `list_live_ports`,
`pending_changes`, `discard_changes`, `plan`, `rollback`, `apply`. These are the same operations, scopes and audit as REST.

```bash
claude mcp add --transport http omada http://127.0.0.1:8014/mcp --header "Authorization: Bearer $TOKEN"
```

## Live state

`/live/*` shows what the controller observes. It is read-only and nothing of it is written to the inventory.

- `inventory` is the name of the `devices` entry with the same MAC, or `null`. To take over a new device, PATCH
  `/devices/{name}` with its `mac` (plus `ip` and `network` for a reservation), then plan and apply.
- A client's `location` is `{switch, port}` or `{ap, ssid}`; `null` e.g. behind a gateway port. `randomized` marks a
  private (changing) MAC, which would keep showing up in `/live/unknown`.
- The controller also lists MACs it only knows from settings (e.g. a DHCP reservation) as offline clients, with
  `last_seen: null`; `/live/unknown` leaves those out.
- Client `name`, `hostname` and `vendor` come from the client machines: **untrusted data**, also for an MCP agent.
- `devices`, `clients` and `unknown` share one snapshot: at most one controller login per 15 s, one fetch at a time. The registry is
  read on every request.
- Plan, apply and live fetches never talk to the controller at the same time (it is not known whether a second login
  ends the first session). A live request waits up to 10 s, then serves the previous snapshot, or 503 without one.
- The e2e throwaway controller has no devices or connected clients: e2e checks the calls, the joins are covered by
  unit tests.

## Switch ports

`switch_ports` (`infra_switch_ports.yml`) manages ports of ES ("Easy Managed") switches; other series are refused.
The playbooks ignore it.

```yaml
switch_ports:
  - name: "core-switch"          # a device with type: switch and mac
    ports:
      - port: 3
        label: "PC"
        native: "Trusted"        # untagged network (a VLAN of the inventory, or "LAN")
        tagged: none             # none = access | all = trunk | [network names] = custom trunk
        poe: false
```

- Only listed ports and listed fields are managed. Removing a port or an entry resets nothing.
- PATCH merges ports by number (comments inside `ports` are lost). `GET /live/ports?switch=<name>` shows the current
  settings to start from.
- **Apply the first version on its own, with the current values** (an empty plan), then change it: as long as git
  HEAD has no `switch_ports`, a failed apply is not rolled back automatically (the other resources neither).
- A port is written as a whole, from its current settings with the managed fields laid over them. Changing the
  VLANs or PoE turns the profile override of the port on. A port that follows its profile for VLANs needs both
  `native` and `tagged`.
- Every write is read back; a port that differs, or a switch that is not connected afterwards, gets its previous
  settings again and the apply fails.
- Plan violations (they block the apply): VLAN or PoE changes on the uplink, on a port with an adopted device behind
  it or with the controller behind it; on a port with two or more online clients, taking away a network they use
  or changing the native one while they use it; a disabled, aggregated or mirroring port; a port with settings the write does not carry (LLDP-MED,
  802.1X, storm or bandwidth control, voice network, DHCP L2 relay, ...); PoE on a port without it; a switch that
  is not connected or cannot be read.
- **The guards are not complete.** The controller is found by the IP of its URL, either among the client IPs or as
  the `ip` of a device whose `mac` is on the port. Without an Omada gateway wired clients have no IP, and a host
  behind a port with one MAC is then not recognized. Check before changing the port your controller or this service
  hangs on.

## VLANs

`vlans` (`infra_networks.yml`) maps the inventory like the `vlans` role (`ensure_network.yml`, `cleanup.yml`):

- fields: `id` (1-4094), `name`, `subnet` (the gateway is always `.1` of it: `192.168.10.0/24` -> `192.168.10.1/24`),
  `dhcp_enabled` (default true), `dhcp_range_start` / `dhcp_range_end` (default `.1` / `.254`), `dns_servers`
  (one or two, manual; omitted = automatic), `lease_time` (minutes, at least 60, default 120). `domain` is stored but
  ignored by the role and the service (plan `warnings`); further keys (e.g. `default`) are kept untouched by edits;
- identity: the controller pairs networks by **VLAN id**, the inventory by **name**. A renamed VLAN is an update, a
  changed `id` is a create + delete (refused while a device or firewall rule refers to the old id);
- compared (the role's `_network_unchanged`): name, gatewaySubnet, DHCP enable / range / lease time / DNS mode (and
  the servers in manual mode), IGMP snooping, isolation. Names are compared without the `(Default)` suffix the
  controller adds to the primary network (VLAN 1), so it is not updated on every run;
- read via `/api/v2` (`setting/lan/networks`), written via the OpenAPI base: `networks/param-check` (creates only: for an existing VLAN id the controller answers -34517, the role ignores that too), then
  `networks/confirm` (create) or `PUT networks/{id}/confirm` (update, built from a fresh read: interface ids, gateway
  MAC, `listIndex`, ...). Unlike the role, a failed param-check stops the apply with the controller's reason;
- cleanup (`omada_auto_cleanup`) deletes networks missing from the inventory, **never VLAN 1 or a primary network**;
  there is no other guard (also not for the VLAN of the server or the controller): an empty `vlans: []` deletes every
  other network, as the role does. Without the `vlans` key the controller's networks are left alone;
- references: `devices.network`, `source_networks` / `destination_networks` (names) and `source_vlans` /
  `destination_vlans` (ids) must name VLANs of the inventory (VLAN 1 too, when used), and a VLAN cannot be deleted or
  get another id while they do. Plans create VLANs first and delete them last.

Untested without a gateway device: the update branch that sends `deviceMac` / `gateway` (only a site with a gateway
has it).

## PPSK profiles

`ppsk_profiles` (`wireless_ppsk.yml`) maps the inventory like the `ppsk_profiles` role (`ensure_ppsk_profile.yml`):

- fields: `name` and `entries` (`name`, `psk`, `vlan`). `vlan` is a VLAN name or number (an inventory VLAN; the
  controller stores the number); omitted = the SSID's default VLAN. `mac` is always sent empty (a `mac` in the
  inventory only gives a plan warning), the profile type is 0. Entry names are unique within a profile;
- identity: the profile name. Create is `POST setting/profiles/ppsk`, update is `POST setting/profiles/ppsk/{id}`
  (with `resource: 0`), delete is `DELETE`. Without the `ppsk_profiles` key the controller's profiles are left alone;
- compared: the list has no entries, so every profile of the inventory is read in detail
  (`GET setting/profiles/ppsk/{id}`), which returns the passwords in **clear text**. Entry name, password and VLAN
  number are compared (entry order and `mac` are not); a profile is rewritten only on a difference. Plans and
  responses show the entries with `psk: ***<fingerprint>` (secrets.mask), so a changed password is visible without
  being shown, and the REST/MCP responses never contain `psk` (write-only). Editing: `entries` is replaced as a
  whole, entries are matched by `name`, and an entry without `psk` keeps the stored password (a new entry needs one);
- cleanup (`omada_auto_cleanup`) deletes profiles missing from the inventory. Ordering: `requires = ("vlans",)`; the
  deletes wait for the last phase (not `inline_deletes`), so `wifi_ssids` (`requires` it) has switched or deleted its
  SSIDs before the old profile is deleted, and the controller refuses to delete one an SSID still uses;
- references: `entries.vlan` must name an inventory VLAN by name or number; a VLAN cannot be deleted or get another
  number while an entry refers to it by number (by name it can: the new number is applied). Unlike the role, an
  unresolvable VLAN name is an error, not 0;
- `ids()` gives name -> profile id for the SSIDs.

Assumptions about the real detail response (verified only by the e2e suite): `result.ppsk[]` entries carry `name`,
`psk` and an integer `vlan`; a missing or 0 `vlan` means none.

## Wi-Fi SSIDs

`wifi_ssids` (`wireless_ssids.yml`) maps the inventory like the `wifi` role (`ensure_ssid.yml`, `cleanup.yml`):

- fields: `name` (max 32 characters), `password` (at least 8; required unless `ppsk_profile` is set, then it is ignored
  with a plan warning), `ppsk_profile` (name of an inventory PPSK profile), `vlan` (VLAN **id** of an inventory VLAN),
  `enabled` (true), `broadcast_ssid` (true), `guest_network` (true with `ppsk_profile`, else false), `mac_based_vlan`
  (not implemented: no fixed VLAN, plan warning). `vlan` is applied also with `ppsk_profile`, as the role does;
- `enabled` is honoured on create (`ssidEnable` in the body); an existing SSID is switched by its own request
  (`PATCH /openapi/v1/{cid}/sites/{siteId}/wireless-network/ssids/{id}/enable`, as the web UI does), because the update
  ignores the flag (and `enable` is ignored everywhere on 6.3 - the key is `ssidEnable`);
- ignored, as in the role: `security`, `band` and `default_network` stay in the inventory but the role computes the
  values: security 4 for PPSK else 3, band 3 (2.4+5 GHz) for PPSK else 7 (2.4+5+6 GHz), pmfMode 3 / 2. The plan warns when
  the inventory says something else (a `band` other than what is written, a `security` other than `wpa2_wpa3_personal`
  or any with PPSK, any `default_network`). `security` is optional here (the role used to fail without it);
- only the **first WLAN group** of the controller is managed (a site without one gives a plan violation, the role
  skips silently). Identity: the SSID name. Create is `POST setting/wlans/{wlan}/ssids`, update is `PATCH` with the
  whole body, delete is `DELETE`; a rename is create + delete (as the role);
- compared: the items of the SSID list (`GET .../ssids`; there is no per-SSID GET on 6.3) carry
  `pskSetting.securityKey` in **clear text**. The keys of the body the controller
  returns are compared like `omada_matches` does (loose types, `wlanId` left out), the network -> VLAN map as a whole
  (a subset match would miss an SSID bound to another network); a changed passphrase shows in the plan as a changed
  fingerprint (`fields["pskSetting.securityKey"]`, `payload.pskSetting.securityKey` = `***<fingerprint>`);
  `password` is write-only in REST/MCP (an edit without it keeps the stored one) and never in a response, plan,
  audit record, state file or commit message;
- cleanup (`omada_auto_cleanup`) deletes SSIDs of the first group missing from the inventory, but **only when the
  inventory lists at least one SSID**: without the key or with an empty list the controller is left alone (as the role,
  whose cleanup needs a non-empty `wifi_ssids`), so deleting the last SSID in the inventory does not delete it on the
  controller;
- ids: the VLAN id is turned into the network id (controller networks plus inventory VLANs the plan creates: the
  placeholder `new:vlans:<name>` is resolved at apply), the PPSK profile name into the profile id (live, or the
  placeholder `new:ppsk_profiles:<name>`). Unlike the role, an unknown VLAN id is an error (the role then silently writes
  "no fixed VLAN") and a profile of the inventory that does not exist yet is created first;
- ordering: `requires = ("vlans", "ppsk_profiles")`; deletes run before the deletes of those (the controller refuses to
  delete a profile an SSID uses, and a network an SSID is bound to);
- references: `vlan` must be the id of an inventory VLAN, `ppsk_profile` the name of an inventory profile; neither can
  be deleted (a VLAN also not get another id) while an SSID refers to it.

Assumptions about the real responses (verified only by the e2e suite): the list items of `GET setting/wlans/{wlan}/ssids`
carry the body keys the role sends (`pskSetting.securityKey`, `vlanSetting.customConfig.lanNetworkVlanIds`,
`ppskSetting.ppskProfileId`, `band`, `pmfMode`, ...) with the values that were sent; `GET .../ssids/{id}` does not
exist on 6.3 (the fake refuses it too).

## mDNS forwarding

`multicast_forwarding` (`services_multicast.yml`) is the first **singleton**: one mapping, not a list. It maps the
inventory like the `multicast_services` role:

- fields: `enabled`, `rule_name` (default `mDNS forward`), `service_networks`, `client_networks` (VLAN names of the
  inventory; the primary network is also found as `LAN`) and `profile_ids` (default `buildIn-1` .. `buildIn-10`).
  Unknown VLAN names are refused in edits and in the plan; a VLAN the same apply creates is fine (it is applied first);
- one gateway rule (`type: 1`, `status: true`) is found **by name** on `setting/service/mdns` and created when missing.
  An existing one is updated (`PUT .../mdns/{id}`) only when the role's `omada_matches` finds a difference: every
  compared key the controller returns (`status`, `type`, `osg.profileIds`, `osg.serviceNetworks`,
  `osg.clientNetworks`) must be equal, lists with the same order; other keys and other rules are ignored;
- **never deleted**: no cleanup, and `enabled: false` (or a missing `enabled`), removing the key (`DELETE`) or an empty
  inventory leave the controller's rule alone, as the role does. Renaming `rule_name` creates a second rule;
- a controller answering 404 for the endpoint (mDNS not supported) is skipped without a finding (the role warns);
- ordering: `requires = ("vlans",)`, so networks are created first and the rule's ids come from `ctx.id_of`;
- rollback: after a failed apply the rule is restored from git HEAD (a PUT) when HEAD configures it. A rule created by
  the failed apply is not deleted: the rollback reports it in its warnings, and refuses to run (with an error) when HEAD
  has no `multicast_forwarding` at all (review a manual rollback plan).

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

## IP groups

`ip_groups` and `ip_port_groups` (`security_ip_groups.yml`) are two resources with the mapping and comparison of
the `ip_groups` role:

- members: `devices` (registry names, resolved to their `ip` as `/32` with description `Device: <name>`), then
  `addresses` (IPv4 CIDRs); `ip_list` (`ip`, `mask`, `description`) replaces both. `ipv6_addresses` turns an
  `ip_groups` entry into an IPv6 group (controller type 3; no IPv4 members). IP-Port groups (type 1) need at least
  one port (number or `"a-b"` range) and may have no members;
- a group is identified by (type, name): an IP group and an IP-Port group may share a name;
- the full request body is compared with the controller's list entry, lists **in order** (reordering members or
  ports is an update), ints and strings loosely, `null` as missing. `description` is never returned by the
  controller, so a description-only change is not applied (it is sent with the next real change);
- when `ip_groups` or `ip_port_groups` is defined, cleanup deletes the unlisted IP and IP-Port groups (both types,
  as the role); the built-in groups (`IPGroup_Any`, `IPv6Group_Any`, matched by type and exact name) and IPv6 groups are never deleted. A switch between IPv4 and IPv6 is a
  create of the new type + delete of the old one; the old IPv6 group of a switch back stays (delete it by hand);
- `ids(client)` maps names to `groupId`s (types 0 then 3, `IPGroup_Any` included) for the ACL resource;
- validation on edit and plan: unknown device (422, dangling reference), a device without `ip` (the role only warns
  and skips it), an IP group without members, IP-Port group without ports, invalid CIDR (prefix 1-32 / 1-128) or
  port, IPv4 mixed with IPv6, names over 64 characters, a name twice in one list, unknown keys. A device that a
  group lists cannot be deleted, nor can its `ip` be removed.

YAML edits replace changed lists as a whole: the comments on items of a replaced list (`- "1.1.1.1/32"  # dns`)
are lost; comments elsewhere (above groups, end-of-line comments on unchanged lists, the block after the list)
stay. A replaced list written as `[a, b]` stays in flow style.

## Firewall ACL rules

`firewall_acl_rules` (`security_firewall.yml`) has the mapping and comparison of the `firewall_policies` role
(`omada_acl_build`, `omada_acl_diff`, `omada_acl_reorder`; a unit test checks the bodies against the role filter):

- a rule is identified by (`acl_type`, `name`) (`acl_type` defaults to `gateway`): names are unique per type only.
  REST paths and MCP tools take both; change names in plans are `<acl_type>/<name>`. `acl_type` cannot be changed
  (create the new rule, delete the old one); a name twice in one type is refused;
- the **order** within each `acl_type` is the controller's evaluation order. A new rule needs a `position`:
  `first`, `last`, `before:<name>` or `after:<name>` (a rule of the same type); it decides where the rule goes in
  the YAML list (`position` itself is not stored). On an existing rule `position` moves it, and so does
  `move` (`POST .../move`, MCP `move_firewall_rule`). Comment blocks above a rule move with it;
- the full request body is compared with the controller's rule (fields the controller never returns,
  `biDirectional`, `ipSec`, `customAclOsws`, `customAclStacks`, are not compared; any other field missing from the
  controller differs). PUT replaces the whole rule, so an update sends the full body;
- order: new rules land at the end of their type, so apply updates, creates and then reorders each type that is out
  of order (`reorder <acl_type>` in the plan, `fields.order` from/to). The reorder uses
  `POST /cmd/acls/modifyIndex` with the role's slot assignment (the managed rules get their own current slots,
  sorted, in inventory order; rules the inventory does not list keep theirs) and checks the new order. Deletes
  (cleanup) wait for the deferred delete phase: after every create, update and reorder, before the IP group
  deletes. A failed
  reorder rolls back like a failed write (the touched rules, including the type's order, back to git HEAD);
- sources and destinations: `network` (`*_vlans` or `*_networks`, resolved against the controller's networks at plan
  time), `ip_group` (`*_ip_groups`: names of IP groups or IP-Port groups **of the inventory**, one kind per side;
  `ip_address_group` / `ip_port_group` force the kind when both exist with the name), `gateway_management`
  (destination). A LAN-to-WAN rule without destination goes to the built-in `IPGroup_Any`. A group created by the
  same apply is referenced as `new:<resource>:<name>` in the plan and resolved to its id when the rule is written;
- refused on edit (422): `bidirectional: true` (the controller creates a `<name>_reverse` copy on create only),
  MAC/service/device types, unknown `acl_type`/`action`/protocol (names or numbers 0-255), gateway LAN-to-LAN rules
  with IP groups (the role's guard), names containing `_reverse`, IPv6 groups, unknown keys (the role ignores
  them), a gateway `direction` with both `lan_to_wan` and `lan_to_lan` true (the controller answers -1001;
  `lan_to_lan` defaults to true and an edit replaces `direction` as a whole, so send both flags),
  `ether_type` other than `{enable, value}` (`value` 4 hex digits, required when enabled), `binding_type` other
  than 0/1 or a switch `binding_type: 1` without `custom_acl_ports`, `custom_acl_ports` items other than port ids
  (strings, numbers) or flat mappings, and `*_ids` (raw group ids) anywhere but with `*_type`
  `ip_address_group`/`ip_port_group` and no `*_ip_groups` (the only case the role uses them). Raw ids are checked
  against the controller's groups of that type at plan time. A group a rule names cannot be deleted. An unknown
  VLAN or network fails the plan (422), before anything is written. Changing `binding_type` of an existing switch
  rule is not refused on edit: the controller refuses it at apply (-33616) and the rule is rolled back;
- **mirror warning**: an EAP or switch rule with networks or groups on both sides (LAN-to-LAN) should have a
  counterpart in the other of the two types, paired by name without a leading `EAP-`/`Switch-`/`Gateway-`
  (case-insensitive), e.g. `EAP-Allow-X` and `Switch-Allow-X`. A rule without one gives a plan warning (not
  blocking). `mirror: false` on the rule silences it; `mirror` is never sent to the controller (the role ignores it);
- cleanup (with `omada_auto_cleanup`, when `firewall_acl_rules` is defined) deletes the rules of every type that
  the inventory does not list, also the `_reverse` copies; an empty list deletes all rules. When the key is not
  defined, the controller's rules are left alone and no ACL request is made.

## Guards

- `guards.port_forward.allowed_external_ports`: enabled rules may only use these external ports. It is checked on
  edit and again on plan/apply, so hand edits are caught too. The Ansible role has the same guard via
  `omada_port_forward_allowed_external_ports`.
- Rules are validated on edit: required fields, ports 1-65535 (ranges ascending), IPv4 address, protocol,
  known `forward_device`, exclusive keys. Plan and the Ansible role apply the same checks.
- Devices are validated on edit: MAC format, IPv4 address, unique names; see DHCP reservations for the rest.
- References between inventory lists are checked on edit (see Development): port forward `forward_device` -> devices,
  IP / IP-Port group `devices` -> devices, device `network` and firewall `*_networks` / `*_vlans` -> vlans.

## Audit

Every edit, plan and apply (including errors and denied requests) is logged as one JSON line to stdout and to
`audit_log`.

## Configuration and deployment

See [`examples/service/omada-api.yml.example`](../examples/service/omada-api.yml.example) and
[`examples/service/omada-api_recreate.sh`](../examples/service/omada-api_recreate.sh).

- Mount the git repository of the inventory at the same path, read-write, and run the container as the repo
  owner (`--user uid:gid`). Mount only that repo, ideally a dedicated one: a compromised service can read and
  change everything it sees, and inventories hold secrets in clear text.
- Controller credentials come from the inventory (`00_controller.yml`) unless overridden in `controller:`.
  The service does not render Jinja or decrypt ansible-vault: files encrypted as a whole are skipped, and
  settings that are templates or `!vault` values must be set in `controller:`.
- Secret-named fields are masked as `***` in list/edit responses, audit log, plans and apply results (a plan shows a
  short salted fingerprint so a changed secret is still visible). Detection fails closed: a name containing pass,
  psk, pwd, secret, private, token or cred, or ending in `key`, is a secret, except public keys and a short list of
  known non-secrets (`ppsk_profile`, `versionPsk`, `pskSetting`, ... in `secrets._NOT_SECRET`). `ppsk` (the list of PPSK entries) is one: names and VLANs stay visible, each `psk` is masked.
- `pending` masks secrets in the diff by YAML key (both sides of the diff are parsed: the value of a secret key, the
  lines of a block scalar or nested value below it, flow mappings), then scrubs known secret values (inventory as
  loaded and at HEAD, controller password) as a second layer. Error messages, audit records and git errors are
  scrubbed the same way. An invalid YAML file is reported by name, line and column only.
- Bind to `127.0.0.1` (or a private Docker network). Tokens are the only authentication.
- `/mcp` checks the `Host` header (DNS-rebinding protection): by default only `127.0.0.1`, `localhost` and `[::1]`
  (any port) are served, anything else gets an error. Clients that reach the service by another name (a reverse
  proxy, another container) need it listed in `mcp.allowed_hosts` (`name:*` matches any port) and, for browsers,
  `mcp.allowed_origins`. REST is not affected.

## Development

End-to-end tests against a real controller (throwaway one in Docker): `./tests/e2e.sh`, see
[`tests/README.md`](../tests/README.md#end-to-end-tests-of-omada-api).
The personal-data scan of `./tests/check.sh` only covers generic patterns unless the untracked
`tests/.personal-patterns` exists (own domain, names; see `tests/scan-personal-data.sh`).

Switch ports differ from the other lists: PATCH goes through `Engine.set_switch_ports` (merge by port number).

Adding a resource type (see `omada_core/resource.py`):

- a `Resource` (check, plan, `apply(client, changes, ctx)`; `reads` lists the inventory keys it depends on;
  `requires` and `inline_deletes` order it, see Apply order; derive from `BaseResource`) in `engine.RESOURCES`
  in `site.yml` order; plan and apply cover all resources at once, and one apply failure reports what every earlier
  resource already applied. Give it `ids(client)` when other resources refer to it;
- each inventory list the service edits as a `Collection` in `engine.COLLECTIONS`; an edit re-validates every
  resource that reads that list. State its references with `refs=(Ref("<field>", "<target key>"), ...)` and a
  `label` for messages: a field holding a name or a list of names of another collection (device <-> IP group, IP
  group <-> ACL, PPSK <-> SSID, VLAN <-> ...); `Ref(field, target, also=(...))` when a name may be in any of
  several lists (ACL groups: `ip_groups` or `ip_port_groups`). `Ref(field, target, by=("id",))` matches other fields of the target than the name
  (compared as text: VLAN ids; `by=("id", "name")` accepts either); changing such an identifier under its referrers is
  refused like a delete. The engine then refuses (422) an edit that names an unknown object, a
  delete of an object others still refer to ("device 'x' is still referenced by port forward 'y' (forward_device)")
  and a rename (create the new object, repoint, delete the old one); plan also fails on dangling references that
  came in by hand;
- a collection whose names are unique only per some field sets `scope` (and `scope_default`): ACLs are keyed by
  (`acl_type`, `name`). The engine's `upsert`/`delete`/`move` then take `scope`, and the scope of an object
  cannot be changed. `positioned=True` makes the list order significant: a new object needs `position`
  (`first`, `last`, `before:<name>`, `after:<name>`, within its scope) and `move` reorders. The YAML edit keeps
  the comment block above each item with the item;
- a resource may add non-blocking findings with `warnings(inv) -> list[str]` (offline, from the inventory): they
  go to the plan's `warnings`, unlike guard `violations`, which block apply. `rollback_leftovers(head_inv,
  created) -> list[str]` names creates of a failed apply that the automatic rollback cannot undo (IP groups:
  IPv6 groups); they go to the rollback's `warnings`;
- an inventory key holding one mapping instead of a list (`multicast_forwarding: {...}`, `wireguard: {...,
  peers: [...]}`) is a `Singleton` in `engine.SINGLETONS` (same options as a `Collection`). The engine reads it
  with `get_object` (secrets masked, `{}` when unset), patches or replaces it with `set_object` (`None` removes a
  key, nested ones too; nested values are replaced as a whole, list items matched by `name` keep their comments) and removes the
  key with `reset_object`. Edits keep comments and quoting, re-validate the resources reading the key and are
  tracked for pending/discard/commit like list edits. Its refs may use dotted paths into nested lists
  (`Ref("peers.device", "devices")`): unknown devices are refused, and so is deleting a device a peer still names.
  A singleton cannot be the target of a `Ref` (it has no names). Secrets are write-only: a value of `***` (as
  reads return it) keeps the stored secret, and a replace keeps secrets it does not mention, also in nested
  mappings and list items (matched by `name`, else by position); `null` removes one at any depth;
- thin REST handlers and MCP tools in `app.py` calling `Ops`, a request model in `ops.py`, response models in
  `schemas.py`, and an entry in `tests/e2e/resources.py`. A singleton needs no handlers: add a `SingletonApi`
  (key, REST path, tool name, label, request model, response model without secret fields) to
  `ops.SINGLETONS`; that gives `GET`/`PUT`/`PATCH`/`DELETE <path>` (operation ids `get_`/`replace_`/`set_`/
  `reset_<tool>`) and the MCP tools `get_<tool>`, `set_<tool>` (the request model's fields as arguments, plus
  `remove` and `replace`) and `reset_<tool>`. `tests/fake_singleton.py` is a complete example, exercised by
  `tests/test_singleton.py` and `tests/test_guards.py`; the first real one is `multicast.py` (`multicast_forwarding`).
  The e2e `Resource` entries are list-shaped, so a singleton gets its own test in `tests/e2e/test_service.py`;
- a resource calling the controller's OpenAPI (`client.openapi_request`) builds every variable path part with
  `client.path_segment(name_or_id)` (percent-encoded); paths with dot segments, `?`, `#` or control characters are
  refused.

```bash
cd service
python3 -m venv .venv && .venv/bin/pip install -e '.[service,test]'
.venv/bin/pytest
```

The tests use an in-memory fake controller and a throwaway git repo. `tests/test_guards.py` holds the rules for
new resources: scopes match the schema, every REST operation has an MCP tool, responses carry no secrets.
