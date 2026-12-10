"""mDNS forwarding (the `multicast_forwarding` singleton): one gateway rule of the controller, same mapping and
comparison as the multicast_services role. The rule is found by name; it is created or updated, never deleted
(neither by cleanup nor when the key is removed or `enabled` is false: the controller is then left alone)."""

from typing import Any

from .changes import ApplyError, Change, InventoryError
from .client import OmadaClient, OmadaError, path_segment
from .dhcp import NETWORKS_PATH, network_map
from .dhcp import _same as role_matches
from .resource import VLANS_KEY, ApplyContext, BaseResource, Ref, Singleton, networks_for_plan, resolve_id

KEY = "multicast_forwarding"
RESOURCE = KEY
FILE = "services_multicast.yml"
PATH = "/setting/service/mdns"
KEYS = ("enabled", "rule_name", "service_networks", "client_networks", "profile_ids")
DEFAULT_RULE = "mDNS forward"
DEFAULT_PROFILES = [f"buildIn-{i}" for i in range(1, 11)]


def _names(mf: dict[str, Any], key: str, default: list[str] | None = None) -> list[str]:
    value = mf.get(key)
    if value is None:
        return list(default or [])
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise InventoryError(f"{KEY}: {key} must be a list of names")
    return value


def validate(mf: Any) -> dict[str, Any]:
    """Checked values of the mapping, defaults applied. Raises InventoryError."""
    if not isinstance(mf, dict):
        raise InventoryError(f"{KEY} must be a mapping")
    enabled = mf.get("enabled", False)
    if not isinstance(enabled, bool):
        raise InventoryError(f"{KEY}: enabled must be true or false")
    name = mf.get("rule_name", DEFAULT_RULE)
    if not isinstance(name, str) or not name:
        raise InventoryError(f"{KEY}: rule_name must be a non-empty string")
    return {"enabled": enabled, "rule_name": name, "service_networks": _names(mf, "service_networks"),
            "client_networks": _names(mf, "client_networks"),
            "profile_ids": _names(mf, "profile_ids", DEFAULT_PROFILES)}


def desired_rule(mf: dict[str, Any], networks: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """The rule body (the role's _mdns_rule_config); network names are resolved to ids in `networks`."""
    def ids(names: list[str]) -> list[str]:
        missing = [n for n in names if n not in networks]
        if missing:  # unlike the role, a clear error instead of a template failure
            raise InventoryError(f"{KEY}: network(s) not found on the controller or in {VLANS_KEY}: "
                                 f"{', '.join(map(repr, missing))}")
        return [networks[n]["id"] for n in names]

    return {"name": mf["rule_name"], "status": True, "type": 1,
            "osg": {"profileIds": list(mf["profile_ids"]), "serviceNetworks": ids(mf["service_networks"]),
                    "clientNetworks": ids(mf["client_networks"])}}


def changed_fields(have: dict[str, Any], want: dict[str, Any]) -> dict[str, list[Any]]:
    """Fields of the rule that differ as the role's omada_matches sees it (only keys the controller returns)."""
    if role_matches(have, want):
        return {}
    fields: dict[str, list[Any]] = {}
    for k in ("name", "status", "type"):
        if k in have and not role_matches(have[k], want[k]):
            fields[k] = [have[k], want[k]]
    osg = have.get("osg")
    for k, v in want["osg"].items():
        if not isinstance(osg, dict) or (k in osg and not role_matches(osg[k], v)):
            fields[f"osg.{k}"] = [(osg or {}).get(k), v]
    return fields or {"osg": [osg, want["osg"]]}


def diff(want: dict[str, Any], live: list[dict[str, Any]]) -> list[Change]:
    have = next((r for r in live if r.get("name") == want["name"]), None)
    if have is None:
        return [Change("create", RESOURCE, want["name"], payload=want)]
    fields = changed_fields(have, want)
    return [Change("update", RESOURCE, want["name"], have.get("id"), fields, payload=want)] if fields else []


def _body(payload: dict[str, Any], ctx: ApplyContext) -> dict[str, Any]:
    """The payload with the ids of networks created in the same apply resolved."""
    osg = payload["osg"]
    return {**payload, "osg": {**osg, **{k: [resolve_id(i, ctx) for i in osg[k]]
                                         for k in ("serviceNetworks", "clientNetworks")}}}


def apply(client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
    done: list[dict[str, Any]] = []
    for c in changes:
        try:
            body = _body(c.payload, ctx)  # type: ignore[arg-type]
            if c.action == "create":
                client.site_request("POST", PATH, json=body)
            else:
                client.site_request("PUT", f"{PATH}/{path_segment(c.id)}", json=body)
        except OmadaError as e:
            raise ApplyError(e, done, c.to_dict()) from e
        done.append(c.to_dict())
    return done


SINGLETON = Singleton(KEY, FILE, KEYS, defaults={"enabled": True},
                      refs=(Ref("service_networks", VLANS_KEY), Ref("client_networks", VLANS_KEY)),
                      label="mDNS forwarding")


class Multicast(BaseResource):
    """The multicast_forwarding resource for the engine."""

    name = RESOURCE
    reads = (KEY, VLANS_KEY)
    requires = (VLANS_KEY,)  # networks the same apply creates

    def check(self, inv: dict[str, Any], guards: dict[str, Any]) -> list[str]:
        if inv.get(KEY) is not None:
            validate(inv[KEY])
        return []

    def plan(self, client: OmadaClient, inv: dict[str, Any], guards: dict[str, Any],
             cleanup: bool) -> tuple[list[Change], list[str]]:
        if inv.get(KEY) is None:
            return [], []  # not configured: the controller's rules are left alone
        mf = validate(inv[KEY])
        if not mf["enabled"]:
            return [], []  # disabled = skipped, the rule is not removed (as the role)
        try:
            live = client.get_paged(PATH)
        except OmadaError as e:
            if e.status == 404:
                return [], []  # mDNS not supported by this controller version (the role only warns)
            raise
        networks = network_map(networks_for_plan(client.get_paged(NETWORKS_PATH), inv))
        return diff(desired_rule(mf, networks), live), []

    def rollback_leftovers(self, head: dict[str, Any], created: list[dict[str, Any]]) -> list[str]:
        """A rule created by a failed apply stays when HEAD does not manage a rule of that name (never deleted)."""
        try:
            kept = validate(head[KEY])["rule_name"] if isinstance(head.get(KEY), dict) else None
        except InventoryError:
            kept = None
        return [f"mDNS rule {c['name']!r} created by the failed apply may remain (mDNS rules are never deleted "
                "automatically); if it exists, delete it on the controller by hand" for c in created
                if c["name"] != kept]

    def apply(self, client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
        return apply(client, changes, ctx)
