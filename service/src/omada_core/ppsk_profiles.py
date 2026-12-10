"""PPSK profiles: inventory -> controller payloads, diff and apply. Same mapping as the ppsk_profiles role
(ensure_ppsk_profile.yml): `vlan` is a VLAN name or number, `mac` is always sent empty, create is POST on the
collection, update is POST on the profile. The list has no entries: each profile of the inventory is read in detail,
and the passwords come back in clear text, so they are compared. They are never shown: plans carry the masked value
with a salted fingerprint (secrets.mask)."""

from typing import Any

from .changes import ApplyError, Change, InventoryError
from .client import OmadaClient, OmadaError, path_segment
from .dhcp import NETWORKS_PATH
from .resource import (VLANS_KEY, ApplyContext, BaseResource, Collection, Ref, networks_for_plan)
from .vlans import base_name

RESOURCE = KEY = "ppsk_profiles"
FILE = "wireless_ppsk.yml"
PATH = "/setting/profiles/ppsk"
KEYS = ("name", "entries")
ENTRY_KEYS = ("name", "psk", "vlan", "mac")
VLAN_MAX = 4094


def _vlan_number(where: str, value: Any, names: dict[str, int] | None) -> int | None:
    """VLAN number of an entry: a name (looked up in `names`, as the role does first) or a number (also as text).
    Without `names` a name is not resolved (offline check; the engine's reference check covers unknown names)."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise InventoryError(f"{where}: vlan must be a VLAN name or number")
    text = str(value).strip()
    if names is not None and text in names:
        return names[text]
    if text.isdigit():
        number = int(text)
        if not 1 <= number <= VLAN_MAX:
            raise InventoryError(f"{where}: vlan must be a number 1-{VLAN_MAX}")
        return number
    if names is not None:
        raise InventoryError(f"{where}: vlan refers to an unknown VLAN")
    return None


def _entry(profile: str, item: Any, names: dict[str, int] | None) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise InventoryError(f"PPSK profile {profile!r}: an entry must be a mapping")
    name = item.get("name")
    if not isinstance(name, str) or not name:
        raise InventoryError(f"PPSK profile {profile!r}: entry without name")
    where = f"PPSK profile {profile!r} entry {name!r}"
    unknown = sorted(set(item) - set(ENTRY_KEYS))
    if unknown:
        raise InventoryError(f"{where}: unknown key(s) {', '.join(unknown)}")
    psk = item.get("psk")
    if isinstance(psk, bool) or not isinstance(psk, (str, int)) or not str(psk):  # never echoed
        raise InventoryError(f"{where}: psk must be a non-empty string")
    out: dict[str, Any] = {"name": name, "psk": str(psk)}
    vlan = _vlan_number(where, item.get("vlan"), names)
    if vlan is not None:
        out["vlan"] = vlan
    return out


def desired_state(items: list[dict[str, Any]] | None, names: dict[str, int] | None = None) -> list[dict[str, Any]]:
    """[{name, entries: [{name, psk, vlan?}]}] of the inventory; duplicate names are refused."""
    if items is not None and not isinstance(items, list):
        raise InventoryError(f"{KEY} must be a list")
    out: list[dict[str, Any]] = []
    for item in items or []:
        if not isinstance(item, dict):
            raise InventoryError("a PPSK profile must be a mapping")
        name = item.get("name")
        if not isinstance(name, str) or not name:
            raise InventoryError("PPSK profile without name")
        unknown = sorted(set(item) - set(KEYS))
        if unknown:
            raise InventoryError(f"PPSK profile {name!r}: unknown key(s) {', '.join(unknown)}")
        raw = item.get("entries")
        if raw is not None and not isinstance(raw, list):
            raise InventoryError(f"PPSK profile {name!r}: entries must be a list")
        entries = [_entry(name, e, names) for e in raw or []]
        if len({e["name"] for e in entries}) != len(entries):
            raise InventoryError(f"PPSK profile {name!r}: an entry name is used twice")
        out.append({"name": name, "entries": entries})
    if len({p["name"] for p in out}) != len(out):
        raise InventoryError("a PPSK profile name is used twice")
    return out


def body(profile: dict[str, Any]) -> dict[str, Any]:
    """Create body (the role's _ppsk_config); an update adds `resource: 0`."""
    return {"profileName": profile["name"], "type": 0,
            "ppsk": [{**e, "mac": ""} for e in profile["entries"]]}


def live_entries(detail: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Entries of a profile detail as {name, psk, vlan?}; no VLAN is missing or 0."""
    out = []
    for e in (detail or {}).get("ppsk") or []:
        vlan = e.get("vlan")
        out.append({"name": e.get("name") or "", "psk": "" if e.get("psk") is None else str(e["psk"]),
                    **({"vlan": int(vlan)} if vlan else {})})
    return out


def _sorted(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(entries, key=lambda e: e["name"])


def entries_differ(have: list[dict[str, Any]], want: list[dict[str, Any]]) -> bool:
    return _sorted(have) != _sorted(want)


def _profile_list(client: OmadaClient) -> list[dict[str, Any]]:
    result = client.site_request("GET", PATH, params={"type": 0})
    items = result.get("data") if isinstance(result, dict) else result
    return [p for p in items or [] if isinstance(p, dict) and p.get("profileName")]


def vlan_numbers(client: OmadaClient, inv: dict[str, Any]) -> dict[str, int]:
    """VLAN name -> VLAN number from the controller and the inventory's VLANs (the plan may create some)."""
    out: dict[str, int] = {}
    for n in networks_for_plan(client.get_paged(NETWORKS_PATH), inv):
        if n.get("name") and n.get("vlan") is not None:
            out[n["name"]] = int(n["vlan"])
            out.setdefault(base_name(n["name"]), int(n["vlan"]))
    return out


def _by_name(items: Any) -> bool:
    return any(isinstance(e, dict) and isinstance(e.get("vlan"), str) and not e["vlan"].strip().isdigit()
               for p in items if isinstance(p, dict) for e in p.get("entries") or [])


def diff(client: OmadaClient, desired: list[dict[str, Any]], live: list[dict[str, Any]],
         cleanup: bool) -> list[Change]:
    by_name = {p["profileName"]: p for p in live}
    changes: list[Change] = []
    for want in desired:
        have = by_name.get(want["name"])
        if have is None:
            changes.append(Change("create", RESOURCE, want["name"], payload=body(want)))
            continue
        detail = client.site_request("GET", f"{PATH}/{path_segment(have['id'])}")
        current = live_entries(detail)
        if entries_differ(current, want["entries"]):
            changes.append(Change("update", RESOURCE, want["name"], have["id"],
                                  {"ppsk": [current, want["entries"]]}, payload=body(want)))
    if cleanup:
        wanted = {w["name"] for w in desired}
        changes += [Change("delete", RESOURCE, p["profileName"], p["id"]) for p in live
                    if p["profileName"] not in wanted]
    return changes


def apply(client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
    """Updates, then creates, then deletes (the engine passes the deletes in the last phase, after the SSIDs)."""
    done: list[dict[str, Any]] = []
    rank = {"update": 0, "create": 1, "delete": 2}
    for c in sorted(changes, key=lambda c: rank[c.action]):
        try:
            if c.action == "create":
                result = client.site_request("POST", PATH, json=c.payload)
                ctx.remember(RESOURCE, c.name, (result or {}).get("id"))
            elif c.action == "update":
                client.site_request("POST", f"{PATH}/{path_segment(c.id)}", json={**(c.payload or {}), "resource": 0})
            else:
                client.site_request("DELETE", f"{PATH}/{path_segment(c.id)}")
        except OmadaError as e:
            raise ApplyError(e, done, c.to_dict()) from e
        done.append(c.to_dict())
    return done


COLLECTION = Collection(KEY, FILE, KEYS, label="PPSK profile",
                        refs=(Ref("entries.vlan", VLANS_KEY, by=("id", "name")),))


class PpskProfiles(BaseResource):
    """The ppsk_profiles resource for the engine. Deletes wait for the last phase: an SSID that uses a profile
    must be updated or deleted first."""

    name = RESOURCE
    reads = (KEY, VLANS_KEY)
    requires = (VLANS_KEY,)

    def check(self, inv: dict[str, Any], guards: dict[str, Any]) -> list[str]:
        desired_state(inv.get(KEY))
        return []

    def warnings(self, inv: dict[str, Any]) -> list[str]:
        return [f"PPSK profile {p.get('name')!r} entry {e.get('name')!r}: mac is not applied (always sent empty)"
                for p in inv.get(KEY) or [] if isinstance(p, dict)
                for e in p.get("entries") or [] if isinstance(e, dict) and e.get("mac") is not None]

    def plan(self, client: OmadaClient, inv: dict[str, Any], guards: dict[str, Any],
             cleanup: bool) -> tuple[list[Change], list[str]]:
        if inv.get(KEY) is None:
            return [], []  # not managed: the controller's profiles are left alone
        names = vlan_numbers(client, inv) if _by_name(inv[KEY]) else None
        return diff(client, desired_state(inv[KEY], names), _profile_list(client), cleanup), []

    def ids(self, client: OmadaClient) -> dict[str, str]:
        """profile name -> id, for the SSIDs."""
        return {p["profileName"]: p["id"] for p in _profile_list(client) if p.get("id")}

    def apply(self, client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
        return apply(client, changes, ctx)
