"""Wi-Fi SSIDs: inventory -> controller payloads, diff and apply. Same mapping and comparison as the wifi role
(ensure_ssid.yml, cleanup.yml): only the first WLAN group, create is POST on its SSIDs, update is PATCH with the whole
body. The role computes `band`, `security` and the default network itself; the inventory's values are ignored (a
warning shows the difference). The passphrase comes back in clear text from the controller, so it is compared, but it
is never shown: plans carry the masked value with a salted fingerprint (secrets.mask)."""

import copy
from typing import Any

from .changes import ApplyError, Change, InventoryError
from .client import OmadaClient, OmadaError, path_segment
from .dhcp import NETWORKS_PATH
from .dhcp import _same as role_matches
from .ppsk_profiles import KEY as PPSK_KEY
from .ppsk_profiles import _profile_list
from .resource import (VLANS_KEY, ApplyContext, BaseResource, Collection, Ref, networks_for_plan, placeholder,
                       resolve_id)

RESOURCE = KEY = "wifi_ssids"
FILE = "wireless_ssids.yml"
WLANS_PATH = "/setting/wlans"
KEYS = ("name", "ppsk_profile", "vlan", "password", "enabled", "broadcast_ssid", "guest_network", "mac_based_vlan",
        "security", "band", "default_network")
IGNORED = ("security", "band", "default_network")  # computed by the role
NAME_MAX = 32
PASSWORD_MIN = 8
VLAN_MAX = 4094
BAND_PPSK, BAND_OTHER = 3, 7  # 2.4+5 GHz (PPSK has no 6 GHz) / 2.4+5+6 GHz
SECURITY_PPSK, SECURITY_PERSONAL = 4, 3
SECURITY_NAMES = ("wpa2_wpa3_personal",)  # the mode that comes closest to what the role writes (versionPsk 4)
BANDS = {BAND_PPSK: "2.4+5ghz", BAND_OTHER: "2.4+5+6ghz"}


def _flag(where: str, item: dict[str, Any], key: str, default: bool) -> bool:
    value = item.get(key, default)
    if not isinstance(value, bool):
        raise InventoryError(f"{where}: {key} must be true or false")
    return value


def _ssid(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise InventoryError("an SSID must be a mapping")
    name = item.get("name")
    if not isinstance(name, str) or not name:
        raise InventoryError("SSID without name")
    if len(name) > NAME_MAX:
        raise InventoryError(f"SSID {name!r}: the name is longer than {NAME_MAX} characters")
    where = f"SSID {name!r}"
    unknown = sorted(set(item) - set(KEYS))
    if unknown:
        raise InventoryError(f"{where}: unknown key(s) {', '.join(unknown)}")
    for key in IGNORED:
        if item.get(key) is not None and not isinstance(item[key], str):
            raise InventoryError(f"{where}: {key} must be a string")
    out: dict[str, Any] = {"name": name, "enabled": _flag(where, item, "enabled", True),
                           "broadcast": _flag(where, item, "broadcast_ssid", True),
                           "mac_based_vlan": _flag(where, item, "mac_based_vlan", False)}
    profile = item.get("ppsk_profile")
    if profile is not None:
        if not isinstance(profile, str) or not profile:
            raise InventoryError(f"{where}: ppsk_profile must be the name of a PPSK profile")
        out["ppsk_profile"] = profile
    out["guest"] = _flag(where, item, "guest_network", profile is not None)  # the role: guest by default with PPSK
    vlan = item.get("vlan")
    if vlan is not None:
        text = str(vlan).strip()
        if isinstance(vlan, bool) or not isinstance(vlan, (int, str)) or not text.isdigit() \
                or not 1 <= int(text) <= VLAN_MAX:
            raise InventoryError(f"{where}: vlan must be a VLAN number 1-{VLAN_MAX}")
        out["vlan"] = int(text)
    password = item.get("password")
    if profile is None:  # a PPSK SSID takes its passwords from the profile
        if isinstance(password, bool) or not isinstance(password, (str, int)) or not str(password):
            raise InventoryError(f"{where}: password is required without ppsk_profile")
        if len(str(password)) < PASSWORD_MIN:  # never echoed
            raise InventoryError(f"{where}: password must have at least {PASSWORD_MIN} characters")
        out["password"] = str(password)
    return out


def desired_state(items: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """[{name, enabled, broadcast, guest, mac_based_vlan, ppsk_profile?, vlan?, password?}] of the inventory;
    duplicate names are refused."""
    if items is not None and not isinstance(items, list):
        raise InventoryError(f"{KEY} must be a list")
    out = [_ssid(i) for i in items or []]
    if len({s["name"] for s in out}) != len(out):
        raise InventoryError("an SSID name is used twice")
    return out


def body(want: dict[str, Any], network_id: str | None = None, profile_id: str | None = None) -> dict[str, Any]:
    """The SSID body (the role's _ssid_config); `network_id` of the VLAN, `profile_id` of the PPSK profile."""
    ppsk = want.get("ppsk_profile") is not None
    vlan = ({"mode": 1, "customConfig": {"customMode": 0, "lanNetworkVlanIds": {network_id: [want["vlan"]]}}}
            if network_id and want.get("vlan") is not None and not want["mac_based_vlan"] else {"mode": 0})
    psk = {"encryptionPsk": 3, "versionPsk": 2 if ppsk else 4, "gikRekeyPskEnable": False}
    out: dict[str, Any] = {
        "name": want["name"], "band": BAND_PPSK if ppsk else BAND_OTHER, "ssidEnable": want["enabled"],
        "guestNetEnable": want["guest"], "security": SECURITY_PPSK if ppsk else SECURITY_PERSONAL,
        "broadcast": want["broadcast"], "vlanSetting": vlan,
        "pskSetting": psk if ppsk else {"securityKey": want["password"], **psk},
        "rateLimit": {"downLimitEnable": False, "upLimitEnable": False},
        "ssidRateLimit": {"downLimitEnable": False, "upLimitEnable": False},
        "wlanScheduleEnable": False,
        "rateAndBeaconCtrl": {"rate2gCtrlEnable": False, "rate5gCtrlEnable": False, "rate6gCtrlEnable": False},
        "macFilterEnable": False, "wlanId": "", "enable11r": False, "pmfMode": 3 if ppsk else 2,
        "multiCastSetting": {"multiCastEnable": True, "arpCastEnable": True, "filterEnable": False,
                             "ipv6CastEnable": True, "channelUtil": 100},
        "greEnable": False, "prohibitWifiShare": False, "mloEnable": False,
    }
    if ppsk:
        out["ppskSetting"] = {"ppskProfileId": profile_id, "macFormat": 2, "type": 0}
    return out


ENABLE_KEY = "ssidEnable"  # honoured on create only; an existing SSID is switched by a separate PATCH
NETWORK_VLANS = "vlanSetting.customConfig.lanNetworkVlanIds"


def _vlan_map(value: dict[str, Any]) -> dict[str, list[str]]:
    return {str(k): [str(v) for v in vs] if isinstance(vs, list) else [str(vs)] for k, vs in value.items()}


def changed_fields(have: dict[str, Any], want: dict[str, Any], path: str = "") -> dict[str, list[Any]]:
    """Leaves of the body that differ as the role's omada_matches sees it (only keys the controller returns).
    `wlanId` is sent empty, so it is not compared. The network -> VLAN map is compared as a whole (a subset match
    would not notice an SSID bound to another network). Keys of the body the list never returns (wlanId, ppskSetting?, ...) cannot be compared."""
    if path == NETWORK_VLANS:
        same = isinstance(have, dict) and _vlan_map(have) == _vlan_map(want)
        return {} if same else {path: [have, want]}
    if not isinstance(want, dict):
        return {} if role_matches(have, want) else {path: [have, want]}
    if not isinstance(have, dict):
        return {path: [have, want]}
    out: dict[str, list[Any]] = {}
    for k, v in want.items():
        if k in have and not (k == "wlanId" and not path):
            out.update(changed_fields(have[k], v, f"{path}.{k}" if path else k))
    return out


def _first_wlan(client: OmadaClient) -> str | None:
    wlans = client.get_paged(WLANS_PATH)
    return str(wlans[0]["id"]) if wlans and wlans[0].get("id") else None


def _ssids_path(wlan_id: str) -> str:
    return f"{WLANS_PATH}/{path_segment(wlan_id)}/ssids"


def network_ids(client: OmadaClient, inv: dict[str, Any]) -> dict[int, str]:
    """VLAN number -> network id (controller networks plus the inventory VLANs the plan creates)."""
    return {int(n["vlan"]): n["id"] for n in networks_for_plan(client.get_paged(NETWORKS_PATH), inv)
            if n.get("vlan") is not None and n.get("id")}


def diff(desired: list[dict[str, Any]], live: list[dict[str, Any]], networks: dict[int, str],
         profiles: dict[str, str], cleanup: bool) -> list[Change]:
    """`networks`: VLAN number -> network id; `profiles`: PPSK profile name -> id (live ones)."""
    by_name = {s["name"]: s for s in live if s.get("name")}
    changes: list[Change] = []
    for want in desired:
        network = None
        if want.get("vlan") is not None and not want["mac_based_vlan"]:
            network = networks.get(want["vlan"])
            if network is None:  # the role would silently write "no VLAN"
                raise InventoryError(f"SSID {want['name']!r}: VLAN {want['vlan']} is not on the controller "
                                     f"or in {VLANS_KEY}")
        profile = want.get("ppsk_profile")
        profile_id = (profiles.get(profile) or placeholder(PPSK_KEY, profile)) if profile else None
        payload = body(want, network, profile_id)
        have = by_name.get(want["name"])
        if have is None:
            changes.append(Change("create", RESOURCE, want["name"], payload=payload))
            continue
        fields = changed_fields(have, payload)  # the list item has everything (no detail GET on 6.3)
        if fields:
            changes.append(Change("update", RESOURCE, want["name"], have["id"], fields, payload=payload))
    if cleanup:  # as the role: only when the inventory lists SSIDs (see plan)
        wanted = {w["name"] for w in desired}
        changes += [Change("delete", RESOURCE, s["name"], s["id"]) for s in live
                    if s.get("name") and s["name"] not in wanted]
    return changes


def _resolved(payload: dict[str, Any], ctx: ApplyContext) -> dict[str, Any]:
    """The payload with the ids of networks and PPSK profiles created in the same apply resolved."""
    out = copy.deepcopy(payload)
    custom = out["vlanSetting"].get("customConfig")
    if custom:
        custom["lanNetworkVlanIds"] = {resolve_id(k, ctx): v for k, v in custom["lanNetworkVlanIds"].items()}
    if "ppskSetting" in out:
        out["ppskSetting"]["ppskProfileId"] = resolve_id(out["ppskSetting"]["ppskProfileId"], ctx)
    return out


def apply(client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
    """Updates, then creates, then deletes (the engine passes the deletes in a later phase, before the PPSK
    profiles and VLANs they may have used are deleted)."""
    done: list[dict[str, Any]] = []
    rank = {"update": 0, "create": 1, "delete": 2}
    for c in sorted(changes, key=lambda c: rank[c.action]):
        try:
            wlan_id = _first_wlan(client)
            if wlan_id is None:
                raise OmadaError("no WLAN group on the controller")
            base = _ssids_path(wlan_id)
            if c.action == "create":
                client.site_request("POST", base, json=_resolved(c.payload or {}, ctx))
            elif c.action == "update":
                payload = c.payload or {}
                if set(c.fields or {}) - {ENABLE_KEY}:  # the update ignores ssidEnable
                    client.site_request("PATCH", f"{base}/{path_segment(c.id)}", json=_resolved(payload, ctx))
                if ENABLE_KEY in (c.fields or {}):
                    client.openapi_request("PATCH", f"/wireless-network/ssids/{path_segment(c.id)}/enable",
                                           json={ENABLE_KEY: payload[ENABLE_KEY]})
            else:
                client.site_request("DELETE", f"{base}/{path_segment(c.id)}")
        except OmadaError as e:
            raise ApplyError(e, done, c.to_dict()) from e
        done.append(c.to_dict())
    return done


COLLECTION = Collection(KEY, FILE, KEYS, label="SSID",
                        refs=(Ref("vlan", VLANS_KEY, by=("id",)), Ref("ppsk_profile", PPSK_KEY)))


def _norm(value: str) -> str:
    return value.strip().lower().replace("-", "_")


class WifiSsids(BaseResource):
    """The wifi_ssids resource for the engine. Needs the VLANs and PPSK profiles of the same apply first; its own
    deletes run before theirs."""

    name = RESOURCE
    reads = (KEY, VLANS_KEY, PPSK_KEY)
    requires = (VLANS_KEY, PPSK_KEY)

    def check(self, inv: dict[str, Any], guards: dict[str, Any]) -> list[str]:
        desired_state(inv.get(KEY))
        return []

    def warnings(self, inv: dict[str, Any]) -> list[str]:
        out = []
        for i in inv.get(KEY) or []:
            if not isinstance(i, dict):
                continue
            who = f"SSID {i.get('name')!r}"
            ppsk = i.get("ppsk_profile") is not None
            if ppsk and i.get("password") is not None:
                out.append(f"{who}: password is ignored with ppsk_profile (the passwords come from the profile)")
            band = i.get("band")
            if isinstance(band, str) and _norm(band) != BANDS[BAND_PPSK if ppsk else BAND_OTHER]:
                out.append(f"{who}: band is not applied, the role always writes {BANDS[BAND_PPSK if ppsk else BAND_OTHER]}")
            security = i.get("security")
            if isinstance(security, str) and (ppsk or _norm(security) not in SECURITY_NAMES):
                out.append(f"{who}: security is not applied, the role always writes "
                           + ("PPSK" if ppsk else "the same personal mode (WPA2/WPA3)"))
            if i.get("default_network") is not None:
                out.append(f"{who}: default_network is not applied")
            if i.get("mac_based_vlan") is True:
                out.append(f"{who}: mac_based_vlan is not implemented, the SSID gets no fixed VLAN")
        return out

    def plan(self, client: OmadaClient, inv: dict[str, Any], guards: dict[str, Any],
             cleanup: bool) -> tuple[list[Change], list[str]]:
        if not inv.get(KEY):
            return [], []  # not managed or empty: the controller's SSIDs are left alone (as the role)
        desired = desired_state(inv[KEY])
        wlan_id = _first_wlan(client)
        if wlan_id is None:
            return [], ["no WLAN group on the controller: the SSIDs cannot be created"]
        live = client.get_paged(_ssids_path(wlan_id))
        needs_vlan = any(w.get("vlan") is not None and not w["mac_based_vlan"] for w in desired)
        networks = network_ids(client, inv) if needs_vlan else {}
        profiles = ({p["profileName"]: p["id"] for p in _profile_list(client) if p.get("id")}
                    if any(w.get("ppsk_profile") for w in desired) else {})
        return diff(desired, live, networks, profiles, cleanup), []

    def apply(self, client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
        return apply(client, changes, ctx)
