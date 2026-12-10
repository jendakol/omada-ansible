"""Switch ports (ES series): inventory -> port settings. Only the listed ports and their listed fields are managed.

A write replaces the whole port form, so the body is built from the port as read, with the managed fields laid over
it. A write is verified by reading the port back; when it differs, the port is restored as it was."""

import socket
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from . import live
from .changes import ApplyError, Change, InventoryError
from .client import OmadaClient, OmadaError, path_segment
from .dhcp import DEVICES_KEY, NETWORKS_PATH, network_map, normalize_mac
from .resource import (DEFAULT_SUFFIX, VLANS_KEY, ApplyContext, BaseResource, Collection, Ref, networks_for_plan,
                       resolve_id)

RESOURCE = KEY = "switch_ports"
FILE = "infra_switch_ports.yml"
SWITCH_TYPE = "switch"
ENTRY_KEYS = ("name", "ports")
PORT_KEYS = ("port", "label", "native", "tagged", "poe")
TAGGED_WORDS = ("none", "all")
DEFAULT_NETWORKS = ("LAN", "LAN(Default)")  # exists on the controller without being in `vlans`
# networkTagsSetting
ALL, ACCESS, CUSTOM = 0, 1, 2
# The keys the controller's UI sends; a PATCH without one of them resets it.
BODY_KEYS = ("name", "profileId", "profileOverrideEnable", "profileVlanOverrideEnable", "operation",
             "nativeNetworkId", "networkTagsSetting", "tagIds", "linkSpeed", "duplex", "igmpFastLeaveEnable", "poe",
             "flowControlEnable", "eeeEnable", "bandWidthCtrlType", "portIsolationEnable", "loopbackDetectEnable",
             "spanningTreeEnable")
# Settings the body does not carry: a port that uses one is refused, a write would likely switch it off.
OFF_SETTINGS = ("lldpMedEnable", "voiceNetworkEnable", "voiceDscpEnable", "loopbackDetectVlanBasedEnable",
                "mldFastLeaveEnable", "topoNotifyEnable")
DOT1X_DEFAULT = 2
# Read-only state of a port, different from read to read.
VOLATILE = ("portStatus", "portSpeedCap", "portCap", "speed")
# Derived by the controller from the VLAN settings.
DERIVED = ("networkMode", "untagNetworkIds", "profileName", "networkConflict", "resource")
CONNECTED = 1  # statusCategory of the switch detail
SETTLE = 5.0  # seconds before a write is verified

Detail = dict[str, Any]


def validate(items: Any) -> list[dict[str, Any]]:
    """Checked entries. Raises InventoryError."""
    if not isinstance(items, list):
        raise InventoryError(f"{KEY} must be a list")
    out, switches = [], set()
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
            raise InventoryError(f"{KEY}: every entry needs the name of a switch device")
        name = item["name"]
        where = f"switch ports of {name!r}"
        if set(item) - set(ENTRY_KEYS):
            raise InventoryError(f"{where}: unknown key(s) {', '.join(sorted(set(item) - set(ENTRY_KEYS)))}")
        if name in switches:
            raise InventoryError(f"{where}: defined twice")
        switches.add(name)
        if not isinstance(item.get("ports"), list):
            raise InventoryError(f"{where}: ports must be a list")
        ports = [_port(where, p) for p in item["ports"]]
        numbers = [p["port"] for p in ports]
        if len(numbers) != len(set(numbers)):
            raise InventoryError(f"{where}: a port is listed twice")
        out.append({"name": name, "ports": sorted(ports, key=lambda p: p["port"])})
    return out


def _port(where: str, port: Any) -> dict[str, Any]:
    if not isinstance(port, dict):
        raise InventoryError(f"{where}: a port must be a mapping")
    number = port.get("port")
    if isinstance(number, bool) or not isinstance(number, int) or number < 1:
        raise InventoryError(f"{where}: port must be a port number")
    where = f"{where}, port {number}"
    if set(port) - set(PORT_KEYS):
        raise InventoryError(f"{where}: unknown key(s) {', '.join(sorted(set(port) - set(PORT_KEYS)))}")
    out = {k: v for k, v in port.items() if v is not None}
    for key in ("label", "native"):
        if key in out and (not isinstance(out[key], str) or not out[key]):
            raise InventoryError(f"{where}: {key} must be a non-empty string")
    if "poe" in out and not isinstance(out["poe"], bool):
        raise InventoryError(f"{where}: poe must be true or false")
    tagged = out.get("tagged")
    if tagged is None or tagged in TAGGED_WORDS:
        return out
    if not isinstance(tagged, list) or not tagged or not all(isinstance(t, str) and t for t in tagged):
        raise InventoryError(f"{where}: tagged must be none, all or a list of network names")
    if out.get("native") in tagged:
        raise InventoryError(f"{where}: the native network cannot be tagged too")
    return out


def switch_macs(entries: list[dict[str, Any]], devices: list[dict[str, Any]] | None) -> dict[str, str]:
    """Entry name -> MAC of the switch."""
    by_name = {d.get("name"): d for d in devices or []}
    out: dict[str, str] = {}
    for e in entries:
        where = f"switch ports of {e['name']!r}"
        dev = by_name.get(e["name"])
        if dev is None:
            raise InventoryError(f"{where}: unknown device")
        if str(dev.get("type")).lower() != SWITCH_TYPE:
            raise InventoryError(f"{where}: the device must have type: {SWITCH_TYPE}")
        try:
            mac = normalize_mac(dev.get("mac"))
        except ValueError:
            raise InventoryError(f"{where}: the device needs a valid mac") from None
        if mac in out.values():
            raise InventoryError(f"{where}: two entries for one switch")
        out[e["name"]] = mac
    return out


def body(detail: Detail) -> dict[str, Any]:
    """The write body of a port as read. List values are sorted."""
    missing = [k for k in BODY_KEYS if k not in detail]
    if missing:
        raise InventoryError(f"the controller does not report {', '.join(missing)} of the port")
    out = {k: detail[k] for k in BODY_KEYS}
    out["tagIds"] = sorted(out["tagIds"])
    if detail["networkTagsSetting"] == CUSTOM:
        out["tagNetworkIds"] = sorted(detail.get("tagNetworkIds") or [])
    return out


def settings(detail: Detail, networks: dict[str, str]) -> dict[str, Any]:
    """The managed fields of a port in inventory terms; `networks`: id -> name."""
    mode = detail.get("networkTagsSetting")
    tagged: Any = {ACCESS: "none", ALL: "all"}.get(mode)
    if mode == CUSTOM:
        tagged = sorted(networks.get(i, i) for i in detail.get("tagNetworkIds") or [])
    native = detail.get("nativeNetworkId")
    return {"label": detail.get("name"), "native": networks.get(native, native), "tagged": tagged,
            "poe": detail.get("poe") == 1}


def desired_body(detail: Detail, want: dict[str, Any], ids: Callable[[str], str]) -> dict[str, Any]:
    """body(detail) with the managed fields of `want`; `ids`: network name -> id. A matching port is unchanged."""
    have = body(detail)
    out = dict(have)
    if "label" in want:
        out["name"] = want["label"]
    if "poe" in want:
        out["poe"] = 1 if want["poe"] else 0
    if "native" in want:
        out["nativeNetworkId"] = ids(want["native"])
    tagged = want.get("tagged")
    if tagged is not None:
        out.pop("tagNetworkIds", None)
        if isinstance(tagged, list):
            out["networkTagsSetting"] = CUSTOM
            out["tagNetworkIds"] = sorted(ids(n) for n in tagged)
        else:
            out["networkTagsSetting"] = ACCESS if tagged == "none" else ALL
    vlan = "native" in want or "tagged" in want
    # a port that follows its profile reports VLAN values that need not be the effective ones
    if vlan and not have["profileVlanOverrideEnable"]:
        if "native" not in want or tagged is None:
            raise InventoryError("the port takes its VLANs from its profile: set both native and tagged")
        out["profileVlanOverrideEnable"] = out["profileOverrideEnable"] = True
    elif _vlan_keys(out) != _vlan_keys(have):
        out["profileVlanOverrideEnable"] = out["profileOverrideEnable"] = True
    if out["poe"] != have["poe"]:
        out["profileOverrideEnable"] = True
    return out


def _vlan_keys(b: dict[str, Any]) -> tuple[Any, ...]:
    return b["nativeNetworkId"], b["networkTagsSetting"], b.get("tagNetworkIds")


def _used(settings_: dict[str, Any], networks: dict[str, str]) -> set[str]:
    """Networks a port carries."""
    if settings_["tagged"] == "all":
        return set(networks.values())
    tagged = settings_["tagged"] if isinstance(settings_["tagged"], list) else []
    return {settings_["native"], *tagged}


def foreign_settings(detail: Detail) -> list[str]:
    """Settings in use that the write body does not carry."""
    out = [k for k in OFF_SETTINGS if detail.get(k)]
    if detail.get("dot1x", DOT1X_DEFAULT) != DOT1X_DEFAULT:
        out.append("dot1x")
    out += [f"stormCtrl.{k}" for k, v in (detail.get("stormCtrl") or {}).items() if k.endswith("Enable") and v]
    out += [f"bandCtrl.{k}" for k, v in (detail.get("bandCtrl") or {}).items() if k.endswith("Enable") and v]
    if detail.get("bandWidthCtrlType"):
        out.append("bandWidthCtrlType")
    if (detail.get("dhcpL2RelaySettings") or {}).get("enable"):
        out.append("dhcpL2RelaySettings")
    return out


class Switch:
    """What the guards need to know about one switch and its surroundings."""

    def __init__(self, detail: Detail, clients: list[dict[str, Any]], infra_macs: set[str], infra_ips: set[str]):
        self.detail = detail
        self.mac = detail.get("mac")
        self.ports = {p.get("port") for p in detail.get("ports") or []}
        self._clients = [c for c in clients if c.get("switchMac") == self.mac and c.get("active")]
        self.infra_ports = {c.get("port") for c in clients if c.get("switchMac") == self.mac
                            and (c.get("ip") in infra_ips or _mac(c.get("mac")) in infra_macs)}

    def clients_on(self, port: int) -> list[dict[str, Any]]:
        return [c for c in self._clients if c.get("port") == port]

    def protected(self, port: int) -> str | None:
        """Why only the label of the port may change."""
        if port == self.detail.get("uplinkPort"):
            return "it is the uplink of the switch"
        if any(d.get("port") == port for d in self.detail.get("downlinkList") or []):
            return "an adopted device is behind it"
        if port in self.infra_ports:
            return "the controller is behind it"
        return None


def _mac(value: Any) -> str:
    try:
        return normalize_mac(value)
    except ValueError:
        return ""


def guards(switch: Switch, port: int, detail: Detail, new: dict[str, Any], networks: dict[str, str]) -> list[str]:
    """Reasons not to write `new` over a port that differs from it. `networks`: id -> name."""
    out = []
    old = body(detail)
    changed = {k for k in set(old) | set(new) if old.get(k) != new.get(k)}
    if not switch.detail.get("es"):
        out.append("only ES (Easy Managed) switches are supported")
    if detail.get("disable") or detail.get("operation") != "switching":
        out.append("the port is disabled, aggregated or mirroring")
    foreign = foreign_settings(detail)
    if foreign:
        out.append(f"the port uses settings a write would reset: {', '.join(foreign)}")
    if switch.detail.get("statusCategory") != CONNECTED:
        out.append("the switch is not connected")
    if "poe" in changed and not detail.get("supportPoe"):
        out.append("the port has no PoE")
    if changed - {"name"}:
        reason = switch.protected(port)
        if reason:
            out.append(f"only the label may change: {reason}")
        # a trunk to a host with several networks, which the controller does not know as a device
        clients = switch.clients_on(port)
        if len(clients) > 1:
            before, after = settings(detail, networks), settings(new, networks)
            lost = _used(before, networks) - _used(after, networks)
            if before["native"] != after["native"]:
                lost.add(before["native"])  # untagged traffic would land elsewhere
            lost &= {c.get("networkName") for c in clients}
            if lost:
                out.append(f"online clients of the port use {', '.join(sorted(map(str, lost)))}")
    return out


# -- controller ---------------------------------------------------------------

def _switch_path(mac: str) -> str:
    return f"/switches/{path_segment(mac)}"


def read_port(client: OmadaClient, mac: str, port: Any) -> Detail:
    return client.site_request("GET", f"{_switch_path(mac)}/ports/{path_segment(port)}")


def _write_port(client: OmadaClient, mac: str, port: Any, payload: dict[str, Any]) -> None:
    client.openapi_request("PATCH", f"{_switch_path(mac)}/ports/{path_segment(port)}", json=payload)


def network_names(networks: list[dict[str, Any]]) -> dict[str, str]:
    """Id -> name, as clients report it (without "(Default)"); the last name of an id wins."""
    return {n["id"]: DEFAULT_SUFFIX.sub("", n["name"]) for n in networks if n.get("id") and n.get("name")}


def _controller_ips(client: OmadaClient) -> set[str]:
    host = urlparse(getattr(client, "url", "")).hostname
    if not host:
        return set()
    try:
        return {str(a[4][0]) for a in socket.getaddrinfo(host, None)}
    except OSError:
        return set()


def diff(client: OmadaClient, inv: dict[str, Any]) -> tuple[list[Change], list[str]]:
    entries = validate(inv[KEY])
    macs = switch_macs(entries, inv.get(DEVICES_KEY))
    if not any(e["ports"] for e in entries):
        return [], []
    nets = networks_for_plan(client.get_paged(NETWORKS_PATH), inv)
    by_name, names = network_map(nets), network_names(nets)

    def ids(name: str) -> str:
        if name not in by_name:
            raise InventoryError(f"{KEY}: network {name!r} is not on the controller or in {VLANS_KEY}")
        return str(by_name[name]["id"])

    clients = live.paged(client, "POST", "/clients", {"scope": 1}, version=2)  # online
    ips = _controller_ips(client)
    infra = {_mac(d.get("mac")) for d in inv.get(DEVICES_KEY) or [] if d.get("ip") in ips} - {""}
    changes: list[Change] = []
    violations: list[str] = []
    for entry in entries:
        mac = macs[entry["name"]]
        try:
            switch = Switch(client.site_request("GET", _switch_path(mac)), clients, infra, ips)
        except OmadaError as e:
            violations.append(f"switch ports of {entry['name']!r}: the switch cannot be read: {e}")
            continue
        for want in entry["ports"]:
            port = want["port"]
            where = f"switch port {entry['name']}/{port}"
            if port not in switch.ports:
                violations.append(f"{where}: the switch has no such port")
                continue
            try:
                detail = read_port(client, mac, port)
                new = desired_body(detail, want, ids)
            except OmadaError as e:
                violations.append(f"{where}: the port cannot be read: {e}")
                continue
            old = body(detail)
            if new == old:
                continue
            violations += [f"{where}: {v}" for v in guards(switch, port, detail, new, names)]
            before, after = settings(old, names), settings(new, names)
            fields = {k: [before[k], after[k]] for k in before if before[k] != after[k]}
            fields.update({k: [old[k], new[k]] for k in ("profileOverrideEnable", "profileVlanOverrideEnable")
                           if old[k] != new[k]})
            changes.append(Change("update", RESOURCE, f"{entry['name']}/{port}", f"{mac}/{port}", fields,
                                  payload=new))
    return changes, violations


def current(client: OmadaClient, mac: str, devices: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """The ports of one switch as the controller has them, in inventory terms."""
    names = network_names(client.get_paged(NETWORKS_PATH))
    clients = live.paged(client, "POST", "/clients", {"scope": 1}, version=2)
    ips = _controller_ips(client)
    infra = {_mac(d.get("mac")) for d in devices or [] if d.get("ip") in ips} - {""}
    switch = Switch(client.site_request("GET", _switch_path(mac)), clients, infra, ips)
    out = []
    for port in sorted(p for p in switch.ports if p is not None):
        detail = read_port(client, mac, port)
        out.append({"port": port, **settings(detail, names),
                    "link": bool((detail.get("portStatus") or {}).get("linkStatus")),
                    "follows_profile": not detail.get("profileVlanOverrideEnable"),
                    "protected": switch.protected(port)})
    return out


def _comparable(payload: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in payload.items() if k not in VOLATILE + DERIVED}
    out["tagIds"] = sorted(out.get("tagIds") or [])
    if out.get("networkTagsSetting") == CUSTOM:
        out["tagNetworkIds"] = sorted(out.get("tagNetworkIds") or [])
    else:
        out.pop("tagNetworkIds", None)
    return out


def _differences(client: OmadaClient, mac: str, port: str, before: Detail, payload: dict[str, Any]) -> list[str]:
    """Settings of the port that are not what writing `payload` over `before` should give."""
    want, have = _comparable({**before, **payload}), _comparable(read_port(client, mac, port))
    return sorted(k for k in set(want) | set(have) if want.get(k) != have.get(k))


def _write_verified(client: OmadaClient, mac: str, port: str, payload: dict[str, Any]) -> None:
    before = read_port(client, mac, port)
    restore = body(before)
    try:
        _write_port(client, mac, port, payload)
        time.sleep(SETTLE)
        wrong = _differences(client, mac, port, before, payload)
        if wrong:
            raise OmadaError(f"the port does not read back as written: {', '.join(wrong)}")
        if client.site_request("GET", _switch_path(mac)).get("statusCategory") != CONNECTED:
            raise OmadaError("the switch is not connected after the write")
    except OmadaError as e:
        try:
            _write_port(client, mac, port, restore)
            wrong = _differences(client, mac, port, before, restore)
        except OmadaError as failed:
            wrong = [str(failed)]
        outcome = f"NOT restored ({', '.join(wrong)}), check it on the controller" if wrong else "port restored"
        raise OmadaError(f"{e}; {outcome}", e.status, e.error_code) from e


def apply(client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
    done: list[dict[str, Any]] = []
    for c in changes:
        mac, port = str(c.id).split("/")
        payload = dict(c.payload or {})
        try:
            payload["nativeNetworkId"] = resolve_id(payload["nativeNetworkId"], ctx)
            if "tagNetworkIds" in payload:
                payload["tagNetworkIds"] = sorted(resolve_id(i, ctx) for i in payload["tagNetworkIds"])
            _write_verified(client, mac, port, payload)
        except OmadaError as e:
            raise ApplyError(e, done, c.to_dict()) from e
        done.append(c.to_dict())
    return done


def _referenced(*literals: str) -> dict[str, Any]:
    return {"target": VLANS_KEY, "literals": literals + DEFAULT_NETWORKS}


COLLECTION = Collection(KEY, FILE, ENTRY_KEYS, label="switch port set",
                        refs=(Ref("name", DEVICES_KEY), Ref("ports.native", **_referenced()),
                              Ref("ports.tagged", **_referenced(*TAGGED_WORDS))))


class SwitchPorts(BaseResource):
    """The switch port resource for the engine."""

    name = RESOURCE
    reads = (KEY, DEVICES_KEY, VLANS_KEY)
    requires = (VLANS_KEY,)  # networks the same apply creates

    def check(self, inv: dict[str, Any], guards: dict[str, Any]) -> list[str]:
        if inv.get(KEY) is not None:
            switch_macs(validate(inv[KEY]), inv.get(DEVICES_KEY))
        return []

    def plan(self, client: OmadaClient, inv: dict[str, Any], guards: dict[str, Any],
             cleanup: bool) -> tuple[list[Change], list[str]]:
        if inv.get(KEY) is None:
            return [], []  # nothing is managed; removing entries never resets ports
        return diff(client, inv)

    def apply(self, client: OmadaClient, changes: list[Change], ctx: ApplyContext) -> list[dict[str, Any]]:
        return apply(client, changes, ctx)
