"""Live controller state: adopted and pending devices and clients. Read-only, nothing of it goes into git."""

import threading
import time
from collections.abc import Callable
from typing import Any

from .client import OmadaClient
from .dhcp import DEVICES_KEY, normalize_mac
from .inventory import Inventory, controller_settings, plain

TTL = 15.0  # one controller login per TTL, however many requests come
WAIT = 10.0  # for a running plan or apply to finish
PAGE_SIZE = 100
# OpenAPI device status codes
DEVICE_STATUS = {0: "disconnected", 1: "connected", 2: "pending", 3: "heartbeat_missed", 4: "isolated"}


class BusyError(RuntimeError):
    pass


def paged(client: OmadaClient, method: str, path: str, body: dict[str, Any] | None = None,
           version: int = 1) -> list[dict[str, Any]]:
    """All pages of an OpenAPI list; paging goes in the query of a GET and in the body of a POST."""
    items: list[dict[str, Any]] = []
    page = 1
    while True:
        paging = {"page": page, "pageSize": PAGE_SIZE}
        kwargs: dict[str, Any] = {"params": paging} if method == "GET" else {"json": {**(body or {}), **paging}}
        result = client.openapi_request(method, path, version=version, **kwargs) or {}
        data = result.get("data") or []
        items += data
        if not data or len(items) >= int(result.get("totalRows", len(items))):
            return items
        page += 1


def fetch(client: OmadaClient) -> dict[str, list[dict[str, Any]]]:
    devices = paged(client, "GET", "/devices")
    pending = paged(client, "GET", "/grid/devices/pending")
    macs = [d["mac"] for d in devices if d.get("mac")]
    uplinks = client.openapi_request("POST", "/devices/uplink-info", json={"deviceMacs": macs}) if macs else []
    # scope 0: online and offline
    clients = paged(client, "POST", "/clients", {"scope": 0}, version=2)
    return {"devices": devices, "pending": pending, "uplinks": uplinks or [], "clients": clients}


class Snapshots:
    """fetch() cached for TTL, one at a time. `controller_lock` keeps it apart from plan and apply: it is not known
    whether a second login ends the first session."""

    def __init__(self, root: str, overrides: dict[str, Any], client_factory: Callable[[dict[str, Any]], Any],
                 controller_lock: Any, clock: Callable[[], float] = time.monotonic):
        self.root, self.overrides, self.client_factory = root, overrides, client_factory
        self.controller_lock, self.clock = controller_lock, clock
        self.lock = threading.Lock()
        self._cached: tuple[float, dict[str, Any], dict[str, Any]] | None = None  # (time, settings, data)

    def run(self, fn: Callable[[Any, list[dict[str, Any]]], Any]) -> Any:
        """fn(client, inventory devices), uncached, with the same exclusion as the snapshot."""
        inv = Inventory(self.root)
        settings = controller_settings(inv, self.overrides)
        with self.lock:
            if not self.controller_lock.acquire(timeout=WAIT):
                raise BusyError("a plan or apply is using the controller; try again later")
            try:
                with self.client_factory(settings) as client:
                    return fn(client, plain(inv.get(DEVICES_KEY)) or [])
            finally:
                self.controller_lock.release()

    def read(self) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
        """(snapshot, MAC -> device name of the inventory). The inventory is read anew each time, by an instance of
        its own: the engine's is in use by plan and apply."""
        inv = Inventory(self.root)
        settings = controller_settings(inv, self.overrides)
        registry: dict[str, str] = {}
        for d in plain(inv.get(DEVICES_KEY)) or []:
            try:
                registry.setdefault(normalize_mac(d.get("mac")), str(d.get("name")))
            except (ValueError, AttributeError):
                continue
        return self._snapshot(settings), registry

    def _snapshot(self, settings: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
        with self.lock:
            cached = self._cached if self._cached and self._cached[1] == settings else None
            if cached and self.clock() - cached[0] < TTL:
                return cached[2]
            if not self.controller_lock.acquire(timeout=WAIT):
                if cached:
                    return cached[2]
                raise BusyError("a plan or apply is using the controller; try again later")
            try:
                with self.client_factory(settings) as client:
                    data = fetch(client)
            finally:
                self.controller_lock.release()
            self._cached = (self.clock(), settings, data)
            return data


def _mac(value: Any) -> str:
    try:
        return normalize_mac(value)
    except ValueError:
        return str(value or "")


def devices(snapshot: dict[str, list[dict[str, Any]]], registry: dict[str, str]) -> list[dict[str, Any]]:
    """Adopted, then pending devices."""
    uplinks = {_mac(u.get("deviceMac")): u for u in snapshot["uplinks"]}
    out: dict[str, dict[str, Any]] = {}
    for pending, items in ((False, snapshot["devices"]), (True, snapshot["pending"])):
        for d in items:
            mac = _mac(d.get("mac"))
            if mac in out:
                continue
            up = uplinks.get(mac) or {}
            parent = up.get("uplinkDeviceName") or up.get("uplinkDeviceMac")
            out[mac] = {
                "mac": mac,
                "name": d.get("name"),
                "model": d.get("model"),
                "type": d.get("type"),
                "status": "pending" if pending else DEVICE_STATUS.get(d.get("status"), "unknown"),
                "ip": d.get("ip"),
                "firmware": d.get("firmwareVersion"),
                "uplink": {"device": parent, "port": up.get("uplinkDevicePort")} if parent else None,
                "inventory": registry.get(mac),
            }
    return list(out.values())


def _location(c: dict[str, Any]) -> dict[str, Any] | None:
    if c.get("apMac"):
        return {"ap": c.get("apName") or c["apMac"], "ssid": c.get("ssid")}
    if c.get("switchMac"):
        return {"switch": c.get("switchName") or c["switchMac"], "port": c.get("port")}
    return None  # e.g. cabled to a gateway port


def clients(snapshot: dict[str, list[dict[str, Any]]], registry: dict[str, str],
            scope: str = "all") -> list[dict[str, Any]]:
    out = []
    for c in snapshot["clients"]:
        online = bool(c.get("active"))
        if scope != "all" and online != (scope == "online"):
            continue
        mac = _mac(c.get("mac"))
        out.append({
            "mac": mac,
            "randomized": mac[1:2] in ("2", "6", "A", "E"),  # locally administered address
            "name": c.get("name"),
            "hostname": c.get("hostName"),
            "ip": c.get("ip"),
            "vendor": c.get("vendor"),
            "vid": c.get("vid"),
            "network": c.get("networkName"),
            "online": online,
            "last_seen": c.get("lastSeen") or None,  # 0: never connected
            "location": _location(c),
            "inventory": registry.get(mac),
        })
    return out


def unknown(snapshot: dict[str, list[dict[str, Any]]], registry: dict[str, str]) -> dict[str, Any]:
    """Devices and clients whose MAC no inventory device has. A client the controller only knows from settings
    (never connected) has not appeared on the network, so it is left out."""
    adopted = devices(snapshot, registry)
    own = {d["mac"] for d in adopted}  # infrastructure is listed once, as a device
    return {"devices": [d for d in adopted if d["inventory"] is None],
            "clients": [c for c in clients(snapshot, registry)
                        if c["inventory"] is None and c["mac"] not in own and (c["online"] or c["last_seen"])]}
