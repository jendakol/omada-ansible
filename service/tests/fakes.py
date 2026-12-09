"""In-memory controller standing in for OmadaClient (documentation-range IPs, fake ids)."""
import copy
import itertools

from omada_core import dhcp
from omada_core import port_forward as pf
from omada_core.client import OmadaError

WAN1 = "1_00000000000000000000000000000001"
WAN2 = "2_00000000000000000000000000000002"
WAN_RESULT = {
    "portUuids": [WAN1, WAN2],
    "wanPortSettings": [{"portName": "WAN1", "portUuid": WAN1}, {"portName": "WAN2", "portUuid": WAN2}],
}


NETWORKS = [
    {"id": "net-lan", "name": "LAN(Default)", "dhcpSettings": {"ipRangeStart": 3221225985, "ipRangeEnd": 3221226238}},
    {"id": "net-iot", "name": "IoT", "dhcpSettings": {"ipRangeStart": 3325256705, "ipRangeEnd": 3325256958}},
    {"id": "net-off", "name": "Guest", "dhcpSettings": {"enable": False}},
]


def live_reservation(mac, ip, name, net="net-lan", desc="", status=True):
    """As the list endpoint returns it (no ipStart/ipEnd)."""
    return {"id": "r-" + mac, "netId": net, "mac": mac, "ip": ip, "clientName": name, "description": desc,
            "status": status, "netName": net, "options": []}


def live_rule(name, ext, ip="192.0.2.10", fwd=None, proto=1, wans=(WAN2,), obj_id=None):
    return {
        "id": obj_id or "id-" + name, "site": "site-1", "name": name, "status": True, "from": 0,
        "interfaceWanPortId": list(wans), "virtualWanId": [], "externalPort": ext, "forwardIp": ip,
        "forwardPort": fwd or ext, "protocol": proto, "resource": 0, "existWanIp": False,
        "existVirtualWan": False, "featureDescription": [], "dMZ": False,
    }


class FakeController:
    def __init__(self, rules=None, reservations=None, networks=NETWORKS):
        self.rules = [copy.deepcopy(r) for r in rules or []]
        self.reservations = [copy.deepcopy(r) for r in reservations or []]
        self.networks = copy.deepcopy(networks)
        self.fail = set()  # (method, MAC) of DHCP writes that fail
        self.fail_rules = {}  # (method, rule name) -> successful writes allowed before it fails
        self.fail_after = set()  # (method, rule name): the write happens, then the call fails once (a timeout)
        self.on_write = None  # callback(method, path) before each write
        self.calls = []
        self.logged_in = 0
        self._ids = itertools.count(1)

    def __call__(self, settings):  # used as client_factory
        return self

    def __enter__(self):
        self.logged_in += 1
        return self

    def __exit__(self, *exc):
        pass

    def get_paged(self, path):
        return copy.deepcopy({pf.PATH: self.rules, dhcp.PATH: self.reservations,
                              dhcp.NETWORKS_PATH: self.networks}[path])

    def site_request(self, method, path, json=None, params=None):
        self.calls.append((method, path, json))
        if method != "GET" and self.on_write:
            self.on_write(method, path)
        if path == pf.WAN_PATH:
            return copy.deepcopy(WAN_RESULT)
        if path.startswith(dhcp.PATH):
            return self._dhcp(method, path, json)
        if method != "GET":
            rule = json["name"] if method == "POST" else next(r["name"] for r in self.rules if r["id"] == path.rsplit("/", 1)[1])
            if (method, rule) in self.fail_rules:
                if self.fail_rules[method, rule] <= 0:
                    raise OmadaError(f"{method} {pf.PATH}: boom", 200, -1)
                self.fail_rules[method, rule] -= 1
        result = self._rule_write(method, path, json)
        if method != "GET" and (method, rule) in self.fail_after:
            self.fail_after.discard((method, rule))
            raise OmadaError(f"{method} {pf.PATH}: timeout", None, None)
        return result

    def _rule_write(self, method, path, json):
        if method == "POST":
            obj = dict(json, id=f"new-{next(self._ids)}")
            self.rules.append(obj)
            return obj
        obj_id = path.rsplit("/", 1)[1]
        idx = next(i for i, r in enumerate(self.rules) if r["id"] == obj_id)
        if method == "PUT":
            self.rules[idx].update(json)
        elif method == "DELETE":
            del self.rules[idx]
        return None

    def _dhcp(self, method, path, body):
        """Reservations keyed by MAC; like the controller, an IP held by another MAC is refused."""
        mac = body["mac"] if method == "POST" else path.rsplit("/", 1)[1]
        others = [r for r in self.reservations if r["mac"] != mac]
        if (method, mac) in self.fail:
            raise OmadaError(f"{method} {dhcp.PATH}: boom", 200, -1)
        if body and any(r["ip"] == body["ip"] for r in others):
            raise OmadaError(f"{method} {dhcp.PATH}: IP {body['ip']} in use", 200, -33515)
        if method == "DELETE":
            self.reservations = others
            return None
        obj = {k: v for k, v in body.items() if k not in ("ipStart", "ipEnd")}
        self.reservations = others + [dict(obj, id="r-" + mac, netName=body["netId"])]
        return None
