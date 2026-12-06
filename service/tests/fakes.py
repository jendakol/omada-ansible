"""In-memory controller standing in for OmadaClient (documentation-range IPs, fake ids)."""
import copy
import itertools

from omada_core import port_forward as pf

WAN1 = "1_00000000000000000000000000000001"
WAN2 = "2_00000000000000000000000000000002"
WAN_RESULT = {
    "portUuids": [WAN1, WAN2],
    "wanPortSettings": [{"portName": "WAN1", "portUuid": WAN1}, {"portName": "WAN2", "portUuid": WAN2}],
}


def live_rule(name, ext, ip="192.0.2.10", fwd=None, proto=1, wans=(WAN2,), obj_id=None):
    return {
        "id": obj_id or "id-" + name, "site": "site-1", "name": name, "status": True, "from": 0,
        "interfaceWanPortId": list(wans), "virtualWanId": [], "externalPort": ext, "forwardIp": ip,
        "forwardPort": fwd or ext, "protocol": proto, "resource": 0, "existWanIp": False,
        "existVirtualWan": False, "featureDescription": [], "dMZ": False,
    }


class FakeController(object):
    def __init__(self, rules=None):
        self.rules = [copy.deepcopy(r) for r in rules or []]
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
        assert path == pf.PATH
        return copy.deepcopy(self.rules)

    def site_request(self, method, path, json=None, params=None):
        self.calls.append((method, path, json))
        if path == pf.WAN_PATH:
            return copy.deepcopy(WAN_RESULT)
        if method == "POST":
            obj = dict(json, id="new-%d" % next(self._ids))
            self.rules.append(obj)
            return obj
        obj_id = path.rsplit("/", 1)[1]
        idx = next(i for i, r in enumerate(self.rules) if r["id"] == obj_id)
        if method == "PUT":
            self.rules[idx].update(json)
        elif method == "DELETE":
            del self.rules[idx]
        return None
