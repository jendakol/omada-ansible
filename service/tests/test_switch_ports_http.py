"""Switch ports over HTTP: the real client against responses shaped like those of an ES208GP (6.3), values made up."""
import copy
import re

import pytest
from fakes import NETWORKS
from test_client import Resp, ok

from omada_core import switch_ports as swp
from omada_core.changes import ApplyError, InventoryError
from omada_core.client import OmadaClient
from omada_core.resource import ApplyContext

URL = "https://controller.example.invalid"
WEB = f"{URL}/omada-id/api/v2"
SITE = f"{WEB}/sites/site-id"
OPENAPI = f"{URL}/openapi/v1/omada-id/sites/site-id"
SWITCH = "AA-BB-CC-DD-EE-01"
LAN, IOT, _ = (n["id"] for n in NETWORKS)
INV = {"devices": [{"name": "switch", "type": "switch", "mac": SWITCH}],
       "switch_ports": [{"name": "switch", "ports": [{"port": 3, "label": "PC", "native": "IoT", "tagged": "none"},
                                                     {"port": 4, "poe": False}]}]}


def port(number):
    return {
        "id": f"port-{number}", "port": number, "standardPort": {"unit": 1, "slot": 0, "port": number},
        "switchId": "switch-id", "switchMac": SWITCH, "site": "site-id", "name": f"Port{number}", "disable": False,
        "type": 1, "maxSpeed": 3, "tagIds": [], "networkMode": 0, "nativeNetworkId": LAN, "networkTagsSetting": 1,
        "tagNetworkIds": [], "untagNetworkIds": [LAN], "voiceNetworkEnable": False, "voiceDscpEnable": False,
        "profileId": "prof-all", "profileName": "All", "profileOverrideEnable": True,
        "profileVlanOverrideEnable": True, "operation": "switching", "allAggregatingPorts": [],
        "allMirroringPorts": [], "allMirroredPorts": [], "linkSpeed": 0, "duplex": 0, "dot1x": 2, "supportPoe": True,
        "poeDisplayType": 4, "poe": 1, "bandWidthCtrlType": 0,
        "bandCtrl": {"egressEnable": False, "egressLimit": 0, "egressUnit": 1, "ingressEnable": False,
                     "ingressLimit": 0, "ingressUnit": 1, "limitRange": [{"unit": 1, "minIngressRate": 1}],
                     "unitSupport": [1, 2]},
        "stormCtrl": {"rateMode": 1, "unknownUnicastEnable": False, "unknownUnicast": 0, "multicastEnable": False,
                      "multicast": 0, "broadcastEnable": False, "broadcast": 0, "action": 0, "recoverTime": 3600,
                      "limitRange": {"broadcastLimitKbps": 1000000}},
        "lldpMedEnable": False, "topoNotifyEnable": False, "spanningTreeEnable": False,
        "spanningTreeSetting": {"priority": 128, "edgePort": False, "bpduForward": True},
        "loopbackDetectEnable": False, "loopbackDetectVlanBasedEnable": False, "igmpFastLeaveEnable": False,
        "mldFastLeaveEnable": False, "portIsolationEnable": False,
        "portStatus": {"port": number, "linkStatus": 1, "linkSpeed": 3, "duplex": 2, "poe": True, "poePower": 4.2,
                       "tx": 100, "rx": 200, "txRate": 1, "rxRate": 2, "stpDiscarding": False},
        "speed": 3, "portCap": [{"linkSpeed": 0, "duplex": 0}],
        "portSpeedCap": [{"linkSpeed": {"name": "Auto", "value": 0}, "duplex": {"name": "Auto", "value": 0}}],
        "eeeEnable": False, "flowControlEnable": False, "extendModeSupport": False, "extendModeEnable": False,
        "dhcpL2RelaySettings": {"enable": False, "format": 0}, "dot1pPriority": 0, "trustMode": 0,
        "qosSupport": False, "esQosSupport": True, "qosQueueEnable": False, "networkConflict": False,
        "resource": 0, "fecSupport": False, "fecCap": [], "fecMode": 0,
    }


class Es208gp:
    """The controller as a requests session. `fail_writes`: numbers of the PATCHes (from 1) it refuses; `distort`:
    callback(port, body) after a write."""

    def __init__(self):
        self.ports = {n: port(n) for n in range(1, 9)}
        self.status = 1
        self.fail_writes: set[int] = set()
        self.distort = None
        self.writes: list[tuple[int, dict]] = []
        self.headers: dict[str, str] = {}
        self.verify = True

    def request(self, method, url, **kwargs):
        if method == "GET" and url == f"{URL}/api/info":
            return ok({"omadacId": "omada-id"})
        if method == "POST" and url == f"{WEB}/login":
            return ok({"token": "csrf"})
        if method == "GET" and url == f"{WEB}/sites":
            return ok({"totalRows": 1, "data": [{"id": "site-id", "name": "site"}]})
        assert self.headers.get("Csrf-Token") == "csrf"
        if method == "GET" and url == f"{SITE}/setting/lan/networks":
            return ok({"totalRows": len(NETWORKS), "data": copy.deepcopy(NETWORKS)})
        if method == "POST" and url == f"{URL}/openapi/v2/omada-id/sites/site-id/clients":
            return ok({"totalRows": 0, "data": []})
        if method == "GET" and url == f"{SITE}/switches/{SWITCH}":
            return ok({"mac": SWITCH, "type": "switch", "model": "ES208GP", "es": True,
                       "statusCategory": self.status, "uplinkPort": 1, "downlinkList": [],
                       "devCap": {"poePortNum": 8}, "ports": copy.deepcopy(list(self.ports.values()))})
        if method == "GET" and (m := re.fullmatch(rf"{SITE}/switches/{SWITCH}/ports/(\d+)", url)):
            return ok(copy.deepcopy(self.ports[int(m[1])]))
        if method == "PATCH" and (m := re.fullmatch(rf"{OPENAPI}/switches/{SWITCH}/ports/(\d+)", url)):
            return self._write(int(m[1]), kwargs)
        raise AssertionError(f"unexpected request {method} {url}")

    def _write(self, number, kwargs):
        assert kwargs["headers"] == {"omada-request-source": "web-local"}
        body = copy.deepcopy(kwargs["json"])
        assert set(body) - {"tagNetworkIds"} == set(swp.BODY_KEYS)
        self.writes.append((number, body))
        if len(self.writes) in self.fail_writes:
            return Resp(200, {"errorCode": -39701, "msg": "This port does not exist"})
        detail = self.ports[number]
        detail.update(body)
        # what the controller derives
        detail["untagNetworkIds"] = [body["nativeNetworkId"]]
        detail["portStatus"]["tx"] += 100
        if self.distort:
            self.distort(detail, body)
        return ok()

    def close(self):
        pass


@pytest.fixture(autouse=True)
def no_wait(monkeypatch):
    monkeypatch.setattr(swp, "SETTLE", 0)


@pytest.fixture
def controller():
    return Es208gp()


@pytest.fixture
def client(controller):
    client = OmadaClient(URL, "u", "p", "site", retry_delay=0)
    client.session = controller
    client.login()
    return client


def run(client):
    changes, violations = swp.diff(client, INV)
    assert not violations
    return swp.apply(client, changes, ApplyContext(client, []))


def test_plan_apply_and_nothing_left(client, controller):
    assert [d["name"] for d in run(client)] == ["switch/3", "switch/4"]
    (three, first), (four, second) = controller.writes
    assert (three, first["name"], first["nativeNetworkId"]) == (3, "PC", IOT)
    assert (four, second["poe"], second["profileOverrideEnable"]) == (4, 0, True)
    assert swp.diff(client, INV) == ([], [])


def test_current(client):
    assert swp.current(client, SWITCH, INV["devices"])[2] == {
        "port": 3, "label": "Port3", "native": "LAN", "tagged": "none", "poe": True, "link": True,
        "follows_profile": False, "protected": None}


def test_refused_write_leaves_the_port(client, controller):
    controller.fail_writes = {1}
    with pytest.raises(ApplyError, match="errorCode -39701.*port restored"):
        run(client)
    assert controller.ports[3]["name"] == "Port3"
    assert [n for n, _ in controller.writes] == [3, 3]  # the write, then the restore; port 4 is not touched


def test_failure_of_a_later_port_reports_the_written_ones(client, controller):
    controller.fail_writes = {2}
    with pytest.raises(ApplyError) as e:
        run(client)
    assert [d["name"] for d in e.value.applied] == ["switch/3"]
    assert controller.ports[4]["poe"] == 1


def test_refused_restore_is_reported(client, controller):
    controller.distort = lambda detail, body: detail.update(eeeEnable=True)
    controller.fail_writes = {2}
    with pytest.raises(ApplyError, match="NOT restored .*errorCode -39701.*check it on the controller"):
        run(client)


def test_restore_that_reads_back_wrong_is_reported(client, controller):
    controller.distort = lambda detail, body: detail.update(eeeEnable=True)
    with pytest.raises(ApplyError, match=r"NOT restored \(eeeEnable\)"):
        run(client)


def test_switch_lost_by_the_write_restores_the_port(client, controller):
    def distort(detail, body):
        controller.status = 0 if body["name"] == "PC" else 1

    controller.distort = distort
    with pytest.raises(ApplyError, match="not connected after the write; port restored"):
        run(client)
    assert controller.ports[3]["name"] == "Port3" and controller.ports[3]["nativeNetworkId"] == LAN


def test_port_without_a_body_key_is_not_written(client, controller):
    del controller.ports[3]["eeeEnable"]
    with pytest.raises(InventoryError, match="does not report eeeEnable"):
        swp.diff(client, INV)
    assert not controller.writes
