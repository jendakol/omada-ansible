"""Secrets must not leak through error texts, audit records, diffs or validation errors (fake secrets only)."""
import json
import threading

from conftest import git
from fake_singleton import KEY, PRIVATE, PSK

from omada_core.changes import Change
from omada_core.client import OmadaError
from omada_core.gitops import GitError

ADMIN = {"Authorization": "Bearer admin-token"}
VIEWER = {"Authorization": "Bearer viewer-token"}


def test_scrub_during_a_reload_still_knows_the_secrets(sclient):
    e = sclient.engine
    started, go = threading.Event(), threading.Event()
    read = e.inv._read

    def slow(path):
        if path.name == "tunnel.yml":
            started.set()
            go.wait(5)
        return read(path)

    e.inv._read = slow
    t = threading.Thread(target=e.inv.reload)
    t.start()
    try:
        assert started.wait(5)
        assert PRIVATE not in e.scrub(f"x {PRIVATE} y")  # mid-reload: the previous state still applies
    finally:
        go.set()
        t.join()


def test_commit_error_is_scrubbed(sclient, monkeypatch):
    e = sclient.engine
    e.set_object(KEY, {"listen_port": 51821})

    def fail(*a, **kw):
        raise GitError(f"hook rejected: {PRIVATE}")

    monkeypatch.setattr(e.git, "commit", fail)
    res = e.apply(e.plan()["id"])
    assert res["git"]["committed"] is False and "hook rejected" in res["git"]["error"]
    assert PRIVATE not in json.dumps(res)


def test_failed_apply_audit_and_body_are_scrubbed(sclient):
    sclient.patch("/api/v1/port-forwards/web", headers=ADMIN, json={"forward_port": "8443"})

    def fail(method, path):
        raise OmadaError(f"controller said {PRIVATE} / {PSK}", 500)

    sclient.ctl.on_write = fail
    plan = sclient.post("/api/v1/plan", headers=ADMIN).json()
    r = sclient.post("/api/v1/apply", headers=ADMIN, json={"plan_id": plan["id"]})
    assert r.status_code == 502 and "controller said" in r.text
    audit = sclient.audit.read_text()
    assert "controller said" in audit
    for text in (r.text, audit):
        assert PRIVATE not in text and PSK not in text


# -- pending: secrets masked by key ------------------------------------------------------------------------

HAND = """\
---
tunnel:
  private_key: |
    fake-block-line-1
    fake-block-line-2
  enabled: true
  peers:
    - preshared_key: 'fake-it''s-quoted'
      device: "server"
    - name: "phone"
      preshared_key: "fake-esc\\"aped\\\\"
    - {name: "tab", psk: fake-flow-psk, device: nas}
  "client_secret": >-
    fake-folded
  subnet: "198.51.100.0/24"
"""
HAND_SECRETS = ["fake-block-line-1", "fake-block-line-2", "fake-it''s-quoted", "fake-it's-quoted", "fake-esc",
                "aped", "fake-flow-psk", "fake-folded"]


def test_pending_masks_secret_values_by_key(sclient, tunnel_repo):
    tunnel_repo["tunnel"].write_text(HAND)  # by hand: the engine has not loaded these values
    d = sclient.get("/api/v1/pending", headers=VIEWER).json()["diff"]
    assert '+  subnet: "198.51.100.0/24"' in d and "+  private_key: |" in d and '      device: "server"' in d
    for s in HAND_SECRETS + [PRIVATE, PSK]:
        assert s not in d, s


def _diff(old, new, start=1):
    lines_old, lines_new = old.split("\n"), new.split("\n")
    body = [f"-{x}" for x in lines_old[start - 1:]] + [f"+{x}" for x in lines_new[start - 1:]]
    return ("diff --git a/t.yml b/t.yml\n--- a/t.yml\n+++ b/t.yml\n"
            f"@@ -{start},{len(lines_old) - start + 1} +{start},{len(lines_new) - start + 1} @@\n" + "\n".join(body))


def test_redact_diff_hunk_inside_a_block_scalar():
    from omada_core.secrets import redact_diff

    old = "k:\n  private_key: |\n    fake-a\n    fake-b\n    fake-c\n    fake-d\n  x: 1"
    new = old.replace("fake-d", "fake-e")
    d = redact_diff(_diff(old, new, start=5), lambda p: (old, new) if p == "t.yml" else None)  # key line not shown
    assert "fake-" not in d and "-  x: 1" in d and "+  x: 1" in d


def test_redact_diff_unknown_file_is_masked_whole():
    from omada_core.secrets import redact_diff

    d = redact_diff(_diff("a: fake-1", "a: fake-2"), lambda p: None)
    assert "fake-" not in d and "+++ b/t.yml" in d


# -- invalid YAML: position only -----------------------------------------------------------------------------

UNSEEN = "fake-unseen-secret-0009"  # written by hand, never loaded by the engine


def test_invalid_yaml_error_names_file_and_position_only(sclient, tunnel_repo):
    p = tunnel_repo["tunnel"]
    p.write_text(p.read_text().replace(f'private_key: "{PRIVATE}"', f'private_key: "{UNSEEN}"')
                 .replace("  subnet:", "  subnet: [\n"))
    for r in (sclient.get("/api/v1/devices", headers=VIEWER),
              sclient.patch("/api/v1/devices/server", headers=ADMIN, json={"description": "x"}),
              mcp(sclient, VIEWER, "list_devices")):
        assert "tunnel.yml: invalid YAML at line" in r.text, r.text
        assert UNSEEN not in r.text and PRIVATE not in r.text
    audit = sclient.audit.read_text()
    assert "invalid YAML" in audit and UNSEEN not in audit and PRIVATE not in audit


def test_head_inventory_yaml_error_names_file_and_position_only(sclient, tunnel_repo):
    from conftest import git
    from omada_core.changes import InventoryError
    import pytest

    p = tunnel_repo["tunnel"]
    p.write_text(f'---\ntunnel:\n  private_key: "{UNSEEN}"\n  subnet: [\n')
    git(tunnel_repo["root"], "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-am", "bad")
    with pytest.raises(InventoryError) as err:
        sclient.engine._head_inventory()
    assert "tunnel.yml: invalid YAML at line" in str(err.value) and UNSEEN not in str(err.value)
    assert err.value.__cause__ is None and err.value.__context__ is not None  # the parser text is not chained


# -- no echo of input --------------------------------------------------------------------------------------

MH = {"Accept": "application/json, text/event-stream"}


def mcp(c, headers, name, args=None):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args or {}}}
    return c.post("/mcp", headers={**headers, **MH}, json=body)


def test_read_token_gets_403_before_body_validation(sclient):
    guesses = f"nope1 {PSK} nope2 {PRIVATE}"
    for method, url, body in (("PATCH", "/api/v1/devices/x", {"mac": guesses}),
                              ("PATCH", "/api/v1/tunnel", {"peers": [{"preshared_key": guesses}]}),
                              ("PUT", "/api/v1/tunnel", {"bogus": guesses}),
                              ("POST", "/api/v1/apply", {"plan_id": 5})):
        r = sclient.request(method, url, headers=VIEWER, json=body)
        assert r.status_code == 403, (url, r.text)
        assert "nope1" not in r.text and "***" not in r.text
    actions = [json.loads(line)["action"] for line in sclient.audit.read_text().splitlines()]
    assert actions == ["set_device", "set_tunnel", "replace_tunnel", "apply"]  # denials are audited


def test_validation_errors_do_not_echo_input(sclient):
    guesses = f"nope1 {PSK} nope2 {PRIVATE}"
    for url, body in (("/api/v1/devices/x", {"mac": guesses}), ("/api/v1/devices/x", {"ip": guesses}),
                      ("/api/v1/port-forwards/x", {"forward_ip": guesses, "external_port": "443"}),
                      ("/api/v1/port-forwards/x", {"forward_device": guesses, "external_port": "443"}),
                      ("/api/v1/port-forwards/x", {"forward_ip": "192.0.2.1", "external_port": guesses}),
                      ("/api/v1/port-forwards/x", {"forward_ip": "192.0.2.1", "external_port": "443",
                                                    "protocol": guesses}),
                      ("/api/v1/tunnel", {"peers": [{"name": "p", "device": guesses}]})):
        r = sclient.patch(url, headers=ADMIN, json=body)
        assert r.status_code == 422, (url, body, r.text)
        assert "nope1" not in r.text and "***" not in r.text, r.text  # neither the input nor a scrubbed copy
    r = sclient.delete(f"/api/v1/devices/{PSK}", headers=ADMIN)
    assert r.status_code == 404 and PSK not in r.text and "***" not in r.text
    r = sclient.get(f"/api/v1/port-forwards/{PSK}", headers=VIEWER)
    assert r.status_code == 404 and PSK not in r.text and "***" not in r.text
    r = sclient.post("/api/v1/apply", headers=ADMIN, json={"plan_id": PSK})
    assert r.status_code == 404 and PSK not in r.text and "***" not in r.text


def test_mcp_argument_errors_do_not_echo_input(sclient):
    for args in ({"peers": [{"preshared_key": "fake-new-secret-xyz"}]},  # nested required field missing
                 {"peers": [{"name": 5, "preshared_key": "fake-new-secret-xyz"}]},
                 {"listen_port": "fake-new-secret-xyz"}, {"peers": "fake-new-secret-xyz"}):
        r = mcp(sclient, ADMIN, "set_tunnel", args)
        res = r.json()["result"]
        assert res["isError"] and "validation error" in r.text, r.text
        assert "fake-new-secret-xyz" not in r.text and "***" not in r.text
    r = mcp(sclient, ADMIN, "set_device", {"name": "x", "mac": "fake-new-secret-xyz"})
    assert r.json()["result"]["isError"] and "fake-new-secret-xyz" not in r.text
    r = mcp(sclient, ADMIN, "set_port_forward", {"name": "x", "remove": ["fake-new-secret-xyz"]})
    assert r.json()["result"]["isError"] and "fake-new-secret-xyz" not in r.text


def test_errors_for_a_new_object_do_not_echo_its_name(sclient):
    """The name of an object that does not exist yet is input: not echoed (scrubbed, it would be an oracle)."""
    name = f"nope1 {PSK} nope2"
    for body in ({"external_port": "443"},  # no target
                 {"external_port": "443", "forward_device": "ghost"},  # unknown device
                 {"external_port": "8080", "forward_ip": "192.0.2.1"}):  # allowlist guard
        r = sclient.patch(f"/api/v1/port-forwards/{name}", headers=ADMIN, json=body)
        assert r.status_code == 422 and "(new)" in r.text, r.text
        assert "nope1" not in r.text and "***" not in r.text, r.text
        r = mcp(sclient, ADMIN, "set_port_forward", {"name": name, **body})
        assert r.json()["result"]["isError"] and "(new)" in r.text, r.text
        assert "nope1" not in r.text and "***" not in r.text, r.text
    r = sclient.patch("/api/v1/port-forwards/web", headers=ADMIN, json={"forward_device": "ghost"})
    assert "port forward 'web'" in r.text  # an existing object is named


def test_group_and_firewall_errors_do_not_echo_input(sclient):
    guess = f"nope1 {PSK} nope2"
    fw = "/api/v1/firewall-rules/switch/x"
    cases = [
        ("/api/v1/ip-groups/x", {"addresses": [guess]}, "set_ip_group"),
        ("/api/v1/ip-groups/x", {"devices": [guess]}, "set_ip_group"),
        ("/api/v1/ip-groups/x", {"ip_list": [{"ip": guess, "mask": 32}]}, "set_ip_group"),
        ("/api/v1/ip-groups/x", {"ipv6_addresses": [guess]}, "set_ip_group"),
        ("/api/v1/ip-port-groups/x", {"addresses": ["192.0.2.0/24"], "ports": [guess]}, "set_ip_port_group"),
        (fw, {"position": "last", "protocols": [guess]}, "set_firewall_rule"),
        (fw, {"position": "last", "source_type": "ip_group", "source_ip_groups": [guess]}, "set_firewall_rule"),
        (fw, {"position": f"before:{guess}"}, "set_firewall_rule"),
        (fw, {"position": "last", "source_vlans": [1], "source_ids": [guess]}, "set_firewall_rule"),
        (fw, {"position": "last", "custom_acl_ports": [[guess]]}, "set_firewall_rule"),
        (fw, {"position": "last", "ether_type": {"enable": True, "value": guess}}, "set_firewall_rule"),
        (fw, {"position": "last", "action": guess}, "set_firewall_rule"),
        (fw, {"position": "last", "source_type": guess}, "set_firewall_rule"),
    ]
    for url, body, tool in cases:
        r = sclient.patch(url, headers=ADMIN, json=body)
        assert r.status_code == 422, (url, body, r.text)
        assert "nope1" not in r.text and "***" not in r.text, (body, r.text)
        args = {"name": "x", **body} | ({"acl_type": "switch"} if tool == "set_firewall_rule" else {})
        r = mcp(sclient, ADMIN, tool, args)
        assert r.json()["result"]["isError"], (tool, body, r.text)
        assert "nope1" not in r.text and "***" not in r.text, (tool, body, r.text)
    # the name of a new rule or group
    r = sclient.patch(f"/api/v1/firewall-rules/switch/{guess}", headers=ADMIN,
                      json={"position": "last", "protocols": [99999]})
    assert r.status_code == 422 and "(new)" in r.text and "nope1" not in r.text and "***" not in r.text, r.text
    r = sclient.patch(f"/api/v1/ip-groups/{guess}", headers=ADMIN, json={"description": "no address"})
    assert r.status_code == 422 and "(new)" in r.text and "nope1" not in r.text and "***" not in r.text, r.text


def test_plan_errors_do_not_echo_network_names_or_group_ids(sclient):
    guess = f"nope1 {PSK} nope2"
    r = sclient.patch("/api/v1/firewall-rules/switch/x", headers=ADMIN,
                      json={"position": "last", "source_networks": [guess], "destination_vlans": [1]})
    assert r.status_code == 200, r.text  # networks are resolved against the controller when planning
    r = sclient.post("/api/v1/plan", headers=ADMIN)
    assert r.status_code == 422 and "source network (1) not found" in r.text, r.text
    assert "nope1" not in r.text and "***" not in r.text, r.text
    r = sclient.patch("/api/v1/firewall-rules/switch/x", headers=ADMIN,
                      json={"source_networks": None, "source_type": "ip_address_group", "source_ids": [guess]})
    assert r.status_code == 200, r.text
    r = sclient.post("/api/v1/plan", headers=ADMIN)
    assert r.status_code == 422 and "source_ids: a group id not found" in r.text, r.text
    assert "nope1" not in r.text and "***" not in r.text, r.text


# -- plan payloads with secrets (PPSK-shaped) must not reach the state file, commits, audit or responses ----------

PPSK_PSK = "fake-ppsk-secret-0007"


class PpskLike:
    """A resource whose create payload carries nested passwords (as PPSK profiles will)."""

    name = "ppsk_test"
    reads = ("devices",)

    def check(self, inv, guards):
        return []

    def plan(self, client, inv, guards, cleanup):
        entries = [{"name": "alice", "vlan": 10, "psk": PPSK_PSK}]
        return [Change("create", self.name, "kids", payload={"name": "kids", "ppsk": entries},
                       fields={"ppsk": [None, entries]})], []

    def apply(self, client, changes, ctx):
        return [c.to_dict() for c in changes]


def test_plan_payload_secrets_stay_out_of_state_commit_audit_and_responses(repo, tmp_path):
    from conftest import _client

    from omada_core import engine as eng
    from omada_core.engine import STATE_FILE
    for c in _client(repo, tmp_path, engine_kw={"resources": [*eng.RESOURCES, PpskLike()]}):
        c.patch("/api/v1/port-forwards/web", headers=ADMIN, json={"forward_port": "8443"})  # a pending edit
        state_file = c.engine.git.git_path(STATE_FILE)
        plan = c.post("/api/v1/plan", headers=ADMIN)
        state_before = state_file.read_text()  # the file list of the pending edit; no plan data
        res = c.post("/api/v1/apply", headers=ADMIN, json={"plan_id": plan.json()["id"]})
        assert res.status_code == 200, res.text
        (change,) = [x for x in plan.json()["changes"] if x["resource"] == "ppsk_test"]
        entry = change["payload"]["ppsk"][0]  # name and VLAN readable, the password only as a fingerprint
        assert (entry["name"], entry["vlan"]) == ("alice", 10) and entry["psk"].startswith("***")
        assert change["fields"]["ppsk"]["to"][0]["psk"] == entry["psk"]
        assert "nat_port_forward.yml" in state_before
        state = state_file.read_text()
        message = git(repo["root"], "log", "-1", "--format=%B")
        history = git(repo["root"], "log", "-p", "--all")
        for text in (plan.text, res.text, c.audit.read_text(), state_before, state, message, history):
            assert PPSK_PSK not in text
