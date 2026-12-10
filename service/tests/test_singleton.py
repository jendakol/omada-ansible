"""Singletons (one mapping under an inventory key) through the engine, REST and MCP, on the synthetic `tunnel`."""
import json

import pytest
from conftest import git
from fake_singleton import KEY, PRIVATE, PSK, SINGLETON, YAML, Tunnel
from test_service import ADMIN, VIEWER, mcp_call

from omada_core import dhcp, vlans
from omada_core import engine as eng
from omada_core.changes import ApplyError, Change, DanglingReference, InventoryError
from omada_core.client import OmadaError
from omada_core.engine import ConflictError, Engine, GuardError, NotFoundError
from omada_core.resource import Collection, Ref, Singleton

URL = "/api/v1/tunnel"


@pytest.fixture
def e(sclient):
    return sclient.engine


def text(sclient):
    return (sclient.engine.inv.root / "group_vars/all/tunnel.yml").read_text()


def test_get_masks_secrets(e):
    t = e.get_object(KEY)
    assert t["private_key"] == "***" and t["peers"][0]["preshared_key"] == "***"
    assert PRIVATE not in json.dumps(t) and PSK not in json.dumps(t)
    with pytest.raises(NotFoundError):
        e.get_object("nope")
    with pytest.raises(NotFoundError):
        e.list_items(KEY)  # not a list collection
    with pytest.raises(NotFoundError):
        e.set_object("devices", {})


def test_patch_keeps_comments_and_style(e, sclient):
    r = e.set_object(KEY, {"listen_port": 51821})
    assert r["action"] == "updated" and r["file"] == "tunnel.yml" and r["item"]["private_key"] == "***"
    assert text(sclient) == YAML.replace("51820", "51821")
    e.set_object(KEY, {"subnet": None})
    assert text(sclient) == YAML.replace("51820", "51821").replace('  subnet: "198.51.100.0/24"\n', "")


def test_new_key_goes_by_order_and_before_the_next_header(e, sclient):
    e.set_object(KEY, {"enabled": None})
    e.set_object(KEY, {"enabled": False})
    out = text(sclient)
    assert out.index("enabled: false") < out.index("listen_port") and "# after tunnel\ntunnel_note: 1" in out


def test_nested_list_edit_keeps_item_comments_and_secrets(e, sclient):
    peers = e.get_object(KEY)["peers"]  # masked, as a client would read it
    peers[1]["allowed_ips"] = ["198.51.100.3/32"]
    peers.append({"name": "tablet", "device": "server"})
    del peers[0]["preshared_key"]  # omitted nested secret: kept
    e.set_object(KEY, {"peers": peers})
    out = text(sclient)
    assert "    # laptop\n" in out and "    # phone\n" in out and "# after tunnel\ntunnel_note: 1" in out
    assert f'preshared_key: "{PSK}"' in out and "***" not in out
    names = [p["name"] for p in e.get_object(KEY)["peers"]]
    assert names == ["laptop", "phone", "tablet"]
    e.set_object(KEY, {"peers": [{"name": "phone", "device": "nas", "allowed_ips": None}]})  # as REST sends unset
    assert "null" not in text(sclient) and "allowed_ips" not in text(sclient)


def test_replace_drops_omitted_fields_but_keeps_secrets(e, sclient):
    r = e.set_object(KEY, {"listen_port": 51822}, replace=True)
    assert r["item"] == {"private_key": "***", "listen_port": 51822}
    assert PRIVATE in text(sclient) and "peers" not in text(sclient)
    e.set_object(KEY, {"private_key": None, "listen_port": 51822}, replace=True)
    assert PRIVATE not in text(sclient)


@pytest.mark.parametrize("replace", [False, True])
def test_nested_null_removes_a_nested_secret(e, sclient, replace):
    peers = [{"name": "laptop", "device": "server", "preshared_key": None}, {"name": "phone", "device": "nas"}]
    e.set_object(KEY, {"peers": peers}, replace=replace)
    assert PSK not in text(sclient) and "preshared_key" not in text(sclient)
    assert PRIVATE in text(sclient)  # the omitted top-level secret is kept


def test_rest_nested_null_removes_and_omitted_keeps(sclient):
    peers = [{"name": "laptop", "device": "server"}, {"name": "phone", "device": "nas"}]
    assert sclient.patch(URL, headers=ADMIN, json={"peers": peers}).status_code == 200
    assert PSK in text(sclient)  # omitted: kept
    peers[0]["preshared_key"] = None
    assert sclient.put(URL, headers=ADMIN, json={"peers": peers}).status_code == 200
    assert PSK not in text(sclient) and PRIVATE in text(sclient)


def test_unnamed_list_items_keep_secrets_by_position():
    from omada_core.engine import _restore_secrets

    old = {"keys": [{"secret": "fake-s1", "id": 1}, {"secret": "fake-s2", "id": 2}]}
    new = {"keys": [{"secret": "***", "id": 1}, {"id": 2}]}  # as read back: masked / omitted
    assert _restore_secrets(new, old) == old
    # named items still match by name, whatever their position
    old = {"peers": [{"name": "a", "psk": "fake-a"}, {"name": "b", "psk": "fake-b"}]}
    assert _restore_secrets({"peers": [{"name": "b"}, {"name": "a", "psk": "***"}]}, old) == \
        {"peers": [{"name": "b", "psk": "fake-b"}, {"name": "a", "psk": "fake-a"}]}


def test_mask_without_stored_secret_is_refused(e, sclient):
    e.set_object(KEY, {"private_key": "***"})  # stands for the stored value
    assert text(sclient) == YAML
    with pytest.raises(InventoryError, match="stored secret"):
        e.set_object(KEY, {"peers": [{"name": "new", "device": "nas", "preshared_key": "***"}]})


def test_validation_hook_and_guard(e, sclient):
    with pytest.raises(InventoryError, match="invalid listen_port"):
        e.set_object(KEY, {"listen_port": 70000})
    with pytest.raises(GuardError, match="port 1234 not allowed"):
        e.set_object(KEY, {"listen_port": 1234})
    assert text(sclient) == YAML


def test_references_from_nested_lists(e, sclient):
    with pytest.raises(DanglingReference, match="tunnel: peers.device refers to an unknown device$"):
        e.set_object(KEY, {"peers": [{"name": "x", "device": "ghost"}]})
    with pytest.raises(DanglingReference, match="device 'nas' is still referenced by tunnel \\(peers.device\\)"):
        e.delete("devices", "nas")
    e.set_object(KEY, {"peers": [{"name": "laptop", "device": "server"}]})
    e.delete("devices", "nas")  # no longer referenced
    (e.inv.root / "group_vars/all/tunnel.yml").write_text(YAML)  # hand edit back to nas
    with pytest.raises(DanglingReference, match="peers.device refers to an unknown device$"):
        e.plan()


def test_reset_and_create(e, sclient, tunnel_repo):
    r = e.reset_object(KEY)
    assert r == {"action": "deleted", "file": "tunnel.yml"}
    assert text(sclient) == "---\n# Tunnel (test fixture)\n\n# after tunnel\ntunnel_note: 1\n"
    assert e.get_object(KEY) == {}
    with pytest.raises(NotFoundError):
        e.reset_object(KEY)
    r = e.set_object(KEY, {"listen_port": 51820})
    assert r["action"] == "created" and r["item"] == {"enabled": True, "listen_port": 51820}  # defaults
    assert text(sclient).endswith("tunnel_note: 1\ntunnel:\n  enabled: true\n  listen_port: 51820\n")


def test_create_in_a_new_file(e, sclient, tunnel_repo):
    tunnel_repo["tunnel"].unlink()
    git(tunnel_repo["root"], "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-am", "rm")
    e.set_object(KEY, {"subnet": "198.51.100.0/24"})
    assert text(sclient) == '---\ntunnel:\n  enabled: true\n  subnet: "198.51.100.0/24"\n'
    assert e.discard()["restored"] and not tunnel_repo["tunnel"].exists()


def test_pending_discard_and_plan_digest(e, sclient, tunnel_repo):
    e.set_object(KEY, {"listen_port": 51821})
    pending = e.pending()
    assert any(f.endswith("tunnel.yml") for f in pending["files"]) and "+  listen_port: 51821" in pending["diff"]
    assert PRIVATE not in pending["diff"]
    e.discard()
    assert text(sclient) == YAML
    plan = e.plan()
    (tunnel_repo["tunnel"]).write_text(YAML.replace("51820", "51822"))  # hand edit after the plan
    with pytest.raises(ConflictError):
        e.apply(plan["id"])


def test_registry_refuses_refs_to_singletons(repo):
    bad = Collection("acls", "acls.yml", ("name", "via"), refs=(Ref("via", KEY),))
    with pytest.raises(ValueError, match="not a collection"):
        Engine(str(repo["inv"]), resources=[], collections={"devices": dhcp.COLLECTION, "vlans": vlans.COLLECTION, "acls": bad},
               singletons={KEY: SINGLETON})
    with pytest.raises(ValueError, match="collection and singleton"):
        Engine(str(repo["inv"]), resources=[], collections={"devices": dhcp.COLLECTION, "vlans": vlans.COLLECTION},
               singletons={"devices": Singleton("devices", "x.yml", ())})


def test_rest(sclient):
    r = sclient.get(URL, headers=VIEWER)
    assert r.status_code == 200 and "private_key" not in r.text and "preshared_key" not in r.text
    assert r.json()["listen_port"] == 51820 and r.json()["peers"][0] == {
        "name": "laptop", "device": "server", "allowed_ips": ["198.51.100.2/32"]}
    assert sclient.patch(URL, headers=VIEWER, json={"listen_port": 51821}).status_code == 403
    r = sclient.patch(URL, headers=ADMIN, json={"listen_port": 51821})
    assert r.status_code == 200, r.text
    assert r.json() == {"action": "updated", "file": "tunnel.yml", "item": r.json()["item"]}
    assert "private_key" not in r.json()["item"]
    assert sclient.patch(URL, headers=ADMIN, json={"bogus": 1}).status_code == 422
    assert sclient.patch(URL, headers=ADMIN, json={"peers": [{"name": "x", "device": "ghost"}]}).status_code == 422
    r = sclient.put(URL, headers=ADMIN, json={"listen_port": 51822, "private_key": "fake-new-key-0002"})
    assert r.status_code == 200 and r.json()["item"] == {"listen_port": 51822}
    assert sclient.get(URL, headers=ADMIN).json() == {"listen_port": 51822}
    assert sclient.delete(URL, headers=ADMIN).json() == {"action": "deleted", "file": "tunnel.yml"}
    assert sclient.delete(URL, headers=ADMIN).status_code == 404
    assert sclient.get(URL, headers=ADMIN).json() == {}
    audit = sclient.audit.read_text()
    assert "fake-new-key-0002" not in audit and PRIVATE not in audit
    actions = [(a["action"], a["outcome"]) for a in map(json.loads, audit.splitlines())]
    assert actions == [("set_tunnel", "denied"), ("set_tunnel", "ok"), ("set_tunnel", "error"),
                       ("replace_tunnel", "ok"), ("reset_tunnel", "ok"), ("reset_tunnel", "error")]


def call(sclient, name, args, headers=ADMIN):
    return mcp_call(sclient, "tools/call", {"name": name, "arguments": args}, headers=headers).json()["result"]


def test_mcp(sclient):
    tools = {t["name"]: t for t in mcp_call(sclient, "tools/list", {}).json()["result"]["tools"]}
    props = tools["set_tunnel"]["inputSchema"]["properties"]
    assert {"enabled", "listen_port", "subnet", "private_key", "peers", "remove", "replace"} == set(props)
    assert props["listen_port"].get("description") == "UDP listen port"
    assert {"get_tunnel", "reset_tunnel"} <= set(tools)
    got = json.loads(call(sclient, "get_tunnel", {})["content"][0]["text"])
    assert got["private_key"] == "***" and got["listen_port"] == 51820
    r = call(sclient, "set_tunnel", {"listen_port": 51821, "remove": ["subnet"]})
    assert not r.get("isError"), r
    assert call(sclient, "set_tunnel", {"listen_port": 51821}, headers=VIEWER)["isError"]
    assert call(sclient, "set_tunnel", {"bogus": 1})["isError"]
    r = call(sclient, "set_tunnel", {"peers": [{"name": "laptop", "device": "ghost"}]})
    assert r["isError"] and "peers.device refers to an unknown device" in json.dumps(r)
    r = call(sclient, "set_tunnel", {"listen_port": 51822, "replace": True})
    assert json.loads(r["content"][0]["text"])["item"] == {"private_key": "***", "listen_port": 51822}
    assert not call(sclient, "reset_tunnel", {}).get("isError")
    assert call(sclient, "reset_tunnel", {})["isError"]
    assert PRIVATE not in sclient.audit.read_text()


@pytest.mark.parametrize("change", ["reset", "remove", "rotate"])
def test_pending_never_shows_removed_or_rotated_secrets(e, change):
    if change == "reset":
        e.reset_object(KEY)
    elif change == "remove":
        e.set_object(KEY, {"private_key": None, "peers": [{"name": "phone", "device": "nas"}]}, replace=True)
    else:
        e.set_object(KEY, {"private_key": "fake-rotated-0003",
                           "peers": [{"name": "laptop", "device": "server", "preshared_key": "fake-rotated-0004"}]})
    diff = e.pending()["diff"]
    assert "-  private_key:" in diff
    for secret in (PRIVATE, PSK, "fake-rotated-0003", "fake-rotated-0004"):
        assert secret not in diff


def test_rest_pending_after_reset(sclient):
    assert sclient.delete(URL, headers=ADMIN).status_code == 200
    diff = sclient.get("/api/v1/pending", headers=VIEWER).json()["diff"]
    assert "-tunnel:" in diff and PRIVATE not in diff and PSK not in diff


def test_apply_commits_the_singleton(e, tunnel_repo):
    e.set_object(KEY, {"listen_port": 51821})
    plan = e.plan()
    assert plan["changes"] == [] and any(f.endswith("tunnel.yml") for f in plan["pending_files"])
    assert e.apply(plan["id"])["git"]["committed"]
    assert "listen_port: 51821" in git(tunnel_repo["root"], "show", "HEAD:net/inventory/group_vars/all/tunnel.yml")
    assert e.touched == {} and e.pending()["files"] == []


def test_api_singleton_must_be_in_the_engine(repo):
    from fake_singleton import API

    from omada_service.app import create_app
    from omada_service.config import Config
    with pytest.raises(ValueError, match="not registered in the engine: tunnel"):
        create_app(Config(inventory_dir=str(repo["inv"]), tokens=[], git_enabled=False),
                   Engine(str(repo["inv"])), singletons=[API])


FLOW = """---
# Multicast (test fixture)
mc:
  enabled: true
  service_networks: ["LAN", "IoT"]
  client_networks: ["IoT"]

# next header
next: 2
"""
MC = Singleton("mc", "mc.yml", ("enabled", "service_networks", "client_networks", "extra"))


@pytest.mark.parametrize("fields, expected", [
    ({"enabled": False}, FLOW.replace("enabled: true", "enabled: false")),
    ({"client_networks": ["IoT", "Guest"]}, FLOW.replace('["IoT"]', '["IoT", "Guest"]')),
    ({"service_networks": None}, FLOW.replace('  service_networks: ["LAN", "IoT"]\n', "")),
    ({"extra": {"a": 1}}, FLOW.replace('["IoT"]\n', '["IoT"]\n  extra:\n    a: 1\n')),
])
def test_flow_style_lists_keep_the_following_comments(repo, fields, expected):
    """multicast-shaped: flow lists as the last key; ruamel keeps the next header outside them."""
    path = repo["inv"] / "group_vars/all/mc.yml"
    path.write_text(FLOW)
    e = Engine(str(repo["inv"]), resources=[], collections={"devices": dhcp.COLLECTION, "vlans": vlans.COLLECTION},
              singletons={"mc": MC})
    e.set_object("mc", fields)
    assert path.read_text() == expected
    if "extra" not in fields:
        e.set_object("mc", {"extra": {"a": 1}})
        e.set_object("mc", {"extra": None})  # a block value after a flow one
        assert path.read_text() == expected
    e.reset_object("mc")
    assert path.read_text() == "---\n# Multicast (test fixture)\n\n# next header\nnext: 2\n"


# -- a singleton resource with controller state: plan, apply, rollback -------------------------------------

class LiveTunnel(Tunnel):
    """The tunnel with a "controller" side: `live` is its listen_port; plan = update when the inventory differs."""

    def __init__(self, port=51820):
        self.live = {"listen_port": port}
        self.fail_once = False  # the write lands, the call still fails

    def plan(self, client, inv, guards, cleanup):
        t = inv.get(KEY)
        violations = self.check(inv, guards)
        if t is None or t.get("listen_port") in (None, self.live["listen_port"]):
            return [], violations
        fields = {"listen_port": [self.live["listen_port"], t["listen_port"]]}
        payload = {"listen_port": t["listen_port"], "private_key": t.get("private_key")}
        return [Change("update", self.name, "tunnel", "t-1", fields, payload)], violations

    def apply(self, client, changes, ctx):
        (c,) = changes
        self.live["listen_port"] = c.payload["listen_port"]
        if self.fail_once:
            self.fail_once = False
            raise ApplyError(OmadaError("boom", 500), [], c.to_dict())
        return [c.to_dict()]


@pytest.fixture
def live(e):
    res = LiveTunnel()
    e._resources = [*eng.RESOURCES, res]
    return res


def test_singleton_plan_apply_commit(e, live, tunnel_repo):
    assert e.plan()["changes"] == []
    e.set_object(KEY, {"listen_port": 51821})
    plan = e.plan()
    assert [(c["action"], c["resource"], c["name"]) for c in plan["changes"]] == [("update", "tunnel", "tunnel")]
    (c,) = plan["changes"]
    assert c["fields"] == {"listen_port": {"from": 51820, "to": 51821}}
    assert c["payload"]["private_key"].startswith("***") and PRIVATE not in json.dumps(plan)
    res = e.apply(plan["id"])
    assert live.live["listen_port"] == 51821 and res["git"]["committed"]
    assert git(tunnel_repo["root"], "log", "-1", "--format=%s").strip() == "omada: tunnel update tunnel"
    assert e.plan()["changes"] == []
    e.reset_object(KEY)  # not configured: the controller is left alone
    assert e.plan()["changes"] == []


def test_singleton_guard_violation_blocks_apply(e, live, tunnel_repo):
    tunnel_repo["tunnel"].write_text(YAML.replace("51820", "1234"))  # by hand: edits are guarded, files are not
    plan = e.plan()
    assert plan["violations"] == ["tunnel: port 1234 not allowed"]
    with pytest.raises(GuardError, match="port 1234 not allowed"):
        e.apply(plan["id"])
    assert live.live["listen_port"] == 51820


def test_failed_singleton_apply_rolls_back_to_head(e, live, tunnel_repo):
    e.set_object(KEY, {"listen_port": 51821})
    live.fail_once = True
    head = git(tunnel_repo["root"], "rev-parse", "HEAD")
    with pytest.raises(ApplyError, match="update tunnel failed") as err:
        e.apply(e.plan()["id"])
    rb = err.value.rollback
    assert rb["status"] == "success" and [(c["action"], c["name"]) for c in rb["applied"]] == [("update", "tunnel")]
    assert live.live["listen_port"] == 51820  # HEAD's value
    assert git(tunnel_repo["root"], "rev-parse", "HEAD") == head and e.pending()["files"]
    assert PRIVATE not in json.dumps(rb) and PRIVATE not in str(err.value)


def test_manual_rollback_plan_restores_the_committed_singleton(e, sclient, live):
    live.live["listen_port"] = 40000  # drift on the controller
    e.set_object(KEY, {"listen_port": 51822})  # uncommitted edit: a rollback ignores it
    plan = e.rollback_plan()
    assert plan["source"] == "head"
    assert [c["fields"] for c in plan["changes"]] == [{"listen_port": {"from": 40000, "to": 51820}}]
    res = e.apply(plan["id"])
    assert live.live["listen_port"] == 51820 and res["git"]["committed"] is False
    assert "listen_port: 51822" in text(sclient)  # the working copy is left alone


def test_dotted_references_walk_lists_and_mappings():
    refs = Engine._refs_of
    assert refs({"peers": [{"device": "a"}, {"device": "b"}, {"name": "c"}]}, "peers.device") == ["a", "b"]
    assert refs({"peers": {"device": "a"}}, "peers.device") == ["a"]
    assert refs({"peers": [{"device": ["a", "b"]}]}, "peers.device") == ["a", "b"]
    assert refs({"peers": None}, "peers.device") == [] and refs({}, "peers.device") == []


def test_singleton_refs_follow_edits_and_reset(e):
    with pytest.raises(DanglingReference, match="device 'nas' is still referenced by tunnel"):
        e.delete("devices", "nas")
    e.set_object(KEY, {"peers": [{"name": "laptop", "device": "server"}]}, replace=True)
    with pytest.raises(DanglingReference, match="tunnel \\(peers.device\\)"):
        e.delete("devices", "server")
    e.reset_object(KEY)
    with pytest.raises(DanglingReference) as err:  # only the port forwards still refer to it
        e.delete("devices", "server")
    assert "tunnel" not in str(err.value)
