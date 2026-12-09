import json

import pytest
from conftest import PF_YAML, git
from fakes import FakeController
from ruamel.yaml import YAML
from test_engine import engine, in_sync
from test_service import ADMIN, mcp_call

from omada_core.changes import InventoryError
from omada_core.client import OmadaError
from omada_core.engine import NotFoundError
from omada_core.changes import ApplyError

HEAD = "---\nport_forward_rules:\n"
RULE = '  - name: "web"\n    external_port: "443"\n    forward_port: "443"\n    forward_ip: "192.0.2.1"\n'
NEW = {"external_port": "80", "forward_port": "80", "forward_ip": "192.0.2.1"}


@pytest.mark.parametrize("text", [
    HEAD + RULE,
    HEAD + "  # about web\n" + RULE,
    "---\n# top\n\n" + HEAD[4:] + "  # about web\n" + RULE + "\n# end\n",
    HEAD + "  # about web\n" + RULE + "\n# next key\nother_key: 1\n",
], ids=["plain", "header", "header+trailer", "key-follows"])
def test_delete_last_rule_then_create(repo, text):
    repo["pf"].write_text(text)
    e = engine(repo, in_sync())
    e.delete("port_forward_rules", "web")
    after = repo["pf"].read_text()
    data = YAML(typ="safe").load(after)
    assert data["port_forward_rules"] == [] and "about web" not in after
    for kept in ("# top", "# end", "# next key"):
        assert (kept in after) == (kept in text)
    e.upsert("port_forward_rules", "http", NEW)
    after = repo["pf"].read_text()
    assert '\n  - name: "http"\n' in after, after
    assert [r["name"] for r in e.list_items("port_forward_rules")] == ["http"]


def test_corrupting_edit_is_not_written(repo, monkeypatch):
    from omada_core import inventory
    monkeypatch.setattr(inventory, "_edit_seq_keeping_comments", lambda data, key, fn: data.ca.items.clear())
    monkeypatch.setattr(inventory, "plain", lambda v: object())  # any read-back mismatch
    e = engine(repo, in_sync())
    with pytest.raises(InventoryError, match="corrupt"):
        e.inv.edit_list("port_forward_rules", "x.yml", lambda seq: None)
    assert repo["pf"].read_text() == PF_YAML


def test_broken_yaml_is_an_inventory_error(client):
    pf = client.pf
    pf.write_text("port_forward_rules:\n  - [\n")
    r = client.get("/api/v1/port-forwards", headers=ADMIN)
    assert r.status_code == 422 and "invalid YAML" in r.json()["detail"]


@pytest.mark.parametrize("field,value", [
    ("external_port", "0"), ("external_port", "99999"), ("forward_port", "90-10"),
    ("forward_ip", "not-an-ip"), ("forward_ip", "192.0.2.300"),
])
def test_invalid_values_rejected(repo, field, value):
    e = engine(repo, in_sync(), guards={})
    with pytest.raises(InventoryError):
        e.upsert("port_forward_rules", "web", {field: value})
    assert repo["pf"].read_text() == PF_YAML and not e.touched


def test_unknown_field_rejected_by_rest_and_mcp(client):
    r = client.patch("/api/v1/port-forwards/web", headers=ADMIN, json={"forwad_port": "1"})
    assert r.status_code == 422
    for args, text in (({"name": "web", "forwad_port": "1"}, "forwad_port"),  # the SDK names the argument
                       ({"name": "web", "remove": ["forwad_port"]}, "unknown field in remove")):
        r = mcp_call(client, "tools/call", {"name": "set_port_forward", "arguments": args}).json()
        assert r["result"]["isError"] and text in json.dumps(r), r
    assert client.pf.read_text() == PF_YAML


def test_name_with_slash(client):
    for url in ("/api/v1/port-forwards/a/b", "/api/v1/port-forwards/a%2Fb"):
        assert client.patch(url, headers=ADMIN, json=NEW | {"forward_ip": "192.0.2.1"}).status_code == 200
        assert client.get(url, headers=ADMIN).json()["name"] == "a/b"
        assert client.delete(url, headers=ADMIN).status_code == 200


def test_restart_keeps_track_of_edits(repo):
    engine(repo, in_sync()).upsert("port_forward_rules", "web", {"forward_port": "8443"})
    e = engine(repo, in_sync())  # restarted service
    assert e.discard()["restored"] and repo["pf"].read_text() == PF_YAML

    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    e = engine(repo, in_sync())
    res = e.apply(e.plan()["id"])
    assert res["git"]["committed"] and "warning" not in res["git"]
    assert not engine(repo, in_sync()).touched


def test_file_committed_by_hand_is_forgotten(repo):
    e = engine(repo, in_sync())
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    git(repo["root"], "-c", "user.name=t", "-c", "user.email=t@example.invalid",
        "commit", "-q", "-m", "by hand", "--", str(repo["pf"]))
    assert e.discard() == {"restored": []}


@pytest.mark.parametrize("staged", [False, True])
def test_discard_removes_only_files_it_created(repo, staged):
    git(repo["root"], "rm", "-q", str(repo["pf"]))
    git(repo["root"], "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "untrack",
        "--", str(repo["pf"]))
    repo["pf"].parent.mkdir(parents=True, exist_ok=True)
    repo["pf"].write_text(PF_YAML)  # the user's own untracked file survives
    e = engine(repo, in_sync())
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    assert e.discard() == {"restored": []} and repo["pf"].exists()

    repo["pf"].unlink()
    e.upsert("port_forward_rules", "http", NEW)
    if staged:  # left behind by a failed commit
        git(repo["root"], "add", str(repo["pf"]))
    assert e.discard()["restored"] and not repo["pf"].exists()
    assert git(repo["root"], "status", "--porcelain").strip() == "M  other.txt"


class FailingController(FakeController):
    """The second write fails."""

    writes = 0

    def site_request(self, method, path, json=None, params=None):
        if method != "GET":
            self.writes += 1
            if self.writes == 2:
                raise OmadaError("boom", 500)
        return super().site_request(method, path, json, params)


def test_partial_apply(repo):
    ctl = FailingController(in_sync().rules)
    e = engine(repo, ctl)
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    e.upsert("port_forward_rules", "http", NEW)
    head = git(repo["root"], "rev-parse", "HEAD")
    plan = e.plan()
    with pytest.raises(ApplyError, match="already applied: update web") as err:
        e.apply(plan["id"])
    assert [c["name"] for c in err.value.applied] == ["web"] and err.value.failed["name"] == "http"
    assert git(repo["root"], "rev-parse", "HEAD") == head and e.touched
    with pytest.raises(NotFoundError):
        e.apply(plan["id"])
    assert e.apply(e.plan()["id"])["git"]["committed"]  # a new plan finishes the job


def test_partial_apply_over_rest(client):
    client.ctl.__class__ = FailingController
    for name in ("web", "ssh"):
        client.patch(f"/api/v1/port-forwards/{name}", headers=ADMIN, json={"forward_port": "1000"})
    plan = client.post("/api/v1/plan", headers=ADMIN).json()
    r = client.post("/api/v1/apply", headers=ADMIN, json={"plan_id": plan["id"]})
    assert r.status_code == 502
    assert [c["name"] for c in r.json()["applied"]] == ["web"] and r.json()["failed"]["name"] == "ssh"
    assert "already applied: update web" in client.audit.read_text()


@pytest.mark.parametrize("text", ["---\nport_forward_rules:\n", "---\nother_key: 1\n"], ids=["null", "missing"])
def test_first_rule_under_empty_or_missing_key(repo, text):
    repo["pf"].write_text(text)
    e = engine(repo, in_sync())
    e.upsert("port_forward_rules", "http", NEW)
    assert '\n  - name: "http"\n' in repo["pf"].read_text()
