import pytest
from conftest import PF_YAML, git
from fakes import FakeController, live_rule

from omada_core.changes import InventoryError
from omada_core.engine import ConflictError, Engine, GuardError, NotFoundError
from omada_core.gitops import Git

ALLOW = {"port_forward": {"allowed_external_ports": ["443", "29", "80"]}}


def engine(repo, ctl, guards=ALLOW):
    g = Git(str(repo["inv"]), "omada-api", "omada-api@example.invalid")
    return Engine(str(repo["inv"]), guards=guards, git=g, client_factory=ctl)


def in_sync():
    return FakeController([live_rule("web", "443"), live_rule("ssh", "29", fwd="22")])


def test_roundtrip_edit_keeps_comments(repo):
    e = engine(repo, in_sync())
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    text = repo["pf"].read_text()
    assert text == PF_YAML.replace('forward_port: "443"', 'forward_port: "8443"')


def test_create_and_delete_edit_yaml(repo):
    e = engine(repo, in_sync())
    r = e.upsert("port_forward_rules", "http", {"external_port": "80", "forward_port": "80", "forward_device": "server"})
    assert r["action"] == "created"
    assert [x["name"] for x in e.list_items("port_forward_rules")] == ["web", "ssh", "http"]
    assert repo["pf"].read_text() == PF_YAML.replace("\n# Field", (
        '\n  - name: "http"\n    enabled: true\n    external_port: "80"\n    forward_device: "server"\n'
        '    forward_port: "80"\n    protocol: tcp\n\n# Field'))
    e.delete("port_forward_rules", "ssh")
    text = repo["pf"].read_text()
    assert "# Field Descriptions" in text and '"ssh"' not in text and "# SSH" not in text
    e.delete("port_forward_rules", "web")
    assert repo["pf"].read_text().startswith('---\n# Port forwards (test fixture)\n\nport_forward_rules:\n'
                                              '  - name: "http"\n')
    with pytest.raises(NotFoundError):
        e.delete("port_forward_rules", "ssh")


def test_exclusive_keys_swap(repo):
    e = engine(repo, in_sync())
    r = e.upsert("port_forward_rules", "web", {"forward_ip": "192.0.2.99"})
    assert "forward_device" not in r["item"]


def test_edit_validation_and_guard(repo):
    e = engine(repo, in_sync())
    before = repo["pf"].read_text()
    with pytest.raises(GuardError):
        e.upsert("port_forward_rules", "db", {"external_port": "5432", "forward_port": "5432", "forward_device": "server"})
    with pytest.raises(InventoryError):
        e.upsert("port_forward_rules", "x", {"external_port": "80", "forward_port": "80", "forward_device": "ghost"})
    assert repo["pf"].read_text() == before
    # disabled rule outside the allowlist is fine
    e.upsert("port_forward_rules", "db", {"external_port": "5432", "forward_port": "5432", "forward_device": "server",
                                 "enabled": False})


def test_plan_apply_commit(repo):
    ctl = in_sync()
    e = engine(repo, ctl)
    assert e.plan()["changes"] == []
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    e.upsert("port_forward_rules", "http", {"external_port": "80", "forward_port": "80", "forward_device": "server"})
    plan = e.plan()
    assert [(c["action"], c["name"]) for c in plan["changes"]] == [("update", "web"), ("create", "http")]
    assert plan["pending_files"]
    head = git(repo["root"], "rev-parse", "HEAD")
    res = e.apply(plan["id"])
    assert res["git"]["committed"] and res["git"]["files"] == ["net/inventory/group_vars/all/nat_port_forward.yml"]
    assert git(repo["root"], "rev-parse", "HEAD~1") == head
    assert git(repo["root"], "log", "-1", "--format=%an %s").strip() == \
        "omada-api omada: port_forward update web, create http"
    # unrelated staged WIP untouched
    assert git(repo["root"], "diff", "--cached", "--name-only").split() == ["other.txt"]
    assert e.plan()["changes"] == []


def test_apply_conflicts(repo):
    ctl = in_sync()
    e = engine(repo, ctl)
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    plan = e.plan()
    ctl.rules[1]["forwardPort"] = "2222"  # someone changed the controller
    with pytest.raises(ConflictError, match="controller"):
        e.apply(plan["id"])
    plan = e.plan()
    repo["pf"].write_text(repo["pf"].read_text() + "\n")  # someone edited the file
    with pytest.raises(ConflictError, match="inventory"):
        e.apply(plan["id"])
    assert ctl.calls == [c for c in ctl.calls if c[0] == "GET"]
    with pytest.raises(NotFoundError):
        e.apply("nope")


def test_apply_refuses_guard_violation_from_hand_edit(repo):
    repo["pf"].write_text(PF_YAML.replace('external_port: "29"', 'external_port: "2222"'))
    e = engine(repo, in_sync())
    plan = e.plan()
    assert plan["violations"]
    with pytest.raises(GuardError):
        e.apply(plan["id"])


def test_discard(repo):
    e = engine(repo, in_sync())
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    assert e.pending()["files"]
    e.discard()
    assert repo["pf"].read_text() == PF_YAML
    assert e.pending() == {"files": [], "diff": ""}


def test_commit_failure_after_apply_is_reported_not_raised(repo, monkeypatch):
    from omada_core.gitops import GitError
    e = engine(repo, in_sync())
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})

    def boom(*a, **kw):
        raise GitError("hook rejected")
    monkeypatch.setattr(e.git, "commit", boom)
    res = e.apply(e.plan()["id"])
    assert res["applied"] and res["git"] == {"committed": False, "error": "hook rejected"}
    monkeypatch.undo()
    res = e.apply(e.plan()["id"])  # nothing left to apply; the commit is retried
    assert res["applied"] == [] and res["git"]["committed"]
