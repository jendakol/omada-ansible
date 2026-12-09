"""Rollback to git HEAD: automatic after a failed apply, and manual (plan + apply)."""
import json
import threading

import pytest
from conftest import git
from fakes import FakeController
from test_dhcp import IN_SYNC, PF, engine, repo_dev  # noqa: F401 - repo_dev is a fixture
from test_service import ADMIN, VIEWER, mcp_call

from omada_core.changes import ApplyError
from omada_core.engine import ConflictError, Engine, GuardError, NotFoundError


def edit(e):
    """Working copy: a new reservation, a changed rule and a new (disabled) rule."""
    e.upsert("devices", "printer", {"mac": "AA-BB-CC-DD-EE-04", "network": "LAN", "ip": "192.0.2.40", "type": "wired"})
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    e.upsert("port_forward_rules", "http", {"external_port": "80", "forward_port": "80", "forward_device": "server",
                                            "enabled": False})


def state(ctl):
    return (sorted((r["clientName"], r["ip"]) for r in ctl.reservations),
            sorted((r["name"], r["forwardPort"], r["status"]) for r in ctl.rules))


@pytest.fixture
def ctl():
    return FakeController(PF, IN_SYNC)


def test_failed_apply_rolls_back_to_head(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    original = state(ctl)
    edit(e)
    ctl.fail_rules[("POST", "http")] = 0
    head = git(repo_dev["root"], "rev-parse", "HEAD")
    plan_id = e.plan()["id"]
    with pytest.raises(ApplyError, match="create http failed") as err:
        e.apply(plan_id)
    exc = err.value
    assert [(c["action"], c["name"]) for c in exc.applied] == [("create", "printer"), ("update", "web")]
    assert exc.failed["name"] == "http"
    rb = exc.rollback
    assert rb["status"] == "success" and rb["failed"] is None and rb["error"] is None
    assert [(c["action"], c["name"]) for c in rb["applied"]] == [("delete", "printer"), ("update", "web")]
    assert "rollback to git HEAD: success (rolled back: delete printer, update web)" in str(exc)
    assert state(ctl) == original
    # nothing committed, the edits stay in the working copy, the plan is spent
    assert git(repo_dev["root"], "rev-parse", "HEAD") == head
    assert e.pending()["files"]
    with pytest.raises(NotFoundError):
        e.apply(plan_id)
    # fix the cause and apply again: the working copy still describes the intended state
    del ctl.fail_rules[("POST", "http")]
    res = e.apply(e.plan()["id"])
    assert res["git"]["committed"] and state(ctl) != original


def test_rollback_covers_a_change_the_failed_write_made_halfway(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    original = state(ctl)
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    ctl.fail_after.add(("PUT", "web"))  # the write lands, the call still fails
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    assert err.value.applied == [] and err.value.failed["name"] == "web", err.value.rollback
    rb = err.value.rollback
    assert rb["status"] == "success" and [(c["action"], c["name"]) for c in rb["applied"]] == [("update", "web")]
    assert state(ctl) == original


def test_rollback_after_a_failed_first_write_changes_nothing(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    original = state(ctl)
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    ctl.fail_rules[("PUT", "web")] = 0
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    assert err.value.rollback["status"] == "success" and err.value.rollback["applied"] == []
    assert state(ctl) == original


def test_rollback_keeps_applied_but_uncommitted_hand_edits(repo_dev, ctl):
    """Only the objects of the failed apply are restored, not every difference from HEAD."""
    e = engine(repo_dev, ctl)
    pf = repo_dev["pf"]
    pf.write_text(pf.read_text().replace('forward_port: "22"', 'forward_port: "2222"'))  # by hand
    res = e.apply(e.plan()["id"])
    assert "warning" in res["git"]  # applied, never committed
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    ctl.fail_after.add(("PUT", "web"))
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    assert [c["name"] for c in err.value.rollback["applied"]] == ["web"]
    assert {r["name"]: r["forwardPort"] for r in ctl.rules} == {"web": "443", "ssh": "2222"}


def test_rollback_does_not_clean_up_objects_the_apply_never_touched(repo_dev, ctl):
    e = engine(repo_dev, ctl)  # HEAD: omada_auto_cleanup true
    ctl.reservations.append({**IN_SYNC[0], "mac": "AA-BB-CC-DD-EE-77", "ip": "192.0.2.77", "id": "r-77",
                             "clientName": "rogue"})
    ctrl = repo_dev["inv"] / "group_vars/all/00_controller.yml"
    ctrl.write_text(ctrl.read_text().replace("omada_auto_cleanup: true", "omada_auto_cleanup: false"))
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    plan = e.plan()
    assert [c["name"] for c in plan["changes"]] == ["web"]
    ctl.fail_rules[("PUT", "web")] = 0
    with pytest.raises(ApplyError) as err:
        e.apply(plan["id"])
    assert err.value.rollback["status"] == "success" and err.value.rollback["applied"] == []
    assert any(r["clientName"] == "rogue" for r in ctl.reservations)


def test_rollback_undoes_a_create_even_when_head_has_cleanup_off(repo_dev, ctl):
    ctrl = repo_dev["inv"] / "group_vars/all/00_controller.yml"
    ctrl.write_text(ctrl.read_text().replace("omada_auto_cleanup: true", "omada_auto_cleanup: false"))
    git(repo_dev["root"], "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-am", "off")
    e = engine(repo_dev, ctl)
    original = state(ctl)
    edit(e)
    ctl.fail_rules[("POST", "http")] = 0
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    rb = err.value.rollback
    assert rb["status"] == "success"
    assert [(c["action"], c["name"]) for c in rb["applied"]] == [("delete", "printer"), ("update", "web")]
    assert state(ctl) == original


def test_rollback_ignores_files_missing_from_head_for_untouched_resources(repo_dev, ctl):
    root, pf = repo_dev["root"], repo_dev["pf"]
    git(root, "rm", "-q", "--cached", str(pf))  # the port forward file exists only in the working copy
    git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "pf uncommitted")
    e = engine(repo_dev, ctl)
    e.upsert("devices", "printer", {"mac": "AA-BB-CC-DD-EE-04", "network": "LAN", "ip": "192.0.2.40", "type": "wired"})
    ctl.fail.add(("POST", "AA-BB-CC-DD-EE-04"))
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    assert err.value.rollback["status"] == "success" and err.value.rollback["applied"] == []
    assert [r["name"] for r in ctl.rules] == ["web", "ssh"]  # HEAD has no rules; none were deleted


def test_rollback_refused_when_head_lacks_a_touched_key(repo_dev, ctl):
    root, pf = repo_dev["root"], repo_dev["pf"]
    git(root, "rm", "-q", "--cached", str(pf))
    git(root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "pf uncommitted")
    e = engine(repo_dev, ctl)
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    ctl.fail_after.add(("PUT", "web"))
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    rb = err.value.rollback
    assert rb["status"] == "failed" and rb["applied"] == [] and "port_forward_rules" in rb["error"]
    assert [r["name"] for r in ctl.rules] == ["web", "ssh"]


def test_unexpected_error_in_a_phase_is_rolled_back(repo_dev, ctl):
    """Not an ApplyError (a bug, a lookup failure): reported with what was applied, rolled back, plan spent."""
    e = engine(repo_dev, ctl)
    original = state(ctl)
    edit(e)
    raised = []

    def crash(method, path):
        if method == "POST" and "portForwardings" in path and not raised:
            raised.append(1)
            raise KeyError("unexpected")
    ctl.on_write = crash
    plan_id = e.plan()["id"]
    with pytest.raises(ApplyError, match="KeyError") as err:
        e.apply(plan_id)
    exc = err.value
    assert [(c["action"], c["name"]) for c in exc.applied] == [("create", "printer")]
    # which port forward write happened is unknown: all of them are rolled back
    assert sorted(c["name"] for c in exc.uncertain) == ["http", "web"]
    assert exc.rollback["status"] == "success"
    assert sorted((c["action"], c["name"]) for c in exc.rollback["applied"]) == [("delete", "printer"),
                                                                                ("update", "web")]
    assert state(ctl) == original
    assert plan_id not in e.plans
    with pytest.raises(NotFoundError):
        e.apply(plan_id)


def test_unexpected_error_in_the_rollback_reports_what_it_did(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    edit(e)
    ctl.fail_rules[("POST", "http")] = 0
    puts = []

    def crash(method, path):
        if method == "PUT" and "portForwardings" in path:
            puts.append(1)
            if len(puts) == 2:  # restoring web
                raise KeyError("unexpected")
    ctl.on_write = crash
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    rb = err.value.rollback
    assert rb["status"] == "failed" and "KeyError" in rb["error"]
    assert [(c["action"], c["name"]) for c in rb["applied"]] == [("delete", "printer")]


def test_rollback_fails_too(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    edit(e)
    ctl.fail_rules[("POST", "http")] = 0
    ctl.fail_rules[("PUT", "web")] = 1  # the forward update works, restoring it does not
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    rb = err.value.rollback
    assert rb["status"] == "failed" and rb["failed"]["name"] == "web"
    assert [(c["action"], c["name"]) for c in rb["applied"]] == [("delete", "printer")]  # partial
    assert "boom" in rb["error"]
    assert "rollback to git HEAD: failed" in str(err.value)
    puts = [c for c in ctl.calls if c[0] == "PUT" and "portForwardings" in c[1]]
    assert len(puts) == 2  # once forward, once back: no retry loop
    assert not e.plans  # no plan is left around


def test_rollback_without_git_is_unavailable(repo_dev, ctl):
    e = Engine(str(repo_dev["inv"]), client_factory=ctl, git=None)
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    ctl.fail_rules[("PUT", "web")] = 0
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    assert err.value.rollback["status"] == "unavailable" and "git" in err.value.rollback["error"]
    with pytest.raises(GuardError, match="needs git"):
        e.rollback_plan()


def test_rollback_refused_when_head_violates_guards(repo_dev, ctl):
    e = engine(repo_dev, ctl)  # allowlist: 443, 29
    e.delete("port_forward_rules", "ssh")  # HEAD still has the rule on 29
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    e.guards = {"port_forward": {"allowed_external_ports": ["443"]}}  # narrowed since HEAD was committed
    ctl.fail_rules[("PUT", "web")] = 0
    plan = e.plan()
    assert not plan["violations"]
    with pytest.raises(ApplyError) as err:
        e.apply(plan["id"])
    rb = err.value.rollback
    assert rb["status"] == "failed" and "violates guards" in rb["error"] and rb["applied"] == []


def test_apply_and_rollback_hold_the_lock(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    edit(e)
    ctl.fail_rules[("POST", "http")] = 0
    free = []

    def probe(method, path):
        def try_lock():
            got = e.lock.acquire(blocking=False)
            free.append(got)
            if got:
                e.lock.release()
        t = threading.Thread(target=try_lock)
        t.start()
        t.join()
    ctl.on_write = probe
    with pytest.raises(ApplyError):
        e.apply(e.plan()["id"])
    assert len(free) >= 5 and not any(free)  # forward writes and rollback writes


def test_manual_rollback_restores_controller_drift(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    original = state(ctl)
    ctl.rules[0]["forwardPort"] = "9999"  # drift behind the service's back
    ctl.reservations.append({**IN_SYNC[0], "mac": "AA-BB-CC-DD-EE-77", "ip": "192.0.2.77", "id": "r-77",
                             "clientName": "rogue"})
    e.upsert("port_forward_rules", "web", {"forward_port": "1234"})  # uncommitted WIP, not part of HEAD
    head = git(repo_dev["root"], "rev-parse", "HEAD")
    plan = e.rollback_plan()
    assert plan["source"] == "head" and plan["pending_files"] == []
    assert [(c["resource"], c["action"], c["name"]) for c in plan["changes"]] == \
        [("dhcp", "delete", "rogue"), ("port_forward", "update", "web")]
    assert plan["changes"][1]["fields"]["forwardPort"] == {"from": "9999", "to": "443"}  # HEAD, not the WIP
    res = e.apply(plan["id"])
    assert res["source"] == "head" and [c["name"] for c in res["applied"]] == ["rogue", "web"]
    assert res["git"] == {"committed": False, "reason": "rollback restores the committed state"}
    assert state(ctl) == original
    # HEAD and the working copy are untouched
    assert git(repo_dev["root"], "rev-parse", "HEAD") == head
    assert e.list_items("port_forward_rules")[0]["forward_port"] == "1234"
    assert e.pending()["files"]
    assert e.rollback_plan()["changes"] == []  # converged


def test_manual_rollback_plan_is_checked_like_any_plan(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    ctl.rules[0]["forwardPort"] = "9999"
    stale = e.rollback_plan()
    ctl.rules[0]["forwardPort"] = "9998"
    with pytest.raises(ConflictError, match="controller"):
        e.apply(stale["id"])
    plan = e.rollback_plan()
    e.upsert("port_forward_rules", "web", {"forward_port": "1234"})  # the working copy may change freely
    git(repo_dev["root"], "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--allow-empty",
        "-m", "x")  # ... but HEAD moving changes nothing in the files: digest equal
    e.apply(plan["id"])
    plan = e.rollback_plan()
    git(repo_dev["root"], "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-am", "wip")
    with pytest.raises(ConflictError, match="committed inventory"):
        e.apply(plan["id"])


def test_failed_manual_rollback_is_not_rolled_back_again(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    ctl.rules[0]["forwardPort"] = "9999"
    ctl.fail_rules[("PUT", "web")] = 0
    plan = e.rollback_plan()
    with pytest.raises(ApplyError) as err:
        e.apply(plan["id"])
    assert err.value.rollback is None and err.value.failed["name"] == "web"
    assert len([c for c in ctl.calls if c[0] == "PUT"]) == 1


def test_head_plan_excludes_uncommitted_new_files(repo_dev, ctl):
    e = engine(repo_dev, ctl)
    (repo_dev["inv"] / "group_vars/all/extra.yml").write_text("---\nomada_auto_cleanup: false\n")  # untracked
    assert e.rollback_plan()["changes"] == []
    ctl.reservations.append({**IN_SYNC[0], "mac": "AA-BB-CC-DD-EE-77", "ip": "192.0.2.77", "id": "r-77",
                             "clientName": "rogue"})
    assert [c["name"] for c in e.rollback_plan()["changes"]] == ["rogue"]  # cleanup comes from HEAD


# -- REST / MCP ------------------------------------------------------------------------------------------


def test_rest_failed_apply_reports_the_rollback_and_audits_it(client):
    client.patch("/api/v1/port-forwards/web", headers=ADMIN, json={"forward_port": "8443"})
    client.patch("/api/v1/port-forwards/http", headers=ADMIN,
                 json={"external_port": "80", "forward_port": "80", "forward_device": "server"})
    client.ctl.fail_rules[("POST", "http")] = 0
    plan = client.post("/api/v1/plan", headers=ADMIN).json()
    r = client.post("/api/v1/apply", headers=ADMIN, json={"plan_id": plan["id"]})
    body = r.json()
    assert r.status_code == 502 and "rollback to git HEAD: success" in body["detail"]
    assert [c["name"] for c in body["applied"]] == ["web"] and body["failed"]["name"] == "http"
    assert body["rollback"]["status"] == "success"
    assert [(c["action"], c["name"]) for c in body["rollback"]["applied"]] == [("update", "web")]
    audit = [json.loads(line) for line in client.audit.read_text().splitlines()]
    rb = next(a for a in audit if a["action"] == "auto_rollback")
    assert rb["outcome"] == "ok" and rb["detail"]["status"] == "success"
    fail = audit[-1]
    assert (fail["action"], fail["outcome"]) == ("apply", "error")
    assert fail["detail"]["failed"] == "http" and fail["detail"]["rollback"]["status"] == "success"


def test_rest_manual_rollback(client):
    client.ctl.rules[0]["forwardPort"] = "9999"
    assert client.post("/api/v1/rollback", headers={"Authorization": "Bearer nope"}).status_code == 401
    plan = client.post("/api/v1/rollback", headers=VIEWER).json()  # read scope: it only plans
    assert plan["source"] == "head" and [(c["action"], c["name"]) for c in plan["changes"]] == [("update", "web")]
    assert client.post("/api/v1/apply", headers=VIEWER, json={"plan_id": plan["id"]}).status_code == 403
    done = client.post("/api/v1/apply", headers=ADMIN, json={"plan_id": plan["id"]}).json()
    assert done["source"] == "head" and done["git"]["committed"] is False
    assert client.ctl.rules[0]["forwardPort"] == "443"
    audit = [json.loads(line) for line in client.audit.read_text().splitlines()]
    assert [(a["action"], a["outcome"]) for a in audit] == [("rollback", "ok"), ("apply", "denied"), ("apply", "ok")]
    assert audit[0]["detail"]["source"] == "head" and audit[2]["detail"]["source"] == "head"


def test_mcp_rollback_tool(client):
    client.ctl.rules[0]["forwardPort"] = "9999"
    r = mcp_call(client, "tools/call", {"name": "rollback", "arguments": {}}).json()["result"]
    plan = json.loads(r["content"][0]["text"])
    assert plan["source"] == "head" and [c["name"] for c in plan["changes"]] == ["web"]
    r = mcp_call(client, "tools/call", {"name": "apply", "arguments": {"plan_id": plan["id"]}}).json()["result"]
    assert not r.get("isError") and client.ctl.rules[0]["forwardPort"] == "443"


def test_rollback_matches_by_controller_id_too(repo_dev, ctl):
    """A created reservation is named after the device in the apply, after its controller name in the HEAD plan."""
    e = engine(repo_dev, ctl)
    original = state(ctl)
    e.upsert("devices", "printer", {"mac": "AA-BB-CC-DD-EE-04", "network": "LAN", "ip": "192.0.2.40", "type": "wired",
                                    "hostname": "printer-host"})
    e.upsert("port_forward_rules", "web", {"forward_port": "8443"})
    ctl.fail_rules[("PUT", "web")] = 0
    with pytest.raises(ApplyError) as err:
        e.apply(e.plan()["id"])
    rb = err.value.rollback
    assert [(c["action"], c["name"]) for c in err.value.applied] == [("create", "printer")]
    assert rb["status"] == "success" and [(c["action"], c["name"]) for c in rb["applied"]] == \
        [("delete", "printer-host")]
    assert state(ctl) == original
