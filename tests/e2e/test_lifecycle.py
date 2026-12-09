"""Scenarios every resource type must pass. Results are read from the controller, not from the service."""
import pytest

from resources import RESOURCES


@pytest.fixture(params=RESOURCES, ids=str)
def res(request):
    return RESOURCES[request.param]


def fields(obj, expected):
    return {k: obj.get(k) for k in expected}


def create(api, res):
    api.ok("PATCH", f"{res.path}/{res.name}", res.create)
    api.apply(("create", res.name))


def test_create_update_delete(api, ctl, res):
    commits = api.commits()
    api.ok("PATCH", f"{res.path}/{res.name}", res.create)
    assert res.name not in res.live(ctl), "an edit alone must not touch the controller"
    api.apply(("create", res.name))
    assert fields(res.live(ctl)[res.name], res.created) == res.created
    assert api.commits() == commits + 1
    assert api.plan()["changes"] == []

    api.ok("PATCH", f"{res.path}/{res.name}", res.update)
    api.apply(("update", res.name))
    assert fields(res.live(ctl)[res.name], res.updated) == res.updated
    assert api.plan()["changes"] == []

    api.ok("DELETE", f"{res.path}/{res.name}")
    api.apply(("delete", res.name))
    assert res.name not in res.live(ctl)
    assert api.git("status", "--porcelain") == ""


def test_stale_plan_is_rejected_and_drift_repaired(api, ctl, res):
    create(api, res)
    api.ok("PATCH", f"{res.path}/{res.name}", res.update)
    plan = api.plan()
    res.drop(ctl, res.name)  # somebody changes the controller after the plan
    status, _ = api.request("POST", "/apply", {"plan_id": plan["id"]})
    assert status == 409
    assert res.name not in res.live(ctl)

    api.ok("POST", "/discard")
    api.apply(("create", res.name))
    assert fields(res.live(ctl)[res.name], res.created) == res.created, "discard restores the committed value"


def test_discard_drops_uncommitted_edit(api, res):
    commits = api.commits()
    api.ok("PATCH", f"{res.path}/{res.name}", res.create)
    api.ok("POST", "/discard")
    assert api.plan()["changes"] == []
    assert api.git("status", "--porcelain") == ""
    assert api.commits() == commits


def test_object_created_behind_the_service_is_deleted(api, ctl, res):
    name = res.rogue["name"]
    res.direct_create(ctl, res.rogue)
    assert name in res.live(ctl)
    api.apply(("delete", name))
    assert name not in res.live(ctl)
    assert api.plan()["changes"] == []


def test_field_changed_behind_the_service_is_restored(api, ctl, res):
    create(api, res)
    res.direct_update(ctl, res.name, res.drift)
    assert fields(res.live(ctl)[res.name], res.drift) == res.drift
    api.apply(("update", res.name))
    assert fields(res.live(ctl)[res.name], res.created) == res.created
    assert api.plan()["changes"] == []


def test_rollback_restores_the_committed_state(api, ctl, res):
    create(api, res)  # committed
    commits, head = api.commits(), api.git("rev-parse", "HEAD")
    res.direct_update(ctl, res.name, res.drift)  # the controller drifts
    api.ok("PATCH", f"{res.path}/{res.name}", res.update)  # uncommitted edit: not part of the rollback
    plan = api.ok("POST", "/rollback")
    assert plan["source"] == "head" and api.changes(plan) == [("update", res.name)]
    api.ok("POST", "/apply", {"plan_id": plan["id"]})
    assert fields(res.live(ctl)[res.name], res.created) == res.created
    assert api.commits() == commits and api.git("rev-parse", "HEAD") == head
    assert api.git("status", "--porcelain") != "", "the edit stays in the working copy"
    assert api.ok("POST", "/rollback")["changes"] == []
