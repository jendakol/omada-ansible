import pytest

from harness import Api, controller
from resources import RESOURCES


@pytest.fixture(scope="session")
def ctl():
    return controller()


@pytest.fixture(scope="session")
def api():
    client = Api()
    client.wait_ready()
    client.sync()
    return client


@pytest.fixture(autouse=True)
def baseline(api, ctl):
    """Every test starts and ends with only the baseline objects of each resource, so they run in any order."""
    for res in RESOURCES.values():
        assert sorted(res.live(ctl)) == sorted(res.baseline)
    yield
    api.ok("POST", "/discard")
    for res in RESOURCES.values():
        for obj in api.ok("GET", res.path):
            if res.key(obj) not in res.baseline:
                api.ok("DELETE", f"{res.path}/{res.key(obj)}")
    api.sync()
