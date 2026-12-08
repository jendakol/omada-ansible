import pytest

from harness import Api, controller
from resources import BASELINE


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
    """Every test starts and ends with only the baseline rule, so they can run in any order."""
    assert sorted(ctl.port_forwards()) == [BASELINE]
    yield
    api.ok("POST", "/discard")
    for rule in api.ok("GET", "/port-forwards"):
        if rule["name"] != BASELINE:
            api.ok("DELETE", f"/port-forwards/{rule['name']}")
    api.sync()
