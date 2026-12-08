"""OmadaClient with a stubbed requests session: retries, error mapping, paging, login."""
import pytest
import requests

from omada_core.client import OmadaClient, OmadaError


class Resp:
    def __init__(self, status=200, body=None, text=None):
        self.status_code = status
        self._body = body
        self._text = text

    def json(self):
        if self._text is not None:
            raise ValueError("not JSON")
        return self._body


class StubSession:
    """Replays scripted responses (or raises scripted exceptions); records every request."""

    def __init__(self, script):
        self.script = list(script)
        self.calls = []
        self.headers = {}
        self.verify = True

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        if not self.script:
            raise AssertionError(f"unexpected request {method} {url}")
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def close(self):
        pass


def ok(result=None):
    return Resp(200, {"errorCode": 0, "msg": "Success.", "result": result})


def make(script, retries=3):
    client = OmadaClient("https://controller.example.invalid", "u", "p", "site",
                         retries=retries, retry_delay=0)
    client.session = StubSession(script)
    client.cid = "omada-id"
    client.site_id = "site-id"
    return client


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_writes_are_never_repeated(method):
    client = make([requests.ConnectionError("reset"), ok()])
    with pytest.raises(OmadaError, match="failed"):
        client.request(method, "/api/v2/x", json={})
    assert len(client.session.calls) == 1


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
def test_write_5xx_is_not_repeated(method):
    client = make([Resp(503, {"errorCode": 0, "result": None}), ok()])
    with pytest.raises(OmadaError) as e:
        client.request(method, "/api/v2/x", json={})
    assert e.value.status == 503
    assert len(client.session.calls) == 1


def test_get_retries_connection_errors_then_succeeds():
    client = make([requests.ConnectionError("reset"), requests.Timeout("slow"), ok({"n": 1})])
    assert client.request("GET", "/api/v2/x") == {"n": 1}
    assert len(client.session.calls) == 3


def test_get_retries_5xx_then_succeeds():
    client = make([Resp(502, {}), ok("done")])
    assert client.request("GET", "/api/v2/x") == "done"
    assert len(client.session.calls) == 2


def test_get_gives_up_after_configured_attempts():
    client = make([requests.ConnectionError("down")] * 3, retries=3)
    with pytest.raises(OmadaError, match="failed"):
        client.request("GET", "/api/v2/x")
    assert len(client.session.calls) == 3


def test_get_5xx_on_every_attempt_raises_with_status():
    client = make([Resp(500, {"errorCode": 0})] * 2, retries=2)
    with pytest.raises(OmadaError) as e:
        client.request("GET", "/api/v2/x")
    assert e.value.status == 500
    assert len(client.session.calls) == 2


def test_nonzero_error_code_raises():
    client = make([Resp(200, {"errorCode": -1001, "msg": "bad token", "result": None})])
    with pytest.raises(OmadaError, match="errorCode -1001") as e:
        client.request("GET", "/api/v2/x")
    assert e.value.error_code == -1001
    assert e.value.status == 200


@pytest.mark.parametrize("status", [400, 401, 404, 500])
def test_http_error_status_raises_even_with_zero_error_code(status):
    client = make([Resp(status, {"errorCode": 0, "result": {"data": []}})], retries=1)
    with pytest.raises(OmadaError, match=f"HTTP {status}") as e:
        client.request("GET", "/api/v2/x")
    assert e.value.status == status


def test_non_json_response_raises():
    client = make([Resp(200, text="<html>maintenance</html>")])
    with pytest.raises(OmadaError, match="non-JSON") as e:
        client.request("GET", "/api/v2/x")
    assert e.value.status == 200


def test_get_paged_follows_all_pages():
    def page(data, total):
        return ok({"data": data, "totalRows": total})

    client = make([page([{"id": 1}, {"id": 2}], 3), page([{"id": 3}], 3)])
    items = client.get_paged("/setting/x", page_size=2)
    assert [i["id"] for i in items] == [1, 2, 3]
    pages = [c[2]["params"]["currentPage"] for c in client.session.calls]
    assert pages == [1, 2]


def test_get_paged_stops_on_empty_page():
    client = make([ok({"data": [{"id": 1}], "totalRows": 5}), ok({"data": [], "totalRows": 5})])
    assert client.get_paged("/setting/x") == [{"id": 1}]
    assert len(client.session.calls) == 2


def test_login_fails_when_site_is_missing():
    client = OmadaClient("https://controller.example.invalid", "u", "p", "Wanted", retry_delay=0)
    client.session = StubSession([
        ok({"omadacId": "omada-id"}),  # GET /api/info
        ok({"token": "csrf"}),         # POST login
        ok({"data": [{"name": "Other", "id": "other-id"}], "totalRows": 1}),  # GET sites
    ])
    with pytest.raises(OmadaError, match="site 'Wanted' not found"):
        client.login()
    assert client.site_id is None
