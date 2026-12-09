"""OpenAPI base of the client (VLAN confirm endpoints): URL, headers, error handling."""
import pytest
import requests
from test_client import Resp, make, ok

from omada_core.client import OmadaError


def test_openapi_request_uses_site_scoped_base():
    client = make([ok({"x": 1})])
    assert client.openapi_request("POST", "/networks/param-check", json={"a": 1}) == {"x": 1}
    method, url, kw = client.session.calls[0]
    assert (method, url) == ("POST", "https://controller.example.invalid/openapi/v1/omada-id/sites/site-id"
                                     "/networks/param-check")
    assert kw["json"] == {"a": 1} and kw["headers"] == {"omada-request-source": "web-local"}


def test_openapi_request_errors_and_login():
    client = make([Resp(200, {"errorCode": -1, "msg": "bad"}), requests.ConnectionError("x")])
    with pytest.raises(OmadaError, match="errorCode -1: bad") as e:
        client.openapi_request("PUT", "/networks/n1/confirm", json={})
    assert e.value.error_code == -1
    with pytest.raises(OmadaError, match="failed"):
        client.openapi_request("PUT", "/networks/n1/confirm", json={})
    assert len(client.session.calls) == 2  # writes are not retried
    client.site_id = None
    with pytest.raises(OmadaError, match="not logged in"):
        client.openapi_request("GET", "/networks")


def test_path_segment_encodes_names():
    from omada_core.client import path_segment

    assert path_segment("a/b c?#%") == "a%2Fb%20c%3F%23%25"
    for bad in ("", ".", ".."):
        with pytest.raises(OmadaError, match="invalid path segment"):
            path_segment(bad)


@pytest.mark.parametrize("path", ["/networks/../admin", "/networks/%2e%2e/x", "/networks/./x", "/networks?x=1",
                                  "/networks#f", "/net works", "/networks/a\nb", "networks", "/a\\b"])
def test_openapi_request_refuses_unsafe_paths(path):
    client = make([ok({"x": 1})])
    with pytest.raises(OmadaError, match="invalid API path"):
        client.openapi_request("GET", path)
    assert client.session.calls == []
