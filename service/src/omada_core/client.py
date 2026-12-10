"""Minimal Omada controller API v2 client (one session per run)."""

import time
from typing import Any
from urllib.parse import quote, unquote

import requests


class OmadaError(Exception):
    def __init__(self, message: str, status: int | None = None, error_code: int | None = None):
        super().__init__(message)
        self.status = status
        self.error_code = error_code


def path_segment(value: Any) -> str:
    """One URL path segment built from a name or id: percent-encoded, `/` included. Use it for every variable
    part of a path passed to openapi_request (e.g. f"/networks/{path_segment(net_id)}/confirm")."""
    s = str(value)
    if s in ("", ".", ".."):
        raise OmadaError("invalid path segment")
    return quote(s, safe="")


def _check_path(path: str) -> None:
    """Refuse a path that could leave the intended endpoint: dot segments (also encoded), query/fragment,
    backslashes, whitespace and control characters."""
    bad = (not path.startswith("/") or any(c in "?#\\" or ord(c) <= 0x20 or ord(c) == 0x7F for c in path)
           or any(unquote(p) in (".", "..") for p in path.split("/")[1:]))
    if bad:
        raise OmadaError("invalid API path")


class OmadaClient:
    """Logs in once, keeps the session, and exposes site-scoped helpers.

    Only idempotent GETs are retried; writes are never repeated automatically.
    """

    def __init__(self, url: str, username: str, password: str, site: str,
                 verify_ssl: bool = True, timeout: float = 15.0,
                 retries: int = 3, retry_delay: float = 1.0):
        self.url = url.rstrip("/")
        self.username = username
        self.password = password
        self.site = site
        self.timeout = timeout
        self.retries = max(1, int(retries))
        self.retry_delay = retry_delay
        self.session = requests.Session()
        self.session.verify = verify_ssl
        self.session.headers.update({
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest",
        })
        self.cid: str | None = None
        self.site_id: str | None = None

    def __enter__(self) -> "OmadaClient":
        self.login()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.logout()

    # -- low level -------------------------------------------------------

    def _send(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        attempts = self.retries if method == "GET" else 1
        last: Exception | None = None
        for i in range(attempts):
            try:
                resp = self.session.request(method, url, timeout=self.timeout, **kwargs)
                if resp.status_code >= 500 and i + 1 < attempts:
                    last = OmadaError(f"HTTP {resp.status_code}", resp.status_code)
                else:
                    return resp
            except requests.RequestException as e:
                last = e
            time.sleep(self.retry_delay)
        raise OmadaError(f"{method} {url} failed: {last}")

    def _result(self, resp: requests.Response, what: str) -> Any:
        try:
            body = resp.json()
        except ValueError:
            raise OmadaError(f"{what}: HTTP {resp.status_code}, non-JSON response", resp.status_code)
        code = body.get("errorCode", 0)
        if resp.status_code >= 400 or code != 0:
            raise OmadaError(f"{what}: HTTP {resp.status_code}, errorCode {code}: {body.get('msg', '')}",
                             resp.status_code, code)
        return body.get("result")

    def request(self, method: str, path: str, json: Any = None, params: dict[str, Any] | None = None) -> Any:
        """Call a controller-scoped path (`/api/v2/...` under the omadacId)."""
        if self.cid is None:
            raise OmadaError("not logged in")
        url = f"{self.url}/{self.cid}{path}"
        resp = self._send(method, url, json=json, params=params)
        return self._result(resp, f"{method} {path}")

    def openapi_request(self, method: str, path: str, json: Any = None, params: dict[str, Any] | None = None,
                        version: int = 1) -> Any:
        """Call the site-scoped OpenAPI base (`/openapi/v{version}/{cid}/sites/{siteId}{path}`) with the login session.
        Variable parts of `path` must be built with path_segment(); a path with dot segments, `?`, `#` or control
        characters is refused (query parameters go in `params`)."""
        if self.cid is None or self.site_id is None:
            raise OmadaError("not logged in")
        _check_path(path)
        full = f"/openapi/v{int(version)}/{self.cid}/sites/{self.site_id}{path}"
        resp = self._send(method, self.url + full, json=json, params=params,
                          headers={"omada-request-source": "web-local"})
        return self._result(resp, f"{method} {full}")

    def site_request(self, method: str, path: str, json: Any = None, params: dict[str, Any] | None = None) -> Any:
        return self.request(method, f"/api/v2/sites/{self.site_id}{path}", json=json, params=params)

    def get_paged(self, path: str, page_size: int = 100) -> list[dict[str, Any]]:
        """Fetch all pages of a site-scoped list endpoint."""
        items: list[dict[str, Any]] = []
        page = 1
        while True:
            result = self.site_request("GET", path, params={"currentPage": page, "currentPageSize": page_size}) or {}
            data = result.get("data") or []
            items.extend(data)
            total = int(result.get("totalRows", len(items)))
            if not data or len(items) >= total:
                return items
            page += 1

    # -- session ---------------------------------------------------------

    def login(self) -> None:
        info = self._result(self._send("GET", self.url + "/api/info"), "GET /api/info")
        self.cid = info["omadacId"]
        resp = self._send("POST", f"{self.url}/{self.cid}/api/v2/login",
                          json={"username": self.username, "password": self.password})
        token = (self._result(resp, "login") or {}).get("token")
        if not token:
            raise OmadaError("login: no token in response")
        self.session.headers["Csrf-Token"] = token
        sites = self.request("GET", "/api/v2/sites", params={"currentPage": 1, "currentPageSize": 1000}) or {}
        for s in sites.get("data") or []:
            if s.get("name") == self.site:
                self.site_id = s["id"]
                return
        raise OmadaError(f"site {self.site!r} not found")

    def logout(self) -> None:
        if self.cid is None:
            return
        try:
            self._send("POST", f"{self.url}/{self.cid}/api/v2/logout")
        except OmadaError:
            pass
        finally:
            self.cid = None
            self.session.close()
