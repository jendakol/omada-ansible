"""Minimal Omada controller API v2 client (one session per run)."""

import time
from typing import Any

import requests


class OmadaError(Exception):
    def __init__(self, message: str, status: int | None = None, error_code: int | None = None):
        super().__init__(message)
        self.status = status
        self.error_code = error_code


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
