"""Minimal Omada controller API v2 client (one session per run)."""

import time
from typing import Any, Dict, List, Optional

import requests


class OmadaError(Exception):
    def __init__(self, message: str, status: Optional[int] = None, error_code: Optional[int] = None):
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
        self.cid = None  # type: Optional[str]
        self.site_id = None  # type: Optional[str]

    def __enter__(self) -> "OmadaClient":
        self.login()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.logout()

    # -- low level -------------------------------------------------------

    def _send(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        attempts = self.retries if method == "GET" else 1
        last = None  # type: Optional[Exception]
        for i in range(attempts):
            try:
                resp = self.session.request(method, url, timeout=self.timeout, **kwargs)
                if resp.status_code >= 500 and i + 1 < attempts:
                    last = OmadaError("HTTP %d" % resp.status_code, resp.status_code)
                else:
                    return resp
            except requests.RequestException as e:
                last = e
            time.sleep(self.retry_delay)
        raise OmadaError("%s %s failed: %s" % (method, url, last))

    def _result(self, resp: requests.Response, what: str) -> Any:
        try:
            body = resp.json()
        except ValueError:
            raise OmadaError("%s: HTTP %d, non-JSON response" % (what, resp.status_code), resp.status_code)
        code = body.get("errorCode", 0)
        if resp.status_code >= 400 or code != 0:
            raise OmadaError("%s: HTTP %d, errorCode %s: %s" % (what, resp.status_code, code, body.get("msg", "")),
                             resp.status_code, code)
        return body.get("result")

    def request(self, method: str, path: str, json: Any = None, params: Optional[Dict[str, Any]] = None) -> Any:
        """Call a controller-scoped path (`/api/v2/...` under the omadacId)."""
        if self.cid is None:
            raise OmadaError("not logged in")
        url = "%s/%s%s" % (self.url, self.cid, path)
        resp = self._send(method, url, json=json, params=params)
        return self._result(resp, "%s %s" % (method, path))

    def site_request(self, method: str, path: str, json: Any = None, params: Optional[Dict[str, Any]] = None) -> Any:
        return self.request(method, "/api/v2/sites/%s%s" % (self.site_id, path), json=json, params=params)

    def get_paged(self, path: str, page_size: int = 100) -> List[Dict[str, Any]]:
        """Fetch all pages of a site-scoped list endpoint."""
        items = []  # type: List[Dict[str, Any]]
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
        resp = self._send("POST", "%s/%s/api/v2/login" % (self.url, self.cid),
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
        raise OmadaError("site %r not found" % self.site)

    def logout(self) -> None:
        if self.cid is None:
            return
        try:
            self._send("POST", "%s/%s/api/v2/logout" % (self.url, self.cid))
        except OmadaError:
            pass
        finally:
            self.cid = None
            self.session.close()
