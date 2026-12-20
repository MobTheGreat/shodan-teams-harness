"""Minimal Shodan REST client limited to passive, read-only endpoints.

Only the paths in _ALLOWED can be called. On-demand scanning (/shodan/scan)
and anything else that would make Shodan touch a host is refused before a
request is sent. The API key never appears in raised error messages.
"""

from __future__ import annotations

import os
import re
import time
from typing import Any, Callable

import requests

def base_url() -> str:
    """Placeholder by default. Set SHODAN_API_BASE to the real API address before a live run."""
    return os.environ.get("SHODAN_API_BASE", "https://api.example.com").rstrip("/")

_ALLOWED = [
    re.compile(r"^/api-info$"),
    re.compile(r"^/shodan/alert/info$"),
    re.compile(r"^/shodan/host/count$"),
    re.compile(r"^/shodan/host/search$"),
    re.compile(r"^/shodan/host/[0-9A-Fa-f:.]+$"),
    re.compile(r"^/dns/domain/[A-Za-z0-9.-]+$"),
]

_RETRY_STATUS = {429, 500, 502, 503, 504}


class ShodanError(Exception):
    pass


class NotFound(ShodanError):
    pass


class PassiveOnlyViolation(ShodanError):
    pass


def check_path(path: str) -> None:
    if "scan" in path.lower() or not any(p.match(path) for p in _ALLOWED):
        raise PassiveOnlyViolation(f"path not allowed (passive-only client): {path}")


class ShodanClient:
    def __init__(
        self,
        api_key: str,
        session: requests.Session | None = None,
        min_interval: float = 1.05,
        max_retries: int = 4,
        timeout: float = 60.0,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not api_key:
            raise ShodanError("SHODAN_API_KEY is not set")
        self._key = api_key
        self._session = session or requests.Session()
        self._min_interval = min_interval
        self._max_retries = max_retries
        self._timeout = timeout
        self._sleep = sleep
        self._clock = clock
        self._last_call: float | None = None
        self.calls = 0

    # -- internals ---------------------------------------------------------
    def _redact(self, text: str) -> str:
        return text.replace(self._key, "***") if self._key else text

    def _throttle(self) -> None:
        if self._last_call is not None:
            wait = self._min_interval - (self._clock() - self._last_call)
            if wait > 0:
                self._sleep(wait)
        self._last_call = self._clock()

    def _get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        check_path(path)
        query = dict(params or {})
        query["key"] = self._key
        attempt = 0
        while True:
            self._throttle()
            self.calls += 1
            try:
                resp = self._session.get(base_url() + path, params=query, timeout=self._timeout)
            except requests.RequestException as exc:
                if attempt < self._max_retries:
                    attempt += 1
                    self._sleep(2 ** attempt)
                    continue
                raise ShodanError(self._redact(f"network error on {path}: {exc}")) from None
            if resp.status_code in _RETRY_STATUS and attempt < self._max_retries:
                attempt += 1
                self._sleep(2 ** attempt)
                continue
            if resp.status_code == 404:
                raise NotFound(path)
            if resp.status_code == 401:
                raise ShodanError("Shodan rejected the API key (HTTP 401)")
            try:
                body = resp.json()
            except ValueError:
                body = None
            if resp.status_code != 200:
                msg = body.get("error") if isinstance(body, dict) else resp.text[:200]
                raise ShodanError(self._redact(f"HTTP {resp.status_code} on {path}: {msg}"))
            if isinstance(body, dict) and "error" in body and len(body) == 1:
                err = str(body["error"])
                if "no information available" in err.lower():
                    raise NotFound(path)
                raise ShodanError(self._redact(f"{path}: {err}"))
            return body

    # -- passive endpoints -------------------------------------------------
    def api_info(self) -> dict:
        return self._get("/api-info")

    def alerts(self) -> list[dict]:
        body = self._get("/shodan/alert/info")
        return body if isinstance(body, list) else []

    def host(self, ip: str) -> dict:
        return self._get(f"/shodan/host/{ip}")

    def count(self, query: str) -> int:
        """Total results for a query. Does not use query credits."""
        body = self._get("/shodan/host/count", {"query": query})
        return int(body.get("total", 0))

    def dns_domain(self, domain: str, page: int = 1) -> dict:
        """Subdomains and DNS records Shodan knows for a domain. 1 query credit per page."""
        return self._get(f"/dns/domain/{domain}", {"page": page})

    def search(self, query: str, page: int = 1) -> dict:
        """One page (100 hosts) of results. Uses 1 query credit per page."""
        return self._get("/shodan/host/search", {"query": query, "page": page, "minify": "true"})
