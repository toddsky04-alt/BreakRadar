"""Safe, dependency-free HTTP client with cross-origin auth stripping and bounded retry."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from breakradar import __version__

SENSITIVE_HEADERS = {"authorization", "cookie", "proxy-authorization", "x-api-key"}
USER_AGENT = f"BreakRadar/{__version__} (+https://github.com/toddsky04-alt/BreakRadar)"


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip sensitive authentication headers when redirected across origins."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        old_origin = _origin(req.full_url)
        new_origin = _origin(new_req.full_url)
        if old_origin != new_origin:
            for h in list(new_req.headers.keys()):
                if h.lower() in SENSITIVE_HEADERS:
                    del new_req.headers[h]
            for h in list(new_req.unredirected_hdrs.keys()):
                if h.lower() in SENSITIVE_HEADERS:
                    del new_req.unredirected_hdrs[h]
        return new_req


def _origin(url: str) -> tuple[str, str, int]:
    p = urllib.parse.urlsplit(url)
    scheme = p.scheme.lower()
    host = (p.hostname or "").lower()
    port = p.port or (443 if scheme == "https" else 80)
    return (scheme, host, port)


class HttpClient:
    """Thread-safe JSON HTTP client with bounded retries and in-memory GET cache."""

    def __init__(self, timeout: int = 12, max_retries: int = 2) -> None:
        self.timeout = timeout
        self.max_retries = max_retries
        self._opener = urllib.request.build_opener(_SafeRedirectHandler())
        self._cache: dict[str, Any] = {}
        self._lock = threading.Lock()

    def get_json(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        use_cache: bool = True,
    ) -> Any:
        if use_cache:
            with self._lock:
                if url in self._cache:
                    return self._cache[url]
        data = self._request_json("GET", url, payload=None, headers=headers)
        if use_cache:
            with self._lock:
                self._cache[url] = data
        return data

    def post_json(
        self,
        url: str,
        payload: Any,
        headers: dict[str, str] | None = None,
    ) -> Any:
        return self._request_json("POST", url, payload=payload, headers=headers)

    def _request_json(
        self,
        method: str,
        url: str,
        payload: Any = None,
        headers: dict[str, str] | None = None,
    ) -> Any:
        req_headers: dict[str, str] = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
        }
        if headers:
            # Case-insensitive dedup of headers (e.g., Content-Type)
            seen_lower = {k.lower(): k for k in req_headers}
            for k, v in headers.items():
                if not v:
                    continue
                low = k.lower()
                if low in seen_lower:
                    del req_headers[seen_lower[low]]
                req_headers[k] = v
                seen_lower[low] = k

        body_bytes: bytes | None = None
        if payload is not None:
            body_bytes = json.dumps(payload).encode("utf-8")
            if not any(k.lower() == "content-type" for k in req_headers):
                req_headers["Content-Type"] = "application/json"

        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method)
            try:
                with self._opener.open(req, timeout=self.timeout) as resp:
                    raw = resp.read().decode("utf-8", errors="replace")
                    if not raw.strip():
                        return {}
                    return json.loads(raw)
            except urllib.error.HTTPError as exc:
                last_err = exc
                if exc.code in (429, 502, 503, 504) and attempt < self.max_retries:
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    delay = min(float(retry_after), 8.0) if (retry_after and retry_after.isdigit()) else (1.0 * (2**attempt))
                    time.sleep(delay)
                    continue
                raise
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
                last_err = exc
                if attempt < self.max_retries:
                    time.sleep(0.6 * (attempt + 1))
                    continue
                raise

        if last_err:
            raise last_err
        return {}
