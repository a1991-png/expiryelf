"""HTTP(S) uptime + SSL expiry + domain (RDAP) expiry checker.

Stdlib only. Connects to the SSRF-validated IP directly (IP pinning) and
uses the hostname for Host / TLS SNI / certificate verification, so DNS
cannot be rebound between validation and connect. Redirects are followed
manually (max 5) with full re-validation of every hop. Response bodies are
capped and discarded; only status, timing and certificate metadata are kept.
"""
from __future__ import annotations

import http.client
import json
import socket
import ssl
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from urllib.parse import urljoin

from .ssrf import UnsafeURLError, ValidatedURL, validate_url

USER_AGENT = "ExpiryElf-Monitor/0.1 (+https://example.com/bot)"
MAX_REDIRECTS = 5
MAX_BODY_BYTES = 64 * 1024
DEFAULT_TIMEOUT = 10.0

# Two-label public suffixes we special-case for registrable-domain extraction.
# (A full public-suffix list is out of scope for the MVP; RDAP lookups for
# other multi-label suffixes may query one label too deep and simply return
# no expiry, which is a safe failure.)
_MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "com.au", "net.au", "co.nz", "com.br",
    "com.cn", "net.cn", "org.cn", "com.tw", "com.hk", "co.jp", "co.kr",
    "com.sg", "com.mx", "co.in", "com.ar", "co.za",
}


@dataclass
class CheckResult:
    url: str
    ok: bool
    status_code: int | None = None
    response_ms: int | None = None
    final_url: str | None = None
    error: str | None = None
    ssl_expires_at: str | None = None  # ISO 8601 UTC
    ssl_days_left: int | None = None
    domain_expires_at: str | None = None
    domain_days_left: int | None = None
    checked_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict:
        return asdict(self)


def registrable_domain(hostname: str) -> str:
    labels = hostname.rstrip(".").lower().split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in _MULTI_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _parse_cert_time(value: str) -> datetime:
    # e.g. 'Jun  1 12:00:00 2027 GMT'
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)


def _single_request(v: ValidatedURL, timeout: float):
    """One HTTP request to a pinned IP. Returns (status, headers, ssl_expiry)."""
    ip = v.ips[0]
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    raw = socket.socket(family, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    ssl_expiry = None
    try:
        raw.connect((ip, v.port))
        sock = raw
        if v.is_https:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw, server_hostname=v.hostname)
            cert = sock.getpeercert()
            if cert and cert.get("notAfter"):
                ssl_expiry = _parse_cert_time(cert["notAfter"])
        conn = http.client.HTTPConnection(v.hostname, v.port, timeout=timeout)
        conn.sock = sock  # pre-connected (and TLS-wrapped) pinned socket
        host_header = v.hostname if ":" not in v.hostname else f"[{v.hostname}]"
        conn.request(
            "GET",
            v.path_and_query,
            headers={
                "Host": host_header,
                "User-Agent": USER_AGENT,
                "Accept": "*/*",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        resp.read(MAX_BODY_BYTES)  # capped; body is discarded
        headers = {k.lower(): val for k, val in resp.getheaders()}
        status = resp.status
        conn.close()
        return status, headers, ssl_expiry
    finally:
        try:
            raw.close()
        except OSError:
            pass


def check_url(url: str, timeout: float = DEFAULT_TIMEOUT, resolver=None,
              transport=None) -> CheckResult:
    """Check one URL. `transport(validated, timeout)` is injectable for tests."""
    start = time.monotonic()
    current = url
    ssl_expiry = None
    try:
        for hop in range(MAX_REDIRECTS + 1):
            v = validate_url(current, resolver=resolver) if resolver else validate_url(current)
            if transport is not None:
                status, headers, hop_ssl = transport(v, timeout)
            else:
                status, headers, hop_ssl = _single_request(v, timeout)
            if hop_ssl is not None:
                ssl_expiry = hop_ssl
            if status in (301, 302, 303, 307, 308) and headers.get("location"):
                if hop == MAX_REDIRECTS:
                    return CheckResult(url=url, ok=False, status_code=status,
                                       error="too many redirects", final_url=current,
                                       response_ms=int((time.monotonic() - start) * 1000))
                current = urljoin(current, headers["location"])
                continue  # loop re-validates the redirect target (SSRF)
            ms = int((time.monotonic() - start) * 1000)
            result = CheckResult(
                url=url, ok=200 <= status < 400, status_code=status,
                response_ms=ms, final_url=current,
                error=None if 200 <= status < 400 else f"HTTP {status}",
            )
            if ssl_expiry is not None:
                result.ssl_expires_at = ssl_expiry.isoformat()
                result.ssl_days_left = (ssl_expiry - datetime.now(timezone.utc)).days
            return result
    except UnsafeURLError as exc:
        return CheckResult(url=url, ok=False, error=f"blocked: {exc}",
                           response_ms=int((time.monotonic() - start) * 1000))
    except ssl.SSLCertVerificationError as exc:
        return CheckResult(url=url, ok=False, error=f"TLS certificate error: {exc.verify_message or exc}",
                           response_ms=int((time.monotonic() - start) * 1000))
    except (socket.timeout, TimeoutError):
        return CheckResult(url=url, ok=False, error="timeout",
                           response_ms=int((time.monotonic() - start) * 1000))
    except (OSError, http.client.HTTPException) as exc:
        return CheckResult(url=url, ok=False, error=f"{type(exc).__name__}: {exc}",
                           response_ms=int((time.monotonic() - start) * 1000))
    return CheckResult(url=url, ok=False, error="unreachable code path")


def parse_rdap_expiry(payload: dict) -> datetime | None:
    for event in payload.get("events", []) or []:
        if event.get("eventAction") in ("expiration", "expiry"):
            raw = event.get("eventDate", "")
            try:
                return datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                return None
    return None


def check_domain_expiry(hostname: str, timeout: float = DEFAULT_TIMEOUT,
                        fetch=None) -> datetime | None:
    """RDAP lookup via rdap.org bootstrap. Returns expiry or None.

    `fetch(url) -> dict` is injectable for tests. The default fetch reuses
    check_url's SSRF-safe transport path by validating rdap.org first.
    """
    domain = registrable_domain(hostname)
    if "." not in domain:
        return None
    url = f"https://rdap.org/domain/{domain}"
    if fetch is not None:
        payload = fetch(url)
    else:
        payload = _fetch_json(url, timeout)
    if not payload:
        return None
    return parse_rdap_expiry(payload)


def _fetch_json(url: str, timeout: float) -> dict | None:
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        v = validate_url(current)
        ip = v.ips[0]
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        raw = socket.socket(family, socket.SOCK_STREAM)
        raw.settimeout(timeout)
        try:
            raw.connect((ip, v.port))
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw, server_hostname=v.hostname)
            conn = http.client.HTTPConnection(v.hostname, v.port, timeout=timeout)
            conn.sock = sock
            conn.request("GET", v.path_and_query, headers={
                "Host": v.hostname, "User-Agent": USER_AGENT,
                "Accept": "application/rdap+json, application/json",
                "Connection": "close",
            })
            resp = conn.getresponse()
            body = resp.read(256 * 1024)
            headers = {k.lower(): val for k, val in resp.getheaders()}
            status = resp.status
            conn.close()
        finally:
            try:
                raw.close()
            except OSError:
                pass
        if status in (301, 302, 303, 307, 308) and headers.get("location"):
            current = urljoin(current, headers["location"])
            continue
        if status != 200:
            return None
        try:
            return json.loads(body.decode("utf-8", "replace"))
        except (ValueError, UnicodeDecodeError):
            return None
    return None


def full_check(url: str, timeout: float = DEFAULT_TIMEOUT, resolver=None,
               transport=None, rdap_fetch=None, with_domain: bool = True) -> CheckResult:
    result = check_url(url, timeout=timeout, resolver=resolver, transport=transport)
    if with_domain:
        try:
            from urllib.parse import urlsplit
            host = urlsplit(url).hostname or ""
            expiry = check_domain_expiry(host, timeout=timeout, fetch=rdap_fetch)
            if expiry is not None:
                result.domain_expires_at = expiry.isoformat()
                result.domain_days_left = (expiry - datetime.now(timezone.utc)).days
        except Exception:
            pass  # domain expiry is best-effort; never fail the uptime check
    return result
