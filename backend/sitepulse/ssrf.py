"""SSRF / anti-abuse guard for user-supplied monitor URLs.

Rules (deliberately strict; a monitoring service is an SSRF cannon if not):
- Only http:// and https:// schemes.
- No embedded credentials (user:pass@host).
- Only ports 80 (http) and 443 (https). Custom ports are rejected so the
  checker can never be aimed at internal services on odd ports.
- Hostname must resolve, and EVERY resolved address must be a globally
  routable unicast IP. Private, loopback, link-local (incl. cloud metadata
  169.254.169.254), CGNAT, multicast, reserved and unspecified addresses
  are rejected. If DNS returns a mix of public and private addresses the
  whole URL is rejected (rebinding / split-horizon trick).
- IP literals are validated the same way.
- The checker connects to a validated IP directly (IP pinning) while using
  the original hostname for the Host header and TLS SNI/certificate
  verification, which closes the DNS-rebinding TOCTOU window between
  validation and connect.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

ALLOWED_PORTS = {"http": 80, "https": 443}
MAX_URL_LENGTH = 2048


class UnsafeURLError(ValueError):
    """Raised when a URL fails SSRF validation."""


@dataclass(frozen=True)
class ValidatedURL:
    url: str
    scheme: str
    hostname: str
    port: int
    path_and_query: str
    ips: tuple[str, ...]  # validated, globally routable addresses

    @property
    def is_https(self) -> bool:
        return self.scheme == "https"


def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    # is_global is the strictest single check: it excludes private,
    # loopback, link-local, CGNAT (100.64/10), multicast, reserved,
    # documentation (TEST-NET) and unspecified ranges.
    return bool(ip.is_global) and not ip.is_multicast


def default_resolver(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, proto=socket.IPPROTO_TCP)
    seen: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.append(ip)
    return seen


def validate_url(url: str, resolver=default_resolver) -> ValidatedURL:
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        raise UnsafeURLError("URL is empty or too long")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in url):
        raise UnsafeURLError("URL contains control characters")

    parts = urlsplit(url.strip())
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_PORTS:
        raise UnsafeURLError(f"scheme not allowed: {scheme or '(none)'}")
    if parts.username or parts.password:
        raise UnsafeURLError("URLs with embedded credentials are not allowed")

    hostname = parts.hostname
    if not hostname:
        raise UnsafeURLError("URL has no hostname")
    hostname = hostname.rstrip(".").lower()
    if hostname in ("localhost",) or hostname.endswith((".localhost", ".local", ".internal", ".intranet", ".home", ".corp", ".lan")):
        raise UnsafeURLError("internal hostname not allowed")
    try:
        hostname_ascii = hostname.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        raise UnsafeURLError("invalid hostname")

    try:
        port = parts.port
    except ValueError:
        raise UnsafeURLError("invalid port")
    expected = ALLOWED_PORTS[scheme]
    if port is not None and port != expected:
        raise UnsafeURLError(f"only port {expected} is allowed for {scheme}")
    port = expected

    # Resolve (or validate literal) and require every address to be public.
    try:
        ipaddress.ip_address(hostname_ascii)
        ips = [hostname_ascii]
    except ValueError:
        try:
            ips = resolver(hostname_ascii, port)
        except (socket.gaierror, UnicodeError) as exc:
            raise UnsafeURLError(f"DNS resolution failed: {exc}") from exc
    if not ips:
        raise UnsafeURLError("hostname did not resolve")
    for ip in ips:
        if not _is_public_ip(ip):
            raise UnsafeURLError(f"hostname resolves to a non-public address: {ip}")

    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return ValidatedURL(
        url=url.strip(),
        scheme=scheme,
        hostname=hostname_ascii,
        port=port,
        path_and_query=path,
        ips=tuple(ips),
    )
