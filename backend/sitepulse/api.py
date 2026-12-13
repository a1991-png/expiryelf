"""Minimal JSON API (Lambda handler + local dev server share this logic).

Routes:
  GET  /api/health
  POST /api/check      {url}  -> public one-off SSL/domain/uptime check
                                 (no email; rate-limited, result cached)
  POST /api/signup     {email, url, owns_site: true}  -> creates free user + monitor
  POST /api/monitors   {email, url, owns_site: true}  -> add monitor (tier limit)
  GET  /api/monitors?email=...                        -> disabled until auth
  POST /api/delete     {email}                        -> disabled until auth

MVP auth note: email-only identification is a stub for validation, so the
read/delete routes stay disabled (403) until magic-link login (SES) proves
mailbox ownership — otherwise anyone who knows an email could list or erase
that user's monitors. Erasure requests are handled manually via the contact
address in the Privacy Policy in the meantime. Signup already requires the
user to attest they own or are authorized to monitor the URL (owns_site),
which is also stated in the Terms.
"""
from __future__ import annotations

import json
import re
import time
from collections import defaultdict, deque

from .alerts import TIERS
from .ssrf import UnsafeURLError, validate_url
from .store import get_store

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# --- Public checker (/api/check) abuse controls ---------------------------
# This endpoint makes outbound requests to user-supplied URLs, so it is the
# most abusable surface we have. Defence in depth:
#   1. Same SSRF guard as monitors (public IPs only, ports 80/443, IP
#      pinning, redirect re-validation) via checker.full_check.
#   2. Per-IP sliding-window limit below (best-effort in-process; Lambda
#      containers are recycled, so ALSO set API Gateway throttling on the
#      route at deploy time — see launch/README.md).
#   3. Per-URL result cache: repeat checks of the same URL within the TTL
#      return the cached result and make no outbound request, which blunts
#      using us to hammer a single target.
#   4. Short timeout; response body capped/discarded by the checker.
CHECK_RATE_LIMIT = 10          # checks per IP per window
CHECK_RATE_WINDOW = 60         # seconds
CHECK_CACHE_TTL = 600          # seconds
CHECK_TIMEOUT = 8.0            # seconds (checker + RDAP share the budget)
_check_hits: dict[str, deque] = defaultdict(deque)
_check_cache: dict[str, tuple[float, dict]] = {}


def _check_rate_limited(client_ip: str, now: float) -> bool:
    hits = _check_hits[client_ip or "unknown"]
    while hits and hits[0] <= now - CHECK_RATE_WINDOW:
        hits.popleft()
    if len(hits) >= CHECK_RATE_LIMIT:
        return True
    hits.append(now)
    return False


def _public_check(url: str, client_ip: str, check_fn=None, now=None) -> dict:
    now = time.time() if now is None else now
    if _check_rate_limited(client_ip, now):
        return _resp(429, {"error": "Too many checks. Please wait a minute "
                                    "and try again."})
    cached = _check_cache.get(url)
    if cached and cached[0] > now - CHECK_CACHE_TTL:
        return _resp(200, {**cached[1], "cached": True})
    if check_fn is None:
        from .checker import full_check
        check_fn = lambda u: full_check(u, timeout=CHECK_TIMEOUT)  # noqa: E731
    result = check_fn(url)
    if result.error and result.error.startswith("blocked:"):
        # SSRF guard refused (private/internal/non-standard target).
        return _resp(400, {"error": "That URL can't be checked. Only "
                                    "public http(s) sites on standard "
                                    "ports are supported."})
    body = {
        "url": result.url,
        "ok": result.ok,
        "status_code": result.status_code,
        "response_ms": result.response_ms,
        "error": result.error,
        "ssl_expires_at": result.ssl_expires_at,
        "ssl_days_left": result.ssl_days_left,
        "domain_expires_at": result.domain_expires_at,
        "domain_days_left": result.domain_days_left,
        "checked_at": result.checked_at,
        "cached": False,
    }
    _check_cache[url] = (now, body)
    return _resp(200, body)


def _resp(status: int, body: dict) -> dict:
    return {"statusCode": status,
            "headers": {"Content-Type": "application/json",
                        "Access-Control-Allow-Origin": "*"},
            "body": json.dumps(body)}


def _add_monitor(store, email: str, url: str, owns_site) -> dict:
    if owns_site is not True:
        return _resp(400, {"error": "You must confirm you own this site or are "
                                    "authorized to monitor it."})
    try:
        validate_url(url)  # SSRF guard runs before anything is stored
    except UnsafeURLError as exc:
        return _resp(400, {"error": f"URL not accepted: {exc}"})
    user = store.upsert_user(email)
    tier = TIERS.get(user.get("tier", "free"), TIERS["free"])
    existing = store.list_monitors(email)
    if any(m["url"] == url for m in existing):
        return _resp(409, {"error": "That URL is already monitored."})
    if len(existing) >= tier["max_monitors"]:
        return _resp(403, {"error": f"Plan limit reached ({tier['max_monitors']} "
                                    "monitors). Upgrade to add more."})
    monitor = store.create_monitor(email, url, tier["interval_seconds"])
    return _resp(201, {"monitor": {k: monitor[k] for k in
                                   ("id", "url", "interval_seconds")},
                       "tier": user.get("tier", "free")})


def handle(method: str, path: str, query: dict, body: dict, store=None,
           client_ip: str = "", check_fn=None) -> dict:
    store = store or get_store()
    if method == "GET" and path == "/api/health":
        return _resp(200, {"ok": True, "service": "expiryelf"})
    if method == "POST" and path == "/api/check":
        url = str(body.get("url", "")).strip()
        if not url:
            return _resp(400, {"error": "URL required."})
        if "://" not in url:
            url = "https://" + url
        if len(url) > 2048:
            return _resp(400, {"error": "URL too long."})
        return _public_check(url, client_ip, check_fn=check_fn)
    if method == "POST" and path in ("/api/signup", "/api/monitors"):
        email = str(body.get("email", "")).strip().lower()
        url = str(body.get("url", "")).strip()
        if not EMAIL_RE.match(email):
            return _resp(400, {"error": "Valid email required."})
        if not url:
            return _resp(400, {"error": "URL required."})
        if "://" not in url:
            url = "https://" + url
        return _add_monitor(store, email, url, body.get("owns_site"))
    if (method == "GET" and path == "/api/monitors") or (
            method == "POST" and path == "/api/delete"):
        # No mailbox-ownership proof yet: an email address alone must not
        # unlock listing or erasing someone else's monitors. Re-enable
        # behind magic-link auth; handle erasure requests manually meanwhile.
        return _resp(403, {"error": "Account access requires email "
                                    "verification, which is not enabled yet. "
                                    "Contact us via the Privacy Policy page "
                                    "for data export or deletion."})
    return _resp(404, {"error": "not found"})


def lambda_handler(event, _context=None):
    """API Gateway HTTP API (payload format 2.0) entry point."""
    http = event.get("requestContext", {}).get("http", {})
    method = http.get("method", "GET")
    client_ip = http.get("sourceIp", "")
    path = event.get("rawPath", "/")
    query = event.get("queryStringParameters") or {}
    try:
        body = json.loads(event.get("body") or "{}")
    except ValueError:
        body = {}
    return handle(method, path, query, body, client_ip=client_ip)
