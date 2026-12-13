"""Alert state machine: transitions only, no spam, exponential backoff.

- A monitor must fail CONFIRM_FAILURES checks in a row before it is declared
  DOWN (one network blip never pages anyone).
- Alerts fire only on up->down and down->up transitions.
- SSL / domain expiry warnings fire once per threshold (30/14/7/1 days)
  per expiry date; if the cert/domain is renewed (expiry date moves), the
  threshold set resets.
- While DOWN, the check interval backs off exponentially (base, 2x, 4x,
  ... capped at 60 min) to save cost and avoid hammering a dead site.
  Recovery is still detected within at most one backoff interval.
"""
from __future__ import annotations

from dataclasses import dataclass, field

CONFIRM_FAILURES = 2
EXPIRY_THRESHOLDS = (30, 14, 7, 1)
MAX_BACKOFF_SECONDS = 3600

TIERS = {
    "free": {"max_monitors": 3, "interval_seconds": 300, "price_usd": 0},
    "paid": {"max_monitors": 50, "interval_seconds": 60, "price_usd": 5},
}


@dataclass
class MonitorState:
    status: str = "unknown"  # unknown | up | down
    consecutive_failures: int = 0
    down_since: str | None = None
    ssl_expiry_seen: str | None = None
    ssl_warned: list = field(default_factory=list)
    domain_expiry_seen: str | None = None
    domain_warned: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "consecutive_failures": self.consecutive_failures,
            "down_since": self.down_since,
            "ssl_expiry_seen": self.ssl_expiry_seen,
            "ssl_warned": list(self.ssl_warned),
            "domain_expiry_seen": self.domain_expiry_seen,
            "domain_warned": list(self.domain_warned),
        }

    @classmethod
    def from_dict(cls, d: dict | None) -> "MonitorState":
        if not d:
            return cls()
        return cls(
            status=d.get("status", "unknown"),
            consecutive_failures=int(d.get("consecutive_failures", 0)),
            down_since=d.get("down_since"),
            ssl_expiry_seen=d.get("ssl_expiry_seen"),
            ssl_warned=list(d.get("ssl_warned", [])),
            domain_expiry_seen=d.get("domain_expiry_seen"),
            domain_warned=list(d.get("domain_warned", [])),
        )


def next_interval_seconds(base_interval: int, state: MonitorState) -> int:
    if state.status != "down":
        return base_interval
    extra = max(0, state.consecutive_failures - CONFIRM_FAILURES)
    return min(MAX_BACKOFF_SECONDS, base_interval * (2 ** extra))


def _expiry_alerts(kind: str, days_left, expires_at, seen_attr, warned_attr,
                   state: MonitorState, url: str) -> list[dict]:
    if days_left is None or expires_at is None:
        return []
    if getattr(state, seen_attr) != expires_at:
        setattr(state, seen_attr, expires_at)
        setattr(state, warned_attr, [])
    warned = getattr(state, warned_attr)
    crossed = [t for t in EXPIRY_THRESHOLDS
               if days_left <= t and t not in warned]
    if not crossed:
        return []
    warned.extend(crossed)  # all crossed thresholds count as warned
    return [{
        "type": f"{kind}_expiring",
        "url": url,
        "days_left": days_left,
        "expires_at": expires_at,
        "threshold": min(crossed),  # one warning, at the tightest threshold
    }]


def evaluate(state: MonitorState, result, now_iso: str) -> list[dict]:
    """Mutates state, returns alerts to send for this check."""
    alerts: list[dict] = []
    if result.ok:
        was_down = state.status == "down"
        state.consecutive_failures = 0
        state.status = "up"
        if was_down:
            alerts.append({
                "type": "recovered", "url": result.url,
                "down_since": state.down_since, "at": now_iso,
                "status_code": result.status_code,
            })
            state.down_since = None
    else:
        state.consecutive_failures += 1
        if state.status != "down" and state.consecutive_failures >= CONFIRM_FAILURES:
            state.status = "down"
            state.down_since = now_iso
            alerts.append({
                "type": "down", "url": result.url, "at": now_iso,
                "error": result.error, "status_code": result.status_code,
            })
    alerts += _expiry_alerts("ssl", result.ssl_days_left, result.ssl_expires_at,
                             "ssl_expiry_seen", "ssl_warned", state, result.url)
    alerts += _expiry_alerts("domain", result.domain_days_left,
                             result.domain_expires_at, "domain_expiry_seen",
                             "domain_warned", state, result.url)
    return alerts


def alert_email(alert: dict) -> tuple[str, str]:
    """(subject, body) for an alert. Plain text, no tracking pixels."""
    t = alert["type"]
    url = alert["url"]
    if t == "down":
        return (f"[ExpiryElf] DOWN: {url}",
                f"Your site appears to be down.\n\nURL: {url}\n"
                f"Detected at: {alert['at']} (UTC)\n"
                f"Error: {alert.get('error') or alert.get('status_code')}\n\n"
                "We confirmed the failure with consecutive checks before "
                "alerting. You'll get one more email when it recovers.\n")
    if t == "recovered":
        return (f"[ExpiryElf] RECOVERED: {url}",
                f"Your site is back up.\n\nURL: {url}\n"
                f"Down since: {alert.get('down_since')} (UTC)\n"
                f"Recovered at: {alert['at']} (UTC)\n")
    if t in ("ssl_expiring", "domain_expiring"):
        what = "SSL certificate" if t == "ssl_expiring" else "domain registration"
        return (f"[ExpiryElf] {what} expires in {alert['days_left']} day(s): {url}",
                f"Your {what} is expiring soon.\n\nURL: {url}\n"
                f"Expires: {alert['expires_at']} (UTC)\n"
                f"Days left: {alert['days_left']}\n\n"
                "Renew it before the expiry date to avoid downtime and "
                "browser warnings.\n")
    return (f"[ExpiryElf] Alert: {url}", str(alert))
