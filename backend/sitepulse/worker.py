"""Scheduler worker: runs due checks, applies alert logic, sends email.

Invoked every minute by EventBridge Scheduler. Each invocation:
1. Queries monitors whose next_check_at <= now (GSI1).
2. Checks them concurrently (bounded thread pool; each check is I/O-bound).
3. Domain/RDAP expiry is refreshed at most once per day per monitor
   (cached in monitor state) to be polite to registries and save time.
4. Sends alert emails via SES (or prints locally when SES is not configured).
5. Reschedules each monitor with tier interval + down-state backoff.
"""
from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

from .alerts import MonitorState, alert_email, evaluate, next_interval_seconds
from .checker import check_domain_expiry, check_url
from .store import get_store


def send_email(to: str, subject: str, body: str):
    sender = os.environ.get("SITEPULSE_FROM_EMAIL")
    if not sender:
        print(f"[local email] to={to} subject={subject}\n{body}")
        return
    import boto3  # Lambda runtime
    boto3.client("ses").send_email(
        Source=sender, Destination={"ToAddresses": [to]},
        Message={"Subject": {"Data": subject}, "Body": {"Text": {"Data": body}}})


def _domain_due(monitor: dict, now: datetime) -> bool:
    last = monitor.get("domain_checked_at")
    if not last:
        return True
    try:
        return now - datetime.fromisoformat(last) >= timedelta(days=1)
    except ValueError:
        return True


def run_once(store=None, now: datetime | None = None, check=check_url,
             domain_check=check_domain_expiry, mailer=send_email) -> dict:
    store = store or get_store()
    now = now or datetime.now(timezone.utc)
    now_iso = now.isoformat()
    due = store.due_monitors(now_iso)
    sent = 0

    def process(monitor):
        result = check(monitor["url"])
        updates = {}
        if _domain_due(monitor, now):
            try:
                from urllib.parse import urlsplit
                expiry = domain_check(urlsplit(monitor["url"]).hostname or "")
            except Exception:
                expiry = None
            updates["domain_checked_at"] = now_iso
            if expiry is not None:
                updates["domain_expires_at"] = expiry.isoformat()
        domain_expiry = updates.get("domain_expires_at") or monitor.get("domain_expires_at")
        if domain_expiry:
            result.domain_expires_at = domain_expiry
            result.domain_days_left = (
                datetime.fromisoformat(domain_expiry) - now).days

        state = MonitorState.from_dict(monitor.get("state"))
        alerts = evaluate(state, result, now_iso)
        for alert in alerts:
            subject, body = alert_email(alert)
            mailer(monitor["email"], subject, body)
        interval = next_interval_seconds(
            int(monitor.get("interval_seconds", 300)), state)
        updates["state"] = state.to_dict()
        updates["next_check_at"] = (now + timedelta(seconds=interval)).isoformat()
        updates["last_result"] = result.to_dict()
        try:
            store.update_monitor(monitor["id"], email=monitor["email"], **updates)
        except TypeError:
            store.update_monitor(monitor["id"], **updates)
        # History sampling keeps DynamoDB writes (the main cost at scale)
        # down: record failures/alerts always, successes once an hour.
        if alerts or not result.ok or now.minute == 0:
            store.record_check(monitor["id"], result.to_dict())
        return len(alerts)

    if due:
        with ThreadPoolExecutor(max_workers=min(32, len(due))) as pool:
            sent = sum(pool.map(process, due))
    return {"checked": len(due), "alerts_sent": sent}


def lambda_handler(_event, _context=None):
    return run_once()
