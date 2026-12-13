"""Storage abstraction: local JSON file for dev, DynamoDB in production.

Single-table DynamoDB design (on-demand billing, TTL on check history):
  pk = USER#<email>   sk = PROFILE            -> tier, created_at
  pk = USER#<email>   sk = MONITOR#<id>       -> url, state, next_check_at
  pk = MONITOR#<id>   sk = CHECK#<iso8601>    -> result, ttl (30 days)
GSI1: pk = DUE, sk = next_check_at  (sparse: only active monitors)
The scheduler Lambda queries GSI1 for monitors due in the last minute.
"""
from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import datetime, timezone


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class LocalStore:
    """JSON-file store for local development and tests."""

    def __init__(self, path: str | None = None):
        self.path = path or os.environ.get("SITEPULSE_DB", "sitepulse-local.json")
        self._lock = threading.Lock()
        self._data = {"users": {}, "monitors": {}, "checks": []}
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as fh:
                self._data = json.load(fh)

    def _save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self._data, fh, indent=2)
        os.replace(tmp, self.path)

    def upsert_user(self, email: str, tier: str = "free") -> dict:
        with self._lock:
            user = self._data["users"].setdefault(
                email, {"email": email, "tier": tier, "created_at": _now()})
            self._save()
            return dict(user)

    def get_user(self, email: str) -> dict | None:
        user = self._data["users"].get(email)
        return dict(user) if user else None

    def create_monitor(self, email: str, url: str, interval_seconds: int) -> dict:
        with self._lock:
            monitor = {
                "id": uuid.uuid4().hex[:16], "email": email, "url": url,
                "interval_seconds": interval_seconds, "state": {},
                "created_at": _now(), "next_check_at": _now(), "active": True,
            }
            self._data["monitors"][monitor["id"]] = monitor
            self._save()
            return dict(monitor)

    def list_monitors(self, email: str) -> list[dict]:
        return [dict(m) for m in self._data["monitors"].values()
                if m["email"] == email and m.get("active", True)]

    def due_monitors(self, now_iso: str, limit: int = 500) -> list[dict]:
        due = [dict(m) for m in self._data["monitors"].values()
               if m.get("active", True) and m.get("next_check_at", "") <= now_iso]
        return sorted(due, key=lambda m: m["next_check_at"])[:limit]

    def update_monitor(self, monitor_id: str, **fields):
        with self._lock:
            if monitor_id in self._data["monitors"]:
                self._data["monitors"][monitor_id].update(fields)
                self._save()

    def record_check(self, monitor_id: str, result: dict):
        with self._lock:
            self._data["checks"].append({"monitor_id": monitor_id, **result})
            self._data["checks"] = self._data["checks"][-10000:]
            self._save()

    def delete_user(self, email: str):
        """GDPR erasure: profile, monitors and check history."""
        with self._lock:
            ids = [mid for mid, m in self._data["monitors"].items()
                   if m["email"] == email]
            for mid in ids:
                del self._data["monitors"][mid]
            self._data["checks"] = [c for c in self._data["checks"]
                                    if c["monitor_id"] not in ids]
            self._data["users"].pop(email, None)
            self._save()


class DynamoStore:
    """Production store. boto3 ships with the Lambda runtime."""

    def __init__(self, table_name: str | None = None):
        import boto3  # noqa: PLC0415 - only available/needed on AWS
        self.table = boto3.resource("dynamodb").Table(
            table_name or os.environ["SITEPULSE_TABLE"])

    def upsert_user(self, email: str, tier: str = "free") -> dict:
        self.table.update_item(
            Key={"pk": f"USER#{email}", "sk": "PROFILE"},
            UpdateExpression="SET tier = if_not_exists(tier, :t), "
                             "created_at = if_not_exists(created_at, :c), email = :e",
            ExpressionAttributeValues={":t": tier, ":c": _now(), ":e": email},
        )
        return self.get_user(email)

    def get_user(self, email: str) -> dict | None:
        item = self.table.get_item(
            Key={"pk": f"USER#{email}", "sk": "PROFILE"}).get("Item")
        return dict(item) if item else None

    def create_monitor(self, email: str, url: str, interval_seconds: int) -> dict:
        monitor = {
            "id": uuid.uuid4().hex[:16], "email": email, "url": url,
            "interval_seconds": interval_seconds, "state": {},
            "created_at": _now(), "next_check_at": _now(), "active": True,
        }
        self.table.put_item(Item={
            "pk": f"USER#{email}", "sk": f"MONITOR#{monitor['id']}",
            "gsi1pk": "DUE", "gsi1sk": monitor["next_check_at"], **monitor})
        return monitor

    def list_monitors(self, email: str) -> list[dict]:
        from boto3.dynamodb.conditions import Key
        resp = self.table.query(
            KeyConditionExpression=Key("pk").eq(f"USER#{email}")
            & Key("sk").begins_with("MONITOR#"))
        return [dict(i) for i in resp.get("Items", []) if i.get("active", True)]

    def due_monitors(self, now_iso: str, limit: int = 500) -> list[dict]:
        from boto3.dynamodb.conditions import Key
        resp = self.table.query(
            IndexName="gsi1",
            KeyConditionExpression=Key("gsi1pk").eq("DUE")
            & Key("gsi1sk").lte(now_iso),
            Limit=limit)
        return [dict(i) for i in resp.get("Items", [])]

    def update_monitor(self, monitor_id: str, email: str | None = None, **fields):
        if "next_check_at" in fields:
            fields["gsi1sk"] = fields["next_check_at"]
        names = {f"#{k}": k for k in fields}
        values = {f":{k}": v for k, v in fields.items()}
        expr = "SET " + ", ".join(f"#{k} = :{k}" for k in fields)
        self.table.update_item(
            Key={"pk": f"USER#{email}", "sk": f"MONITOR#{monitor_id}"},
            UpdateExpression=expr,
            ExpressionAttributeNames=names, ExpressionAttributeValues=values)

    def record_check(self, monitor_id: str, result: dict):
        import time
        self.table.put_item(Item={
            "pk": f"MONITOR#{monitor_id}",
            "sk": f"CHECK#{result['checked_at']}",
            "ttl": int(time.time()) + 30 * 24 * 3600, **result})

    def delete_user(self, email: str):
        from boto3.dynamodb.conditions import Key
        monitors = self.list_monitors(email)
        with self.table.batch_writer() as batch:
            batch.delete_item(Key={"pk": f"USER#{email}", "sk": "PROFILE"})
            for m in monitors:
                batch.delete_item(
                    Key={"pk": f"USER#{email}", "sk": f"MONITOR#{m['id']}"})
                resp = self.table.query(
                    KeyConditionExpression=Key("pk").eq(f"MONITOR#{m['id']}"))
                for item in resp.get("Items", []):
                    batch.delete_item(Key={"pk": item["pk"], "sk": item["sk"]})


def get_store():
    if os.environ.get("SITEPULSE_TABLE"):
        return DynamoStore()
    return LocalStore()
