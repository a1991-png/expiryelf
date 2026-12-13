import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from sitepulse.alerts import MonitorState, evaluate, next_interval_seconds  # noqa: E402
from sitepulse.api import handle  # noqa: E402
from sitepulse.checker import CheckResult  # noqa: E402
from sitepulse.store import LocalStore  # noqa: E402
from sitepulse.worker import run_once  # noqa: E402

NOW = "2026-12-13T00:00:00+00:00"


def result(ok, **kw):
    return CheckResult(url="https://example.com/", ok=ok,
                       status_code=200 if ok else 500,
                       error=None if ok else "HTTP 500", **kw)


class TestAlerts(unittest.TestCase):
    def test_single_failure_no_alert_then_down_then_recovery(self):
        s = MonitorState()
        self.assertEqual(evaluate(s, result(False), NOW), [])  # unconfirmed
        alerts = evaluate(s, result(False), NOW)
        self.assertEqual([a["type"] for a in alerts], ["down"])
        self.assertEqual(evaluate(s, result(False), NOW), [])  # no spam
        alerts = evaluate(s, result(True), NOW)
        self.assertEqual([a["type"] for a in alerts], ["recovered"])
        self.assertEqual(evaluate(s, result(True), NOW), [])

    def test_flap_resets_failure_count(self):
        s = MonitorState()
        evaluate(s, result(False), NOW)
        evaluate(s, result(True), NOW)
        self.assertEqual(evaluate(s, result(False), NOW), [])
        self.assertEqual(s.status, "up")

    def test_expiry_thresholds_once_each(self):
        s = MonitorState()
        exp = "2027-01-12T00:00:00+00:00"
        a = evaluate(s, result(True, ssl_days_left=29, ssl_expires_at=exp), NOW)
        self.assertEqual([x["threshold"] for x in a], [30])
        self.assertEqual(
            evaluate(s, result(True, ssl_days_left=28, ssl_expires_at=exp), NOW), [])
        a = evaluate(s, result(True, ssl_days_left=13, ssl_expires_at=exp), NOW)
        self.assertEqual([x["threshold"] for x in a], [14])
        a = evaluate(s, result(True, ssl_days_left=0, ssl_expires_at=exp), NOW)
        self.assertEqual([x["threshold"] for x in a], [1])

    def test_expiry_reset_after_renewal(self):
        s = MonitorState()
        evaluate(s, result(True, ssl_days_left=5,
                           ssl_expires_at="2026-12-18T00:00:00+00:00"), NOW)
        # Renewed: new expiry far away -> no warning, thresholds reset.
        a = evaluate(s, result(True, ssl_days_left=80,
                               ssl_expires_at="2027-03-03T00:00:00+00:00"), NOW)
        self.assertEqual(a, [])
        a = evaluate(s, result(True, ssl_days_left=29,
                               ssl_expires_at="2027-03-03T00:00:00+00:00"), NOW)
        self.assertEqual([x["threshold"] for x in a], [30])

    def test_backoff(self):
        s = MonitorState(status="down", consecutive_failures=2)
        self.assertEqual(next_interval_seconds(300, s), 300)
        s.consecutive_failures = 3
        self.assertEqual(next_interval_seconds(300, s), 600)
        s.consecutive_failures = 10
        self.assertEqual(next_interval_seconds(300, s), 3600)  # capped
        s.status = "up"
        self.assertEqual(next_interval_seconds(300, s), 300)


class TestAPIAndWorker(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = LocalStore(os.path.join(self.tmp.name, "db.json"))

    def tearDown(self):
        self.tmp.cleanup()

    def signup(self, url="example.com", owns=True, email="a@example.com"):
        return handle("POST", "/api/signup", {},
                      {"email": email, "url": url, "owns_site": owns},
                      store=self.store)

    def test_signup_requires_ownership_attestation(self):
        self.assertEqual(self.signup(owns=False)["statusCode"], 400)

    def test_signup_rejects_private_url(self):
        # IP literal: no DNS needed, SSRF guard must block before storing.
        resp = self.signup(url="http://127.0.0.1/admin")
        self.assertEqual(resp["statusCode"], 400)
        self.assertEqual(self.store.list_monitors("a@example.com"), [])

    def test_free_tier_limit_and_duplicate(self):
        # Use public IP literals to avoid DNS in tests.
        for ip in ("93.184.216.34", "93.184.216.35", "93.184.216.36"):
            self.assertEqual(self.signup(url=f"https://{ip}/")["statusCode"], 201)
        resp = self.signup(url="https://93.184.216.37/")
        self.assertEqual(resp["statusCode"], 403)  # free limit = 3
        resp = self.signup(url="https://93.184.216.34/")
        self.assertEqual(resp["statusCode"], 409)  # duplicate

    def test_worker_alerts_and_reschedules(self):
        self.signup(url="https://93.184.216.34/")
        sent = []
        down = lambda url: result(False)  # noqa: E731
        nodomain = lambda host: None  # noqa: E731
        mailer = lambda to, subj, body: sent.append((to, subj))  # noqa: E731
        out = run_once(store=self.store, check=down,
                       domain_check=nodomain, mailer=mailer)
        self.assertEqual(out, {"checked": 1, "alerts_sent": 0})  # unconfirmed
        # Force due again and confirm.
        monitor = self.store.list_monitors("a@example.com")[0]
        self.store.update_monitor(monitor["id"],
                                  next_check_at="2000-01-01T00:00:00+00:00")
        out = run_once(store=self.store, check=down,
                       domain_check=nodomain, mailer=mailer)
        self.assertEqual(out["alerts_sent"], 1)
        self.assertIn("DOWN", sent[0][1])

    def test_list_and_delete_require_mailbox_verification(self):
        # Until magic-link auth exists, knowing an email must not unlock
        # listing or erasing that user's monitors.
        self.signup(url="https://93.184.216.34/")
        resp = handle("GET", "/api/monitors", {"email": "a@example.com"}, {},
                      store=self.store)
        self.assertEqual(resp["statusCode"], 403)
        resp = handle("POST", "/api/delete", {}, {"email": "a@example.com"},
                      store=self.store)
        self.assertEqual(resp["statusCode"], 403)
        self.assertEqual(len(self.store.list_monitors("a@example.com")), 1)
        self.assertIsNotNone(self.store.get_user("a@example.com"))

    def test_health(self):
        resp = handle("GET", "/api/health", {}, {}, store=self.store)
        self.assertEqual(json.loads(resp["body"])["ok"], True)


if __name__ == "__main__":
    unittest.main()
