import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from sitepulse import api  # noqa: E402
from sitepulse.checker import CheckResult  # noqa: E402


def fake_result(url, **kw):
    base = dict(url=url, ok=True, status_code=200, response_ms=123,
                ssl_expires_at="2027-03-01T00:00:00+00:00", ssl_days_left=78,
                domain_expires_at="2027-09-01T00:00:00+00:00",
                domain_days_left=262)
    base.update(kw)
    return CheckResult(**base)


class TestPublicCheck(unittest.TestCase):
    def setUp(self):
        api._check_hits.clear()
        api._check_cache.clear()
        self.calls = []

    def check_fn(self, url):
        self.calls.append(url)
        return fake_result(url)

    def post(self, body, ip="203.0.113.9"):
        return api.handle("POST", "/api/check", {}, body,
                          store=object(), client_ip=ip,
                          check_fn=self.check_fn)

    def test_check_returns_expiry_fields(self):
        r = self.post({"url": "example.com"})
        self.assertEqual(r["statusCode"], 200)
        data = json.loads(r["body"])
        self.assertEqual(data["url"], "https://example.com")
        self.assertEqual(data["ssl_days_left"], 78)
        self.assertEqual(data["domain_days_left"], 262)
        self.assertFalse(data["cached"])

    def test_repeat_check_served_from_cache(self):
        self.post({"url": "https://example.com"})
        r = self.post({"url": "https://example.com"})
        self.assertTrue(json.loads(r["body"])["cached"])
        self.assertEqual(len(self.calls), 1)  # no second outbound check

    def test_rate_limit_per_ip(self):
        for i in range(api.CHECK_RATE_LIMIT):
            r = self.post({"url": f"https://site{i}.example.com"})
            self.assertEqual(r["statusCode"], 200)
        r = self.post({"url": "https://one-more.example.com"})
        self.assertEqual(r["statusCode"], 429)
        # A different IP is unaffected.
        r = self.post({"url": "https://other.example.com"}, ip="198.51.100.7")
        self.assertEqual(r["statusCode"], 200)

    def test_blocked_target_returns_400_without_details(self):
        def blocked(url):
            return fake_result(url, ok=False, status_code=None,
                               error="blocked: resolves to non-public IP")
        r = api.handle("POST", "/api/check", {},
                       {"url": "http://169.254.169.254/latest/meta-data/"},
                       store=object(), client_ip="203.0.113.9",
                       check_fn=blocked)
        self.assertEqual(r["statusCode"], 400)
        self.assertNotIn("169.254", r["body"])

    def test_missing_and_oversized_url(self):
        self.assertEqual(self.post({})["statusCode"], 400)
        self.assertEqual(
            self.post({"url": "https://example.com/" + "a" * 3000})
            ["statusCode"], 400)
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
