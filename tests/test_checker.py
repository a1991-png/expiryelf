import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from sitepulse.checker import (  # noqa: E402
    check_domain_expiry, check_url, parse_rdap_expiry, registrable_domain)

PUBLIC = lambda host, port: ["93.184.216.34"]  # noqa: E731


def transport_returning(status, headers=None, ssl_days=None):
    def transport(v, timeout):
        expiry = None
        if ssl_days is not None:
            expiry = datetime.now(timezone.utc) + timedelta(days=ssl_days)
        return status, headers or {}, expiry
    return transport


class TestChecker(unittest.TestCase):
    def test_ok_200(self):
        r = check_url("https://example.com/", resolver=PUBLIC,
                      transport=transport_returning(200, ssl_days=45))
        self.assertTrue(r.ok)
        self.assertEqual(r.status_code, 200)
        self.assertIn(r.ssl_days_left, (44, 45))  # floor of remaining days

    def test_http_500_is_down(self):
        r = check_url("https://example.com/", resolver=PUBLIC,
                      transport=transport_returning(500))
        self.assertFalse(r.ok)
        self.assertEqual(r.error, "HTTP 500")

    def test_redirect_followed_and_revalidated(self):
        calls = []
        def transport(v, timeout):
            calls.append(v.hostname)
            if v.hostname == "example.com":
                return 301, {"location": "https://www.example.com/"}, None
            return 200, {}, None
        r = check_url("https://example.com/", resolver=PUBLIC, transport=transport)
        self.assertTrue(r.ok)
        self.assertEqual(calls, ["example.com", "www.example.com"])
        self.assertEqual(r.final_url, "https://www.example.com/")

    def test_redirect_to_private_blocked(self):
        def transport(v, timeout):
            return 302, {"location": "http://169.254.169.254/latest/meta-data/"}, None
        r = check_url("https://example.com/", resolver=PUBLIC, transport=transport)
        self.assertFalse(r.ok)
        self.assertIn("blocked", r.error)

    def test_redirect_to_file_scheme_blocked(self):
        def transport(v, timeout):
            return 302, {"location": "file:///etc/passwd"}, None
        r = check_url("https://example.com/", resolver=PUBLIC, transport=transport)
        self.assertFalse(r.ok)
        self.assertIn("blocked", r.error)

    def test_too_many_redirects(self):
        def transport(v, timeout):
            return 302, {"location": "https://example.com/loop"}, None
        r = check_url("https://example.com/", resolver=PUBLIC, transport=transport)
        self.assertFalse(r.ok)
        self.assertEqual(r.error, "too many redirects")

    def test_timeout_reported(self):
        def transport(v, timeout):
            raise TimeoutError()
        r = check_url("https://example.com/", resolver=PUBLIC, transport=transport)
        self.assertFalse(r.ok)
        self.assertEqual(r.error, "timeout")

    def test_registrable_domain(self):
        self.assertEqual(registrable_domain("www.example.com"), "example.com")
        self.assertEqual(registrable_domain("a.b.example.co.uk"), "example.co.uk")
        self.assertEqual(registrable_domain("example.com"), "example.com")

    def test_rdap_parse(self):
        payload = {"events": [
            {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2027-03-15T00:00:00Z"},
        ]}
        expiry = parse_rdap_expiry(payload)
        self.assertEqual(expiry.year, 2027)
        self.assertIsNone(parse_rdap_expiry({"events": []}))

    def test_domain_expiry_via_fetch(self):
        seen = {}
        def fetch(url):
            seen["url"] = url
            return {"events": [{"eventAction": "expiration",
                                "eventDate": "2027-01-01T00:00:00Z"}]}
        expiry = check_domain_expiry("www.example.com", fetch=fetch)
        self.assertEqual(seen["url"], "https://rdap.org/domain/example.com")
        self.assertEqual(expiry.year, 2027)


if __name__ == "__main__":
    unittest.main()
