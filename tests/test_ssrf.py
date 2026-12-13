import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from sitepulse.ssrf import UnsafeURLError, validate_url  # noqa: E402

PUBLIC = lambda host, port: ["93.184.216.34"]  # noqa: E731


class TestSSRF(unittest.TestCase):
    def ok(self, url, resolver=PUBLIC):
        return validate_url(url, resolver=resolver)

    def blocked(self, url, resolver=PUBLIC):
        with self.assertRaises(UnsafeURLError):
            validate_url(url, resolver=resolver)

    def test_public_https_allowed(self):
        v = self.ok("https://example.com/path?q=1")
        self.assertEqual(v.hostname, "example.com")
        self.assertEqual(v.port, 443)
        self.assertEqual(v.path_and_query, "/path?q=1")

    def test_schemes_rejected(self):
        for url in ("ftp://example.com", "file:///etc/passwd",
                    "gopher://example.com", "dict://example.com",
                    "example.com", "//example.com"):
            self.blocked(url)

    def test_credentials_rejected(self):
        self.blocked("https://user:pass@example.com/")

    def test_custom_ports_rejected(self):
        self.blocked("https://example.com:8443/")
        self.blocked("http://example.com:22/")
        self.blocked("http://example.com:8080/")

    def test_default_ports_allowed(self):
        self.assertEqual(self.ok("http://example.com:80/").port, 80)
        self.assertEqual(self.ok("https://example.com:443/").port, 443)

    def test_private_ip_literals_rejected(self):
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.9",
                   "169.254.169.254", "100.64.1.1", "0.0.0.0", "::1",
                   "fe80::1", "fd00::1", "224.0.0.1", "192.0.2.1"):
            self.blocked(f"http://{ip}/" if ":" not in ip else f"http://[{ip}]/")

    def test_public_ip_literal_allowed(self):
        v = self.ok("https://93.184.216.34/")
        self.assertEqual(v.ips, ("93.184.216.34",))

    def test_dns_to_private_rejected(self):
        self.blocked("https://evil.example.com/",
                     resolver=lambda h, p: ["10.1.2.3"])

    def test_dns_mixed_public_private_rejected(self):
        # Rebinding / split-horizon: any non-public answer poisons the URL.
        self.blocked("https://evil.example.com/",
                     resolver=lambda h, p: ["93.184.216.34", "127.0.0.1"])

    def test_metadata_hostname_rejected(self):
        self.blocked("http://metadata.google.internal/",
                     resolver=lambda h, p: ["169.254.169.254"])

    def test_localhost_names_rejected(self):
        for host in ("localhost", "foo.localhost", "server.local",
                     "db.internal", "nas.home"):
            self.blocked(f"http://{host}/")

    def test_unresolvable_rejected(self):
        import socket
        def boom(h, p):
            raise socket.gaierror("nope")
        self.blocked("https://nope.example.com/", resolver=boom)

    def test_empty_and_control_chars(self):
        self.blocked("")
        self.blocked("https://example.com/\x01")


if __name__ == "__main__":
    unittest.main()
