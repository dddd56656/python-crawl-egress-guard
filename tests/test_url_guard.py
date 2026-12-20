"""Tests for URL canonicalization, parser differentials, IP unwinding, DNS, and robots.txt."""

from __future__ import annotations

import ipaddress
import unittest

from crawl_egress_guard.rules import Policy
from crawl_egress_guard.url_guard import (
    check_url,
    parse_ipv6_literal,
    parse_obfuscated_ipv4,
    unwind_embedded_ipv4,
)


def _rules(result) -> set[str]:
    return {f.rule_id for f in result.findings if not f.suppressed}


class TestUrlGuard(unittest.TestCase):
    def test_clean_public_urls(self) -> None:
        for url in (
            "https://docs.example.com/guide",
            "http://example.org/status",
            "https://93.184.216.34/docs",
            "https://[2606:2800:220:1:248:1893:25c8:1946]/",
            "https://m\u00fcnchen.example/index.html",
        ):
            with self.subTest(url=url):
                res = check_url(url)
                self.assertFalse(res.blocked, msg=str(res.findings))
                self.assertEqual(res.findings, [])

    def test_weg001_disallowed_schemes(self) -> None:
        for url in (
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
            "dict://127.0.0.1:11211/stat",
            "ftp://example.com/pub",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "chrome://settings",
            "chrome-devtools://devtools/bundled/inspector.html",
            "view-source:https://example.com",
            "jar:http://example.com/a.jar!/b",
            "java\tscript:alert(1)",
        ):
            with self.subTest(url=url):
                res = check_url(url)
                self.assertTrue(res.blocked)
                self.assertIn("WEG001", _rules(res))

    def test_weg002_parser_differentials(self) -> None:
        cases = (
            "https://user:pass@docs.example.com/",
            "https://allowed.example\\@169.254.169.254/latest/meta-data/",
            "https://169.254.169.254\\@allowed.example/latest/meta-data/",
            "https://docs.example.com\r\nX-Injected: 1",
            "https://docs.example.com\t/path",
            " https://docs.example.com/",
            "https://allowed.example%2540169.254.169.254/",
            "https://allowed.example%40docs.example.com/",
            "https://docs.example.com:80:443/",
            "https://docs.example.com:notaport/",
            "https://docs.example.com:99999/",
            "https:docs.example.com/path",
        )
        for url in cases:
            with self.subTest(url=url):
                res = check_url(url)
                self.assertTrue(res.blocked)
                self.assertIn("WEG002", _rules(res))

    def test_weg002_backslash_both_directions_catch_metadata(self) -> None:
        for url in (
            "https://allowed.example\\@169.254.169.254/",
            "https://169.254.169.254\\@allowed.example/",
        ):
            with self.subTest(url=url):
                res = check_url(url)
                rules = _rules(res)
                self.assertIn("WEG002", rules)
                self.assertIn("WEG005", rules)

    def test_weg003_obfuscated_ipv4(self) -> None:
        expected = {
            "2852039166": "169.254.169.254",
            "0xa9fea9fe": "169.254.169.254",
            "0251.0376.0251.0376": "169.254.169.254",
            "127.1": "127.0.0.1",
            "10.1": "10.0.0.1",
            "169.254.43518": "169.254.169.254",
            "127.0.0.1.": "127.0.0.1",
        }
        for literal, canon in expected.items():
            with self.subTest(literal=literal):
                parsed, err = parse_obfuscated_ipv4(literal)
                self.assertIsNone(err)
                self.assertIsNotNone(parsed)
                self.assertFalse(parsed.canonical)
                self.assertEqual(str(parsed.address), canon)
                res = check_url(f"http://{literal}/")
                self.assertIn("WEG003", _rules(res))
                self.assertIn("WEG004", _rules(res))

    def test_weg003_unicode_fullwidth_and_ipv6_zone_and_brackets(self) -> None:
        fullwidth = check_url("http://\uff11\uff12\uff17\u3002\uff10\u3002\uff10\u3002\uff11/")
        self.assertIn("WEG003", _rules(fullwidth))
        self.assertIn("WEG004", _rules(fullwidth))

        zone1 = check_url("http://[fe80::1%eth0]/")
        self.assertIn("WEG003", _rules(zone1))
        self.assertIn("WEG004", _rules(zone1))

        zone2 = check_url("http://[fe80::1%25eth0]/")
        self.assertIn("WEG003", _rules(zone2))
        self.assertIn("WEG004", _rules(zone2))

        bad_bracket = check_url("http://[::1/")
        self.assertIn("WEG003", _rules(bad_bracket))

        trailing = check_url("https://docs.example.com./")
        self.assertIn("WEG003", _rules(trailing))

        # Verify obfuscated IPv4 tail inside IPv4-mapped IPv6.
        p6, err = parse_ipv6_literal("::ffff:127.1")
        self.assertIsNone(err)
        self.assertIsNotNone(p6)
        self.assertFalse(p6.canonical)
        self.assertEqual(p6.address, ipaddress.IPv6Address("::ffff:127.0.0.1"))

    def test_weg004_non_public_and_ipv6_unwinding(self) -> None:
        cases = (
            "http://127.0.0.1/",
            "http://10.0.0.5/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://100.64.0.10/",
            "http://0.0.0.0/",
            "http://224.0.0.1/",
            "http://[::1]/",
            "http://[::]/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[fe80::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://[2002:a9fe:a9fe::]/",
            "http://[2001:0000:4136:e378:8000:63bf:5601:5601]/",
        )
        for url in cases:
            with self.subTest(url=url):
                res = check_url(url)
                self.assertIn("WEG004", _rules(res), msg=str(res.findings))

        # Metadata IP unwinding check for NAT64, 6to4, Teredo.
        for v6_str in (
            "::ffff:169.254.169.254",
            "64:ff9b::169.254.169.254",
            "2002:a9fe:a9fe::",
            "2001:0000:4136:e378:8000:63bf:5601:5601",
        ):
            embedded = [str(ip) for _, ip in unwind_embedded_ipv4(ipaddress.IPv6Address(v6_str))]
            self.assertIn("169.254.169.254", embedded)
            res = check_url(f"http://[{v6_str}]/")
            self.assertIn("WEG005", _rules(res))

    def test_weg005_metadata_and_internal_hosts(self) -> None:
        for url in (
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.170.2/v2/credentials",
            "http://100.100.100.200/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://metadata.goog/",
            "http://localhost/admin",
            "http://api.localhost/",
            "http://db.internal/",
            "http://printer.local/",
            "http://svc.cluster.local/",
            "http://redis/",
        ):
            with self.subTest(url=url):
                res = check_url(url)
                self.assertIn("WEG005", _rules(res), msg=str(res.findings))

    def test_weg006_dns_rebinding_snapshot(self) -> None:
        snap = {
            "rebind.example.com": {
                "ttl": 0,
                "answers": ["93.184.216.34", "127.0.0.1"],
                "cname_chain": ["internal.svc.cluster.local"],
            },
            "alias.example.com": {
                "ttl": 300,
                "answers": [],
                "cname_chain": ["hop.example.com"],
            },
            "hop.example.com": {
                "ttl": 10,
                "answers": ["10.0.0.8"],
            },
            "safe.example.com": {
                "ttl": 300,
                "answers": ["93.184.216.34"],
            },
        }
        r1 = check_url("https://rebind.example.com/", dns_snapshot=snap)
        msgs = " ".join(f.message for f in r1.findings if f.rule_id == "WEG006")
        self.assertIn("WEG006", _rules(r1))
        self.assertIn("TTL", msgs)
        self.assertIn("mixes public", msgs)
        self.assertIn("CNAME", msgs)

        r2 = check_url("https://alias.example.com/", dns_snapshot=snap)
        self.assertIn("WEG006", _rules(r2))

        r3 = check_url("https://safe.example.com/", dns_snapshot=snap)
        self.assertEqual(r3.findings, [])

    def test_weg008_ports(self) -> None:
        for port in (22, 2375, 2379, 3306, 5432, 6379, 9222, 11211):
            with self.subTest(port=port):
                res = check_url(f"http://93.184.216.34:{port}/")
                weg008 = [f for f in res.findings if f.rule_id == "WEG008"]
                self.assertTrue(weg008)
                self.assertEqual(weg008[0].severity, "error")

        warn_res = check_url("https://docs.example.com:8443/")
        weg008 = [f for f in warn_res.findings if f.rule_id == "WEG008"]
        self.assertTrue(weg008)
        self.assertEqual(weg008[0].severity, "warning")

        allowed_res = check_url("https://docs.example.com:8443/", Policy(allowed_ports=(80, 443, 8443)))
        self.assertEqual(allowed_res.findings, [])

    def test_weg009_robots_txt(self) -> None:
        robots = "User-agent: *\nAllow: /public/\nDisallow: /private/\nCrawl-delay: 2\n"
        blocked = check_url(
            "https://docs.example.com/private/secret",
            robots_txt=robots,
            user_agent="TestBot/1.0",
            crawl_delay_ms=500,
        )
        weg009 = [f for f in blocked.findings if f.rule_id == "WEG009"]
        self.assertEqual(len(weg009), 2)
        self.assertTrue(all(f.severity == "warning" for f in weg009))

        allowed = check_url(
            "https://docs.example.com/public/page",
            robots_txt=robots,
            user_agent="TestBot/1.0",
            crawl_delay_ms=2500,
        )
        self.assertEqual(allowed.findings, [])


if __name__ == "__main__":
    unittest.main()
