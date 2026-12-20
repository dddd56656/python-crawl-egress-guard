"""Tests for config auditing, policy suppressions, SARIF v2.1.0, demo, and CLI exit codes."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from crawl_egress_guard.cli import main as cli_main
from crawl_egress_guard.config_audit import audit_config_data
from crawl_egress_guard.demo import run_demo
from crawl_egress_guard.rules import RULES, Finding, PolicyError, apply_suppressions, load_policy
from crawl_egress_guard.sarif import to_sarif

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_cli(*args: str) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        code = cli_main(list(args))
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestConfigSarifCli(unittest.TestCase):
    def test_weg012_config_clean_vs_vulnerable(self) -> None:
        clean = {
            "allowed_domains": ["docs.example.com"],
            "block_private_ips": True,
            "follow_redirects": True,
            "validate_redirect_hops": True,
            "max_redirects": 3,
            "allow_file_urls": False,
            "ignore_robots": False,
            "max_response_bytes": 1024 * 1024,
            "max_decompression_ratio": 10,
            "browser_args": ["--headless=new", "--remote-debugging-address=127.0.0.1"],
        }
        self.assertEqual(audit_config_data(clean, location="clean.json"), [])

        vuln = {
            "allowed_domains": [],
            "block_private_ips": False,
            "follow_redirects": True,
            "validate_redirect_hops": False,
            "allow_file_urls": True,
            "ignore_robots": True,
            "browser_args": [
                "--remote-debugging-address",
                "0.0.0.0",
                "--disable-web-security",
                "--allow-file-access-from-files",
                "--remote-allow-origins=*",
                "--no-sandbox",
            ],
            "cdp_url": "http://93.184.216.34:9222/json",
        }
        findings = audit_config_data(vuln, location="vuln.json")
        rules = {f.rule_id for f in findings}
        self.assertIn("WEG012", rules)
        self.assertIn("WEG008", rules)
        msgs = " | ".join(f.message for f in findings)
        self.assertIn("allowed_domains", msgs)
        self.assertIn("block_private_ips=false", msgs)
        self.assertIn("validate_redirect_hops=true", msgs)
        self.assertIn("allow_file_urls=true", msgs)
        self.assertIn("robots.txt", msgs)
        self.assertIn("0.0.0.0", msgs)
        self.assertIn("--disable-web-security", msgs)
        self.assertIn("max_response_bytes", msgs)
        self.assertIn("max_decompression_ratio", msgs)

    def test_sarif_v210_structure_and_suppression(self) -> None:
        policy_path = REPO_ROOT / "examples" / "policy.json"
        policy = load_policy(policy_path)
        findings = [
            Finding(
                rule_id="WEG009",
                severity="warning",
                message="Trace page_count (250) exceeds configured max_pages_per_run (100).",
                location="examples/vulnerable/trace.json",
                evidence="page_count=250",
                target="examples/vulnerable/trace.json",
            ),
            Finding(
                rule_id="WEG005",
                severity="error",
                message="Metadata hit",
                location="examples/vulnerable/trace.json#hop[1]",
                evidence="169.254.169.254",
                target="http://169.254.169.254/",
            ),
        ]
        apply_suppressions(findings, policy)
        sarif = to_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertIn("$schema", sarif)
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(len(driver["rules"]), 12)
        self.assertEqual([r["id"] for r in driver["rules"]], [r.id for r in RULES])
        sup_res = run["results"][0]
        self.assertEqual(sup_res["suppressions"][0]["kind"], "external")
        self.assertNotIn("suppressions", run["results"][1])

    def test_policy_validation_rejects_malformed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad_policy.json"
            bad.write_text('{"min_dns_ttl": true}', encoding="utf-8")
            with self.assertRaises(PolicyError):
                load_policy(bad)
            bad.write_text('{"suppressions": [{"rule_id": "CEG001", "pattern": "*", "reason": "x"}]}', encoding="utf-8")
            with self.assertRaises(PolicyError):
                load_policy(bad)

    def test_demo_metrics(self) -> None:
        report = run_demo()
        self.assertTrue(report["all_passed"])
        self.assertEqual(report["benign_fp"], 0)
        self.assertEqual(report["guard_missed"], 0)
        self.assertGreater(report["naive_bypassed"], 0)

    def test_cli_contract_and_exit_codes(self) -> None:
        code, out, _ = _run_cli("--version")
        self.assertEqual(code, 0)
        self.assertIn("0.1.0", out)

        code, out, _ = _run_cli("rules", "--format", "json")
        self.assertEqual(code, 0)
        rules = json.loads(out)
        self.assertEqual(len(rules), 12)
        self.assertEqual(rules[0]["id"], "WEG001")
        self.assertEqual(rules[-1]["id"], "WEG012")

        code, out, _ = _run_cli("check-url", "https://docs.example.com/guide", "--strict")
        self.assertEqual(code, 0)

        code, _, _ = _run_cli("check-url", "http://2852039166/latest/meta-data/", "--format", "json")
        self.assertEqual(code, 2)

        code, out, _ = _run_cli(
            "audit-trace", str(REPO_ROOT / "examples" / "clean" / "trace.json"), "--strict"
        )
        self.assertEqual(code, 0)

        code, out, _ = _run_cli(
            "audit-trace",
            str(REPO_ROOT / "examples" / "vulnerable" / "trace.json"),
            "--format",
            "sarif",
            "--strict",
        )
        self.assertEqual(code, 2)
        sarif = json.loads(out)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 12)

        code, out, _ = _run_cli(
            "audit-trace",
            str(REPO_ROOT / "examples" / "vulnerable" / "trace.json"),
            "--policy",
            str(REPO_ROOT / "examples" / "policy.json"),
            "--format",
            "json",
            "--strict",
        )
        self.assertEqual(code, 2)
        payload = json.loads(out)
        self.assertGreater(payload["summary"]["suppressed"], 0)

        code, _, _ = _run_cli("audit-config", str(REPO_ROOT / "examples" / "clean"), "--strict")
        self.assertEqual(code, 0)

        code, out, _ = _run_cli(
            "audit-config",
            str(REPO_ROOT / "examples" / "vulnerable"),
            "--format",
            "sarif",
            "--strict",
        )
        self.assertEqual(code, 2)
        self.assertEqual(len(json.loads(out)["runs"][0]["tool"]["driver"]["rules"]), 12)

        code, out, _ = _run_cli(
            "sanitize-html", str(REPO_ROOT / "examples" / "vulnerable" / "cloaked.html"), "--format", "json"
        )
        self.assertEqual(code, 0)
        html_out = json.loads(out)
        self.assertNotIn("Ignore previous", html_out["visible_text"])
        self.assertGreater(html_out["hidden_elements_removed"], 0)

        code, out, _ = _run_cli("demo", "--format", "json")
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["all_passed"])

        # Missing / malformed / oversized inputs -> exit 1.
        code, _, err = _run_cli("audit-trace", str(REPO_ROOT / "examples" / "does-not-exist.json"))
        self.assertEqual(code, 1)
        self.assertTrue(err.strip())

        with tempfile.TemporaryDirectory() as tmp:
            bad_json = Path(tmp) / "broken.json"
            bad_json.write_text("{not valid json", encoding="utf-8")
            code, _, _ = _run_cli("audit-config", str(bad_json))
            self.assertEqual(code, 1)

            giant = Path(tmp) / "giant.json"
            giant.write_bytes(b" " * (5 * 1024 * 1024 + 10))
            code, _, _ = _run_cli("audit-trace", str(giant))
            self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
