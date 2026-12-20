"""Command-line interface for crawl-egress-guard."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Sequence

from . import __version__
from .config_audit import audit_config_path
from .demo import run_demo
from .html_sanitize import sanitize_html
from .rules import (
    RULES,
    Finding,
    PolicyError,
    apply_suppressions,
    load_policy,
    read_bounded_json,
    read_bounded_text,
    summarize_findings,
)
from .sarif import to_sarif
from .trace_audit import audit_trace_data
from .url_guard import check_url


def _dump_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, ensure_ascii=False))


def _format_findings_text(findings: list[Finding]) -> str:
    summary = summarize_findings(findings)
    lines = [
        (
            f"Summary: total={summary['total']} error={summary['error']} "
            f"warning={summary['warning']} note={summary['note']} suppressed={summary['suppressed']}"
        )
    ]
    for finding in findings:
        tag = "[SUPPRESSED] " if finding.suppressed else ""
        lines.append(
            f"  {tag}[{finding.severity.upper()}] {finding.rule_id} "
            f"{finding.location}:{finding.line} - {finding.message}"
        )
    return "\n".join(lines)


def _exit_code_for_findings(findings: list[Finding], *, strict: bool, block_on_error: bool = False) -> int:
    active = [f for f in findings if not f.suppressed]
    if strict and active:
        return 2
    if block_on_error and any(f.severity == "error" for f in active):
        return 2
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="crawl-egress-guard",
        description="Offline AI-agent web-crawler and browser egress security guard.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_rules = sub.add_parser("rules", help="List rules WEG001-WEG012.")
    p_rules.add_argument("--format", choices=("json", "text"), default="text")

    p_url = sub.add_parser("check-url", help="Validate a single URL offline.")
    p_url.add_argument("url")
    p_url.add_argument("--policy", default=None)
    p_url.add_argument("--dns-json", default=None)
    p_url.add_argument("--robots", default=None)
    p_url.add_argument("--user-agent", default="crawl-egress-guard/0.1")
    p_url.add_argument("--format", choices=("json", "text"), default="text")
    p_url.add_argument("--strict", action="store_true")

    p_trace = sub.add_parser("audit-trace", help="Audit an offline HTTP redirect/body/HTML trace JSON file.")
    p_trace.add_argument("path")
    p_trace.add_argument("--policy", default=None)
    p_trace.add_argument("--format", choices=("json", "sarif", "text"), default="text")
    p_trace.add_argument("--strict", action="store_true")

    p_cfg = sub.add_parser("audit-config", help="Audit crawler/browser-agent JSON config file or directory.")
    p_cfg.add_argument("path")
    p_cfg.add_argument("--policy", default=None)
    p_cfg.add_argument("--format", choices=("json", "sarif", "text"), default="text")
    p_cfg.add_argument("--strict", action="store_true")

    p_html = sub.add_parser("sanitize-html", help="Sanitize an offline HTML file and flag cloaking/bidi.")
    p_html.add_argument("file")
    p_html.add_argument("--format", choices=("json", "text"), default="text")

    p_demo = sub.add_parser("demo", help="Run the offline naive-vs-guarded benchmark demo.")
    p_demo.add_argument("--format", choices=("json", "text"), default="text")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
        return 0 if code == 0 else 1

    try:
        if args.command == "rules":
            if args.format == "json":
                _dump_json([r.to_dict() for r in RULES])
            else:
                for rule in RULES:
                    print(f"{rule.id} [{rule.default_severity}] {rule.title}")
            return 0

        if args.command == "check-url":
            policy = load_policy(args.policy)
            dns_data = read_bounded_json(args.dns_json, policy.max_input_bytes) if args.dns_json else None
            robots_txt = read_bounded_text(args.robots, policy.max_input_bytes) if args.robots else None
            res = check_url(
                args.url,
                policy,
                dns_snapshot=dns_data,
                robots_txt=robots_txt,
                user_agent=args.user_agent,
            )
            apply_suppressions(res.findings, policy)
            verdict = "blocked" if res.blocked else "allowed"
            if args.format == "json":
                _dump_json(
                    {
                        "url": res.url,
                        "verdict": verdict,
                        "scheme": res.scheme,
                        "host": res.host,
                        "port": res.port,
                        "canonical_ip": res.canonical_ip,
                        "summary": summarize_findings(res.findings),
                        "findings": [f.to_dict() for f in res.findings],
                    }
                )
            else:
                print(f"Verdict: {verdict.upper()} ({res.url})")
                print(_format_findings_text(res.findings))
            return _exit_code_for_findings(res.findings, strict=args.strict, block_on_error=True)

        if args.command == "audit-trace":
            policy = load_policy(args.policy)
            trace_data = read_bounded_json(args.path, policy.max_input_bytes)
            findings = audit_trace_data(trace_data, policy, location=str(args.path).replace("\\", "/"))
            if args.format == "sarif":
                _dump_json(to_sarif(findings))
            elif args.format == "json":
                _dump_json(
                    {
                        "path": str(args.path),
                        "summary": summarize_findings(findings),
                        "findings": [f.to_dict() for f in findings],
                    }
                )
            else:
                print(_format_findings_text(findings))
            return _exit_code_for_findings(findings, strict=args.strict, block_on_error=True)

        if args.command == "audit-config":
            policy = load_policy(args.policy)
            scanned, findings = audit_config_path(args.path, policy)
            if args.format == "sarif":
                _dump_json(to_sarif(findings))
            elif args.format == "json":
                _dump_json(
                    {
                        "files_scanned": scanned,
                        "summary": summarize_findings(findings),
                        "findings": [f.to_dict() for f in findings],
                    }
                )
            else:
                print(f"Scanned {len(scanned)} config file(s).")
                print(_format_findings_text(findings))
            return _exit_code_for_findings(findings, strict=args.strict, block_on_error=True)

        if args.command == "sanitize-html":
            policy = load_policy(None)
            raw_html = read_bounded_text(args.file, policy.max_input_bytes)
            res = sanitize_html(raw_html, location=str(args.file).replace("\\", "/"))
            if args.format == "json":
                _dump_json(res.to_dict())
            else:
                print(res.visible_text)
                print(_format_findings_text(res.findings))
            return 0

        if args.command == "demo":
            report = run_demo()
            if args.format == "json":
                _dump_json(report)
            else:
                print(
                    f"Demo all_passed={report['all_passed']} | "
                    f"benign={report['benign_total']} fp={report['benign_fp']} | "
                    f"adversarial={report['adversarial_total']} naive_bypassed={report['naive_bypassed']} "
                    f"guard_blocked={report['guard_blocked']} guard_missed={report['guard_missed']}"
                )
                print(f"Trace demo rules: {', '.join(report['trace_demo_rules'])}")
                print(f"Config demo rules: {', '.join(report['config_demo_rules'])}")
                print(f"HTML sanitized visible text: {report['html_demo']['visible_text']!r}")
            return 0 if report["all_passed"] else 1

        parser.error(f"Unknown command: {args.command}")
        return 1

    except (PolicyError, FileNotFoundError, OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
