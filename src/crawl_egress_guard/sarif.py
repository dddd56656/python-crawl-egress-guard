"""OASIS SARIF v2.1.0 serializer with full WEG001-WEG012 rules and suppressions."""

from __future__ import annotations

from typing import Any

from . import __version__
from .rules import RULES, Finding

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
REPO_URI = "https://github.com/dddd56656/python-crawl-egress-guard"


def to_sarif(findings: list[Finding], *, tool_name: str = "crawl-egress-guard") -> dict[str, Any]:
    """Serialize findings and the complete WEG001-WEG012 catalog into SARIF v2.1.0."""
    rules_payload = [
        {
            "id": rule.id,
            "name": rule.name,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.remediation},
            "defaultConfiguration": {"level": rule.default_severity},
            "properties": {
                "category": rule.category,
                "tags": list(rule.tags),
            },
        }
        for rule in RULES
    ]

    results_payload: list[dict[str, Any]] = []
    for finding in findings:
        result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": finding.severity,
            "message": {"text": finding.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.location},
                        "region": {
                            "startLine": max(1, finding.line),
                            "startColumn": max(1, finding.column),
                        },
                    }
                }
            ],
            "properties": {
                "evidence": finding.evidence,
                "target": finding.target,
            },
        }
        if finding.suppressed:
            result["suppressions"] = [
                {
                    "kind": "external",
                    "justification": finding.suppression_reason or "Suppressed by policy.",
                }
            ]
        results_payload.append(result)

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": __version__,
                        "informationUri": REPO_URI,
                        "rules": rules_payload,
                    }
                },
                "results": results_payload,
            }
        ],
    }
