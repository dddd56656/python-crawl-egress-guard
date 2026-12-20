"""Rule catalog, findings model, suppressions, and policy loader for crawl-egress-guard."""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import json
from pathlib import Path
from typing import Any

SEVERITIES = ("error", "warning", "note")


class PolicyError(ValueError):
    """Raised when a policy file or configuration is malformed."""


@dataclass(frozen=True)
class RuleDef:
    """Static metadata describing a single egress security rule."""

    id: str
    name: str
    title: str
    default_severity: str
    category: str
    description: str
    remediation: str
    tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "title": self.title,
            "default_severity": self.default_severity,
            "category": self.category,
            "description": self.description,
            "remediation": self.remediation,
            "tags": list(self.tags),
        }


RULES: tuple[RuleDef, ...] = (
    RuleDef(
        id="WEG001",
        name="disallowed-url-scheme",
        title="Disallowed URL scheme",
        default_severity="error",
        category="url-scheme",
        description=(
            "Target URL uses a scheme outside the configured allowlist (default: http, https), "
            "such as file, gopher, dict, ftp, javascript, data, chrome, chrome-devtools, "
            "view-source, or jar."
        ),
        remediation="Restrict crawler and browser navigation strictly to allowlisted http/https schemes.",
        tags=("ssrf", "scheme", "egress"),
    ),
    RuleDef(
        id="WEG002",
        name="url-parser-differential",
        title="URL authority or parser-differential confusion",
        default_severity="error",
        category="url-parser",
        description=(
            "Raw URL exhibits parser-differential hazards such as userinfo (@), backslash "
            "authority confusion, control/whitespace smuggling, double-encoded separators, "
            "missing scheme slashes, invalid IDNA labels, or malformed port syntax."
        ),
        remediation="Reject ambiguous raw URLs before parsing and enforce canonical RFC 3986 serialization.",
        tags=("ssrf", "parser-differential", "url"),
    ),
    RuleDef(
        id="WEG003",
        name="obfuscated-ip-literal",
        title="Obfuscated or non-canonical IP literal",
        default_severity="error",
        category="ip-obfuscation",
        description=(
            "Host uses DWORD decimal, hexadecimal, octal, short dotted IPv4, fullwidth or "
            "non-ASCII Unicode digits/dots, IPv6 zone IDs, bracket mismatches, or trailing-dot "
            "host forms that can bypass naive egress filters."
        ),
        remediation="Normalize and canonicalize host literals before allowlist and IP-range checks.",
        tags=("ssrf", "obfuscation", "ip"),
    ),
    RuleDef(
        id="WEG004",
        name="non-public-target-ip",
        title="Non-public target IP address",
        default_severity="error",
        category="network-egress",
        description=(
            "Resolved or literal IP targets a non-public range including loopback, RFC 1918 "
            "private, RFC 6598 CGNAT, link-local, unique-local IPv6, unspecified, multicast, "
            "reserved, or embedded IPv4 inside IPv4-mapped, NAT64, 6to4, or Teredo addresses."
        ),
        remediation="Block non-global destinations after unwinding embedded IPv4 transition formats.",
        tags=("ssrf", "ip", "ipv6"),
    ),
    RuleDef(
        id="WEG005",
        name="cloud-metadata-or-internal-host",
        title="Cloud metadata endpoint or internal hostname",
        default_severity="error",
        category="cloud-metadata",
        description=(
            "Target resolves to a known cloud instance metadata endpoint (e.g., 169.254.169.254, "
            "169.254.170.2, 100.100.100.200, fd00:ec2::254, metadata.google.internal) or an "
            "internal/local hostname (localhost, *.internal, *.local, *.cluster.local)."
        ),
        remediation="Explicitly deny metadata IPs and internal host suffixes at every egress layer.",
        tags=("ssrf", "metadata", "internal-host"),
    ),
    RuleDef(
        id="WEG006",
        name="dns-rebinding-risk",
        title="DNS rebinding risk in offline snapshot",
        default_severity="error",
        category="dns-rebinding",
        description=(
            "Offline DNS snapshot indicates rebinding risk: TTL is zero or below policy minimum, "
            "answer set mixes public and non-public IPs, answers include blocked/metadata IPs, "
            "or a CNAME chain points to an internal host or non-public IP."
        ),
        remediation="Pin validated public IPs at connect time and reject low-TTL or mixed-range DNS answers.",
        tags=("ssrf", "dns", "rebinding"),
    ),
    RuleDef(
        id="WEG007",
        name="redirect-chain-bypass",
        title="Redirect-chain policy bypass",
        default_severity="error",
        category="redirect-chain",
        description=(
            "Redirect chain bypasses egress controls via disallowed target scheme/IP/metadata, "
            "HTTPS-to-HTTP downgrade, excessive redirect or cross-origin hops, or missing "
            "per-hop validation flag."
        ),
        remediation="Disable blind auto-redirects and re-validate every redirect Location hop against policy.",
        tags=("ssrf", "redirect", "egress"),
    ),
    RuleDef(
        id="WEG008",
        name="disallowed-or-sensitive-port",
        title="Disallowed or sensitive service port",
        default_severity="warning",
        category="port-policy",
        description=(
            "Target port is outside the allowed egress port list (default: 80, 443). Sensitive "
            "infrastructure, database, or debug ports (e.g., 22, 2375, 2379, 3306, 5432, 6379, "
            "9222, 11211) escalate to error severity."
        ),
        remediation="Restrict outbound agent HTTP requests to standard web ports (80, 443) or explicit allowlists.",
        tags=("ssrf", "port", "cdp"),
    ),
    RuleDef(
        id="WEG009",
        name="robots-or-budget-violation",
        title="robots.txt disallow or crawl budget exceeded",
        default_severity="warning",
        category="robots-budget",
        description=(
            "Target URL is disallowed by offline robots.txt (evaluated via RFC 9309-oriented "
            "urllib.robotparser) or crawl parameters exceed configured page-budget or crawl-delay bounds."
        ),
        remediation="Honor robots.txt directives, Crawl-delay, request rates, and bounded page budgets.",
        tags=("robots", "rfc9309", "budget"),
    ),
    RuleDef(
        id="WEG010",
        name="header-leakage-or-body-bomb",
        title="Sensitive egress header leakage or oversized body/decompression ratio",
        default_severity="error",
        category="header-body-safety",
        description=(
            "Sensitive headers (Authorization, Cookie, Proxy-Authorization, X-Api-Key, "
            "X-Aws-Ec2-Metadata-Token) are sent over plaintext HTTP, to untrusted origins, or "
            "forwarded across origins on redirect; or Content-Length / decompression ratio exceeds caps."
        ),
        remediation="Strip credentials on cross-origin redirects and enforce strict response-size and ratio limits.",
        tags=("headers", "secrets", "dos"),
    ),
    RuleDef(
        id="WEG011",
        name="html-cloaking-or-bidi-payload",
        title="Hidden/CSS-cloaked HTML, active content, or bidi/zero-width characters",
        default_severity="warning",
        category="html-cloaking",
        description=(
            "HTML contains hidden or CSS-cloaked text (display:none, visibility:hidden, opacity:0, "
            "font-size:0, transparent/same-color text, off-screen positioning, hidden attr), "
            "directive-like comments, active/embedded tags (<script>, <style>, <iframe>, <object>, "
            "<noscript>), or zero-width/Unicode bidi override characters."
        ),
        remediation="Sanitize HTML to visible plain text and strip active elements, cloaked nodes, and bidi controls.",
        tags=("html", "prompt-injection", "unicode"),
    ),
    RuleDef(
        id="WEG012",
        name="crawler-config-hygiene",
        title="Crawler or browser-agent configuration hygiene risk",
        default_severity="error",
        category="config-hygiene",
        description=(
            "Offline crawler or browser-agent configuration disables SSRF or origin protections "
            "(missing allowed_domains, block_private_ips=false, follow_redirects without "
            "validate_redirect_hops, allow_file_urls=true, ignore_robots=true, unsafe CDP flags, "
            "or missing response/decompression caps)."
        ),
        remediation="Enable domain allowlists, private-IP blocking, hop validation, robots respect, and body caps.",
        tags=("config", "cdp", "hardening"),
    ),
)

RULE_MAP: dict[str, RuleDef] = {rule.id: rule for rule in RULES}

DEFAULT_SENSITIVE_PORTS: tuple[int, ...] = (
    22,
    23,
    445,
    1433,
    2375,
    2376,
    2379,
    2380,
    3306,
    3389,
    5432,
    6379,
    6443,
    9222,
    9229,
    9300,
    10250,
    11211,
    27017,
)

DEFAULT_SENSITIVE_HEADERS: tuple[str, ...] = (
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-aws-ec2-metadata-token",
    "x-auth-token",
)


@dataclass
class Finding:
    """Single security finding emitted by an analyzer."""

    rule_id: str
    severity: str
    message: str
    location: str
    line: int = 1
    column: int = 1
    evidence: str = ""
    target: str = ""
    suppressed: bool = False
    suppression_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "location": self.location,
            "line": self.line,
            "column": self.column,
            "evidence": self.evidence,
            "target": self.target,
            "suppressed": self.suppressed,
            "suppression_reason": self.suppression_reason,
        }


@dataclass(frozen=True)
class Suppression:
    """External policy suppression matching a rule ID and wildcard pattern."""

    rule_id: str
    pattern: str
    reason: str

    def matches(self, finding: Finding) -> bool:
        if finding.rule_id != self.rule_id:
            return False
        candidates = (finding.location, finding.target, finding.evidence, finding.message)
        for text in candidates:
            if not text:
                continue
            if self.pattern in text or fnmatch.fnmatchcase(text, self.pattern):
                return True
        return False


@dataclass(frozen=True)
class Policy:
    """Validated offline egress policy."""

    allowed_schemes: tuple[str, ...] = ("http", "https")
    allowed_ports: tuple[int, ...] = (80, 443)
    sensitive_ports: tuple[int, ...] = DEFAULT_SENSITIVE_PORTS
    allowed_domains: tuple[str, ...] = ()
    min_dns_ttl: int = 60
    max_redirects: int = 5
    max_cross_origin_redirects: int = 2
    allow_https_downgrade: bool = False
    max_content_length_bytes: int = 10 * 1024 * 1024
    max_decompression_ratio: float = 10.0
    max_pages_per_run: int = 100
    min_crawl_delay_ms: int = 200
    sensitive_headers: tuple[str, ...] = DEFAULT_SENSITIVE_HEADERS
    suppressions: tuple[Suppression, ...] = field(default_factory=tuple)
    max_input_bytes: int = 5 * 1024 * 1024

    def is_domain_allowed(self, hostname: str) -> bool:
        """Return True if ``hostname`` matches any entry in ``allowed_domains``."""
        host = hostname.strip().lower().rstrip(".")
        if not host or not self.allowed_domains:
            return False
        for raw in self.allowed_domains:
            entry = raw.strip().lower().rstrip(".")
            if not entry:
                continue
            if entry.startswith("*."):
                suffix = entry[1:]
                if host.endswith(suffix) and len(host) > len(suffix):
                    return True
            elif host == entry or host.endswith("." + entry):
                return True
        return False


def _require_bool(data: dict[str, Any], key: str, default: bool) -> bool:
    if key not in data:
        return default
    value = data[key]
    if not isinstance(value, bool):
        raise PolicyError(f"Policy field '{key}' must be a boolean.")
    return value


def _require_int(data: dict[str, Any], key: str, default: int, *, minimum: int = 0) -> int:
    if key not in data:
        return default
    value = data[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyError(f"Policy field '{key}' must be an integer.")
    if value < minimum:
        raise PolicyError(f"Policy field '{key}' must be >= {minimum}.")
    return value


def _require_float(data: dict[str, Any], key: str, default: float, *, minimum: float = 0.0) -> float:
    if key not in data:
        return default
    value = data[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PolicyError(f"Policy field '{key}' must be a number.")
    fval = float(value)
    if fval < minimum:
        raise PolicyError(f"Policy field '{key}' must be >= {minimum}.")
    return fval


def _require_str_list(data: dict[str, Any], key: str, default: tuple[str, ...]) -> tuple[str, ...]:
    if key not in data:
        return default
    value = data[key]
    if not isinstance(value, list) or not all(isinstance(item, str) and item.strip() for item in value):
        raise PolicyError(f"Policy field '{key}' must be a list of non-empty strings.")
    return tuple(item.strip().lower() for item in value)


def _require_port_list(data: dict[str, Any], key: str, default: tuple[int, ...]) -> tuple[int, ...]:
    if key not in data:
        return default
    value = data[key]
    if not isinstance(value, list):
        raise PolicyError(f"Policy field '{key}' must be a list of port integers.")
    ports: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int) or not (1 <= item <= 65535):
            raise PolicyError(f"Policy field '{key}' contains invalid port: {item!r}.")
        ports.append(item)
    return tuple(ports)


def load_policy(path: str | Path | None) -> Policy:
    """Load and validate a JSON policy file, or return defaults when ``path`` is None."""
    if path is None:
        return Policy()
    policy_path = Path(path)
    if not policy_path.is_file():
        raise PolicyError(f"Policy file not found: {policy_path}")
    raw_bytes = policy_path.read_bytes()
    if len(raw_bytes) > 1024 * 1024:
        raise PolicyError(f"Policy file exceeds 1 MiB limit: {policy_path}")
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PolicyError(f"Invalid policy JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise PolicyError("Policy JSON root must be an object.")

    allowed_schemes = _require_str_list(data, "allowed_schemes", ("http", "https"))
    if not allowed_schemes:
        raise PolicyError("Policy field 'allowed_schemes' cannot be empty.")
    for scheme in allowed_schemes:
        if not scheme[0].isalpha() or any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789+.-" for ch in scheme):
            raise PolicyError(f"Invalid scheme in 'allowed_schemes': {scheme!r}.")

    suppressions: list[Suppression] = []
    if "suppressions" in data:
        raw_sup = data["suppressions"]
        if not isinstance(raw_sup, list):
            raise PolicyError("Policy field 'suppressions' must be a list.")
        for idx, entry in enumerate(raw_sup):
            if not isinstance(entry, dict):
                raise PolicyError(f"Suppression entry {idx} must be an object.")
            rule_id = entry.get("rule_id")
            pattern = entry.get("pattern")
            reason = entry.get("reason")
            if not isinstance(rule_id, str) or rule_id not in RULE_MAP:
                raise PolicyError(f"Suppression entry {idx} has unknown rule_id: {rule_id!r}.")
            if not isinstance(pattern, str) or not pattern.strip():
                raise PolicyError(f"Suppression entry {idx} requires a non-empty 'pattern'.")
            if not isinstance(reason, str) or not reason.strip():
                raise PolicyError(f"Suppression entry {idx} requires a non-empty 'reason'.")
            suppressions.append(Suppression(rule_id=rule_id, pattern=pattern, reason=reason.strip()))

    return Policy(
        allowed_schemes=allowed_schemes,
        allowed_ports=_require_port_list(data, "allowed_ports", (80, 443)),
        sensitive_ports=_require_port_list(data, "sensitive_ports", DEFAULT_SENSITIVE_PORTS),
        allowed_domains=_require_str_list(data, "allowed_domains", ()),
        min_dns_ttl=_require_int(data, "min_dns_ttl", 60, minimum=0),
        max_redirects=_require_int(data, "max_redirects", 5, minimum=0),
        max_cross_origin_redirects=_require_int(data, "max_cross_origin_redirects", 2, minimum=0),
        allow_https_downgrade=_require_bool(data, "allow_https_downgrade", False),
        max_content_length_bytes=_require_int(
            data, "max_content_length_bytes", 10 * 1024 * 1024, minimum=1
        ),
        max_decompression_ratio=_require_float(data, "max_decompression_ratio", 10.0, minimum=1.0),
        max_pages_per_run=_require_int(data, "max_pages_per_run", 100, minimum=1),
        min_crawl_delay_ms=_require_int(data, "min_crawl_delay_ms", 200, minimum=0),
        sensitive_headers=_require_str_list(data, "sensitive_headers", DEFAULT_SENSITIVE_HEADERS),
        suppressions=tuple(suppressions),
        max_input_bytes=_require_int(data, "max_input_bytes", 5 * 1024 * 1024, minimum=1024),
    )


def apply_suppressions(findings: list[Finding], policy: Policy) -> list[Finding]:
    """Mark findings matched by policy suppressions without deleting them."""
    if not policy.suppressions:
        return findings
    for finding in findings:
        for sup in policy.suppressions:
            if sup.matches(finding):
                finding.suppressed = True
                finding.suppression_reason = sup.reason
                break
    return findings


def summarize_findings(findings: list[Finding]) -> dict[str, Any]:
    """Compute counts by active severity, suppression status, and rule ID."""
    by_rule: dict[str, int] = {}
    errors = 0
    warnings = 0
    notes = 0
    suppressed = 0
    for finding in findings:
        if finding.suppressed:
            suppressed += 1
            continue
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
        if finding.severity == "error":
            errors += 1
        elif finding.severity == "warning":
            warnings += 1
        else:
            notes += 1
    active = errors + warnings + notes
    return {
        "total": active,
        "error": errors,
        "warning": warnings,
        "note": notes,
        "suppressed": suppressed,
        "by_rule": dict(sorted(by_rule.items())),
    }


def read_bounded_text(path: str | Path, max_bytes: int) -> str:
    """Read a UTF-8 text file bounded by ``max_bytes``."""
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"File not found: {file_path}")
    size = file_path.stat().st_size
    if size > max_bytes:
        raise ValueError(f"Input file exceeds max_input_bytes ({size} > {max_bytes}): {file_path}")
    return file_path.read_text(encoding="utf-8")


def read_bounded_json(path: str | Path, max_bytes: int) -> Any:
    """Read and decode a UTF-8 JSON file bounded by ``max_bytes``."""
    raw = read_bounded_text(path, max_bytes)
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed JSON in {path}: {exc}") from exc
