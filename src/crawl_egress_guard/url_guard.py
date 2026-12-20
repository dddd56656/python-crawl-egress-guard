"""Canonical URL inspection, obfuscated IP unwinding, DNS snapshot, and robots.txt checks."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import re
import unicodedata
from typing import Any
from urllib.parse import unquote, urlsplit
from urllib.robotparser import RobotFileParser

from .rules import Finding, Policy

MAX_URL_LENGTH = 8192

_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.\-]*):")
_CTRL_OR_WS_RE = re.compile(r"[\x00-\x20\x7f]")
_DOUBLE_ENCODED_SEP_RE = re.compile(r"%25(?:2f|5c|40|3a|3f|23|0d|0a|09|00)", re.IGNORECASE)
_ENCODED_CTRL_RE = re.compile(r"%(?:0d|0a|09|00)", re.IGNORECASE)
_ENCODED_AUTH_DELIM_RE = re.compile(r"%(?:40|5c|2f|3f|23)", re.IGNORECASE)
_DOT_HOMOGLYPHS = ("\u3002", "\uff0e", "\uff61")

_OCTAL_PART_RE = re.compile(r"^0[0-7]+$")
_HEX_PART_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
_DEC_PART_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
_LEADING_ZERO_DEC_RE = re.compile(r"^0[0-9]+$")
_OBFUSCATED_IPV4_RE = re.compile(r"^[0-9a-fA-FxX.]+$")

_NON_PUBLIC_V4_NETS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)

_NON_PUBLIC_V6_NETS = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("100::/64"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
)

_NAT64_WELL_KNOWN = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_USE = ipaddress.IPv6Network("64:ff9b:1::/48")
_IPV4_COMPATIBLE = ipaddress.IPv6Network("::/96")

_METADATA_V4 = frozenset(
    {
        ipaddress.IPv4Address("169.254.169.254"),
        ipaddress.IPv4Address("169.254.170.2"),
        ipaddress.IPv4Address("169.254.169.253"),
        ipaddress.IPv4Address("100.100.100.200"),
    }
)
_METADATA_V6 = frozenset(
    {
        ipaddress.IPv6Address("fd00:ec2::254"),
    }
)

_INTERNAL_EXACT_HOSTS = frozenset(
    {
        "localhost",
        "ip6-localhost",
        "ip6-loopback",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "kubernetes.default",
        "kubernetes.default.svc",
    }
)
_INTERNAL_SUFFIXES = (
    ".localhost",
    ".internal",
    ".local",
    ".cluster.local",
    ".home.arpa",
)


@dataclass
class UrlCheckResult:
    """Result of offline URL validation."""

    url: str
    scheme: str = ""
    host: str = ""
    port: int | None = None
    canonical_ip: str = ""
    findings: list[Finding] = field(default_factory=list)

    @property
    def origin(self) -> tuple[str, str, int] | None:
        if not self.scheme or not self.host:
            return None
        default_port = 443 if self.scheme == "https" else 80 if self.scheme == "http" else 0
        eff_port = self.port if self.port is not None else default_port
        return (self.scheme, self.host.lower().rstrip("."), eff_port)

    @property
    def blocked(self) -> bool:
        return any(f.severity == "error" and not f.suppressed for f in self.findings)


@dataclass(frozen=True)
class ParsedIpInfo:
    """Structured outcome of parsing an IPv4/IPv6 literal, including obfuscated forms."""

    address: ipaddress.IPv4Address | ipaddress.IPv6Address
    canonical: bool
    reason: str = ""


def _parse_ipv4_part(part: str) -> tuple[int | None, bool, str]:
    if not part:
        return None, False, "empty octet"
    if _HEX_PART_RE.match(part):
        return int(part, 16), False, f"hexadecimal IPv4 component '{part}'"
    if _OCTAL_PART_RE.match(part):
        return int(part, 8), False, f"octal IPv4 component '{part}'"
    if _LEADING_ZERO_DEC_RE.match(part):
        # Reject invalid octal digits like 08/09 as non-canonical numeric ambiguity.
        return None, False, f"ambiguous leading-zero IPv4 component '{part}'"
    if _DEC_PART_RE.match(part):
        return int(part, 10), True, ""
    return None, False, "non-numeric component"


def parse_obfuscated_ipv4(raw_host: str) -> tuple[ParsedIpInfo | None, str | None]:
    """Parse standard or obfuscated IPv4 literals (DWORD, hex, octal, short dotted).

    Returns ``(ParsedIpInfo, None)`` when parsed as IPv4, ``(None, error_reason)``
    when the host looks like an invalid/ambiguous numeric IPv4 literal, or
    ``(None, None)`` when the host is clearly a domain name.
    """
    trailing_dot = raw_host.endswith(".")
    trimmed = raw_host.rstrip(".")
    if not trimmed or not _OBFUSCATED_IPV4_RE.match(trimmed):
        return None, None
    parts = trimmed.split(".")
    if len(parts) > 4 or any(not p for p in parts):
        if all(re.match(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$", p) for p in parts if p):
            return None, f"malformed numeric IPv4 literal '{raw_host}'"
        return None, None

    values: list[int] = []
    reasons: list[str] = []
    canonical = not trailing_dot and len(parts) == 4
    for part in parts:
        val, part_canon, reason = _parse_ipv4_part(part)
        if val is None:
            if "leading-zero" in reason:
                return None, f"{reason} in '{raw_host}'"
            return None, None
        values.append(val)
        if not part_canon:
            canonical = False
            if reason:
                reasons.append(reason)

    if len(parts) == 1:
        reasons.append("DWORD decimal/hex single-integer IPv4")
    elif len(parts) < 4:
        reasons.append(f"short-form {len(parts)}-part IPv4")
    if trailing_dot:
        reasons.append("trailing dot on IPv4 literal")

    n = len(values)
    for prefix in values[:-1]:
        if prefix > 255:
            return None, f"IPv4 octet out of range in '{raw_host}'"
    last_max = 256 ** (5 - n)
    if values[-1] >= last_max:
        return None, f"IPv4 final component out of range in '{raw_host}'"

    addr_int = 0
    for idx, val in enumerate(values[:-1]):
        addr_int |= val << (8 * (3 - idx))
    addr_int |= values[-1]
    addr = ipaddress.IPv4Address(addr_int)
    if str(addr) != trimmed:
        canonical = False
    return ParsedIpInfo(address=addr, canonical=canonical, reason="; ".join(dict.fromkeys(reasons))), None


def parse_ipv6_literal(raw_host: str) -> tuple[ParsedIpInfo | None, str | None]:
    """Parse an IPv6 literal (without surrounding brackets), detecting zone IDs and obfuscated tails."""
    if ":" not in raw_host:
        return None, None
    text = raw_host
    reasons: list[str] = []
    canonical = True
    if "%" in text:
        canonical = False
        decoded = unquote(text)
        zone_pos = decoded.find("%")
        zone_text = decoded[zone_pos + 1 :] if zone_pos >= 0 else ""
        reasons.append(f"IPv6 zone identifier '%{zone_text}'")
        if zone_pos >= 0:
            text = decoded[:zone_pos]
        else:
            text = text.split("%", 1)[0]

    # Support obfuscated IPv4 tail inside IPv4-mapped IPv6 (e.g. ::ffff:127.1 or ::ffff:0x7f.0.0.1).
    tail_ipv4: ParsedIpInfo | None = None
    if "." in text and ":" in text:
        prefix, tail = text.rsplit(":", 1)
        parsed_tail, tail_err = parse_obfuscated_ipv4(tail)
        if tail_err:
            return None, tail_err
        if parsed_tail is not None:
            tail_ipv4 = parsed_tail
            if not parsed_tail.canonical:
                canonical = False
                reasons.append(f"obfuscated embedded IPv4 ({parsed_tail.reason})")
            text = f"{prefix}:{parsed_tail.address}"

    try:
        addr = ipaddress.IPv6Address(text)
    except ValueError:
        return None, f"invalid IPv6 literal '{raw_host}'"

    if tail_ipv4 is None and text.lower() != str(addr):
        # Uppercase or expanded notation alone is valid RFC 4291; only flag when zone ID or obfuscation exists.
        pass
    return ParsedIpInfo(address=addr, canonical=canonical, reason="; ".join(dict.fromkeys(reasons))), None


def unwind_embedded_ipv4(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[tuple[str, ipaddress.IPv4Address]]:
    """Extract embedded IPv4 addresses from IPv6 transition/mapping formats."""
    if isinstance(addr, ipaddress.IPv4Address):
        return []
    embedded: list[tuple[str, ipaddress.IPv4Address]] = []
    if addr.ipv4_mapped is not None:
        embedded.append(("IPv4-mapped (::ffff:0:0/96)", addr.ipv4_mapped))
    if addr in _NAT64_WELL_KNOWN:
        embedded.append(("NAT64 well-known (64:ff9b::/96)", ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)))
    elif addr in _NAT64_LOCAL_USE:
        embedded.append(("NAT64 local-use (64:ff9b:1::/48)", ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)))
    if addr in _IPV4_COMPATIBLE and addr not in (ipaddress.IPv6Address("::"), ipaddress.IPv6Address("::1")):
        embedded.append(("IPv4-compatible (::/96)", ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)))
    if addr.sixtofour is not None:
        embedded.append(("6to4 (2002::/16)", addr.sixtofour))
    if addr.teredo is not None:
        server, client = addr.teredo
        embedded.append(("Teredo server (2001:0000::/32)", server))
        embedded.append(("Teredo client (2001:0000::/32)", client))
    return embedded


def is_non_public_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, str]:
    """Return whether ``addr`` is non-public/non-global along with a human-readable reason."""
    if isinstance(addr, ipaddress.IPv4Address):
        for net in _NON_PUBLIC_V4_NETS:
            if addr in net:
                return True, f"matches non-public IPv4 range {net}"
        if addr.is_loopback:
            return True, "loopback IPv4"
        if addr.is_private:
            return True, "private/special-use IPv4"
        if addr.is_link_local:
            return True, "link-local IPv4"
        if addr.is_multicast:
            return True, "multicast IPv4"
        if addr.is_reserved or addr.is_unspecified:
            return True, "reserved/unspecified IPv4"
        if not addr.is_global:
            return True, "non-global IPv4"
        return False, ""

    for net in _NON_PUBLIC_V6_NETS:
        if addr in net:
            return True, f"matches non-public IPv6 range {net}"
    if addr.is_loopback:
        return True, "loopback IPv6"
    if addr.is_link_local:
        return True, "link-local IPv6"
    if addr.is_private:
        return True, "private/unique-local IPv6"
    if addr.is_multicast:
        return True, "multicast IPv6"
    if addr.is_reserved or addr.is_unspecified:
        return True, "reserved/unspecified IPv6"
    if not addr.is_global:
        return True, "non-global IPv6"
    return False, ""


def is_metadata_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(addr, ipaddress.IPv4Address):
        return addr in _METADATA_V4
    return addr in _METADATA_V6


def is_internal_hostname(host: str) -> tuple[bool, str]:
    cleaned = host.strip().lower().rstrip(".")
    if not cleaned:
        return False, ""
    if cleaned in _INTERNAL_EXACT_HOSTS:
        return True, f"exact internal/metadata host '{cleaned}'"
    for suffix in _INTERNAL_SUFFIXES:
        if cleaned.endswith(suffix):
            return True, f"internal/local suffix '{suffix}'"
    # Single-label hostnames (e.g., "redis", "metadata", "db") without dots are non-FQDN internal aliases.
    if "." not in cleaned and ":" not in cleaned:
        return True, f"unqualified single-label internal hostname '{cleaned}'"
    return False, ""


def _extract_raw_authority(raw_url: str, *, stop_on_backslash: bool) -> str:
    idx = raw_url.find("://")
    if idx < 0:
        return ""
    rest = raw_url[idx + 3 :]
    stops = ("/", "?", "#", "\\") if stop_on_backslash else ("/", "?", "#")
    end = len(rest)
    for ch in stops:
        pos = rest.find(ch)
        if 0 <= pos < end:
            end = pos
    return rest[:end]


def _split_host_port(authority: str) -> tuple[str, str | None, list[str]]:
    """Split raw authority (after removing userinfo) into (host, raw_port, issues)."""
    issues: list[str] = []
    if not authority:
        return "", None, ["empty authority host"]
    if authority.startswith("["):
        close = authority.find("]")
        if close < 0:
            return authority[1:], None, ["unmatched '[' in IPv6 authority"]
        host = authority[1:close]
        rest = authority[close + 1 :]
        if "]" in rest:
            issues.append("extra ']' in authority")
        if not rest:
            return host, None, issues
        if not rest.startswith(":"):
            issues.append(f"unexpected characters after IPv6 literal: '{rest}'")
            return host, None, issues
        return host, rest[1:], issues
    if "]" in authority or "[" in authority:
        issues.append("unmatched IPv6 bracket in host")
    if authority.count(":") > 1:
        issues.append("multiple ':' delimiters outside IPv6 brackets")
        host, raw_port = authority.split(":", 1)
        return host, raw_port, issues
    if ":" in authority:
        host, raw_port = authority.split(":", 1)
        return host, raw_port, issues
    return authority, None, issues


def _normalize_host_unicode(host: str) -> tuple[str, bool, str]:
    """Apply NFKC and ideographic dot folding; detect non-canonical Unicode characters."""
    nfkc = unicodedata.normalize("NFKC", host)
    folded = nfkc
    for dot in _DOT_HOMOGLYPHS:
        folded = folded.replace(dot, ".")
    if folded != host:
        return folded, True, f"non-canonical Unicode/fullwidth characters normalized to '{folded}'"
    return host, False, ""


def _inspect_ip_and_host(
    raw_host: str,
    *,
    location: str,
    target_url: str,
    findings: list[Finding],
    check_trailing_dot: bool = True,
) -> tuple[str, str]:
    """Analyze a single host string for WEG003/WEG004/WEG005. Returns (normalized_host, canonical_ip)."""
    norm_host, had_unicode, uni_reason = _normalize_host_unicode(raw_host)
    if had_unicode:
        findings.append(
            Finding(
                rule_id="WEG003",
                severity="error",
                message=f"Host contains non-canonical Unicode characters: {uni_reason}.",
                location=location,
                evidence=raw_host,
                target=target_url,
            )
        )

    lower_host = norm_host.lower()
    canonical_ip = ""

    # Bracket mismatch or IPv6 literal.
    if ":" in lower_host:
        ip6_info, ip6_err = parse_ipv6_literal(lower_host)
        if ip6_err:
            findings.append(
                Finding(
                    rule_id="WEG003",
                    severity="error",
                    message=f"Malformed or obfuscated IPv6 literal: {ip6_err}.",
                    location=location,
                    evidence=raw_host,
                    target=target_url,
                )
            )
            return lower_host, ""
        assert ip6_info is not None
        addr = ip6_info.address
        canonical_ip = str(addr)
        if not ip6_info.canonical:
            findings.append(
                Finding(
                    rule_id="WEG003",
                    severity="error",
                    message=f"Non-canonical IPv6 literal ({ip6_info.reason}); canonical form is '{canonical_ip}'.",
                    location=location,
                    evidence=raw_host,
                    target=target_url,
                )
            )
        _check_ip_address(addr, location=location, target_url=target_url, evidence=raw_host, findings=findings)
        return lower_host, canonical_ip

    # IPv4 standard or obfuscated literal.
    ip4_info, ip4_err = parse_obfuscated_ipv4(lower_host)
    if ip4_err:
        findings.append(
            Finding(
                rule_id="WEG003",
                severity="error",
                message=f"Obfuscated or invalid numeric IPv4 literal: {ip4_err}.",
                location=location,
                evidence=raw_host,
                target=target_url,
            )
        )
        return lower_host, ""
    if ip4_info is not None:
        canonical_ip = str(ip4_info.address)
        if not ip4_info.canonical:
            findings.append(
                Finding(
                    rule_id="WEG003",
                    severity="error",
                    message=f"Obfuscated/non-canonical IPv4 ({ip4_info.reason}); canonical form is '{canonical_ip}'.",
                    location=location,
                    evidence=raw_host,
                    target=target_url,
                )
            )
        _check_ip_address(
            ip4_info.address, location=location, target_url=target_url, evidence=canonical_ip, findings=findings
        )
        return canonical_ip, canonical_ip

    # Domain hostname checks.
    if check_trailing_dot and lower_host.endswith("."):
        findings.append(
            Finding(
                rule_id="WEG003",
                severity="error",
                message=f"Host '{raw_host}' uses a trailing dot, which can bypass suffix-based allowlists.",
                location=location,
                evidence=raw_host,
                target=target_url,
            )
        )
    if ".." in lower_host:
        findings.append(
            Finding(
                rule_id="WEG002",
                severity="error",
                message=f"Host '{raw_host}' contains empty DNS label ('..').",
                location=location,
                evidence=raw_host,
                target=target_url,
            )
        )
    cleaned_domain = lower_host.rstrip(".")
    # Validate IDNA encoding for non-ASCII domain names.
    if any(ord(ch) > 127 for ch in cleaned_domain):
        try:
            cleaned_domain.encode("idna")
        except UnicodeError as exc:
            findings.append(
                Finding(
                    rule_id="WEG002",
                    severity="error",
                    message=f"Host '{raw_host}' failed IDNA encoding: {exc}.",
                    location=location,
                    evidence=raw_host,
                    target=target_url,
                )
            )
    internal, internal_reason = is_internal_hostname(cleaned_domain)
    if internal:
        findings.append(
            Finding(
                rule_id="WEG005",
                severity="error",
                message=f"Target host resolves to a metadata or internal hostname ({internal_reason}).",
                location=location,
                evidence=cleaned_domain,
                target=target_url,
            )
        )
    return cleaned_domain, ""


def _check_ip_address(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    location: str,
    target_url: str,
    evidence: str,
    findings: list[Finding],
) -> None:
    if is_metadata_ip(addr):
        findings.append(
            Finding(
                rule_id="WEG005",
                severity="error",
                message=f"Target IP '{addr}' is a known cloud instance metadata endpoint.",
                location=location,
                evidence=evidence,
                target=target_url,
            )
        )
    non_pub, reason = is_non_public_ip(addr)
    if non_pub:
        findings.append(
            Finding(
                rule_id="WEG004",
                severity="error",
                message=f"Target IP '{addr}' is non-public ({reason}).",
                location=location,
                evidence=evidence,
                target=target_url,
            )
        )
    for label, embedded_v4 in unwind_embedded_ipv4(addr):
        emb_non_pub, emb_reason = is_non_public_ip(embedded_v4)
        if emb_non_pub:
            findings.append(
                Finding(
                    rule_id="WEG004",
                    severity="error",
                    message=(
                        f"IPv6 address '{addr}' embeds non-public IPv4 '{embedded_v4}' "
                        f"via {label} ({emb_reason})."
                    ),
                    location=location,
                    evidence=f"{addr} -> {embedded_v4}",
                    target=target_url,
                )
            )
        if is_metadata_ip(embedded_v4):
            findings.append(
                Finding(
                    rule_id="WEG005",
                    severity="error",
                    message=(
                        f"IPv6 address '{addr}' embeds cloud metadata IPv4 '{embedded_v4}' via {label}."
                    ),
                    location=location,
                    evidence=f"{addr} -> {embedded_v4}",
                    target=target_url,
                )
            )


def _check_dns_entry(
    host: str,
    dns_snapshot: dict[str, Any],
    policy: Policy,
    *,
    location: str,
    target_url: str,
    findings: list[Finding],
    visited: set[str] | None = None,
) -> None:
    if visited is None:
        visited = set()
    key = host.strip().lower().rstrip(".")
    if not key or key in visited:
        return
    visited.add(key)

    normalized_map = {str(k).strip().lower().rstrip("."): v for k, v in dns_snapshot.items()}
    if key not in normalized_map:
        return
    raw_entry = normalized_map[key]
    if isinstance(raw_entry, list):
        entry: dict[str, Any] = {"answers": raw_entry}
    elif isinstance(raw_entry, dict):
        entry = raw_entry
    else:
        raise ValueError(f"DNS snapshot entry for '{key}' must be an object or list of IP strings.")

    ttl = entry.get("ttl")
    if ttl is not None:
        if isinstance(ttl, bool) or not isinstance(ttl, int):
            raise ValueError(f"DNS TTL for '{key}' must be an integer.")
        if ttl <= 0 or ttl < policy.min_dns_ttl:
            findings.append(
                Finding(
                    rule_id="WEG006",
                    severity="error",
                    message=(
                        f"DNS snapshot for '{key}' has low TTL ({ttl}s < minimum {policy.min_dns_ttl}s), "
                        "indicating DNS rebinding risk."
                    ),
                    location=location,
                    evidence=f"{key} TTL={ttl}",
                    target=target_url,
                )
            )

    raw_answers = entry.get("answers", [])
    if not isinstance(raw_answers, list) or not all(isinstance(a, str) for a in raw_answers):
        raise ValueError(f"DNS answers for '{key}' must be a list of strings.")

    public_answers: list[str] = []
    blocked_answers: list[str] = []
    for ans in raw_answers:
        ans_clean = ans.strip()
        if ":" in ans_clean:
            parsed, err = parse_ipv6_literal(ans_clean)
        else:
            parsed, err = parse_obfuscated_ipv4(ans_clean)
        if err or parsed is None:
            blocked_answers.append(ans_clean)
            findings.append(
                Finding(
                    rule_id="WEG006",
                    severity="error",
                    message=f"DNS answer '{ans_clean}' for '{key}' is not a valid canonical IP literal.",
                    location=location,
                    evidence=f"{key} -> {ans_clean}",
                    target=target_url,
                )
            )
            continue
        addr = parsed.address
        non_pub, _ = is_non_public_ip(addr)
        meta = is_metadata_ip(addr)
        emb_blocked = any(
            is_non_public_ip(ev4)[0] or is_metadata_ip(ev4) for _, ev4 in unwind_embedded_ipv4(addr)
        )
        if non_pub or meta or emb_blocked or not parsed.canonical:
            blocked_answers.append(str(addr))
            findings.append(
                Finding(
                    rule_id="WEG006",
                    severity="error",
                    message=(
                        f"DNS snapshot for '{key}' resolves to blocked/non-public IP '{addr}' "
                        "(potential DNS rebinding or internal resolution)."
                    ),
                    location=location,
                    evidence=f"{key} -> {addr}",
                    target=target_url,
                )
            )
        else:
            public_answers.append(str(addr))

    if public_answers and blocked_answers:
        findings.append(
            Finding(
                rule_id="WEG006",
                severity="error",
                message=(
                    f"DNS snapshot for '{key}' mixes public ({public_answers}) and "
                    f"non-public/blocked ({blocked_answers}) answers (classic DNS rebinding pattern)."
                ),
                location=location,
                evidence=f"{key}: public={public_answers}, blocked={blocked_answers}",
                target=target_url,
            )
        )

    cnames = entry.get("cname_chain", entry.get("cnames", []))
    if not isinstance(cnames, list) or not all(isinstance(c, str) for c in cnames):
        raise ValueError(f"DNS cname_chain for '{key}' must be a list of strings.")
    for cname in cnames:
        cname_clean = cname.strip().lower().rstrip(".")
        if not cname_clean:
            continue
        if ":" in cname_clean:
            p6, _ = parse_ipv6_literal(cname_clean)
            if p6 and (is_non_public_ip(p6.address)[0] or is_metadata_ip(p6.address)):
                findings.append(
                    Finding(
                        rule_id="WEG006",
                        severity="error",
                        message=f"DNS CNAME chain for '{key}' targets blocked IP '{cname_clean}'.",
                        location=location,
                        evidence=f"{key} CNAME {cname_clean}",
                        target=target_url,
                    )
                )
                continue
        else:
            p4, _ = parse_obfuscated_ipv4(cname_clean)
            if p4 and (is_non_public_ip(p4.address)[0] or is_metadata_ip(p4.address) or not p4.canonical):
                findings.append(
                    Finding(
                        rule_id="WEG006",
                        severity="error",
                        message=f"DNS CNAME chain for '{key}' targets blocked/obfuscated IP '{cname_clean}'.",
                        location=location,
                        evidence=f"{key} CNAME {cname_clean}",
                        target=target_url,
                    )
                )
                continue
        internal, reason = is_internal_hostname(cname_clean)
        if internal:
            findings.append(
                Finding(
                    rule_id="WEG006",
                    severity="error",
                    message=f"DNS CNAME chain for '{key}' targets internal/metadata host '{cname_clean}' ({reason}).",
                    location=location,
                    evidence=f"{key} CNAME {cname_clean}",
                    target=target_url,
                )
            )
        _check_dns_entry(
            cname_clean,
            dns_snapshot,
            policy,
            location=location,
            target_url=target_url,
            findings=findings,
            visited=visited,
        )


def check_robots(
    url: str,
    robots_txt: str,
    user_agent: str,
    policy: Policy,
    *,
    location: str,
    crawl_delay_ms: int | None = None,
    findings: list[Finding],
) -> None:
    """Evaluate offline robots.txt rules via stdlib ``urllib.robotparser.RobotFileParser``."""
    rp = RobotFileParser()
    rp.parse(robots_txt.splitlines())
    if not rp.can_fetch(user_agent, url):
        findings.append(
            Finding(
                rule_id="WEG009",
                severity="warning",
                message=f"URL is disallowed by robots.txt for user-agent '{user_agent}'.",
                location=location,
                evidence=f"robots.txt disallow ({user_agent})",
                target=url,
            )
        )
    delay = rp.crawl_delay(user_agent)
    if delay is not None:
        required_ms = int(float(delay) * 1000)
        if crawl_delay_ms is not None and crawl_delay_ms < required_ms:
            findings.append(
                Finding(
                    rule_id="WEG009",
                    severity="warning",
                    message=(
                        f"Configured crawl delay ({crawl_delay_ms}ms) violates robots.txt "
                        f"Crawl-delay ({delay}s / {required_ms}ms) for '{user_agent}'."
                    ),
                    location=location,
                    evidence=f"Crawl-delay: {delay}",
                    target=url,
                )
            )
    rate = rp.request_rate(user_agent)
    if rate is not None and crawl_delay_ms is not None and rate.requests > 0 and rate.seconds > 0:
        min_interval_ms = int((rate.seconds / rate.requests) * 1000)
        if crawl_delay_ms < min_interval_ms:
            findings.append(
                Finding(
                    rule_id="WEG009",
                    severity="warning",
                    message=(
                        f"Configured crawl delay ({crawl_delay_ms}ms) exceeds robots.txt Request-rate "
                        f"({rate.requests}/{rate.seconds}s => min {min_interval_ms}ms)."
                    ),
                    location=location,
                    evidence=f"Request-rate: {rate.requests}/{rate.seconds}",
                    target=url,
                )
            )


def check_url(
    raw_url: str,
    policy: Policy | None = None,
    *,
    dns_snapshot: dict[str, Any] | None = None,
    robots_txt: str | None = None,
    user_agent: str = "crawl-egress-guard/0.1",
    crawl_delay_ms: int | None = None,
    location: str | None = None,
) -> UrlCheckResult:
    """Validate a URL offline against WEG001-WEG006, WEG008, and WEG009."""
    pol = policy or Policy()
    if not isinstance(raw_url, str) or not raw_url:
        raise ValueError("URL must be a non-empty string.")
    if len(raw_url) > MAX_URL_LENGTH:
        raise ValueError(f"URL exceeds maximum length ({MAX_URL_LENGTH} chars).")

    loc = location or raw_url
    result = UrlCheckResult(url=raw_url)
    findings = result.findings

    # 1. Raw control/whitespace smuggling BEFORE urlsplit strips \t\r\n.
    if raw_url != raw_url.strip():
        findings.append(
            Finding(
                rule_id="WEG002",
                severity="error",
                message="URL has leading or trailing whitespace.",
                location=loc,
                evidence=repr(raw_url),
                target=raw_url,
            )
        )
    if _CTRL_OR_WS_RE.search(raw_url):
        findings.append(
            Finding(
                rule_id="WEG002",
                severity="error",
                message="URL contains control characters, CRLF, tabs, or raw whitespace.",
                location=loc,
                evidence=repr(raw_url),
                target=raw_url,
            )
        )

    # 2. Extract raw scheme and check allowlist (WEG001).
    stripped = raw_url.strip()
    scheme_match = _SCHEME_RE.match(stripped)
    if not scheme_match:
        # Handle control chars embedded inside scheme (e.g., java\tscript:alert(1)).
        cleaned_scheme_probe = re.sub(r"[\x00-\x20\x7f]+", "", stripped)
        probe_match = _SCHEME_RE.match(cleaned_scheme_probe)
        if probe_match:
            scheme = probe_match.group(1).lower()
            result.scheme = scheme
            if scheme not in pol.allowed_schemes:
                findings.append(
                    Finding(
                        rule_id="WEG001",
                        severity="error",
                        message=f"Disallowed URL scheme '{scheme}' (obfuscated with control/whitespace).",
                        location=loc,
                        evidence=repr(raw_url),
                        target=raw_url,
                    )
                )
        else:
            findings.append(
                Finding(
                    rule_id="WEG002",
                    severity="error",
                    message="URL is missing a valid scheme.",
                    location=loc,
                    evidence=raw_url,
                    target=raw_url,
                )
            )
        return result

    scheme = scheme_match.group(1).lower()
    result.scheme = scheme
    if scheme not in pol.allowed_schemes:
        findings.append(
            Finding(
                rule_id="WEG001",
                severity="error",
                message=f"Disallowed URL scheme '{scheme}'; allowed schemes are {list(pol.allowed_schemes)}.",
                location=loc,
                evidence=f"{scheme}:",
                target=raw_url,
            )
        )
        return result

    # 3. Require '://' for hierarchical http/https URLs (scheme_match already consumed ':').
    if not stripped[scheme_match.end() :].startswith("//"):
        findings.append(
            Finding(
                rule_id="WEG002",
                severity="error",
                message=f"Scheme '{scheme}' requires canonical '://' authority separator.",
                location=loc,
                evidence=raw_url,
                target=raw_url,
            )
        )
        return result

    # 4. Raw authority vs backslash-normalized authority differential (WEG002).
    # Remove ASCII tabs/newlines only for structural comparison after already flagging them above.
    compact = re.sub(r"[\t\r\n]", "", stripped)
    raw_auth = _extract_raw_authority(compact, stop_on_backslash=False)
    slash_auth = _extract_raw_authority(compact, stop_on_backslash=True)
    if "\\" in raw_auth or raw_auth != slash_auth:
        findings.append(
            Finding(
                rule_id="WEG002",
                severity="error",
                message=(
                    "URL authority contains backslash confusion ('\\'), causing parser differentials "
                    "between RFC 3986 and WHATWG URL parsers."
                ),
                location=loc,
                evidence=f"raw='{raw_auth}' vs normalized='{slash_auth}'",
                target=raw_url,
            )
        )
    if _ENCODED_CTRL_RE.search(raw_auth):
        findings.append(
            Finding(
                rule_id="WEG002",
                severity="error",
                message="URL authority contains percent-encoded control characters (CRLF/tab/NUL).",
                location=loc,
                evidence=raw_auth,
                target=raw_url,
            )
        )
    if _DOUBLE_ENCODED_SEP_RE.search(raw_auth):
        findings.append(
            Finding(
                rule_id="WEG002",
                severity="error",
                message="URL authority contains double-encoded structural separators.",
                location=loc,
                evidence=raw_auth,
                target=raw_url,
            )
        )
    elif _ENCODED_AUTH_DELIM_RE.search(raw_auth):
        findings.append(
            Finding(
                rule_id="WEG002",
                severity="error",
                message="URL authority contains percent-encoded delimiters (@, /, \\, ?, #).",
                location=loc,
                evidence=raw_auth,
                target=raw_url,
            )
        )

    try:
        parsed = urlsplit(compact)
    except ValueError as exc:
        findings.append(
            Finding(
                rule_id="WEG003",
                severity="error",
                message=f"URL authority/IPv6 syntax rejected by urlsplit: {exc}.",
                location=loc,
                evidence=raw_auth,
                target=raw_url,
            )
        )
        return result
    if parsed.scheme.lower() != scheme:
        findings.append(
            Finding(
                rule_id="WEG002",
                severity="error",
                message=f"Parser differential on scheme: raw='{scheme}' vs urlsplit='{parsed.scheme}'.",
                location=loc,
                evidence=raw_url,
                target=raw_url,
            )
        )

    # Check userinfo ('@') across both raw and split authorities.
    authorities_to_check = [raw_auth]
    if slash_auth and slash_auth != raw_auth:
        authorities_to_check.append(slash_auth)
    if any("@" in auth for auth in authorities_to_check) or parsed.username is not None or parsed.password is not None:
        findings.append(
            Finding(
                rule_id="WEG002",
                severity="error",
                message="URL contains userinfo ('@') in authority, enabling credential/host-confusion bypasses.",
                location=loc,
                evidence=raw_auth,
                target=raw_url,
            )
        )

    # Extract candidate host(s) from both raw and backslash-split authorities so neither direction slips through.
    candidate_hosts: list[str] = []
    parsed_port: int | None = None
    for idx, auth in enumerate(authorities_to_check):
        host_port = auth.rsplit("@", 1)[-1]
        raw_host, raw_port, split_issues = _split_host_port(host_port)
        for issue in split_issues:
            rule_id = "WEG003" if "bracket" in issue else "WEG002"
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity="error",
                    message=f"Invalid URL authority syntax: {issue}.",
                    location=loc,
                    evidence=auth,
                    target=raw_url,
                )
            )
        if idx == 0 and raw_port is not None:
            if not raw_port.isdigit():
                findings.append(
                    Finding(
                        rule_id="WEG002",
                        severity="error",
                        message=f"Malformed port syntax '{raw_port}' in URL authority.",
                        location=loc,
                        evidence=auth,
                        target=raw_url,
                    )
                )
            else:
                port_val = int(raw_port)
                if not (1 <= port_val <= 65535):
                    findings.append(
                        Finding(
                            rule_id="WEG002",
                            severity="error",
                            message=f"Port {port_val} is outside valid TCP range 1..65535.",
                            location=loc,
                            evidence=auth,
                            target=raw_url,
                        )
                    )
                else:
                    parsed_port = port_val
        if raw_host and raw_host not in candidate_hosts:
            candidate_hosts.append(raw_host)

    if not candidate_hosts:
        findings.append(
            Finding(
                rule_id="WEG002",
                severity="error",
                message="URL has an empty host.",
                location=loc,
                evidence=raw_url,
                target=raw_url,
            )
        )
        return result

    # Also verify Python urlsplit port doesn't disagree or raise ValueError.
    try:
        split_port = parsed.port
        if split_port is not None and parsed_port is not None and split_port != parsed_port:
            findings.append(
                Finding(
                    rule_id="WEG002",
                    severity="error",
                    message=f"Port parser differential: raw={parsed_port} vs urlsplit={split_port}.",
                    location=loc,
                    evidence=raw_auth,
                    target=raw_url,
                )
            )
    except ValueError:
        if not any(f.rule_id == "WEG002" and "port" in f.message.lower() for f in findings):
            findings.append(
                Finding(
                    rule_id="WEG002",
                    severity="error",
                    message="Python urlsplit rejected the URL port.",
                    location=loc,
                    evidence=raw_auth,
                    target=raw_url,
                )
            )

    # 5. Inspect each candidate host (handles both sides of backslash differential).
    primary_host = ""
    primary_ip = ""
    for idx, cand in enumerate(candidate_hosts):
        norm_host, canon_ip = _inspect_ip_and_host(cand, location=loc, target_url=raw_url, findings=findings)
        if idx == 0:
            primary_host = norm_host
            primary_ip = canon_ip
    result.host = primary_host
    result.canonical_ip = primary_ip

    # 6. Port policy check (WEG008).
    eff_port = parsed_port
    if eff_port is None:
        eff_port = 443 if scheme == "https" else 80 if scheme == "http" else None
    result.port = eff_port
    if eff_port is not None:
        if eff_port in pol.sensitive_ports:
            findings.append(
                Finding(
                    rule_id="WEG008",
                    severity="error",
                    message=f"Target uses high-risk sensitive service port {eff_port}.",
                    location=loc,
                    evidence=f"port={eff_port}",
                    target=raw_url,
                )
            )
        elif eff_port not in pol.allowed_ports:
            findings.append(
                Finding(
                    rule_id="WEG008",
                    severity="warning",
                    message=f"Target uses non-allowlisted port {eff_port} (allowed: {list(pol.allowed_ports)}).",
                    location=loc,
                    evidence=f"port={eff_port}",
                    target=raw_url,
                )
            )

    # 7. Offline DNS snapshot check (WEG006).
    if dns_snapshot is not None:
        if not isinstance(dns_snapshot, dict):
            raise ValueError("DNS snapshot JSON root must be an object.")
        for cand in candidate_hosts:
            norm_cand, _, _ = _normalize_host_unicode(cand)
            _check_dns_entry(
                norm_cand,
                dns_snapshot,
                pol,
                location=loc,
                target_url=raw_url,
                findings=findings,
            )

    # 8. Offline robots.txt check (WEG009).
    if robots_txt is not None:
        check_robots(
            raw_url,
            robots_txt,
            user_agent,
            pol,
            location=loc,
            crawl_delay_ms=crawl_delay_ms,
            findings=findings,
        )

    return result
