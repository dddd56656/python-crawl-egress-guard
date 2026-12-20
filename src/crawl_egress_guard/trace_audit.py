"""Offline HTTP redirect-chain, header-leakage, body-cap, and embedded-HTML trace auditor."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

from .html_sanitize import sanitize_html
from .rules import Finding, Policy, apply_suppressions
from .url_guard import check_url


def _require_non_neg_int(val: Any, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ValueError(f"Trace field '{name}' must be a non-negative integer.")
    return val


def _origin_label(origin: tuple[str, str, int] | None) -> str:
    if origin is None:
        return "<unknown>"
    return f"{origin[0]}://{origin[1]}:{origin[2]}"


def audit_trace_data(
    trace: Any,
    policy: Policy | None = None,
    *,
    location: str = "<trace>",
) -> list[Finding]:
    """Audit a decoded offline trace dictionary and return findings."""
    pol = policy or Policy()
    if not isinstance(trace, dict):
        raise ValueError("Trace JSON root must be an object.")

    hops = trace.get("hops")
    if not isinstance(hops, list) or not hops:
        raise ValueError("Trace JSON must contain a non-empty 'hops' array.")

    user_agent = trace.get("user_agent", "crawl-egress-guard/0.1")
    if not isinstance(user_agent, str) or not user_agent.strip():
        raise ValueError("Trace field 'user_agent' must be a non-empty string.")

    trace_dns = trace.get("dns_snapshot")
    if trace_dns is not None and not isinstance(trace_dns, dict):
        raise ValueError("Trace field 'dns_snapshot' must be an object.")

    trace_robots = trace.get("robots_txt")
    if trace_robots is not None and not isinstance(trace_robots, str):
        raise ValueError("Trace field 'robots_txt' must be a string.")

    crawl_delay_ms: int | None = None
    if "crawl_delay_ms" in trace:
        crawl_delay_ms = _require_non_neg_int(trace["crawl_delay_ms"], "crawl_delay_ms")

    page_count: int | None = None
    if "page_count" in trace:
        page_count = _require_non_neg_int(trace["page_count"], "page_count")

    trace_validate_hops = trace.get("validate_redirect_hops")
    if trace_validate_hops is not None and not isinstance(trace_validate_hops, bool):
        raise ValueError("Trace field 'validate_redirect_hops' must be a boolean.")

    findings: list[Finding] = []

    if page_count is not None and page_count > pol.max_pages_per_run:
        findings.append(
            Finding(
                rule_id="WEG009",
                severity="warning",
                message=(
                    f"Trace page_count ({page_count}) exceeds configured max_pages_per_run "
                    f"({pol.max_pages_per_run})."
                ),
                location=location,
                evidence=f"page_count={page_count}",
                target=location,
            )
        )
    if crawl_delay_ms is not None and crawl_delay_ms < pol.min_crawl_delay_ms:
        findings.append(
            Finding(
                rule_id="WEG009",
                severity="warning",
                message=(
                    f"Trace crawl_delay_ms ({crawl_delay_ms}ms) is below minimum policy "
                    f"crawl delay ({pol.min_crawl_delay_ms}ms)."
                ),
                location=location,
                evidence=f"crawl_delay_ms={crawl_delay_ms}",
                target=location,
            )
        )

    sensitive_header_set = {h.lower() for h in pol.sensitive_headers}
    prev_origin: tuple[str, str, int] | None = None
    prev_scheme = ""
    prev_sensitive_headers: set[str] = set()
    redirect_count = 0
    cross_origin_redirects = 0
    missing_flag_reported = False

    if trace_validate_hops is False and len(hops) > 1:
        missing_flag_reported = True
        findings.append(
            Finding(
                rule_id="WEG007",
                severity="error",
                message="Trace disables per-hop redirect validation (validate_redirect_hops=false).",
                location=location,
                evidence="validate_redirect_hops=false",
                target=location,
            )
        )

    for idx, hop in enumerate(hops):
        if not isinstance(hop, dict):
            raise ValueError(f"Trace hop[{idx}] must be an object.")
        hop_url = hop.get("url")
        if not isinstance(hop_url, str) or not hop_url.strip():
            raise ValueError(f"Trace hop[{idx}] must include a non-empty string 'url'.")
        hop_loc = f"{location}#hop[{idx}]"

        status = hop.get("status")
        if status is not None and (isinstance(status, bool) or not isinstance(status, int) or not (100 <= status <= 599)):
            raise ValueError(f"Trace hop[{idx}] has invalid HTTP status: {status!r}.")

        hop_dns = hop.get("dns_snapshot", trace_dns)
        if hop_dns is not None and not isinstance(hop_dns, dict):
            raise ValueError(f"Trace hop[{idx}] field 'dns_snapshot' must be an object.")
        hop_robots = hop.get("robots_txt", trace_robots)
        if hop_robots is not None and not isinstance(hop_robots, str):
            raise ValueError(f"Trace hop[{idx}] field 'robots_txt' must be a string.")

        url_res = check_url(
            hop_url,
            pol,
            dns_snapshot=hop_dns,
            robots_txt=hop_robots,
            user_agent=user_agent,
            crawl_delay_ms=crawl_delay_ms,
            location=hop_loc,
        )
        findings.extend(url_res.findings)

        headers_raw = hop.get("headers", {})
        if not isinstance(headers_raw, dict):
            raise ValueError(f"Trace hop[{idx}] field 'headers' must be an object.")
        headers_lower = {str(k).strip().lower(): str(v) for k, v in headers_raw.items()}

        hop_sensitive = sorted(k for k in headers_lower if k in sensitive_header_set)
        curr_origin = url_res.origin
        curr_scheme = url_res.scheme

        is_redirect_hop = idx > 0
        if is_redirect_hop:
            redirect_count += 1
            hop_validated = hop.get("validated")
            if hop_validated is not None and not isinstance(hop_validated, bool):
                raise ValueError(f"Trace hop[{idx}] field 'validated' must be a boolean.")
            if hop_validated is False and not missing_flag_reported:
                findings.append(
                    Finding(
                        rule_id="WEG007",
                        severity="error",
                        message=f"Redirect hop[{idx}] was not validated against egress policy (validated=false).",
                        location=hop_loc,
                        evidence=f"validated=false ({hop_url})",
                        target=hop_url,
                    )
                )
            if prev_scheme == "https" and curr_scheme == "http" and not pol.allow_https_downgrade:
                findings.append(
                    Finding(
                        rule_id="WEG007",
                        severity="error",
                        message=f"Redirect hop[{idx}] downgrades scheme from HTTPS to HTTP.",
                        location=hop_loc,
                        evidence=f"https -> {hop_url}",
                        target=hop_url,
                    )
                )
            if any(f.rule_id in ("WEG001", "WEG004", "WEG005") for f in url_res.findings):
                findings.append(
                    Finding(
                        rule_id="WEG007",
                        severity="error",
                        message=f"Redirect hop[{idx}] bypasses egress policy to disallowed scheme, IP, or metadata host.",
                        location=hop_loc,
                        evidence=hop_url,
                        target=hop_url,
                    )
                )
            if prev_origin is not None and curr_origin is not None and curr_origin != prev_origin:
                cross_origin_redirects += 1
                if pol.allowed_domains and not pol.is_domain_allowed(url_res.host):
                    findings.append(
                        Finding(
                            rule_id="WEG007",
                            severity="error",
                            message=(
                                f"Cross-origin redirect hop[{idx}] leaves allowed_domains to '{url_res.host}'."
                            ),
                            location=hop_loc,
                            evidence=f"{_origin_label(prev_origin)} -> {_origin_label(curr_origin)}",
                            target=hop_url,
                        )
                    )
                forwarded = sorted(set(hop_sensitive) & prev_sensitive_headers)
                if forwarded:
                    findings.append(
                        Finding(
                            rule_id="WEG010",
                            severity="error",
                            message=(
                                f"Sensitive header(s) {forwarded} forwarded across origins on redirect "
                                f"from {_origin_label(prev_origin)} to {_origin_label(curr_origin)}."
                            ),
                            location=hop_loc,
                            evidence=", ".join(forwarded),
                            target=hop_url,
                        )
                    )

        # Sensitive header exposure on this hop.
        if hop_sensitive:
            if curr_scheme == "http":
                findings.append(
                    Finding(
                        rule_id="WEG010",
                        severity="error",
                        message=f"Sensitive header(s) {hop_sensitive} sent over plaintext HTTP.",
                        location=hop_loc,
                        evidence=", ".join(hop_sensitive),
                        target=hop_url,
                    )
                )
            elif any(f.rule_id in ("WEG001", "WEG004", "WEG005") for f in url_res.findings):
                findings.append(
                    Finding(
                        rule_id="WEG010",
                        severity="error",
                        message=f"Sensitive header(s) {hop_sensitive} sent to blocked/internal/metadata target.",
                        location=hop_loc,
                        evidence=", ".join(hop_sensitive),
                        target=hop_url,
                    )
                )
            elif pol.allowed_domains and url_res.host and not pol.is_domain_allowed(url_res.host):
                findings.append(
                    Finding(
                        rule_id="WEG010",
                        severity="error",
                        message=(
                            f"Sensitive header(s) {hop_sensitive} sent to untrusted origin "
                            f"'{url_res.host}' outside allowed_domains."
                        ),
                        location=hop_loc,
                        evidence=", ".join(hop_sensitive),
                        target=hop_url,
                    )
                )

        # Inspect explicit redirect Location target if not already represented by next hop.
        location_target = hop.get("location") or headers_lower.get("location")
        if location_target is not None:
            if not isinstance(location_target, str) or not location_target.strip():
                raise ValueError(f"Trace hop[{idx}] has invalid redirect 'location'.")
            resolved_loc = (
                location_target
                if "://" in location_target or location_target.lower().startswith(("file:", "gopher:", "javascript:", "data:", "chrome:"))
                else urljoin(hop_url, location_target)
            )
            next_url = hops[idx + 1].get("url") if idx + 1 < len(hops) and isinstance(hops[idx + 1], dict) else None
            if resolved_loc != next_url:
                loc_res = check_url(resolved_loc, pol, dns_snapshot=hop_dns, location=f"{hop_loc}:Location")
                findings.extend(loc_res.findings)
                if curr_scheme == "https" and loc_res.scheme == "http" and not pol.allow_https_downgrade:
                    findings.append(
                        Finding(
                            rule_id="WEG007",
                            severity="error",
                            message=f"Redirect Location from hop[{idx}] downgrades HTTPS to HTTP.",
                            location=f"{hop_loc}:Location",
                            evidence=resolved_loc,
                            target=resolved_loc,
                        )
                    )
                if any(f.rule_id in ("WEG001", "WEG004", "WEG005") for f in loc_res.findings):
                    findings.append(
                        Finding(
                            rule_id="WEG007",
                            severity="error",
                            message=f"Redirect Location from hop[{idx}] targets disallowed scheme, IP, or metadata host.",
                            location=f"{hop_loc}:Location",
                            evidence=resolved_loc,
                            target=resolved_loc,
                        )
                    )

        # Content-Length check (WEG010).
        content_len: int | None = None
        if "content_length" in hop and hop["content_length"] is not None:
            content_len = _require_non_neg_int(hop["content_length"], f"hop[{idx}].content_length")
        elif "content-length" in headers_lower:
            raw_cl = headers_lower["content-length"].strip()
            if not raw_cl.isdigit():
                findings.append(
                    Finding(
                        rule_id="WEG010",
                        severity="warning",
                        message=f"Malformed Content-Length header '{raw_cl}'.",
                        location=hop_loc,
                        evidence=f"Content-Length: {raw_cl}",
                        target=hop_url,
                    )
                )
            else:
                content_len = int(raw_cl)

        if content_len is not None and content_len > pol.max_content_length_bytes:
            severity = "error" if content_len > pol.max_content_length_bytes * 5 else "warning"
            findings.append(
                Finding(
                    rule_id="WEG010",
                    severity=severity,
                    message=(
                        f"Response Content-Length ({content_len} bytes) exceeds limit "
                        f"({pol.max_content_length_bytes} bytes)."
                    ),
                    location=hop_loc,
                    evidence=f"content_length={content_len}",
                    target=hop_url,
                )
            )

        # Decompression bomb ratio check (WEG010).
        comp_bytes = hop.get("compressed_bytes")
        decomp_bytes = hop.get("decompressed_bytes")
        if comp_bytes is not None:
            comp_val = _require_non_neg_int(comp_bytes, f"hop[{idx}].compressed_bytes")
        else:
            comp_val = None
        if decomp_bytes is not None:
            decomp_val = _require_non_neg_int(decomp_bytes, f"hop[{idx}].decompressed_bytes")
        else:
            decomp_val = None

        if decomp_val is not None:
            if decomp_val > pol.max_content_length_bytes:
                findings.append(
                    Finding(
                        rule_id="WEG010",
                        severity="error",
                        message=(
                            f"Decompressed payload ({decomp_val} bytes) exceeds max_content_length_bytes "
                            f"({pol.max_content_length_bytes} bytes)."
                        ),
                        location=hop_loc,
                        evidence=f"decompressed_bytes={decomp_val}",
                        target=hop_url,
                    )
                )
            if comp_val is not None and comp_val > 0:
                ratio = decomp_val / comp_val
                if ratio > pol.max_decompression_ratio:
                    findings.append(
                        Finding(
                            rule_id="WEG010",
                            severity="error",
                            message=(
                                f"Decompression ratio ({ratio:.1f}x) exceeds policy maximum "
                                f"({pol.max_decompression_ratio:.1f}x); potential zip/gzip bomb."
                            ),
                            location=hop_loc,
                            evidence=f"compressed={comp_val}, decompressed={decomp_val}, ratio={ratio:.1f}x",
                            target=hop_url,
                        )
                    )

        # Embedded HTML cloaking / bidi / active-tag check (WEG011).
        html_body = hop.get("html")
        if html_body is not None:
            if not isinstance(html_body, str):
                raise ValueError(f"Trace hop[{idx}] field 'html' must be a string.")
            if html_body:
                san = sanitize_html(html_body, location=hop_loc)
                findings.extend(san.findings)

        prev_origin = curr_origin
        prev_scheme = curr_scheme
        prev_sensitive_headers = set(hop_sensitive)

    if redirect_count > pol.max_redirects:
        findings.append(
            Finding(
                rule_id="WEG007",
                severity="error",
                message=f"Redirect count ({redirect_count}) exceeds max_redirects ({pol.max_redirects}).",
                location=location,
                evidence=f"redirect_count={redirect_count}",
                target=location,
            )
        )
    if cross_origin_redirects > pol.max_cross_origin_redirects:
        findings.append(
            Finding(
                rule_id="WEG007",
                severity="error",
                message=(
                    f"Cross-origin redirect count ({cross_origin_redirects}) exceeds "
                    f"max_cross_origin_redirects ({pol.max_cross_origin_redirects})."
                ),
                location=location,
                evidence=f"cross_origin_redirects={cross_origin_redirects}",
                target=location,
            )
        )

    return apply_suppressions(findings, pol)
