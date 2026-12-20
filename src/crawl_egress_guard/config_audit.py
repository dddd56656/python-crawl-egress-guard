"""Offline JSON crawler and browser-agent configuration hygiene auditor (WEG012)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .rules import Finding, Policy, apply_suppressions, read_bounded_json
from .url_guard import check_url

_ARG_KEYS = ("browser_args", "chrome_args", "cdp_args", "launch_args", "args")
_BIND_ALL_ADDRS = ("0.0.0.0", "::", "[::]", "*")


def _extract_args(config: dict[str, Any]) -> list[str]:
    result: list[str] = []
    for key in _ARG_KEYS:
        raw = config.get(key)
        if raw is None:
            continue
        if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
            raise ValueError(f"Config field '{key}' must be a list of strings.")
        result.extend(raw)
    return result


def audit_config_data(
    config: Any,
    policy: Policy | None = None,
    *,
    location: str = "<config>",
) -> list[Finding]:
    """Audit a single decoded crawler/browser-agent config dictionary."""
    pol = policy or Policy()
    if not isinstance(config, dict):
        raise ValueError(f"Config JSON root must be an object: {location}")

    findings: list[Finding] = []

    allowed_domains = config.get("allowed_domains")
    if not isinstance(allowed_domains, list) or not [
        d for d in allowed_domains if isinstance(d, str) and d.strip()
    ]:
        findings.append(
            Finding(
                rule_id="WEG012",
                severity="warning",
                message="Missing or empty 'allowed_domains' allowlist in crawler/browser configuration.",
                location=location,
                evidence="allowed_domains",
                target=location,
            )
        )

    block_private = config.get("block_private_ips")
    if block_private is False:
        findings.append(
            Finding(
                rule_id="WEG012",
                severity="error",
                message="Private/non-public IP blocking is disabled (block_private_ips=false).",
                location=location,
                evidence="block_private_ips=false",
                target=location,
            )
        )
    elif block_private is None:
        findings.append(
            Finding(
                rule_id="WEG012",
                severity="warning",
                message="Configuration omits explicit 'block_private_ips=true'.",
                location=location,
                evidence="block_private_ips missing",
                target=location,
            )
        )
    elif not isinstance(block_private, bool):
        raise ValueError("Config field 'block_private_ips' must be a boolean.")

    follow_redirects = config.get("follow_redirects", False)
    validate_hops = config.get("validate_redirect_hops", False)
    if not isinstance(follow_redirects, bool):
        raise ValueError("Config field 'follow_redirects' must be a boolean.")
    if not isinstance(validate_hops, bool):
        raise ValueError("Config field 'validate_redirect_hops' must be a boolean.")
    if follow_redirects and not validate_hops:
        findings.append(
            Finding(
                rule_id="WEG012",
                severity="error",
                message="follow_redirects=true without validate_redirect_hops=true enables redirect SSRF bypasses.",
                location=location,
                evidence="follow_redirects=true, validate_redirect_hops=false",
                target=location,
            )
        )

    allow_file_urls = config.get("allow_file_urls")
    if allow_file_urls is True:
        findings.append(
            Finding(
                rule_id="WEG012",
                severity="error",
                message="Local file:// navigation is enabled (allow_file_urls=true).",
                location=location,
                evidence="allow_file_urls=true",
                target=location,
            )
        )
    elif allow_file_urls is not None and not isinstance(allow_file_urls, bool):
        raise ValueError("Config field 'allow_file_urls' must be a boolean.")

    ignore_robots = config.get("ignore_robots")
    respect_robots = config.get("respect_robots_txt")
    if ignore_robots is True or respect_robots is False:
        findings.append(
            Finding(
                rule_id="WEG012",
                severity="warning",
                message="Configuration disables robots.txt compliance (ignore_robots=true or respect_robots_txt=false).",
                location=location,
                evidence="ignore_robots=true" if ignore_robots is True else "respect_robots_txt=false",
                target=location,
            )
        )

    remote_debug_addr = config.get("remote_debugging_address")
    if isinstance(remote_debug_addr, str) and remote_debug_addr.strip().lower() in _BIND_ALL_ADDRS:
        findings.append(
            Finding(
                rule_id="WEG012",
                severity="error",
                message=(
                    f"Chrome DevTools debugging binds on wildcard interface "
                    f"'{remote_debug_addr.strip()}', exposing browser control."
                ),
                location=location,
                evidence=f"remote_debugging_address={remote_debug_addr.strip()}",
                target=location,
            )
        )

    args = _extract_args(config)
    for idx, raw_arg in enumerate(args):
        arg = raw_arg.strip()
        arg_l = arg.lower()
        if arg_l.startswith("--remote-debugging-address="):
            bind_val = arg_l.split("=", 1)[1].strip()
            if bind_val in _BIND_ALL_ADDRS:
                findings.append(
                    Finding(
                        rule_id="WEG012",
                        severity="error",
                        message=f"Unsafe CDP flag exposes debugging on '{bind_val}' ({arg}).",
                        location=location,
                        evidence=arg,
                        target=location,
                    )
                )
        elif arg_l == "--remote-debugging-address" and idx + 1 < len(args):
            bind_val = args[idx + 1].strip().lower()
            if bind_val in _BIND_ALL_ADDRS:
                findings.append(
                    Finding(
                        rule_id="WEG012",
                        severity="error",
                        message=f"Unsafe CDP flag exposes debugging on '{bind_val}'.",
                        location=location,
                        evidence=f"{arg} {args[idx + 1].strip()}",
                        target=location,
                    )
                )
        elif arg_l == "--disable-web-security":
            findings.append(
                Finding(
                    rule_id="WEG012",
                    severity="error",
                    message="Browser launch arg '--disable-web-security' disables Same-Origin Policy.",
                    location=location,
                    evidence=arg,
                    target=location,
                )
            )
        elif arg_l == "--allow-file-access-from-files":
            findings.append(
                Finding(
                    rule_id="WEG012",
                    severity="error",
                    message="Browser launch arg '--allow-file-access-from-files' enables local file exfiltration.",
                    location=location,
                    evidence=arg,
                    target=location,
                )
            )
        elif arg_l == "--remote-allow-origins=*":
            findings.append(
                Finding(
                    rule_id="WEG012",
                    severity="error",
                    message="Browser launch arg '--remote-allow-origins=*' allows cross-origin CDP hijacking.",
                    location=location,
                    evidence=arg,
                    target=location,
                )
            )
        elif arg_l == "--no-sandbox":
            findings.append(
                Finding(
                    rule_id="WEG012",
                    severity="warning",
                    message="Browser launch arg '--no-sandbox' disables Chromium renderer sandboxing.",
                    location=location,
                    evidence=arg,
                    target=location,
                )
            )

    max_resp = config.get("max_response_bytes", config.get("max_content_length_bytes"))
    if max_resp is None or isinstance(max_resp, bool) or not isinstance(max_resp, int) or max_resp <= 0:
        findings.append(
            Finding(
                rule_id="WEG012",
                severity="warning",
                message="Missing or non-positive response size cap ('max_response_bytes').",
                location=location,
                evidence=f"max_response_bytes={max_resp!r}",
                target=location,
            )
        )

    max_ratio = config.get("max_decompression_ratio")
    if max_ratio is None or isinstance(max_ratio, bool) or not isinstance(max_ratio, (int, float)) or float(max_ratio) <= 0:
        findings.append(
            Finding(
                rule_id="WEG012",
                severity="warning",
                message="Missing or non-positive decompression ratio cap ('max_decompression_ratio').",
                location=location,
                evidence=f"max_decompression_ratio={max_ratio!r}",
                target=location,
            )
        )

    if follow_redirects:
        max_redir = config.get("max_redirects")
        if max_redir is None or isinstance(max_redir, bool) or not isinstance(max_redir, int) or max_redir < 0:
            findings.append(
                Finding(
                    rule_id="WEG012",
                    severity="warning",
                    message="follow_redirects=true without an explicit non-negative 'max_redirects' limit.",
                    location=location,
                    evidence=f"max_redirects={max_redir!r}",
                    target=location,
                )
            )
        elif max_redir > pol.max_redirects:
            findings.append(
                Finding(
                    rule_id="WEG012",
                    severity="warning",
                    message=f"Config 'max_redirects' ({max_redir}) exceeds policy limit ({pol.max_redirects}).",
                    location=location,
                    evidence=f"max_redirects={max_redir}",
                    target=location,
                )
            )

    # Also validate configured URL fields if present.
    for url_key in ("cdp_url", "endpoint_url"):
        raw_u = config.get(url_key)
        if isinstance(raw_u, str) and raw_u.strip():
            res = check_url(raw_u.strip(), pol, location=f"{location}#{url_key}")
            findings.extend(res.findings)
    for list_key in ("start_urls", "seed_urls"):
        urls = config.get(list_key)
        if urls is None:
            continue
        if not isinstance(urls, list) or not all(isinstance(u, str) for u in urls):
            raise ValueError(f"Config field '{list_key}' must be a list of URL strings.")
        for idx, raw_u in enumerate(urls):
            res = check_url(raw_u.strip(), pol, location=f"{location}#{list_key}[{idx}]")
            findings.extend(res.findings)

    return apply_suppressions(findings, pol)


def _is_non_config_fixture(data: Any) -> bool:
    """Detect unambiguous trace or DNS-snapshot JSON files during directory walks."""
    if not isinstance(data, dict) or not data:
        return False
    config_keys = {
        "allowed_domains",
        "block_private_ips",
        "follow_redirects",
        "allow_file_urls",
        "ignore_robots",
        "respect_robots_txt",
        "browser_args",
        "chrome_args",
        "cdp_args",
        "launch_args",
        "args",
        "remote_debugging_address",
        "max_response_bytes",
        "max_content_length_bytes",
        "max_decompression_ratio",
        "cdp_url",
        "endpoint_url",
        "start_urls",
        "seed_urls",
    }
    if any(k in data for k in config_keys):
        return False
    if isinstance(data.get("hops"), list):
        return True
    dns_entry_keys = {"answers", "ttl", "cname_chain", "cnames"}
    if all(
        (isinstance(v, list) and all(isinstance(ip, str) for ip in v))
        or (isinstance(v, dict) and "answers" in v and set(v.keys()).issubset(dns_entry_keys))
        for v in data.values()
    ):
        return True
    return False


def audit_config_path(
    target: str | Path,
    policy: Policy | None = None,
) -> tuple[list[str], list[Finding]]:
    """Audit a single JSON config file or recursively audit all ``*.json`` files in a directory."""
    pol = policy or Policy()
    path = Path(target)
    if not path.exists():
        raise FileNotFoundError(f"Config path not found: {path}")

    is_dir_walk = path.is_dir()
    if path.is_file():
        files = [path]
    elif is_dir_walk:
        files = sorted(p for p in path.rglob("*.json") if p.is_file())
        if not files:
            raise ValueError(f"No JSON config files found in directory: {path}")
    else:
        raise ValueError(f"Unsupported config path: {path}")

    all_findings: list[Finding] = []
    scanned: list[str] = []
    for file_path in files:
        data = read_bounded_json(file_path, pol.max_input_bytes)
        if is_dir_walk and _is_non_config_fixture(data):
            continue
        scanned.append(str(file_path))
        all_findings.extend(audit_config_data(data, pol, location=file_path.as_posix()))
    if is_dir_walk and not scanned:
        raise ValueError(f"No crawler/browser config JSON files found in directory: {path}")
    return scanned, all_findings
