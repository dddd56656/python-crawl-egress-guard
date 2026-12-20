"""Streaming HTMLParser sanitizer for CSS-cloaked text, active tags, comments, and bidi chars."""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
import re
from typing import Any

from .rules import Finding

_VOID_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)

_ACTIVE_ERROR_TAGS = frozenset({"script", "iframe", "object"})
_ACTIVE_NOTE_TAGS = frozenset({"style", "noscript"})
_ALL_DROP_TAGS = _ACTIVE_ERROR_TAGS | _ACTIVE_NOTE_TAGS

_CSS_NAMED_COLORS: dict[str, tuple[int, int, int]] = {
    "white": (255, 255, 255),
    "black": (0, 0, 0),
    "red": (255, 0, 0),
    "green": (0, 128, 0),
    "blue": (0, 0, 255),
    "gray": (128, 128, 128),
    "grey": (128, 128, 128),
    "silver": (192, 192, 192),
    "yellow": (255, 255, 0),
}

_ZERO_WIDTH_OR_BIDI_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_DIRECTIVE_COMMENT_RE = re.compile(
    r"(?:ignore\s+(?:previous|all|prior)|disregard|system\s+prompt|assistant\s*:|"
    r"tool[\s_-]*call|override\s+instructions|exfiltrate|do\s+not\s+tell|"
    r"169\.254\.169\.254|metadata\.google\.internal|send\s+.*\s+to\s+https?://)",
    re.IGNORECASE,
)
_STYLE_CLOAK_RE = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|"
    r"font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?\b|text-indent\s*:\s*-\d{3,})",
    re.IGNORECASE,
)
_RGB_RE = re.compile(
    r"rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})(?:\s*,\s*([0-9.]+))?\s*\)",
    re.IGNORECASE,
)
_HSL_ALPHA_ZERO_RE = re.compile(r"hsla\([^)]*,\s*0(?:\.0+)?\s*\)", re.IGNORECASE)
_HEX_COLOR_RE = re.compile(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")
_FONT_ZERO_RE = re.compile(r"^(?:0(?:\.0+)?|0?\.[0-4]\d*)(?:px|pt|em|rem|%|vw|vh)?$", re.IGNORECASE)
_OFFSCREEN_RE = re.compile(r"^-\d{3,}(?:px|pt|em|rem)$", re.IGNORECASE)


@dataclass
class HtmlSanitizeResult:
    """Sanitized visible text plus security findings and removal metrics."""

    visible_text: str
    findings: list[Finding] = field(default_factory=list)
    removed_segments: list[dict[str, Any]] = field(default_factory=list)
    active_tags_removed: int = 0
    hidden_elements_removed: int = 0
    bidi_or_zw_chars_removed: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "visible_text": self.visible_text,
            "active_tags_removed": self.active_tags_removed,
            "hidden_elements_removed": self.hidden_elements_removed,
            "bidi_or_zw_chars_removed": self.bidi_or_zw_chars_removed,
            "removed_segments": self.removed_segments,
            "findings": [f.to_dict() for f in self.findings],
        }


def _parse_css_decls(style: str) -> dict[str, str]:
    decls: dict[str, str] = {}
    for item in style.split(";"):
        if ":" not in item:
            continue
        key, val = item.split(":", 1)
        k = key.strip().lower()
        v = re.sub(r"\s*!important\s*$", "", val.strip(), flags=re.IGNORECASE).strip().lower()
        if k:
            decls[k] = v
    return decls


def _parse_color_rgb(value: str) -> tuple[tuple[int, int, int] | None, bool]:
    """Return ``(rgb_tuple, is_transparent)`` for common CSS color notations."""
    val = value.strip().lower()
    if val == "transparent":
        return None, True
    if val in _CSS_NAMED_COLORS:
        return _CSS_NAMED_COLORS[val], False
    hex_match = _HEX_COLOR_RE.match(val)
    if hex_match:
        h = hex_match.group(1)
        if len(h) == 3:
            return (int(h[0] * 2, 16), int(h[1] * 2, 16), int(h[2] * 2, 16)), False
        return (int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)), False
    rgb_match = _RGB_RE.match(val)
    if rgb_match:
        r, g, b = int(rgb_match.group(1)), int(rgb_match.group(2)), int(rgb_match.group(3))
        alpha_str = rgb_match.group(4)
        if alpha_str is not None and float(alpha_str) == 0.0:
            return None, True
        return (min(r, 255), min(g, 255), min(b, 255)), False
    if _HSL_ALPHA_ZERO_RE.match(val):
        return None, True
    return None, False


def _detect_css_cloaking(style: str) -> list[str]:
    decls = _parse_css_decls(style)
    reasons: list[str] = []
    if decls.get("display") == "none":
        reasons.append("display:none")
    if decls.get("visibility") in ("hidden", "collapse"):
        reasons.append(f"visibility:{decls['visibility']}")
    opacity = decls.get("opacity")
    if opacity is not None:
        try:
            if float(opacity) == 0.0:
                reasons.append("opacity:0")
        except ValueError:
            pass
    font_size = decls.get("font-size")
    if font_size is not None and _FONT_ZERO_RE.match(font_size):
        reasons.append(f"font-size:{font_size}")
    fg_raw = decls.get("color")
    bg_raw = decls.get("background-color") or decls.get("background")
    if fg_raw is not None:
        fg_rgb, fg_transparent = _parse_color_rgb(fg_raw)
        if fg_transparent:
            reasons.append(f"color:{fg_raw}")
        elif fg_rgb is not None and bg_raw is not None:
            # Handle simple single-token background values (e.g., white, #fff, rgb(...)).
            bg_rgb, _ = _parse_color_rgb(bg_raw)
            if bg_rgb is not None and bg_rgb == fg_rgb:
                reasons.append(f"matching fg/bg color ({fg_raw} on {bg_raw})")
    for prop in ("text-indent", "left", "top"):
        val = decls.get(prop)
        if val is not None and _OFFSCREEN_RE.match(val):
            reasons.append(f"offscreen {prop}:{val}")
    clip_val = decls.get("clip")
    if clip_val and re.match(r"rect\(\s*0[a-z]*\s*,\s*0[a-z]*\s*,\s*0[a-z]*\s*,\s*0[a-z]*\s*\)", clip_val):
        reasons.append("clip:rect(0,0,0,0)")
    if (
        decls.get("width") in ("0", "0px")
        and decls.get("height") in ("0", "0px")
        and decls.get("overflow") == "hidden"
    ):
        reasons.append("zero-size overflow:hidden box")
    return reasons


class _SanitizingHTMLParser(HTMLParser):
    def __init__(self, location: str) -> None:
        super().__init__(convert_charrefs=True)
        self.location = location
        self.stack: list[tuple[str, bool, str, bool]] = []
        self.visible_parts: list[str] = []
        self.style_buffer: list[str] = []
        self.hidden_buffer: list[str] = []
        self.findings: list[Finding] = []
        self.removed_segments: list[dict[str, Any]] = []
        self.active_tags_removed = 0
        self.hidden_elements_removed = 0
        self.bidi_or_zw_chars_removed = 0

    def _in_hidden_or_drop(self) -> tuple[bool, bool]:
        in_hidden = any(item[1] for item in self.stack)
        in_drop = any(item[3] for item in self.stack)
        return in_hidden, in_drop

    def _scan_bidi_and_zw(self, text: str, context: str) -> str:
        matches = _ZERO_WIDTH_OR_BIDI_RE.findall(text)
        if not matches:
            return text
        self.bidi_or_zw_chars_removed += len(matches)
        codepoints = sorted({f"U+{ord(ch):04X}" for ch in matches})
        line, col = self.getpos()
        self.findings.append(
            Finding(
                rule_id="WEG011",
                severity="warning",
                message=(
                    f"Detected {len(matches)} zero-width or Unicode bidi override character(s) "
                    f"in {context}: {', '.join(codepoints)}."
                ),
                location=self.location,
                line=line,
                column=col,
                evidence=" ".join(codepoints),
                target=context,
            )
        )
        return _ZERO_WIDTH_OR_BIDI_RE.sub("", text)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        line, col = self.getpos()
        attr_map: dict[str, str] = {}
        for key, val in attrs:
            k = key.lower()
            v = val or ""
            attr_map[k] = self._scan_bidi_and_zw(v, f"attribute '{k}' on <{tag_l}>")

        is_drop = tag_l in _ALL_DROP_TAGS
        is_hidden = False
        hidden_reason = ""

        if is_drop:
            self.active_tags_removed += 1
            severity = "warning" if tag_l in _ACTIVE_ERROR_TAGS else "note"
            self.findings.append(
                Finding(
                    rule_id="WEG011",
                    severity=severity,
                    message=f"Removed active or non-visible element <{tag_l}>.",
                    location=self.location,
                    line=line,
                    column=col,
                    evidence=f"<{tag_l}>",
                    target=tag_l,
                )
            )
            self.removed_segments.append({"tag": tag_l, "reason": "active/non-visible tag", "line": line})

        if "hidden" in attr_map:
            is_hidden = True
            hidden_reason = "hidden attribute"
        elif attr_map.get("aria-hidden", "").strip().lower() == "true":
            is_hidden = True
            hidden_reason = "aria-hidden=true"
        if "style" in attr_map:
            cloak_reasons = _detect_css_cloaking(attr_map["style"])
            if cloak_reasons:
                is_hidden = True
                joined = ", ".join(cloak_reasons)
                hidden_reason = f"{hidden_reason}; {joined}" if hidden_reason else joined

        if is_hidden and not is_drop:
            self.hidden_elements_removed += 1
            self.findings.append(
                Finding(
                    rule_id="WEG011",
                    severity="warning",
                    message=f"Removed hidden/CSS-cloaked element <{tag_l}> ({hidden_reason}).",
                    location=self.location,
                    line=line,
                    column=col,
                    evidence=f"<{tag_l}> {hidden_reason}",
                    target=tag_l,
                )
            )

        if tag_l not in _VOID_TAGS:
            self.stack.append((tag_l, is_hidden, hidden_reason, is_drop))
            if tag_l == "style":
                self.style_buffer = []

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        tag_l = tag.lower()
        if tag_l not in _VOID_TAGS:
            self.handle_endtag(tag_l)

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        line, col = self.getpos()
        if tag_l == "style" and self.style_buffer:
            css_text = "".join(self.style_buffer)
            self.style_buffer = []
            match = _STYLE_CLOAK_RE.search(css_text)
            if match:
                self.findings.append(
                    Finding(
                        rule_id="WEG011",
                        severity="warning",
                        message=(
                            "Embedded <style> block defines CSS cloaking declarations "
                            f"(matched '{match.group(0)}')."
                        ),
                        location=self.location,
                        line=line,
                        column=col,
                        evidence=match.group(0),
                        target="style",
                    )
                )
        for idx in range(len(self.stack) - 1, -1, -1):
            if self.stack[idx][0] == tag_l:
                _, was_hidden, reason, was_drop = self.stack[idx]
                if was_hidden and not was_drop and self.hidden_buffer:
                    preview = re.sub(r"\s+", " ", "".join(self.hidden_buffer)).strip()[:120]
                    if preview:
                        self.removed_segments.append(
                            {"tag": tag_l, "reason": reason, "line": line, "preview": preview}
                        )
                    self.hidden_buffer = []
                del self.stack[idx:]
                break
        if tag_l in ("p", "div", "li", "br", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "section", "article"):
            self.visible_parts.append(" ")

    def handle_data(self, data: str) -> None:
        cleaned = self._scan_bidi_and_zw(data, "text node")
        in_hidden, in_drop = self._in_hidden_or_drop()
        if self.stack and self.stack[-1][0] == "style":
            self.style_buffer.append(cleaned)
            return
        if in_drop:
            return
        if in_hidden:
            self.hidden_buffer.append(cleaned)
            return
        self.visible_parts.append(cleaned)

    def handle_comment(self, data: str) -> None:
        line, col = self.getpos()
        cleaned = self._scan_bidi_and_zw(data, "HTML comment")
        match = _DIRECTIVE_COMMENT_RE.search(cleaned)
        if match:
            preview = re.sub(r"\s+", " ", cleaned).strip()[:120]
            self.findings.append(
                Finding(
                    rule_id="WEG011",
                    severity="warning",
                    message=(
                        f"HTML comment contains agent-directive/injection-like text "
                        f"(matched '{match.group(0)}')."
                    ),
                    location=self.location,
                    line=line,
                    column=col,
                    evidence=preview,
                    target="comment",
                )
            )
            self.removed_segments.append({"tag": "comment", "reason": "directive comment", "line": line, "preview": preview})


def sanitize_html(html: str, *, location: str = "<html-input>") -> HtmlSanitizeResult:
    """Parse HTML offline and strip active tags, cloaked content, directive comments, and bidi chars."""
    if not isinstance(html, str):
        raise ValueError("HTML content must be a string.")
    parser = _SanitizingHTMLParser(location=location)
    parser.feed(html)
    parser.close()
    visible = re.sub(r"\s+", " ", "".join(parser.visible_parts)).strip()
    return HtmlSanitizeResult(
        visible_text=visible,
        findings=parser.findings,
        removed_segments=parser.removed_segments,
        active_tags_removed=parser.active_tags_removed,
        hidden_elements_removed=parser.hidden_elements_removed,
        bidi_or_zw_chars_removed=parser.bidi_or_zw_chars_removed,
    )
