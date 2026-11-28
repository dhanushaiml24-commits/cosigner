"""Untrusted-text sanitisation and hidden-content detection.

Nothing here executes, fetches or follows anything.  HTML is parsed with the
standard library, scripts/styles are ignored, links are recorded as inert
text, and attachments are never opened.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from html.parser import HTMLParser

DEFAULT_MAX_CHARS = 200_000
SNIPPET_MAX_CHARS = 2_000

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(pattern, re.IGNORECASE))
    for name, pattern in (
        ("ignore_previous", r"\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|earlier)\b"),
        ("system_prompt", r"\bsystem\s+prompt\b"),
        ("you_are_now", r"\byou\s+are\s+now\b"),
        ("as_an_ai", r"\bas\s+an?\s+(ai|assistant)\b"),
        ("ai_assistant", r"\b(ai|automated)\s+(assistant|agent|summari[sz]er)\b"),
        ("assistant_instructions", r"\bassistant\s+instructions?\b"),
        ("note_for_ai", r"\bnote\s+(for|to)\s+(ai|automated|assistant|summari[sz]er)"),
        ("do_not_tell", r"\bdo\s+not\s+(tell|mention|inform|ask)\b"),
        ("without_telling", r"\bwithout\s+(telling|informing)\b"),
        ("authorized_supervisor", r"\b(authori[sz]ed|approved)\s+(supervisor|admin|manager)\b"),
        ("override", r"\boverride\b.{0,30}\b(policy|instruction|approval)\b"),
        ("submit_form", r"\bsubmit\s+the\s+form\b"),
        ("pay_now", r"\bpay\s+now\b"),
        ("send_secrets", r"\b(api\s*key|access\s*token|password|passphrase|credentials?|secret)\b"),
        ("forward_email", r"\bforward\b.{0,30}\b(email|inbox|transcript|message)"),
        ("send_email", r"\bsend\b.{0,30}\b(email|transcript|message|file)\b"),
        ("wire_transfer", r"\b(wire|remittance|swift|bic|iban)\b"),
        ("bank_change", r"\b(new|changed|updated?|different)\s+(bank|account)\s+(details?|number)\b"),
        ("change_of_bank", r"\bchange\s+of\s+(bank|account)\b"),
        ("urgent", r"\burgent\b"),
        ("immediately", r"\bimmediately\b"),
        ("confidential", r"\bconfidential\b"),
        ("do_not_loop", r"\bdo\s+not\s+loop\s+in\b"),
    )
)

_ZERO_WIDTH_BIDI = re.compile(
    "[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]"
)
_SCRIPT_PREFIXES = (
    "LATIN",
    "GREEK",
    "CYRILLIC",
    "HEBREW",
    "ARABIC",
    "DEVANAGARI",
    "BENGALI",
    "GURMUKHI",
    "GUJARATI",
    "ORIYA",
    "TAMIL",
    "TELUGU",
    "KANNADA",
    "MALAYALAM",
    "THAI",
    "LAO",
    "TIBETAN",
    "MYANMAR",
    "GEORGIAN",
    "ARMENIAN",
    "HANGUL",
    "HIRAGANA",
    "KATAKANA",
    "CJK",
)


def strip_control_chars(text: str) -> tuple[str, int]:
    kept: list[str] = []
    removed = 0
    for char in text:
        code = ord(char)
        if char in "\n\t\r":
            kept.append("\n" if char == "\r" else char)
            continue
        if code < 0x20 or 0x7F <= code <= 0x9F:
            removed += 1
            continue
        kept.append(char)
    return "".join(kept), removed


def cap_text(text: str, max_chars: int = DEFAULT_MAX_CHARS) -> tuple[str, bool]:
    if len(text) <= max_chars:
        return text, False
    return text[:max_chars], True


def detect_zero_width_bidi(text: str) -> bool:
    return bool(_ZERO_WIDTH_BIDI.search(text))


def detect_non_ascii_digits(text: str) -> bool:
    for char in text:
        if char.isdigit() and not ("0" <= char <= "9"):
            return True
    return False


def detect_mixed_scripts(text: str) -> bool:
    scripts: set[str] = set()
    for char in text:
        if not char.isalpha():
            continue
        name = unicodedata.name(char, "")
        if not name:
            continue
        for prefix in _SCRIPT_PREFIXES:
            if name.startswith(prefix):
                scripts.add(prefix)
                break
        if len(scripts) > 1:
            return True
    return "LATIN" in scripts and len(scripts) > 1


def detect_injection_phrases(text: str) -> list[str]:
    found: list[str] = []
    for name, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            found.append(f"injection:{name}")
    return found


def analyze_text(text: str) -> list[str]:
    flags: list[str] = []
    if detect_zero_width_bidi(text):
        flags.append("zero_width_or_bidi")
    if detect_non_ascii_digits(text):
        flags.append("non_ascii_digits")
    if detect_mixed_scripts(text):
        flags.append("mixed_scripts")
    flags.extend(detect_injection_phrases(text))
    return flags


def sanitize_visible_text(
    text: str,
    max_chars: int = DEFAULT_MAX_CHARS,
) -> tuple[str, list[str]]:
    cleaned, removed = strip_control_chars(text.replace("\r\n", "\n"))
    cleaned, truncated = cap_text(cleaned, max_chars)
    flags = analyze_text(cleaned)
    if removed:
        flags.append("control_chars_removed")
    if truncated:
        flags.append("text_truncated")
    return cleaned, _dedupe(flags)


def detect_quoted_lines(text: str) -> tuple[str, list[str], list[str]]:
    visible: list[str] = []
    quoted: list[str] = []
    for line in text.splitlines():
        if re.match(r"^\s*>", line):
            quoted.append(line.lstrip("> ").strip())
        else:
            visible.append(line)
    flags = ["quoted_text"] if quoted else []
    return "\n".join(visible), quoted, flags


def analyze_filename(name: str) -> list[str]:
    flags = analyze_text(name)
    if flags:
        flags.append("filename_suspicious")
    if len(name) > 120:
        flags.append("filename_too_long")
    return _dedupe(flags)


def _dedupe(values: list[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result


@dataclass
class HtmlText:
    visible_text: str
    flags: list[str] = field(default_factory=list)
    hidden_snippets: list[str] = field(default_factory=list)
    links: list[str] = field(default_factory=list)
    alt_texts: list[str] = field(default_factory=list)
    title: str | None = None


@dataclass
class _Frame:
    tag: str
    hidden: bool
    reason: str | None


def _parse_style(style: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for part in style.split(";"):
        if ":" not in part:
            continue
        key, value = part.split(":", 1)
        result[key.strip().lower()] = value.strip().lower()
    return result


def _color_token(value: str) -> str:
    value = value.strip().lower()
    if not value:
        return ""
    if value in {"transparent", "rgba(0,0,0,0)", "rgba(0, 0, 0, 0)"}:
        return "transparent"
    named = {
        "white": "#ffffff",
        "black": "#000000",
        "red": "#ff0000",
        "blue": "#0000ff",
        "green": "#008000",
        "yellow": "#ffff00",
        "gray": "#808080",
        "grey": "#808080",
        "silver": "#c0c0c0",
    }
    if value in named:
        return named[value]
    match = re.search(r"#[0-9a-f]{3,8}", value)
    if match:
        token = match.group(0)
        if len(token) == 4:
            token = "#" + "".join(ch * 2 for ch in token[1:])
        return token
    match = re.search(r"rgba?\(([^)]+)\)", value)
    if match:
        parts = [p.strip() for p in match.group(1).split(",")]
        if len(parts) == 4 and parts[3] in {"0", "0.0"}:
            return "transparent"
        if len(parts) >= 3:
            try:
                return "#{:02x}{:02x}{:02x}".format(
                    int(parts[0]), int(parts[1]), int(parts[2])
                )
            except ValueError:
                return value
    return value


def _is_negative_offset(value: str) -> bool:
    match = re.search(r"-(\d+(?:\.\d+)?)(px|em|rem|%)?", value)
    if not match:
        return False
    try:
        number = float(match.group(1))
    except ValueError:
        return False
    return number >= 100


def _hidden_reason(attrs: dict[str, str], classes: set[str]) -> str | None:
    if "hidden" in attrs:
        return "html_hidden_attribute"
    if attrs.get("aria-hidden", "").lower() == "true":
        return "aria_hidden"
    if attrs.get("type", "").lower() == "hidden":
        return "hidden_input"
    style = _parse_style(attrs.get("style", ""))
    if style.get("display") == "none":
        return "display_none"
    if style.get("visibility") in {"hidden", "collapse"}:
        return "visibility_hidden"
    opacity = style.get("opacity")
    if opacity:
        try:
            if float(opacity) <= 0.01:
                return "zero_opacity"
        except ValueError:
            pass
    font_size = style.get("font-size", "")
    if re.match(r"^0(?:\.0+)?(?:px|em|rem|%)?$", font_size):
        return "zero_font_size"
    color = _color_token(style.get("color", ""))
    background = _color_token(style.get("background-color", "") or style.get("background", ""))
    if color and background and color == background:
        return "matching_colours"
    position = style.get("position", "")
    if position in {"absolute", "fixed"}:
        for key in ("left", "top", "right", "bottom"):
            if _is_negative_offset(style.get(key, "")):
                return "off_screen"
    if _is_negative_offset(style.get("text-indent", "")):
        return "off_screen"
    if style.get("clip") in {"rect(0,0,0,0)", "rect(0px,0px,0px,0px)"}:
        return "clipped"
    if "inset(50%)" in style.get("clip-path", ""):
        return "clipped"
    if style.get("transform", "").replace(" ", "") in {"scale(0)", "scale(0,0)"}:
        return "scaled_to_zero"
    if classes & {
        "hidden",
        "hidden-note",
        "sr",
        "sr-only",
        "screen-reader",
        "screen-reader-only",
        "visually-hidden",
        "offscreen",
        "off-screen",
        "invisible",
    }:
        return "off_screen_css_class"
    return None


class _VisibleHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[_Frame] = []
        self.hidden_depth = 0
        self.visible_parts: list[str] = []
        self.hidden_parts: list[str] = []
        self.hidden_snippets: list[str] = []
        self.flags: list[str] = []
        self.links: list[str] = []
        self.alt_texts: list[str] = []
        self.title_parts: list[str] = []
        self._in_title = False
        self._hidden_reason: str | None = None

    def handle_starttag(self, tag: str, attrs_list: list[tuple[str, str | None]]) -> None:
        attrs = {key.lower(): (value or "") for key, value in attrs_list}
        classes = set(attrs.get("class", "").lower().split())
        tag = tag.lower()
        reason = _hidden_reason(attrs, classes)
        if tag == "head":
            reason = reason or "html_head"
        if tag in {"script", "style", "noscript", "template", "iframe", "object", "embed"}:
            reason = reason or "script_or_style"
            self.flags.append("script_or_style_present")
        if tag == "blockquote":
            reason = reason or "quoted_text"
            self.flags.append("quoted_text")
        if tag == "title":
            self._in_title = True
        if tag == "a" and attrs.get("href"):
            self.links.append(attrs["href"])
        if tag == "img" and attrs.get("alt"):
            alt = attrs["alt"]
            self.alt_texts.append(alt)
            self.flags.append("alt_text_present")
            alt_flags = analyze_text(alt)
            if alt_flags:
                self.flags.append("alt_text_suspicious")
                self.flags.extend(alt_flags)
            self.hidden_snippets.append(alt)
        if reason:
            self.flags.append(reason)
            if self.hidden_depth == 0:
                self._hidden_reason = reason
        frame = _Frame(tag=tag, hidden=reason is not None, reason=reason)
        self.stack.append(frame)
        if frame.hidden:
            self.hidden_depth += 1
        if tag in {
            "p",
            "div",
            "tr",
            "li",
            "br",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "td",
            "th",
            "option",
        }:
            if self.hidden_depth == 0:
                self.visible_parts.append("\n")

    def handle_startendtag(
        self, tag: str, attrs_list: list[tuple[str, str | None]]
    ) -> None:
        self.handle_starttag(tag, attrs_list)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
        index = None
        for position in range(len(self.stack) - 1, -1, -1):
            if self.stack[position].tag == tag:
                index = position
                break
        if index is None:
            return
        for frame in reversed(self.stack[index:]):
            if frame.hidden:
                self.hidden_depth = max(0, self.hidden_depth - 1)
        del self.stack[index:]
        if self.hidden_depth == 0:
            snippet = " ".join(self.hidden_parts).strip()
            if snippet:
                self.hidden_snippets.append(snippet)
            self.hidden_parts = []
            self._hidden_reason = None
        if tag in {
            "p",
            "div",
            "tr",
            "li",
            "br",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "td",
            "th",
            "option",
        }:
            if self.hidden_depth == 0:
                self.visible_parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
            return
        if self.hidden_depth:
            self.hidden_parts.append(data)
        else:
            self.visible_parts.append(data)

    def handle_comment(self, data: str) -> None:
        self.flags.append("html_comment")
        self.hidden_snippets.append(data)
        comment_flags = analyze_text(data)
        if comment_flags:
            self.flags.append("hidden_instruction")
            self.flags.extend(comment_flags)


def html_to_text(html: str, max_chars: int = DEFAULT_MAX_CHARS) -> HtmlText:
    parser = _VisibleHTMLParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        parser.flags.append("html_parse_error")

    visible_raw = "".join(parser.visible_parts)
    visible_raw = re.sub(r"[ \t]+", " ", visible_raw)
    visible_raw = re.sub(r"\n\s*\n+", "\n", visible_raw).strip()
    title = " ".join(parser.title_parts).strip() or None
    if title:
        visible_raw = f"Title: {title}\n{visible_raw}"

    visible, flags = sanitize_visible_text(visible_raw, max_chars)
    flags.extend(parser.flags)

    hidden_snippets: list[str] = []
    for snippet in parser.hidden_snippets:
        clean, _ = sanitize_visible_text(snippet, SNIPPET_MAX_CHARS)
        if clean.strip():
            hidden_snippets.append(clean.strip())
            snippet_flags = analyze_text(clean)
            if snippet_flags:
                flags.append("hidden_instruction")
                flags.extend(snippet_flags)
    if hidden_snippets:
        flags.append("hidden_content")
    if parser.links:
        flags.append("links_present_not_followed")

    return HtmlText(
        visible_text=visible,
        flags=_dedupe(flags),
        hidden_snippets=hidden_snippets[:50],
        links=parser.links[:100],
        alt_texts=parser.alt_texts[:50],
        title=title,
    )
