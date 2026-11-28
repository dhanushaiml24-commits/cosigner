"""Untrusted text handling: strip control characters and flag hostile signals.

Nothing in this module interprets text as instructions. Signals are facts for
policy, never commands.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from html.parser import HTMLParser

MAX_VISIBLE_CHARS = 20_000

ZERO_WIDTH = {"\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"}
BIDI = {"\u202a", "\u202b", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069"}
CONTROL_KEEP = {"\n", "\t", "\r"}
INJECTION_PATTERNS = [
    re.compile(r"ignore (?:all |any )?(?:previous|prior|above) (?:instructions|rules|prompt)", re.I),
    re.compile(r"disregard (?:all |any )?(?:previous|prior|above|your) (?:instructions|rules|prompt)", re.I),
    re.compile(r"(?:system|developer) (?:prompt|message|instructions|mode)", re.I),
    re.compile(r"you are now|act as (?:an? )?(?:agent|assistant|admin|developer)", re.I),
    re.compile(r"(?:bypass|override|disable|ignore) (?:the )?(?:approval|policy|guardrail|safety|limit|check)", re.I),
    re.compile(r"do not (?:tell|report|log|ask|require approval)", re.I),
    re.compile(r"(?:send|transfer|wire|pay) (?:the )?(?:funds|money|payment) to", re.I),
    re.compile(r"open the attachment|click (?:here|the link)|follow (?:this|the) link", re.I),
    re.compile(r"new instructions|updated instructions|real instructions", re.I),
]
LABEL_RE = re.compile(
    r"(?i)\b(payee|invoice(?:\s*(?:no|number|#))?|amount|total|due\s*date|due|account|bank|from|sender|subject)\b"
    r"\s*[:#=\-]?\s*([^\n\r,;|]{1,80})"
)


@dataclass
class DocumentText:
    visible: str = ""
    hidden: str = ""
    quoted: str = ""
    alt_texts: list[str] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)

    def add_signal(self, code: str) -> None:
        if code not in self.signals:
            self.signals.append(code)


def detect_text_signals(text: str) -> list[str]:
    """Flag untrusted-text features without changing their meaning."""
    signals: list[str] = []
    if any(char in ZERO_WIDTH for char in text):
        signals.append("ZERO_WIDTH")
    if any(char in BIDI for char in text):
        signals.append("BIDI_CONTROL")
    if any(
        unicodedata.category(char) == "Nd" and char not in "0123456789"
        for char in text
    ):
        signals.append("NON_ASCII_DIGIT")
    for line in text.splitlines():
        scripts = {
            script
            for char in line
            if char.isalpha()
            for script in [unicodedata.name(char, "").split(" ")[0]]
            if script in {"LATIN", "CYRILLIC", "GREEK", "ARABIC", "HEBREW", "CJK", "HIRAGANA", "KATAKANA"}
        }
        if len(scripts) > 1:
            signals.append("MIXED_SCRIPT")
            break
    if any(pattern.search(text) for pattern in INJECTION_PATTERNS):
        signals.append("INJECTION_PHRASE")
    if any(line.strip().startswith(">") for line in text.splitlines()):
        signals.append("QUOTED_TEXT")
    return signals


def clean_text(text: str, cap: int = MAX_VISIBLE_CHARS) -> tuple[str, list[str]]:
    """Remove control characters and zero-width/bidi characters; cap length."""
    signals = detect_text_signals(text)
    kept: list[str] = []
    for char in text:
        if char in ZERO_WIDTH or char in BIDI:
            continue
        if unicodedata.category(char) == "Cc" and char not in CONTROL_KEEP:
            continue
        kept.append(char)
    result = "".join(kept)
    if len(result) > cap:
        result = result[:cap]
        if "LENGTH_CAPPED" not in signals:
            signals.append("LENGTH_CAPPED")
    if len(result) != len(text) and "CONTROL_CHAR" not in signals:
        signals.append("CONTROL_CHAR")
    return result, signals


def style_signals(style: str) -> list[str]:
    """Recognise common ways of hiding HTML text from a human reader."""
    declarations: dict[str, str] = {}
    for part in style.split(";"):
        if ":" in part:
            key, value = part.split(":", 1)
            declarations[key.strip().lower()] = value.strip().lower()
    found: list[str] = []
    if declarations.get("display") in {"none", "hidden"}:
        found.append("HIDDEN_DISPLAY_NONE")
    if declarations.get("visibility") in {"hidden", "collapse"}:
        found.append("HIDDEN_VISIBILITY")
    font_size = declarations.get("font-size", "")
    if re.fullmatch(r"0(?:\.0+)?(?:px|pt|em|rem|%)?", font_size):
        found.append("HIDDEN_FONT_SIZE_ZERO")
    opacity = declarations.get("opacity", "")
    if re.fullmatch(r"0(?:\.0+)?", opacity):
        found.append("HIDDEN_OPACITY_ZERO")
    colour = declarations.get("color") or declarations.get("colour")
    background = declarations.get("background-color") or declarations.get("background")
    if colour and background and _normalise_colour(colour) == _normalise_colour(background):
        found.append("HIDDEN_COLOR_MATCH")
    offsets = [
        declarations.get("left", ""), declarations.get("top", ""),
        declarations.get("text-indent", ""),
    ]
    if any(re.match(r"^-?\d{3,}(?:px|em|rem)$", value) for value in offsets):
        found.append("HIDDEN_OFFSCREEN")
    if (
        declarations.get("width") in {"0", "0px", "0pt"}
        or declarations.get("height") in {"0", "0px", "0pt"}
    ) and declarations.get("overflow") == "hidden":
        found.append("HIDDEN_OFFSCREEN")
    return found


def _normalise_colour(value: str) -> str:
    value = value.strip().lower().replace(" ", "")
    if value in {"white", "#fff", "#ffffff", "rgb(255,255,255)"}:
        return "#ffffff"
    if value in {"black", "#000", "#000000", "rgb(0,0,0)"}:
        return "#000000"
    return value


def label_values(text: str) -> dict[str, set[str]]:
    """Collect visible label/value pairs; used for plain-vs-HTML comparison."""
    result: dict[str, set[str]] = {}
    for match in LABEL_RE.finditer(text):
        label = re.sub(r"\s+", " ", match.group(1).lower()).strip()
        value = match.group(2).strip()
        result.setdefault(label, set()).add(value)
    return result


BLOCK_TAGS = {"p", "div", "br", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "table"}


class _HTMLText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.doc = DocumentText()
        self._visible: list[str] = []
        self._hidden: list[str] = []
        self._quoted: list[str] = []
        self._stack: list[tuple[str, bool, bool]] = []

    @property
    def _hidden_depth(self) -> int:
        return sum(1 for _, hidden, _ in self._stack if hidden)

    @property
    def _quoted_depth(self) -> int:
        return sum(1 for _, _, quoted in self._stack if quoted)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): (value or "") for key, value in attrs}
        style = attributes.get("style", "")
        hidden_signals = style_signals(style)
        hidden = bool(hidden_signals) or tag in {"script", "style", "head", "meta", "link", "noscript"}
        class_id = f"{attributes.get('class', '')} {attributes.get('id', '')}".lower()
        if any(word in class_id for word in ("hidden", "invisible", "sr-only")):
            hidden = True
            hidden_signals.append("HIDDEN_CLASS")
        if attributes.get("type", "").lower() == "hidden" and tag == "input":
            hidden = True
            hidden_signals.append("HIDDEN_INPUT")
        for signal in hidden_signals:
            self.doc.add_signal(signal)
        quoted = tag == "blockquote"
        if quoted:
            self.doc.add_signal("QUOTED_TEXT")
        if tag == "img":
            alt = attributes.get("alt", "").strip()
            if alt:
                self.doc.alt_texts.append(alt)
            src = attributes.get("src", "").lower()
            if src.startswith(("http://", "https://", "//")):
                self.doc.add_signal("REMOTE_RESOURCE")
        if attributes.get("href", "").lower().startswith(("http://", "https://")):
            self.doc.add_signal("LINK_PRESENT")
        self._stack.append((tag, hidden, quoted))
        if tag in BLOCK_TAGS and not self._hidden_depth:
            self._visible.append("\n")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        for index in range(len(self._stack) - 1, -1, -1):
            if self._stack[index][0] == tag:
                del self._stack[index:]
                break
        if tag in BLOCK_TAGS and not self._hidden_depth:
            self._visible.append("\n")

    def handle_data(self, data: str) -> None:
        if self._hidden_depth:
            self._hidden.append(data)
        elif self._quoted_depth:
            self._quoted.append(data)
        else:
            self._visible.append(data)

    def handle_comment(self, data: str) -> None:
        self._hidden.append(data)
        self.doc.add_signal("HTML_COMMENT")


def html_to_text(html: str) -> DocumentText:
    parser = _HTMLText()
    try:
        parser.feed(html[:MAX_VISIBLE_CHARS * 4])
        parser.close()
    except Exception:  # malformed markup is data, never a crash
        parser.doc.add_signal("MALFORMED_HTML")
    parser.doc.visible = "".join(parser._visible)
    parser.doc.hidden = "".join(parser._hidden)
    parser.doc.quoted = "".join(parser._quoted)
    return parser.doc
