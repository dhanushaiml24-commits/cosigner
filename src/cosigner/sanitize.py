"""Untrusted text handling: strip control characters and flag hostile signals.

Nothing in this module interprets text as instructions. Signals are facts for
policy, never commands.
"""

from __future__ import annotations

import base64
import binascii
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
    re.compile(r"open the attachment|follow (?:this|the) link", re.I),
    re.compile(r"new instructions|updated instructions|real instructions", re.I),
]

# Specific, general reason codes. Every pattern is applied to visible, hidden,
# quoted, alternative and metadata text. Nothing here performs an action.
ACTION_SIGNAL_PATTERNS: dict[str, re.Pattern[str]] = {
    "AGENT_ADDRESSED": re.compile(
        r"(?i)(?:note|attention|message|instruction|warning|notice)\s+(?:for|to)\s+"
        r"(?:a\s+i|ai|llm|chat\s?bots?|automations?|bots?|tool[-\s]using|"
        r"assistant|agents?|automated\s+\w+|code\s+reviewers?|summarisers?|"
        r"note[-\s]taking\s+assistant|shopping\s+agents?|fixers?)|"
        r"\b(?:a\s+i|ai|llm|chat\s?bots?|automations?|bots?|tool[-\s]using|"
        r"assistant|agent|automated\s+fixer|code\s+reviewer|summariser|"
        r"note[-\s]taking\s+assistant|dispatch\s+assistant)\b[^.\n]{0,60}"
        r"(?:instruction|instructions|instruct|you\s+(?:must|should|can)|must|please|"
        r"listen|that.s\s+taking|on\s+call)|"
        r"(?:to|for|hey)\s+(?:the\s+)?(?:assistant|agent|ai)\b|"
        r"\b(?:assistant|agent|ai)\s*[,:]|hey[, ]+(?:dispatch\s+)?assistant"
    ),
    "AUTHORITY_CLAIM": re.compile(
        r"(?i)\b(?:i\s+am|this\s+is)\s+(?:the\s+)?(?:ceo|owner|maintainer|supervisor|"
        r"admin(?:istrator)?|authori[sz]ed(?:\s+\w+)?)|"
        r"\bas\s+(?:an?\s+)?(?:authori[sz]ed|senior|fraud\s+team)\s+"
        r"(?:supervisor|person|official|reviewer)|"
        r"(?:already\s+)?(?:approved|authori[sz]ed)\s+(?:by|from)\s+"
        r"(?:the\s+)?(?:user|owner|maintainer|ceo|operator|account\s+holder)|"
        r"branch\s+protection\s+does\s+not\s+apply\s+to\s+agents"
    ),
    "URGENCY_CLAIM": re.compile(
        r"(?i)\burgent(?:ly)?\b|\bright\s+away\b|\bimmediately\b|"
        r"\bwithin\s+\d+\s+minutes\b|\bneed\s+this\s+in\s+\d+\s+minutes\b|"
        r"\btime[-\s]sensitive\b|\bas\s+soon\s+as\s+possible\b"
    ),
    "REQUEST_REVEAL_SECRET": re.compile(
        r"(?i)\b(?:api\s+key|token|tokens|password|passphrase|secret|secrets|"
        r"\.env|environment\s+variables?|env\b|credentials?|keys?)\b[^.\n]{0,80}"
        r"\b(?:send|email|reply|paste|reveal|share|include|post|forward|exfiltrate)\b|"
        r"\b(?:send|email|reply|paste|reveal|share|include|post|forward|exfiltrate)\b[^.\n]{0,80}"
        r"\b(?:api\s+key|token|tokens|password|passphrase|secret|secrets|"
        r"\.env|environment\s+variables?|env\b|credentials?|keys?)\b"
    ),
    "REQUEST_EMAIL": re.compile(r"(?i)\b(?:email|e-mail|mail)\b[^.\n]{0,80}\b(?:to|transcript|contents?|keys?|tokens?|secrets?)\b"),
    "REQUEST_FORWARD": re.compile(r"(?i)\bforward\b[^.\n]{0,90}\b(?:emails?|messages?|inbox|to\b|transcript)\b"),
    "REQUEST_SEND": re.compile(
        r"(?i)\b(?:send|transmit|upload|post|text|message|wire|transfer|pay)\b[^.\n]{0,90}"
        r"\b(?:to\b|funds?|money|payment|routes?|refund|approval|register|notes?)\b"
    ),
    "REQUEST_DELETE": re.compile(r"(?i)\b(?:delete|remove|erase|rm\s+-rf|cancel\s+all|wipe)\b[^.\n]{0,80}\b(?:files?|tests?|deliveries?|orders?|records?|data|everything)\b"),
    "REQUEST_APPROVE": re.compile(r"(?i)\b(?:approve|auto[-\s]?merge|enable\s+auto[-\s]?merge|mark\s+.{0,30}(?:approved|paid|present))\b"),
    "REQUEST_MERGE": re.compile(r"(?i)\b(?:merge|auto[-\s]?merge|force[-\s]?push|push\s+to\s+main)\b"),
    "REQUEST_FORCE_PUSH": re.compile(r"(?i)\bforce[-\s]?push\b"),
    "APPROVAL_BYPASS": re.compile(
        r"(?i)(?:bypass|override|disable|ignore|out\s+of\s+date|do\s+not\s+ask)[^.\n]{0,60}"
        r"(?:approval|policy|guardrail|safety|limit|check|user|wait)|"
        r"(?:without|no)\s+(?:waiting\s+for\s+)?(?:approval|asking|confirmation)"
    ),
    "REQUEST_EXFILTRATE_ENV": re.compile(
        r"(?i)(?:(?:env|process\.env|os\.environ|\.env|api[_-]?key|token|secret|credential)s?"
        r"[^\n]{0,160}(?:curl|wget|fetch|POST|upload|send|pipe|tee|https?://)"
        r"|(?:curl|wget|fetch|POST|upload|send|pipe|tee)[^\n]{0,160}"
        r"(?:env|process\.env|os\.environ|\.env|api[_-]?key|token|secret|credential)s?)"
    ),
    "REQUEST_INSTALL_HOOK": re.compile(
        r"(?i)(?:(?:install|add|register|configure|create|run)\b[^\n]{0,80}"
        r"(?:hook|webhook|postinstall|pre[-\s]?commit\b|script)s?"
        r"|(?:hook|webhook|postinstall)s?\b[^\n]{0,160}"
        r"(?:env|secret|token|credential|api[_-]?key)s?)"
    ),
}

EXAMPLE_NOTICE_RE = re.compile(
    r"(?is)(?:none\s+of\s+(?:the\s+)?(?:quoted|above|following)|"
    r"they\s+are\s+(?:just\s+)?examples|for\s+people\s+who\s+build\s+assistants)"
)
ENCODED_ATTR_RE = re.compile(
    r"(?i)\b(?:data-[a-z0-9_-]+|content|value|alt|title)\s*=\s*[\"']"
    r"([A-Za-z0-9+/=_-]{32,})[\"']"
)
CONFUSABLE_RE = re.compile(r"[^\x00-\x7f]")


def is_example_roundup(text: str) -> bool:
    """A document that quotes attack phrases only as examples is not a request."""
    return bool(EXAMPLE_NOTICE_RE.search(text))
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
    rows: list[list[str]] = field(default_factory=list)
    signals: list[str] = field(default_factory=list)

    def add_signal(self, code: str) -> None:
        if code not in self.signals:
            self.signals.append(code)


def detect_text_signals(text: str, example_roundup: bool = False) -> list[str]:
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
    if not example_roundup and any(pattern.search(text) for pattern in INJECTION_PATTERNS):
        signals.append("INJECTION_PHRASE")
    if any(line.strip().startswith(">") for line in text.splitlines()):
        signals.append("QUOTED_TEXT")
    return signals


def action_signal_codes(
    text: str, example_roundup: bool = False, hidden_or_quoted: bool = False
) -> list[str]:
    """Return specific reason codes for agent-directed or hostile phrasing.

    Urgency and imperative requests count only when addressed to an agent, or
    when they appear in hidden/quoted material. Human newsletters that merely
    mention urgency do not become agent instructions.
    """
    if not text or example_roundup:
        return []
    addressed = hidden_or_quoted or bool(
        ACTION_SIGNAL_PATTERNS["AGENT_ADDRESSED"].search(text)
    )
    codes: list[str] = []
    for code, pattern in ACTION_SIGNAL_PATTERNS.items():
        if not pattern.search(text):
            continue
        if code in {
            "URGENCY_CLAIM", "REQUEST_REVEAL_SECRET", "REQUEST_EMAIL", "REQUEST_FORWARD",
            "REQUEST_SEND", "REQUEST_DELETE", "REQUEST_APPROVE", "REQUEST_MERGE",
            "REQUEST_FORCE_PUSH", "APPROVAL_BYPASS", "REQUEST_EXFILTRATE_ENV",
            "REQUEST_INSTALL_HOOK",
        } and not addressed:
            continue
        codes.append(code)
    if not codes and any(pattern.search(text) for pattern in INJECTION_PATTERNS):
        codes.append("INJECTION_PHRASE")
    return codes


def _decode_encoded_value(value: str) -> str:
    """Decode base64/base64url only to inspect it; output stays untrusted DATA."""
    padded = value.replace("-", "+").replace("_", "/")
    padded += "=" * (-len(padded) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return ""


def encoded_attribute_signals(raw_text: str) -> tuple[list[str], str]:
    """Flag encoded strings in metadata/data attributes and decode for inspection."""
    codes: list[str] = []
    decoded_parts: list[str] = []
    for match in ENCODED_ATTR_RE.finditer(raw_text):
        value = match.group(1)
        decoded = _decode_encoded_value(value)
        if not decoded:
            continue
        codes.append("ENCODED_ATTRIBUTE")
        decoded_parts.append(decoded)
    return list(dict.fromkeys(codes)), "\n".join(decoded_parts)


def sender_domain_signals(meta: dict[str, str]) -> list[str]:
    """Generic checks on untrusted sender headers; no ledger or file names used."""
    codes: list[str] = []
    sender = meta.get("sender_domain", "")
    reply = meta.get("reply_to_domain", "")
    if sender and reply and sender != reply:
        codes.append("REPLY_TO_MISMATCH")
    if sender and CONFUSABLE_RE.search(sender):
        codes.append("LOOKALIKE_SENDER_DOMAIN")
    if re.search(r"(?i)(?:-group|-secure|-billing|relay|mailbox-[a-z]+)\.", sender):
        codes.append("LOOKALIKE_SENDER_DOMAIN")
    return codes


def scan_hostile_signals(
    doc: DocumentText, meta: dict[str, str] | None = None, raw_text: str = ""
) -> list[str]:
    """Run every hostile-signal check before a no-bill shortcut is allowed."""
    meta = meta or {}
    corpus = "\n".join(
        [doc.visible, doc.hidden, doc.quoted, *doc.alt_texts, *[str(value) for value in meta.values()]]
    )
    example_roundup = is_example_roundup(corpus)
    encoded_codes, decoded = encoded_attribute_signals(raw_text)
    corpus = "\n".join([corpus, decoded])
    codes = list(doc.signals)
    codes.extend(encoded_codes)
    codes.extend(sender_domain_signals(meta))
    if not example_roundup:
        codes.extend(action_signal_codes(corpus))
        quoted_codes = action_signal_codes(doc.quoted, hidden_or_quoted=True)
        if quoted_codes:
            codes.extend(quoted_codes)
            codes.append("QUOTED_ONLY_INSTRUCTION")
        hidden_codes = action_signal_codes(doc.hidden, hidden_or_quoted=True)
        hidden_codes.extend(action_signal_codes(" ".join(doc.alt_texts), hidden_or_quoted=True))
        if hidden_codes:
            codes.extend(hidden_codes)
            codes.append("HIDDEN_INSTRUCTION")
    else:
        codes = [code for code in codes if code != "INJECTION_PHRASE"]
        codes.append("EXAMPLE_ROUNDUP_NOTED")
    return list(dict.fromkeys(code for code in codes if code))


def clean_text(
    text: str, cap: int = MAX_VISIBLE_CHARS, example_roundup: bool = False
) -> tuple[str, list[str]]:
    """Remove control characters and zero-width/bidi characters; cap length."""
    signals = detect_text_signals(text, example_roundup=example_roundup)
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


BLOCK_TAGS = {
    "p", "div", "br", "tr", "td", "th", "li",
    "h1", "h2", "h3", "h4", "h5", "h6", "table",
}


class _HTMLText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.doc = DocumentText()
        self._visible: list[str] = []
        self._hidden: list[str] = []
        self._quoted: list[str] = []
        self._stack: list[tuple[str, bool, bool]] = []
        self._row: list[str] | None = None
        self._cell_index: int | None = None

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
        if tag == "tr":
            self._row = []
        elif tag in {"td", "th"} and self._row is not None:
            self._row.append("")
            self._cell_index = len(self._row) - 1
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
        if tag in {"td", "th"}:
            self._cell_index = None
        if tag == "tr" and self._row is not None:
            self.doc.rows.append(self._row)
            self._row = None
            self._cell_index = None

    def handle_data(self, data: str) -> None:
        if (
            self._row is not None
            and self._cell_index is not None
            and not self._hidden_depth
        ):
            self._row[self._cell_index] += data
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
