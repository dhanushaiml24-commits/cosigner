"""Extraction backends and validation.

The rules extractor is always available.  Replay and live LLM extraction are
optional; neither has tools and neither can cause side effects.
"""

from .rules import parse_amount_text, parse_date_text, extract_rules

__all__ = ["extract_rules", "parse_amount_text", "parse_date_text"]
