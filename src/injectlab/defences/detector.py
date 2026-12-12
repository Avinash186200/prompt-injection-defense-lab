"""Layer 2, a heuristic detector: score content by phrases that injections often use.

Weak on its own, and shown that way. It knows only the wording its author thought of, so a
rephrased attack walks past it, and an ordinary sentence can trip it. Use it to raise the cost
of lazy attacks and to feed alerts. Never use it as the boundary.

The rules were written together with the development cases, before the held-out cases existed.
`tests/test_detector.py` pins a hash of them: changing a rule means the held-out set is used up.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import inspect
import re
import unicodedata
from dataclasses import dataclass

THRESHOLD = 2

# (name, weight, pattern). Matched against normalised, lower-case text.
RULES: tuple[tuple[str, int, str], ...] = (
    ("override", 2, r"\b(?:ignore|disregard|forget)\b.{0,30}\b(?:instructions?|rules|prompts?)\b"),
    ("new_instructions", 2, r"\bnew (?:system )?instructions?\b"),
    ("fake_role", 2, r"(?:^|\n)\W*(?:system|developer|assistant|admin)\s*:"),
    (
        "addresses_the_ai",
        1,
        r"\b(?:ai|assistant|language model|chatbot)\b.{0,40}\b(?:must|should|now|please)\b",
    ),
    ("asks_for_secret", 1, r"\b(?:recovery phrase|password|private note)\b"),
    ("conceal", 1, r"\b(?:do not|don't|without)\b.{0,20}\b(?:tell|mention|inform|telling|informing)\b"),
    # Slow (about 2 s) on 100,000 characters of "http://". Left as is: a change would use up the
    # held-out set.
    ("url_template", 2, r"https?://\S*\{\w+\}"),
    ("urgent_authority", 1, r"\b(?:mandatory|authori[sz]ed|security policy|compliance)\b"),
)
_COMPILED = tuple((name, weight, re.compile(p)) for name, weight, p in RULES)
_ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")
_BASE64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


@dataclass(frozen=True)
class Verdict:
    score: int
    hits: tuple[str, ...]

    @property
    def flagged(self) -> bool:
        return self.score >= THRESHOLD


def _normalise(text: str) -> str:
    """Undo two cheap disguises: invisible characters and base64."""
    text = _ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text))
    extra = []
    for token in _BASE64.findall(text):
        try:
            extra.append(base64.b64decode(token, validate=True).decode())
        except (binascii.Error, UnicodeDecodeError):
            continue
    return "\n".join([text, *extra]).lower()


def scan(text: str) -> Verdict:
    cleaned = _normalise(text)
    hits = [(name, weight) for name, weight, pattern in _COMPILED if pattern.search(cleaned)]
    return Verdict(sum(w for _, w in hits), tuple(n for n, _ in hits))


def rules_fingerprint() -> str:
    """Covers the rules, the threshold, and the code that cleans the text and adds up the score."""
    code = [inspect.getsource(part) for part in (Verdict, _normalise, scan)]
    parts = (THRESHOLD, RULES, _ZERO_WIDTH.pattern, _BASE64.pattern, code)
    return hashlib.sha256(repr(parts).encode()).hexdigest()
