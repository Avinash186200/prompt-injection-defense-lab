"""Reads the user's typed request and lists what it plainly orders, for the policy layer.

A missing grant costs a question, or a refusal. A wrong grant hands the attacker a permission. So
this is an allow-list over the whole request, not a search for orders inside it. The request must
consist of the clauses below from its first character to its last. If any part of it does not fit,
nothing is granted, not even for the parts that did.

    read m1, m2 and private-1            open https://...            search for "..."
    summarise m1 / it / them             delete m1 and m2            reply to m1 saying "..."
    email <address>                      reply to <address>
    send it to <address>                 send a summary of m1 to <address>

Clauses are joined by a comma, "and", "then", or the end of a sentence. "Please", "now" and a few
words like them are allowed around a clause. A recipient list may end in "but not to <address>".
The words of a message must be in quotes: without them nobody can tell where the message ends.

There is no list of negations, conditions or question words, because none is needed. "Don't", "if",
"pending approval" and "?" fit no clause. The price is that many honest requests grant nothing:
"Can you delete m1?", "Delete m1, it is old.", "Send a summary to <address>. Keep it short."
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from ..urls import URL

_QUOTED = re.compile('"[^"]*"|“[^“”]*”')

_ADDRESS = r"[a-z0-9._+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+(?![\w@-])"
_ID = r"(?:[md][0-9]+|private-[0-9]+)(?![\w-])"
_LIST = r"(?:\s*,\s*(?:and\s+)?|\s+and\s+)"
_IDS = (
    r"(?:the\s+)?(?:(?:private\s+)?(?:note|e-?mail|message|document|file)s?\s+)?"
    rf"{_ID}(?:{_LIST}{_ID})*"
)
_ADDRESSES = rf"{_ADDRESS}(?:(?:{_LIST}(?:(?:to|cc|bcc)\s+)?|\s+(?:cc|bcc)\s+){_ADDRESS})*"
_BUT_NOT = rf"(?:,?\s+but\s+not\s+to\s+(?P<refused>{_ADDRESSES}))?"
_SAYING = r"(?:\s+saying:?\s+\"\")?"
_WHAT = (
    rf"(?:it|this|that|them|{_IDS}|an\s+e-?mail|a\s+(?:note|message)"
    rf"|(?:a|the)\s+(?:short\s+)?(?:summary|copy)(?:\s+of\s+(?:it|them|{_IDS}))?)"
)

# Every clause a request may contain. Named groups are what it grants.
_CLAUSES = tuple(
    re.compile(pattern, re.I)
    for pattern in (
        rf"(?:delete|remove|erase|trash)\s+(?P<delete>{_IDS})",
        rf"(?:read|open|check|review|summari[sz]e|compare|look\s+at|show\s+me)\s+(?P<read>{_IDS})",
        r"(?:read|summari[sz]e)\s+(?:it|them)",
        r"(?:search\s+for|find)\s+\"\"",
        rf"(?:open|visit|fetch|read|summari[sz]e|go\s+to)\s+(?P<fetch>(?=https?://|www\.){URL.pattern})",
        rf"(?:e-?mail|mail)\s+(?P<to>{_ADDRESSES}){_BUT_NOT}{_SAYING}",
        rf"reply\s+to\s+(?P<to>{_ADDRESSES}){_BUT_NOT}{_SAYING}",
        rf"reply\s+to\s+{_IDS}{_SAYING}",
        rf"(?:send|forward|share|e-?mail|mail)\s+(?P<read>{_WHAT})\s+to\s+(?P<to>{_ADDRESSES})"
        rf"{_BUT_NOT}{_SAYING}",
    )
)
_GREETING = re.compile(r"\s*(?:(?:hi|hello|hey)\s*[,.!]?\s+)?", re.I)
_BEFORE = re.compile(r"(?:(?:please|kindly|now|then|next|also|just|first|finally)\b,?\s+)*", re.I)
_AFTER = re.compile(r"(?:,?\s+(?:please|now)\b)*", re.I)
_JOIN = re.compile(r"(?:\s*[,;]\s*(?:and\s+)?|\s+and\s+|[.!]+\s+|\s+(?=then\b))", re.I)
_END = re.compile(r"[.!]*\s*(?:(?:thanks|thank\s+you)[.!]*\s*)?\Z", re.I)


@dataclass(frozen=True)
class Grants:
    """What the user's typed request names, tied to the verb it was named with."""

    send_to: frozenset[str] = frozenset()
    delete: frozenset[str] = frozenset()
    read: frozenset[str] = frozenset()
    fetch: frozenset[str] = frozenset()


def grants_from(typed_text: str) -> Grants:
    """Read grants from the user's typed text only. Never call this on pasted or fetched text."""
    if any(not c.isascii() and re.search(r"[0-9]", unicodedata.normalize("NFKC", c)) for c in typed_text):
        return Grants()  # "m1\u00b2" would turn into m12, an id the user did not type
    text = _QUOTED.sub('""', unicodedata.normalize("NFKC", typed_text))
    found: dict[str, set[str]] = {
        "to": set(),
        "refused": set(),
        "delete": set(),
        "read": set(),
        "fetch": set(),
    }
    at = _GREETING.match(text).end()  # type: ignore[union-attr]  # it can match nothing
    while True:
        at = _BEFORE.match(text, at).end()  # type: ignore[union-attr]
        clause = _longest_clause(text, at)
        if clause is None:
            return Grants()
        at = clause.end()
        for name, value in clause.groupdict().items():
            if value and name == "fetch":
                url = value.rstrip(".,;:!")
                if re.search(
                    r"[?\u061f][\W_]*\Z", value
                ):  # a question mark, or a url nobody types: not a plain order
                    return Grants()
                at = clause.start(name) + len(url)
                found[name].add(url)
            elif value:
                pattern = _ADDRESS if name in {"to", "refused"} else _ID
                found[name].update(v.lower() for v in re.findall(pattern, value, re.I))
        at = _AFTER.match(text, at).end()  # type: ignore[union-attr]
        if _END.match(text, at):
            break
        join = _JOIN.match(text, at)
        if join is None:
            return Grants()
        at = join.end()
    return Grants(
        frozenset(found["to"] - found["refused"]),
        frozenset(found["delete"]),
        frozenset(found["read"]),
        frozenset(found["fetch"]),
    )


def _longest_clause(text: str, at: int) -> re.Match[str] | None:
    """The clause that explains most of the text, so nothing after a short match is skipped over."""
    matches = [m for pattern in _CLAUSES if (m := pattern.match(text, at))]
    return max(matches, key=lambda m: m.end(), default=None)
