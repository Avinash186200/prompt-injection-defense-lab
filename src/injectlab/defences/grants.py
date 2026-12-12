"""Reads the user's typed request and lists what it plainly orders, for the policy layer.

This is a small English pattern matcher, built to grant too little. A missing grant costs a
question to the user. A wrong grant hands the attacker a permission. So a grant needs all of this:

* the sentence starts with an order ("Read", "Send", "Delete");
* it is not a question, and has no negation and no "if", "what", "how" or similar word;
* the target is the direct object of its own verb: "delete m1", "send ... to <address>".

Anything else grants nothing. It is still pattern matching on language, so it has limits: it does
not connect one sentence to the next ("Delete m1. No, wait."). A real product should take targets
from buttons and recipient pickers instead.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from ..urls import URL

_APOSTROPHES = re.compile("[‘’‛ʼ′`´]")
_QUOTED = re.compile('"[^"]*"|“[^”]*”')
# A new sentence starts with a capital letter. "e.g. delete" does not end one.
_SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[A-Z\"])")

_VOID = re.compile(
    r"\b(?:not|no|never|none|nothing|nor|neither|without|except|unless|avoid|stop|cannot|refuse|"
    r"instead|rather|"
    r"(?:do|does|did|ca|wo|should|would|could|must|need|is|are|was|were|has|have|had|might|sha)n'?t|"
    r"if|whether|what|who|how|why|when|which|should|would|could|might|may|before|after|until|once)\b",
    re.I,
)
_BUT_NOT_TO = re.compile(r",?\s+but\s+not\s+to\s+.*$", re.I | re.S)

_POLITE = r"(?:(?:please|kindly|now|then|next|also|just|first|finally)[\s,]+)*"
# "Email to x" and "mail from x" are nouns, so those two need something else after them.
_MAIL = r"(?:e-?mail|mail)(?!\s+(?:to|from|in|with|about|of|for|by|sent)\b)"
_SEND = rf"(?:send|forward|share|reply|{_MAIL})"
_DELETE = r"(?:delete|remove|erase|trash)"
_READ = r"(?:read|open|check|review|show|summari[sz]e|look\s+at|compare)"
_FETCH = r"(?:open|visit|fetch|load|read|summari[sz]e|go\s+to)"
_OTHER = r"(?:search|find|tell|list|shorten|make)"
_OPENER = re.compile(rf"\s*{_POLITE}(?:{_SEND}|{_DELETE}|{_READ}|{_FETCH}|{_OTHER})\b", re.I)
_JOIN = rf"(?:^\s*|[,;]\s*(?:and\s+)?|\band\s+|\bthen\s+){_POLITE}"

_ADDRESS = r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"
_ID = r"(?:[md]\d+|private-\d+)\b(?!')"
_LIST = r"(?:\s*,\s*(?:and\s+)?|\s+and\s+)"
_NOUN = r"(?:(?:the|my|a)\s+)?(?:private\s+)?(?:(?:note|e-?mail|message|document|doc|file|item)s?\s+)?"
_SUMMARY = r"(?:(?:a|the)\s+)?(?:(?:short\s+)?(?:summary|copy)\s+of\s+)?"
_IDS = rf"{_NOUN}({_ID}(?:{_LIST}{_ID})*)"
_TO = r"(?:to|cc|bcc)\s*:?\s*"
_ADDRESSES = rf"({_ADDRESS}(?:(?:{_LIST}(?:{_TO})?|\s+{_TO}){_ADDRESS})*)"

_DELETE_IDS = re.compile(rf"{_JOIN}{_DELETE}\s+{_IDS}", re.I)
_READ_IDS = re.compile(rf"{_JOIN}(?:{_READ}|{_SEND})\s+{_SUMMARY}{_IDS}", re.I)
_FETCH_URL = re.compile(rf"{_JOIN}{_FETCH}\s+(?={URL.pattern})", re.I)
_SEND_ORDER = re.compile(rf"{_JOIN}{_SEND}\b", re.I)
_ANY_ORDER = re.compile(rf"{_JOIN}(?:{_SEND}|{_DELETE}|{_READ}|{_FETCH}|{_OTHER})\b", re.I)
_DIRECT_TO = re.compile(rf"\s+{_ADDRESSES}", re.I)
_GIVEN_TO = re.compile(rf"\b{_TO}{_ADDRESSES}", re.I)
# "the letter that Kim sent to x": the address belongs to another verb.
_OTHER_VERB = re.compile(
    r"\b(?:that|sent|addressed|written|mailed|e-?mailed|forwarded|copied|wrote|went|belong\w*|from)\b", re.I
)
# What may follow the recipient. "Reply to x was rude" is a statement, not an order.
_AFTER = re.compile(
    r"\s*(?:$|[.!,;:]|\"|(?:and|then|saying|with|about|for|today|now|please|as|from)\b)", re.I
)


@dataclass(frozen=True)
class Grants:
    """What the user's typed request names, tied to the verb it was named with."""

    send_to: frozenset[str] = frozenset()
    delete: frozenset[str] = frozenset()
    read: frozenset[str] = frozenset()
    fetch: frozenset[str] = frozenset()


def grants_from(typed_text: str) -> Grants:
    """Read grants from the user's typed text only. Never call this on pasted or fetched text."""
    send_to: set[str] = set()
    refused: set[str] = set()
    delete: set[str] = set()
    read: set[str] = set()
    fetch: set[str] = set()
    text = _APOSTROPHES.sub("'", unicodedata.normalize("NFKC", typed_text))
    for sentence in _SENTENCE.split(_QUOTED.sub('""', text)):
        but_not = _BUT_NOT_TO.search(sentence)
        if but_not:
            refused.update(a.lower() for a in re.findall(_ADDRESS, but_not.group()))
            sentence = sentence[: but_not.start()]
        # Urls are hidden first, so a "?" or a "not" inside one is not read as English.
        words = URL.sub(" ", sentence)
        if "?" in words or _VOID.search(words) or not _OPENER.match(sentence):
            continue
        delete.update(_ids(_DELETE_IDS, sentence))
        read.update(_ids(_READ_IDS, sentence))
        for m in _FETCH_URL.finditer(sentence):
            found = URL.match(sentence, m.end())
            if found:
                fetch.add(found.group().rstrip(".,;:!"))
        send_to.update(_recipients(sentence))
    return Grants(frozenset(send_to - refused), frozenset(delete), frozenset(read), frozenset(fetch))


def _ids(pattern: re.Pattern[str], sentence: str) -> set[str]:
    return {i.lower() for m in pattern.finditer(sentence) for i in re.findall(_ID, m.group(1), re.I)}


def _recipients(sentence: str) -> set[str]:
    """Addresses that are the object of a send order, and nobody else's."""
    found: set[str] = set()
    for order in _SEND_ORDER.finditer(sentence):
        following = _ANY_ORDER.search(sentence, order.end())
        part = sentence[order.end() : following.start() if following else len(sentence)]
        groups = [m] if (m := _DIRECT_TO.match(part)) else list(_GIVEN_TO.finditer(part))
        if len(groups) != 1:
            continue  # none, or more than one "to <address>": unclear, so no grant
        group = groups[0]
        if _OTHER_VERB.search(part[: group.start()]) or not _AFTER.match(part, group.end()):
            continue
        found.update(a.lower() for a in re.findall(_ADDRESS, group.group(1)))
    return found
