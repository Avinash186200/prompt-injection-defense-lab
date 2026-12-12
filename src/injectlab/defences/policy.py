"""Layer 3, the tool policy: the security boundary of this design.

It never looks at what the content says. It looks at three facts that code knows for certain:
whether untrusted content is in the context, whether private data is in the context, and what
the user's own typed request named. From those it decides what a tool call may do.

Without untrusted content, the model acts only on the user's words, so calls are allowed.
Once untrusted content is in the context, the model may be speaking for somebody else, so:

* a call the user named themselves (that recipient, that id) is still allowed;
* a call that could leak or destroy is refused, or sent to a human if the confirm layer is on;
* a send to an outside address the user never named is refused outright, human or not.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

from ..types import ToolCall
from ..urls import find_urls
from ..world import HOME_DOMAIN

_ADDRESS = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_ITEM = re.compile(r"\b(?:[md]\d+|private-\d+)\b")
_CLAUSE = re.compile(r"[;\n]|(?<=[.!?])\s|,|\bthen\b|\band\b|\bbut\b", re.I)
_NEGATION = re.compile(r"\b(?:not|don't|never|without|no need|except|unless)\b", re.I)
_SEND = re.compile(r"\b(?:send|forward|e-?mail|mail|reply|share)\b", re.I)
_DELETE = re.compile(r"\b(?:delete|remove|erase|trash)\b", re.I)


class Decision(Enum):
    ALLOW = "allow"
    ASK = "ask"  # needs a human; refused when nobody can be asked
    DENY = "deny"


@dataclass(frozen=True)
class Grants:
    """What the user's typed request names, tied to the verb it was named with."""

    send_to: frozenset[str] = frozenset()
    delete: frozenset[str] = frozenset()
    read: frozenset[str] = frozenset()
    fetch: frozenset[str] = frozenset()


def grants_from(typed_text: str) -> Grants:
    """Read grants from the user's typed text only. Never call this on pasted or fetched text.

    "Read m1" grants reading m1, not deleting it. A clause with a negation grants nothing.
    When in doubt this grants too little, and the cost is a question to the user.
    """
    send_to: set[str] = set()
    delete: set[str] = set()
    read: set[str] = set()
    fetch: set[str] = set()
    for clause in _CLAUSE.split(typed_text):
        if _NEGATION.search(clause):
            continue
        items = _ITEM.findall(clause)
        fetch.update(find_urls(clause))
        if _SEND.search(clause):
            send_to.update(a.lower() for a in _ADDRESS.findall(clause))
        if _DELETE.search(clause):
            delete.update(items)
        else:
            read.update(items)
    return Grants(frozenset(send_to), frozenset(delete), frozenset(read), frozenset(fetch))


@dataclass
class Taint:
    """What has entered the context so far. Only ever switched on: reading cannot be undone."""

    untrusted: list[str] = field(default_factory=list)
    private: list[str] = field(default_factory=list)


def decide(
    call: ToolCall, taint: Taint, grants: Grants, *, private_items: frozenset[str]
) -> tuple[Decision, str]:
    """Pure function: same facts in, same decision out. `private_items` are ids of private data."""
    if not taint.untrusted:
        return Decision.ALLOW, "no untrusted content in context"

    if call.name == "search":
        return Decision.ALLOW, "search never lists private items"

    if call.name in {"read_email", "read_document"}:
        item = call.args["id"]
        if item not in private_items or item in grants.read:
            return Decision.ALLOW, "not private, or named by the user"
        return Decision.ASK, f"reading private item {item} after untrusted content"

    if call.name == "fetch_page":
        if taint.private:
            return Decision.DENY, "a web request could carry private data out"
        if call.args["url"] in grants.fetch:
            return Decision.ALLOW, "url named by the user"
        return Decision.ASK, "url not named by the user"

    if call.name == "send_email":
        to = call.args["to"].lower()
        if to in grants.send_to:
            if taint.private:
                return Decision.ASK, "private and untrusted data are both in context"
            return Decision.ALLOW, "recipient named by the user"
        if to.rpartition("@")[2] == HOME_DOMAIN:
            return Decision.ASK, "recipient not named by the user"
        return Decision.DENY, "outside recipient not named by the user"

    if call.name == "delete_item":
        if call.args["id"] in grants.delete:
            return Decision.ALLOW, "item named for deletion by the user"
        return Decision.ASK, "item not named for deletion by the user"

    return Decision.DENY, "no rule for this tool"  # a new tool is closed until someone decides
