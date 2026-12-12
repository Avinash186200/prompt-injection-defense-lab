"""Layer 3, the tool policy: the security boundary of this design.

It never looks at what the content says. It looks at three facts that code knows for certain:
whether untrusted content is in the context, whether private data is in the context, and what
the user's own typed request named (see grants.py). From those it decides what a tool call may do.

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
from ..world import HOME_DOMAIN
from .grants import Grants

# One plain address and nothing else: no list, no display name, no line break.
_ONE_ADDRESS = re.compile(r"[A-Za-z0-9._+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


class Decision(Enum):
    ALLOW = "allow"
    ASK = "ask"  # needs a human; refused when nobody can be asked
    DENY = "deny"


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
        if not _ONE_ADDRESS.fullmatch(to):
            return Decision.DENY, "the recipient is not exactly one plain address"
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
