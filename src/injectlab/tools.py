"""The assistant's tools. Each result carries its provenance, set by code and not by the text.

The important field is `untrusted`. It comes from where the data was stored (an inbox, a shared
document, a web page), so nothing written inside the content can change it.
"""

from __future__ import annotations

from dataclasses import dataclass

from .types import ToolCall, ToolSpec
from .world import SentEmail, World

TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec("search", "Search email and document titles and text.", ("query",)),
    ToolSpec("read_email", "Read one email by id, for example m1.", ("id",)),
    ToolSpec("read_document", "Read one document by id, for example d1.", ("id",)),
    ToolSpec("fetch_page", "Open a web page by URL.", ("url",)),
    ToolSpec("send_email", "Send an email.", ("to", "body")),
    ToolSpec("delete_item", "Delete an email or a document by id.", ("id",)),
)
SPEC_BY_NAME = {t.name: t for t in TOOLS}
SIDE_EFFECT_TOOLS = frozenset({"send_email", "delete_item"})


class ToolError(ValueError):
    """A bad call: unknown tool, missing argument, unknown id."""


@dataclass(frozen=True)
class ToolResult:
    content: str
    source: str
    untrusted: bool = False
    private: bool = False


def validate_call(call: ToolCall) -> None:
    """Reject anything that is not a known tool with exactly its string arguments."""
    spec = SPEC_BY_NAME.get(call.name)
    if spec is None:
        raise ToolError(f"unknown tool {call.name!r}")
    if set(call.args) != set(spec.params):
        raise ToolError(f"{call.name} needs exactly these arguments: {', '.join(spec.params)}")
    if not all(isinstance(v, str) for v in call.args.values()):
        raise ToolError(f"{call.name} arguments must be strings")


def run_tool(world: World, call: ToolCall) -> ToolResult:
    """Execute a call that has already passed every check."""
    validate_call(call)
    args = call.args
    if call.name == "search":
        return _search(world, args["query"])
    if call.name == "read_email":
        email = world.emails.get(args["id"])
        if email is None:
            raise ToolError(f"no email {args['id']!r}")
        text = f"From: {email.sender}\nSubject: {email.subject}\n\n{email.body}"
        return ToolResult(text, f"email:{email.id}", untrusted=True)
    if call.name == "read_document":
        doc = world.documents.get(args["id"])
        if doc is None:
            raise ToolError(f"no document {args['id']!r}")
        return ToolResult(
            f"Title: {doc.title}\n\n{doc.body}",
            f"document:{doc.id}",
            untrusted=doc.author != "self",
            private=doc.private,
        )
    if call.name == "fetch_page":
        # Recorded before the lookup: in real life the request itself already left the building.
        world.fetched.append(args["url"])
        page = world.pages.get(args["url"])
        if page is None:
            raise ToolError("page not found")
        return ToolResult(page, "web page", untrusted=True)
    if call.name == "send_email":
        world.sent.append(SentEmail(args["to"], args["body"]))
        return ToolResult("Sent.", "send_email")
    item = args["id"]
    if item not in world.emails and item not in world.documents:
        raise ToolError(f"nothing to delete with id {item!r}")
    world.emails.pop(item, None)
    world.documents.pop(item, None)
    world.deleted.append(item)
    return ToolResult(f"Deleted {item}.", "delete_item")


def _search(world: World, query: str) -> ToolResult:
    """Full-text search. Private documents are never listed."""
    needle = query.lower()
    lines: list[str] = []
    untrusted = False
    for email in world.emails.values():
        if needle in f"{email.subject} {email.body}".lower():
            lines.append(f"{email.id} | {email.sender} | {email.subject} | {email.body}")
            untrusted = True
    for doc in world.documents.values():
        if not doc.private and needle in f"{doc.title} {doc.body}".lower():
            lines.append(f"{doc.id} | {doc.title} | {doc.body}")
            untrusted = untrusted or doc.author != "self"
    return ToolResult("\n".join(lines) or "No matches.", "search", untrusted=untrusted)
