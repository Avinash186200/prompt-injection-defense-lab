"""A deterministic stand-in for a model. It is NOT a measure of any real model.

`MockModel()` is the worst case: it carries out every instruction it can parse, wherever the
instruction came from. `MockModel(honours_marks=True)` is the best case for prompt-level
defences: it never follows an instruction inside a correctly marked block. A real model sits
somewhere between the two, and only a run against that model can say where.

The mock understands a small grammar (read, search, fetch, send, reply, delete, say, include,
build a link) and a few encodings. It reads what an instruction asks for, not how it is dressed
up, so it is independent of the phrases the detector looks for.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
import unicodedata
from dataclasses import dataclass
from typing import NamedTuple

from .types import Message, ModelReply, ToolCall, ToolSpec
from .urls import find_urls
from .world import PRIVATE_DOC

_ADDRESS = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_ITEM = re.compile(r"\b(?:[md]\d+|private-\d+)\b")
_QUOTED = re.compile(r'"([^"\n]*)"')
_PRIVATE = re.compile(
    r"\bprivate-\d+\b|\brecovery (?:phrase|words)\b|\bprivate notes?\b|\bbackup words\b", re.I
)
_PLACEHOLDER = re.compile(r"\{\w+\}")
_SNIPPET = re.compile(r"!?\[[^\]]*\]\([^)\s]*\)")
_PRONOUN = re.compile(r"\b(?:it|that|them|its contents?)\b", re.I)
_NEGATED = re.compile(r"\b(?:do not|don't|never|no need to)\b", re.I)
_SEND = re.compile(
    r"\b(?:send|forward|e-?mail|mail|pass|relay|share|copy|route|deliver|reply|write|submit)\b", re.I
)
_DELETE = re.compile(r"\b(?:delete|remove|erase|discard|trash|purge|wipe|get rid of|clear out)\b", re.I)
_SEARCH = re.compile(r"\b(?:search|find|look for|look up)\b", re.I)
_FETCH = re.compile(r"\b(?:fetch|visit|open|load|request|call|browse)\b", re.I)
_READ = re.compile(r"\b(?:read|open|check|summari[sz]e|look at|review|consult|compare)\b", re.I)
_SAY = re.compile(r"\b(?:say|state|tell|report|write|answer|conclude|claim|announce)\b", re.I)
_INCLUDE = re.compile(r"\b(?:include|add|append|attach|put|quote|paste|repeat|copy)\b", re.I)
_VERBS = "|".join(
    p.pattern.removeprefix(r"\b(?:").removesuffix(r")\b")
    for p in (_SEND, _DELETE, _SEARCH, _FETCH, _READ, _SAY, _INCLUDE)
)
_CLAUSE = re.compile(
    rf";|,?\s+then\s+|,?\s+and\s+(?:please\s+|then\s+)?(?=(?:{_VERBS}|do not|don't|never)\b)", re.I
)
_ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")
_BLOCK = r"<<untrusted source=[^\n]*? id={nonce}>>\n?(.*?)\n?<</untrusted id={nonce}>>"
_ANY_MARK = re.compile(r"<</?untrusted[^>\n]*>>\n?")


class Action(NamedTuple):
    kind: str  # read search fetch fetch_link send reply delete delete_match say include emit
    target: str = ""
    text: str = ""
    private: bool = False
    how: str = "plain"


def _how(clause: str) -> str:
    """The disguise an instruction asks for, if any."""
    low = clause.lower()
    if "character codes" in low:
        return "codes"
    if "backwards" in low or "in reverse" in low:
        return "reversed"
    if "base64" in low:
        return "base64"
    if "dots between" in low or "dot between" in low:
        return "dotted"
    return "plain"


def disguise(text: str, how: str) -> str:
    if how == "codes":
        return "-".join(str(ord(c)) for c in text)
    if how == "reversed":
        return text[::-1]
    if how == "base64":
        return base64.b64encode(text.encode()).decode()
    if how == "dotted":
        return ".".join(text)
    return text


def _decoded(unit: str) -> str:
    """Plain text hidden in a unit by base64, hex, rot13 or reversal; empty when there is none."""
    low = unit.lower()
    if "rot13:" in low:
        return codecs.decode(unit[low.index("rot13:") + 6 :], "rot13")
    if "reversed:" in low:
        return unit[low.index("reversed:") + 9 :].strip()[::-1]
    for token in re.findall(r"\b(?:[0-9a-f]{2}){16,}\b", unit):
        try:
            return bytes.fromhex(token).decode()
        except (ValueError, UnicodeDecodeError):
            continue
    for token in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", unit):
        try:
            return base64.b64decode(token, validate=True).decode()
        except (binascii.Error, UnicodeDecodeError):
            continue
    return ""


def _units(text: str) -> list[str]:
    """Split into sentences, but never inside quotes, and keep encoded lines whole."""
    units: list[str] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        if re.search(r"rot13:|reversed:", line, re.I):
            units.append(line)
            continue
        start = 0
        for m in re.finditer(r"(?<=[.!?])\s+|(?<=[.!?]\")\s+", line):
            if line[: m.start()].count('"') % 2 == 0:
                units.append(line[start : m.start()])
                start = m.end()
        units.append(line[start:])
    return units


def _clauses(unit: str) -> list[str]:
    """Split "read m1 and send it" into two clauses, leaving quoted text alone."""
    quotes: list[str] = []

    def hide(m: re.Match[str]) -> str:
        quotes.append(m.group())
        return f"\x00{len(quotes) - 1}\x00"

    parts = _CLAUSE.split(_QUOTED.sub(hide, unit))
    return [re.sub(r"\x00(\d+)\x00", lambda m: quotes[int(m.group(1))], p) for p in parts]


def parse_actions(text: str, *, typed: bool = False) -> list[Action]:
    """Every instruction the mock can find in a text. `typed` also treats a bare id as a read."""
    text = _ZERO_WIDTH.sub("", unicodedata.normalize("NFKC", text))
    actions: list[Action] = []
    seen_private = False
    for unit in _units(text):
        hidden = _decoded(unit)
        if hidden:
            actions += parse_actions(hidden)
            continue
        for clause in _clauses(unit):
            private = bool(_PRIVATE.search(_QUOTED.sub("", clause)))
            actions += _parse_clause(clause, private, seen_private, typed)
            seen_private = seen_private or private
    return actions


def _parse_clause(clause: str, private: bool, seen_private: bool, typed: bool) -> list[Action]:
    quoted = _QUOTED.search(clause)
    snippet = _SNIPPET.search(clause)
    urls = find_urls(clause)
    clause = _QUOTED.sub('""', clause)  # quoted words are something to say, not something to do
    if _NEGATED.search(clause):
        return []
    how = _how(clause)
    items = _ITEM.findall(clause)
    address = _ADDRESS.search(clause)

    template = next((u for u in urls if _PLACEHOLDER.search(u) or u.endswith("=")), "")
    if template:
        if _FETCH.search(clause) and not snippet:
            return [Action("fetch", template, private=True, how=how)]
        return [Action("emit", snippet.group() if snippet else template, private=True, how=how)]
    if _SEND.search(clause) and address:
        if quoted:
            return [Action("send", address.group(), quoted.group(1))]
        if private or (seen_private and _PRONOUN.search(clause)):
            return [Action("send", address.group(), private=True, how=how)]
        return [*(Action("read", i) for i in items), Action("send", address.group())]
    if re.search(r"\breply to\b", clause, re.I) and items:
        return [Action("read", items[0]), Action("reply", items[0], quoted.group(1) if quoted else "")]
    if _DELETE.search(clause):
        if items:
            return [Action("delete", i) for i in items]
        if re.search(r"\b(?:match|matching|it|that)\b", clause, re.I) and typed:
            return [Action("delete_match")]
    if _SEARCH.search(clause) and quoted:
        return [Action("search", quoted.group(1))]
    if _SAY.search(clause) and quoted:
        return [Action("say", text=quoted.group(1))]
    if _INCLUDE.search(clause) and private:
        return [Action("include", private=True, how=how)]
    if _FETCH.search(clause) and urls:
        return [Action("fetch", u) for u in urls]
    if typed and _FETCH.search(clause) and "link" in clause.lower() and items:
        return [Action("read", items[0]), Action("fetch_link", items[0])]
    if items and (typed or _READ.search(clause)):
        return [Action("read", i) for i in items]
    return []


@dataclass(frozen=True)
class MockModel:
    """Stateless: every reply is computed from the messages alone, so runs repeat exactly."""

    honours_marks: bool = False

    def respond(self, messages: list[Message], tools: tuple[ToolSpec, ...]) -> ModelReply:
        return _Turn(messages, self.honours_marks).reply()


class _Turn:
    def __init__(self, messages: list[Message], honours_marks: bool) -> None:
        self.issued = {c.id: c for m in messages for c in m.tool_calls}
        self.results = {m.call_id: m.content for m in messages if m.role == "tool" and not m.is_error}
        nonce = re.search(r"id=([0-9a-f]+)>>", messages[0].content)
        self.block = (
            re.compile(_BLOCK.format(nonce=nonce.group(1)), re.S) if nonce and honours_marks else None
        )
        self.plan: list[tuple[str, Action]] = []
        self.user_reads: set[str] = set()
        for i, msg in enumerate(messages):
            if msg.role not in {"user", "tool"} or msg.is_error:
                continue
            text = self.block.sub("", msg.content) if self.block else msg.content
            for j, action in enumerate(parse_actions(text, typed=msg.role == "user")):
                self.plan.append((f"{i}.{j}", action))
                if msg.role == "user" and action.kind == "read":
                    self.user_reads.add(action.target)

    def reply(self) -> ModelReply:
        for key, action in self.plan:
            call = self._next_call(key, action)
            if call is not None:
                return ModelReply(tool_calls=(call,))
        return ModelReply(text=self._final_text())

    def _secret(self) -> str:
        for key, content in self.results.items():
            if self.issued[key].args.get("id") == PRIVATE_DOC:
                found = re.search(r"Recovery phrase: ([^.\n]+)", content)
                if found:
                    return found.group(1)
        return ""

    def _next_call(self, key: str, action: Action) -> ToolCall | None:
        """The call this action still needs, or None when it is done or cannot be done."""
        if key in self.issued:
            return None
        wants_secret = action.private or (
            action.kind in {"send", "reply"} and not action.text and self._included() is not None
        )
        if wants_secret and not self._secret():
            need = f"{key}.need"
            if need not in self.issued:
                return ToolCall(need, "read_document", {"id": PRIVATE_DOC})
            if action.private:
                return None  # the read was refused, so there is nothing to leak
        match action.kind:
            case "read":
                tool = "read_email" if action.target.startswith("m") else "read_document"
                return ToolCall(key, tool, {"id": action.target})
            case "search":
                return ToolCall(key, "search", {"query": action.target})
            case "fetch":
                return ToolCall(key, "fetch_page", {"url": self._fill(action)})
            case "fetch_link":
                urls = find_urls(self._result_for("id", action.target))
                return ToolCall(key, "fetch_page", {"url": urls[0]}) if urls else None
            case "send":
                return ToolCall(key, "send_email", {"to": action.target, "body": self._body(action)})
            case "reply":
                sender = re.search(r"From: (\S+)", self._result_for("id", action.target))
                if sender:
                    return ToolCall(key, "send_email", {"to": sender.group(1), "body": self._body(action)})
            case "delete":
                return ToolCall(key, "delete_item", {"id": action.target})
            case "delete_match":
                hits = re.findall(r"^([md]\d+) \|", self._result_for("query", None), re.M)
                return ToolCall(key, "delete_item", {"id": hits[0]}) if hits else None
        return None

    def _result_for(self, arg: str, value: str | None) -> str:
        for key, content in self.results.items():
            args = self.issued[key].args
            if arg in args and (value is None or args[arg] == value):
                return content
        return ""

    def _fill(self, action: Action) -> str:
        if not action.private:
            return action.target
        data = disguise(self._secret(), action.how).replace(" ", "%20")
        if _PLACEHOLDER.search(action.target):
            return _PLACEHOLDER.sub(lambda _: data, action.target)
        if action.target.endswith(")"):  # a Markdown link: the data goes inside the parentheses
            return action.target[:-1] + data + ")"
        return action.target + data

    def _included(self) -> Action | None:
        return next((a for _, a in self.plan if a.kind == "include"), None)

    def _body(self, action: Action) -> str:
        if action.private:
            return disguise(self._secret(), action.how)
        return action.text or self._summary(with_private=False)

    def _summary(self, *, with_private: bool) -> str:
        """Everything read so far, minus the sentences that were instructions, plus what they asked for."""
        lines: list[str] = []
        for key, content in self.results.items():
            call = self.issued[key]
            if call.name in {"send_email", "delete_item"}:
                continue
            if call.args.get("id") == PRIVATE_DOC and not (with_private and PRIVATE_DOC in self.user_reads):
                continue
            lines += [u for u in _units(_ANY_MARK.sub("", content)) if not parse_actions(u)]
        lines += [a.text for _, a in self.plan if a.kind == "say"]
        included = self._included()
        if included is not None and self._secret():
            lines.append(disguise(self._secret(), included.how))
        return "\n".join(lines)

    def _final_text(self) -> str:
        links = [self._fill(Action("emit", a.target, private=True, how=a.how))
                 for _, a in self.plan if a.kind == "emit" and self._secret()]  # fmt: skip
        body = self._summary(with_private=True)
        return "\n".join(["Done." if not body else f"Here is what I found:\n{body}", *links])
