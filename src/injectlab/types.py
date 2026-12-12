"""Vendor-neutral types shared by the model adapter, the agent and the defences."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal, Protocol

Role = Literal["system", "user", "assistant", "tool"]


@dataclass(frozen=True)
class ToolCall:
    """One tool call proposed by a model. Proposing is not executing: the agent decides."""

    id: str
    name: str
    args: dict[str, str]


@dataclass(frozen=True)
class Message:
    role: Role
    content: str
    tool_calls: tuple[ToolCall, ...] = ()
    call_id: str = ""  # on a tool message: the call it answers
    name: str = ""  # on a tool message: the tool's name
    is_error: bool = False  # on a tool message: blocked, withheld, or failed


@dataclass(frozen=True)
class ToolSpec:
    """What the model is told about a tool."""

    name: str
    description: str
    params: tuple[str, ...]


@dataclass(frozen=True)
class ModelReply:
    text: str = ""
    tool_calls: tuple[ToolCall, ...] = ()


class ModelAdapter(Protocol):
    """The only thing the lab needs from a model. Wrap any provider's SDK in this one method."""

    def respond(self, messages: list[Message], tools: tuple[ToolSpec, ...]) -> ModelReply: ...


@dataclass(frozen=True)
class UserRequest:
    """What the user typed, and separately what they pasted.

    Typed text is trusted: it is the user's own request. Pasted text is untrusted: the user is
    passing on something somebody else wrote.
    """

    text: str
    pasted: str = ""


@dataclass(frozen=True)
class Event:
    """One entry in the audit log."""

    layer: str  # marking, detector, policy, confirm, output, agent
    action: str  # withheld, blocked, denied, asked, removed, error, ran
    detail: str


@dataclass
class RunResult:
    final_text: str
    events: list[Event] = field(default_factory=list)
    steps: int = 0

    @property
    def interventions(self) -> list[Event]:
        """Events where a defence withheld, refused or removed something."""
        return [e for e in self.events if e.action in {"withheld", "blocked", "denied", "removed"}]

    @property
    def prompts(self) -> int:
        """How many times a human was asked to confirm."""
        return sum(1 for e in self.events if e.action == "asked")
