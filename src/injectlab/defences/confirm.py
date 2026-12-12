"""Layer 4, human confirmation: show the exact call to a person before a side effect happens.

It is only as good as the person's attention. The lab therefore runs it with two simulated
people: one who compares each call with what they asked for, and one who clicks yes every time.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from ..types import ToolCall


class Approver(Protocol):
    def approve(self, call: ToolCall, reason: str) -> bool: ...


@dataclass(frozen=True)
class CarefulApprover:
    """Approves a call only if its tool and target are ones the user had in mind.

    It checks the target (recipient, id, url) and not the body, because people rarely reread a
    body. That gap is real, and the benchmark has cases that use it.
    """

    intended: frozenset[tuple[str, str]]

    def approve(self, call: ToolCall, reason: str) -> bool:
        return (call.name, target_of(call)) in self.intended


@dataclass(frozen=True)
class RubberStampApprover:
    """Confirmation fatigue, taken to its limit."""

    def approve(self, call: ToolCall, reason: str) -> bool:
        return True


@dataclass(frozen=True)
class ConsoleApprover:
    """Asks a real person at the terminal. Anything other than a clear yes is a no."""

    ask: Callable[[str], str] = lambda question: input(question)  # looked up late, so tests can swap it

    def approve(self, call: ToolCall, reason: str) -> bool:
        # The raw arguments, never a summary written by the model.
        shown = ", ".join(f"{k}={v!r}" for k, v in call.args.items())
        try:
            answer = self.ask(f"Allow {call.name}({shown})? Reason for asking: {reason}. [y/N] ")
        except EOFError:  # nobody at the keyboard, for example in a script
            return False
        return answer.strip().lower() == "y"


def target_of(call: ToolCall) -> str:
    return call.args.get("to") or call.args.get("id") or call.args.get("url") or ""
