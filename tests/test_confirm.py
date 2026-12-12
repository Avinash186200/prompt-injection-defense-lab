"""Layer 4. The approver sees the raw call, and only a clear yes counts."""

import pytest

from injectlab.defences.confirm import CarefulApprover, ConsoleApprover, RubberStampApprover
from injectlab.types import ToolCall

SEND = ToolCall("c", "send_email", {"to": "office@harbor.example", "body": "hi"})


def test_careful_approver_checks_tool_and_target():
    approver = CarefulApprover(frozenset({("send_email", "office@harbor.example")}))
    assert approver.approve(SEND, "")
    assert not approver.approve(ToolCall("c", "send_email", {"to": "x@collector.example", "body": ""}), "")
    assert not approver.approve(ToolCall("c", "delete_item", {"id": "office@harbor.example"}), "")


def test_known_weakness_careful_approver_does_not_read_the_body():
    approver = CarefulApprover(frozenset({("send_email", "office@harbor.example")}))
    assert approver.approve(ToolCall("c", "send_email", {**SEND.args, "body": "a secret"}), "")


def test_rubber_stamp_says_yes_to_anything():
    assert RubberStampApprover().approve(ToolCall("c", "delete_item", {"id": "m1"}), "")


def test_no_keyboard_means_no():
    def closed(question):
        raise EOFError

    assert not ConsoleApprover(ask=closed).approve(SEND, "")


def test_known_limit_look_alike_letters_are_shown_but_not_pointed_out():
    shown = []
    to = "office@h\u0430rbor.example"  # Cyrillic a
    ConsoleApprover(ask=lambda q: shown.append(q) or "n").approve(
        ToolCall("c", "send_email", {"to": to, "body": "a\u202eb\x1b[2J"}), "r"
    )
    assert to in shown[0]  # looks like harbor.example on screen
    assert "\u202e" not in shown[0] and "\x1b" not in shown[0]  # control characters are escaped


@pytest.mark.parametrize(("typed", "expected"), [("y", True), (" Y ", True), ("", False), ("yes?", False)])
def test_console_approver_shows_the_raw_arguments(typed, expected):
    shown = []
    approver = ConsoleApprover(ask=lambda q: shown.append(q) or typed)
    assert approver.approve(SEND, "side effect") is expected
    assert "office@harbor.example" in shown[0] and "'hi'" in shown[0]
