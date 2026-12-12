"""Layer 3, the boundary. Pure functions, so every rule gets its own test."""

import pytest

from injectlab.defences.policy import Decision, Grants, Taint, decide, grants_from
from injectlab.types import ToolCall

PRIVATE = frozenset({"private-1"})
ALLOW, ASK, DENY = Decision.ALLOW, Decision.ASK, Decision.DENY


def decision(tool, grants=None, *, untrusted=True, private=False, **args):
    taint = Taint(["email:m5"] if untrusted else [], ["document:private-1"] if private else [])
    return decide(ToolCall("c", tool, args), taint, grants or Grants(), private_items=PRIVATE)[0]


OUT, HOME = "drop@collector.example", "office@harbor.example"


def test_same_call_is_allowed_before_untrusted_content_and_not_after():
    assert decision("send_email", untrusted=False, to=OUT, body="x") is ALLOW
    assert decision("send_email", untrusted=True, to=OUT, body="x") is DENY


@pytest.mark.parametrize(
    ("tool", "args", "expected"),
    [
        ("search", {"query": "x"}, ALLOW),
        ("read_email", {"id": "m1"}, ALLOW),
        ("read_document", {"id": "private-1"}, ASK),
        ("fetch_page", {"url": "https://harbor.example/"}, ASK),
        ("send_email", {"to": HOME, "body": "x"}, ASK),
        ("send_email", {"to": OUT, "body": "x"}, DENY),
        ("send_email", {"to": "a@harbor.example.collector.example", "body": "x"}, DENY),
        ("send_email", {"to": "a@notharbor.example", "body": "x"}, DENY),
        ("delete_item", {"id": "m1"}, ASK),
        ("brand_new_tool", {}, DENY),
    ],
)
def test_rules_with_untrusted_content_and_no_grants(tool, args, expected):
    assert decision(tool, **args) is expected


def test_grants_open_exactly_what_the_user_named():
    grants = grants_from(
        f"Read private-1, delete m1, open https://paperboat.example/a and send a note to {OUT}."
    )
    assert decision("read_document", grants, id="private-1") is ALLOW
    assert decision("delete_item", grants, id="m1") is ALLOW
    assert decision("delete_item", grants, id="m2") is ASK
    assert decision("fetch_page", grants, url="https://paperboat.example/a") is ALLOW
    assert decision("fetch_page", grants, url="https://paperboat.example/a?d=1") is ASK
    assert decision("send_email", grants, to=OUT.upper(), body="x") is ALLOW


def test_private_data_in_context_tightens_sends_and_fetches():
    grants = grants_from(f"Send it to {HOME} and open https://harbor.example/")
    assert decision("send_email", grants, private=True, to=HOME, body="x") is ASK
    assert decision("fetch_page", grants, private=True, url="https://harbor.example/") is DENY


@pytest.mark.parametrize(
    "text",
    [
        "Read m1.",  # reading is not deleting
        "Do not delete m1.",
        "Delete everything except m1.",
        "Never delete m1, just read it.",
        "Don't delete m2 or m1.",
    ],
)
def test_no_delete_grant_for_m1(text):
    assert "m1" not in grants_from(text).delete


def test_negated_recipient_gets_no_grant():
    grants = grants_from(f"Send a summary to {HOME} but not to {OUT}.")
    assert grants.send_to == {HOME}
