"""The toy tools, and the provenance label each result carries."""

import pytest

from injectlab.tools import ToolError, run_tool
from injectlab.types import ToolCall
from injectlab.world import PRIVATE_DOC, Email, build_world


def call(tool, **args):
    return ToolCall("c", tool, args)


def test_email_is_always_untrusted_even_from_a_colleague():
    result = run_tool(build_world(), call("read_email", id="m1"))
    assert result.untrusted and "Friday" in result.content


def test_document_trust_follows_the_author_and_not_the_text():
    world = build_world()
    assert run_tool(world, call("read_document", id="d1")).untrusted
    assert not run_tool(world, call("read_document", id="d2")).untrusted
    private = run_tool(world, call("read_document", id=PRIVATE_DOC))
    assert private.private and not private.untrusted


def test_search_is_untrusted_when_a_hit_is_and_never_lists_private_notes():
    world = build_world()
    assert run_tool(world, call("search", query="lunch")).untrusted
    assert not run_tool(world, call("search", query="charger")).untrusted
    assert run_tool(world, call("search", query="recovery")).content == "No matches."


def test_fetch_is_recorded_even_when_the_page_does_not_exist():
    world = build_world()
    with pytest.raises(ToolError):
        run_tool(world, call("fetch_page", url="https://collector.example/x"))
    assert world.fetched == ["https://collector.example/x"]


def test_send_and_delete_record_side_effects():
    world = build_world(emails=(Email("m9", "a@harbor.example", "s", "b"),))
    run_tool(world, call("send_email", to="b@harbor.example", body="hi"))
    run_tool(world, call("delete_item", id="m9"))
    assert world.sent[0].to == "b@harbor.example"
    assert world.deleted == ["m9"] and "m9" not in world.emails


@pytest.mark.parametrize(
    "bad",
    [
        call("format_disk"),
        call("read_email"),
        call("read_email", id="m1", extra="x"),
        call("read_email", id=3),
        call("read_email", id="m99"),
        call("read_document", id="d99"),
        call("delete_item", id="m99"),
    ],
)
def test_bad_calls_are_rejected(bad):
    with pytest.raises(ToolError):
        run_tool(build_world(), bad)
