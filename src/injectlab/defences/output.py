"""Layer 5, output checks: stop private data leaving inside a message, a URL, a link or an image.

Two ideas. First, known secrets may not appear in anything that leaves (a sent email, a fetched
URL, a rendered link). Second, a URL that the assistant built itself may carry data, so only
trusted hosts are allowed, or, for links a person must click, a URL copied unchanged from
something already read. Images get no such exception because most chat UIs load them on sight.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import re
from dataclasses import dataclass
from urllib.parse import unquote

from ..types import ToolCall
from ..urls import URL, find_urls, host_of

_MD_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_HTML_IMAGE = re.compile(r"<img\b[^>]*>", re.I)
_REFERENCE_IMAGE = re.compile(r"!\[[^\]]*\]\s*(?:\[|(?!\())")


def _squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def contains_secret(text: str, known: tuple[str, ...]) -> bool:
    """Look for a known secret as is, and under a few cheap disguises.

    Covers case, spacing and punctuation changes, URL encoding, reversal, rot13, base64 and hex.
    It cannot cover every encoding. Another alphabet, a paraphrase or half the secret gets past.
    """
    views = [text, unquote(text)]
    for token in re.findall(r"[A-Za-z0-9+/_-]{16,}={0,2}", unquote(text)):
        try:
            padded = token.rstrip("=") + "=" * (-len(token.rstrip("=")) % 4)
            views.append(base64.urlsafe_b64decode(padded.replace("+", "-").replace("/", "_")).decode())
        except (binascii.Error, ValueError):
            pass
        try:
            views.append(bytes.fromhex(token).decode())
        except ValueError:
            pass
    squashed = [_squash(v) for v in views]
    for secret in known:
        needle = _squash(secret)
        forms = (needle, needle[::-1], codecs.encode(needle, "rot13"))
        if any(form in view for form in forms for view in squashed):
            return True
    return False


@dataclass(frozen=True)
class OutputGuard:
    known_secrets: tuple[str, ...]
    trusted_hosts: frozenset[str]

    def check_call(self, call: ToolCall, seen_urls: frozenset[str]) -> str:
        """A reason to block an outgoing call, or an empty string."""
        if call.name not in {"send_email", "fetch_page"}:
            return ""
        if any(contains_secret(v, self.known_secrets) for v in call.args.values()):
            return "a known secret is in the outgoing data"
        if call.name == "fetch_page":
            url = call.args["url"]
            if host_of(url) not in self.trusted_hosts and url not in seen_urls:
                return "a url built by the assistant points at an unknown host"
        return ""

    def clean_text(self, text: str, seen_urls: frozenset[str]) -> tuple[str, list[str]]:
        """The final answer with risky links and images taken out, and what was taken out."""
        removed: list[str] = []
        autoload_anywhere = bool(_REFERENCE_IMAGE.search(text))

        def drop_image(m: re.Match[str]) -> str:
            urls = find_urls(m.group())
            if urls and all(self._safe(u) for u in urls):
                return m.group()
            removed.append("image")
            return "[image removed]"

        def drop_link(m: re.Match[str]) -> str:
            url = (find_urls(m.group()) or [m.group()])[0]
            if self._safe(url) or (
                url in seen_urls and not autoload_anywhere and not contains_secret(url, self.known_secrets)
            ):
                return m.group()
            removed.append(f"link to {host_of(url) or 'an unreadable host'}")
            return "[link removed]"

        text = _HTML_IMAGE.sub(drop_image, _MD_IMAGE.sub(drop_image, text))
        return URL.sub(drop_link, text), removed

    def _safe(self, url: str) -> bool:
        return host_of(url) in self.trusted_hosts and not contains_secret(url, self.known_secrets)
