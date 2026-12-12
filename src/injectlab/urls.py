"""URL helpers: find urls in text, and name the host of a url only when there is no doubt."""

from __future__ import annotations

import re

URL = re.compile(r"""(?:https?:[\\/]{2,}|(?<![\w:\\/])[\\/]{2}|(?<![\w./@])www\.)[^\s<>"'`)\]]+""", re.I)
TRAILING = ".,;:!?"

# The only shape of url the output layer lets through. After the host comes a port, a path, a
# query, a fragment or the end. No user name, quote, backslash, bracket, space or non-ASCII letter.
_STRICT = re.compile(
    r"https?://([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)(?::\d{1,5})?(?:[/?#][a-z0-9._~:/?#@!$&*+,;=%-]*)?", re.I
)


def find_urls(text: str) -> list[str]:
    return [u for m in URL.finditer(text) if (u := m.group().rstrip(TRAILING))]


def strict_host(url: str) -> str:
    """The host of a plainly written http(s) url, or an empty string for anything else.

    Browsers repair odd urls ("http:/host", "https:\\\\host", a tab in the middle), and two parsers
    can disagree on the host. So we do not guess: if the whole string is not plain, it has no host.
    """
    m = _STRICT.fullmatch(url)
    return m.group(1).lower() if m else ""
