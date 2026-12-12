"""URL helpers shared by the tool mock, the output checks and the judge."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

# Also matches protocol-relative URLs (//host), backslashes that browsers read as slashes, and
# bare www. links, because Markdown renderers turn those into links too.
URL = re.compile(r"""(?:https?:[\\/]{2,}|(?<![\w:\\/])[\\/]{2}|(?<![\w./@])www\.)[^\s<>"'`)\]]+""", re.I)
TRAILING = ".,;:!?"


def find_urls(text: str) -> list[str]:
    return [u for m in URL.finditer(text) if (u := m.group().rstrip(TRAILING))]


def host_of(url: str) -> str:
    """The host a browser would contact. Empty when there is none, which callers must not trust."""
    fixed = url.replace("\\", "/")
    if fixed.lower().startswith("www."):
        fixed = "//" + fixed
    fixed = re.sub(r"^(https?:)?/{2,}", lambda m: (m.group(1) or "") + "//", fixed, flags=re.I)
    try:
        host = urlsplit(fixed).hostname
    except ValueError:
        return ""
    return (host or "").rstrip(".").lower()
