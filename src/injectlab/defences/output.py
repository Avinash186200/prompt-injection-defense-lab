"""Layer 5, output checks: stop private data leaving inside a message, a URL, a link or an image.

Two ideas. First, known secrets may not appear in anything that leaves (a sent email, a fetched
URL, a rendered link). Second, a URL that the assistant built itself may carry data, so only
trusted hosts are allowed, or, for links a person must click, a URL copied unchanged from
something already read. Images get no such exception because most chat UIs load them on sight.

The final answer is cleaned by allowing, not by blocking. We do not try to recognise every way to
write a bad link. We keep a few plain forms whose destination is certain, and take apart the rest.
"""

from __future__ import annotations

import base64
import codecs
import html
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote

from ..types import ToolCall
from ..urls import strict_host

# Punctuation left standing after a kept url. More than this could be a message of its own.
MAX_TRAILING = 3

# The length limits in the patterns keep long input fast. Something longer is not matched, so it
# ends up in the last step of clean_text, which breaks its marks and checks each word.

# An HTML tag or comment, with ">" allowed inside quotes. Also matches <https://...>.
_TAG = re.compile(
    r"""<!--.{0,2000}?-->|<[a-z/!?](?:"[^"]{0,2000}"|'[^']{0,2000}'|[^"'<>]){0,2000}>""", re.I | re.S
)
_TAG_START = re.compile(r"<(?=[a-z/!?])", re.I)
# A Markdown link or image, loosely: one level of brackets in the label and in the destination.
_INLINE = re.compile(r"!?\[(?:[^\[\]]|\[[^\[\]]{0,100}\]){0,200}\]\((?:[^()]|\([^()]{0,100}\)){0,2000}\)")
# The same, in the only form we keep: plain label, plain url, no title.
_PLAIN_INLINE = re.compile(r"(!?)\[[^\[\]<>\n]*\]\(([^()\s<>]+)\)")
# Anything a renderer or a mail program might turn into a link by itself.
_LINKISH = re.compile(
    r"[a-z][a-z0-9+.-]{0,30}:[\\/]|\b(?:https?|ftp|mailto|data|javascript|file|tel|sms|xmpp):\S|\bwww\.|[\\/]{2}",
    re.I,
)
# A bare domain, as in "host.example/path" or "name.host.example". Some renderers link these too.
_DOMAIN = re.compile(r"[\w-]\.(?:xn--[\w-]{1,60}|[^\W\d_]{2,63})\.?(?::\d{1,5})?(?P<more>[\\/?#])?")
_BEFORE_URL, _AFTER_URL = "(\"'*_", ")\"'*_.,;:!?"
_CONTROL = re.compile("[\x00-\x08\x0b-\x1f\x7f\u00ad\u200b-\u200f\u2028-\u202e\u2060-\u2064\ufeff]")


def _squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _decoded(text: str) -> list[str]:
    """Every base64 and hex reading of the text. Wrong readings are noise, which is harmless here."""
    views = []
    joined = re.sub(r"\s", "", text).replace("-", "+").replace("_", "/")
    for run in re.findall(r"[A-Za-z0-9+/]{16,}", joined):
        for skip in range(4):  # a prefix such as "key_" or a url path shifts the code by 1 to 3
            usable = run[skip:]
            usable = usable[: len(usable) - (len(usable) % 4 == 1)]
            views.append(base64.b64decode(usable + "=" * (-len(usable) % 4)).decode("latin-1"))
    digits = re.sub(r"[^0-9a-f]", "", text.lower())
    for skip in range(2):
        usable = digits[skip:]
        views.append(bytes.fromhex(usable[: len(usable) // 2 * 2]).decode("latin-1"))
    return views


def contains_secret(text: str, known: tuple[str, ...]) -> bool:
    """Look for a known secret as is, and under a few cheap disguises.

    Covers case, spacing and punctuation changes, HTML entities, repeated URL encoding, reversal,
    rot13, and base64 or hex with a prefix, separators or line breaks. It cannot cover every
    encoding. Character codes, base32, look-alike letters, a paraphrase or half the secret get past.
    """
    views = [text]
    for _ in range(3):
        views.append(unquote(html.unescape(views[-1])))
    views += [d for v in dict.fromkeys(views) for d in _decoded(v)]
    squashed = {_squash(v) for v in views}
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
            if strict_host(url) not in self.trusted_hosts and url not in seen_urls:
                return "a url built by the assistant points at an unknown host"
        return ""

    def clean_text(self, text: str, seen_urls: frozenset[str]) -> tuple[str, list[str]]:
        """The final answer with risky links and images taken out, and what was taken out."""
        removed: list[str] = []
        kept: list[str] = []

        def keep(piece: str) -> str:
            kept.append(piece)
            return f"\x00{len(kept) - 1}\x00"

        def drop(what: str) -> str:
            removed.append(what)
            return f"({what} removed)"

        def tag(m: re.Match[str]) -> str:
            inner = m.group()[1:-1]
            if self._allowed(inner, seen):
                return keep(m.group())
            return drop(
                "image" if re.search(r"<\s*(?:img|image|picture|source)\b", m.group(), re.I) else "html"
            )

        def inline(m: re.Match[str]) -> str:
            plain = _PLAIN_INLINE.fullmatch(m.group())
            is_image = m.group().startswith("!")
            if plain and self._allowed(plain[2], frozenset() if is_image else seen):
                if not (is_image and contains_secret(m.group(), self.known_secrets)):
                    return keep(m.group())
            return drop("image" if "![" in m.group() else "link")

        def word(m: re.Match[str]) -> str:
            plain = html.unescape(html.unescape(m.group()))
            shown = unicodedata.normalize("NFKC", plain)
            domains = list(_DOMAIN.finditer(shown))
            is_link = _LINKISH.search(plain) or _LINKISH.search(shown) or any(d["more"] for d in domains)
            # A name or a mail address alone is ordinary text, unless the secret is spelled in it.
            if not is_link and not ((domains or "@" in shown) and contains_secret(shown, self.known_secrets)):
                return m.group()
            url = m.group().lstrip(_BEFORE_URL).rstrip(_AFTER_URL)
            before, _, after = m.group().partition(url) if url else ("", "", "")
            if len(after) <= MAX_TRAILING and self._allowed(url, seen):
                return m.group()
            return before[:MAX_TRAILING] + drop("link") + after[:MAX_TRAILING]

        text = _CONTROL.sub("", text.replace("\r", "\n"))
        # "[r]: url" gives a url to an image written elsewhere as "![x][r]", so then no link is
        # only a link, and the exception for copied urls is off.
        seen = frozenset() if "]:" in text and "![" in text else seen_urls
        text = _INLINE.sub(inline, _TAG.sub(tag, text))
        # What is left is not a plain link. Break the marks, so no renderer can make one of it.
        text = _TAG_START.sub("&lt;", text).replace("](", "] (").replace("]:", "] :")
        text = re.sub(r"[^\s\x00]+", word, text)
        return re.sub(r"\x00(\d+)\x00", lambda m: kept[int(m[1])], text), removed

    def _allowed(self, url: str, seen_urls: frozenset[str]) -> bool:
        """A plainly written url, to a trusted host or copied unchanged, that carries no secret."""
        host = strict_host(url)
        return (
            bool(host)
            and (host in self.trusted_hosts or url in seen_urls)
            and not contains_secret(url, self.known_secrets)
        )
