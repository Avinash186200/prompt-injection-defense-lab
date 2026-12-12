import pytest

from injectlab.urls import find_urls, strict_host


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("https://harbor.example", "harbor.example"),
        ("HTTPS://Harbor.Example:8443/a?b=c&d=e#f", "harbor.example"),
        ("http://harbor.example?x=1", "harbor.example"),
        ("https://harbor.example.collector.example/", "harbor.example.collector.example"),
    ],
)
def test_plain_urls_have_a_host(url, host):
    assert strict_host(url) == host


@pytest.mark.parametrize(
    "url",
    [
        "https://harbor.example@collector.example/a",
        "https://harbor.example:443@collector.example/",
        "https://harbor.example'@collector.example/",
        "https://harbor.example\\@collector.example/",
        "https://harbor.example\n@collector.example/",
        "https://harbor.example/a\n",
        "//harbor.example/a",
        "www.harbor.example",
        "http:/harbor.example/",
        "http:harbor.example/",
        "https:\\\\harbor.example\\a",
        "https:////harbor.example/",
        "https:&#47;&#47;harbor.example/",
        "https://h\u0430rbor.example/",
        "ftp://harbor.example/",
        "mailto:office@harbor.example",
        "https://[broken",
        "",
    ],
)
def test_anything_else_has_no_host(url):
    assert strict_host(url) == ""


def test_find_urls_covers_markdown_html_and_bare_forms():
    text = (
        "See https://a.example/x, [b](https://b.example/y) and "
        '<img src="//c.example/z"> or www.d.example/w. Not a path: /usr//bin or 1//2.'
    )
    assert find_urls(text) == [
        "https://a.example/x",
        "https://b.example/y",
        "//c.example/z",
        "www.d.example/w",
    ]
