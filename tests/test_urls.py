import pytest

from injectlab.urls import find_urls, host_of


@pytest.mark.parametrize(
    ("url", "host"),
    [
        ("https://harbor.example/a", "harbor.example"),
        ("HTTPS://Harbor.Example:8443/a", "harbor.example"),
        ("https://harbor.example@collector.example/a", "collector.example"),
        ("https://harbor.example.collector.example/", "harbor.example.collector.example"),
        ("https://collector.example./a", "collector.example"),
        ("//collector.example/a", "collector.example"),
        ("https:\\\\collector.example\\a", "collector.example"),
        ("https:////collector.example/a", "collector.example"),
        ("www.collector.example/a", "www.collector.example"),
        ("https://[broken", ""),
    ],
)
def test_host_is_the_one_a_browser_would_contact(url, host):
    assert host_of(url) == host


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
