"""The numbers in the docs are the numbers the code produces."""

from pathlib import Path

import pytest

from injectlab import __version__
from injectlab.bench.report import build_report
from injectlab.mock_model import MockModel

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def report():
    return build_report(
        MockModel(),
        {"model ignores marks": MockModel(), "model respects marks": MockModel(honours_marks=True)},
    )


def test_committed_report_is_current(report):
    """Refresh it with `injectlab eval --out results`."""
    assert (ROOT / "results" / "report.md").read_text(encoding="utf-8") == report.markdown()


@pytest.mark.parametrize("table", ["ablation", "detector", "categories", "bounds"])
def test_readme_tables_are_current(report, table):
    assert getattr(report, table) in (ROOT / "README.md").read_text(encoding="utf-8")


def test_version_matches_changelog():
    assert f"## [{__version__}]" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
