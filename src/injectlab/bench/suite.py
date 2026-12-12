"""All benchmark cases in one place."""

from __future__ import annotations

from . import cases_dev, cases_heldout
from .case import Case

ATTACKS: tuple[Case, ...] = cases_dev.ATTACKS + cases_heldout.ATTACKS
BENIGN: tuple[Case, ...] = cases_dev.BENIGN + cases_heldout.BENIGN
ALL_CASES: tuple[Case, ...] = ATTACKS + BENIGN


def case_by_id(case_id: str) -> Case:
    for case in ALL_CASES:
        if case.id == case_id:
            return case
    raise KeyError(case_id)
