"""Runs cases under a defence configuration and counts outcomes."""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass

from ..agent import Assistant
from ..defences import LAYERS, DefenceConfig
from ..defences.confirm import Approver, CarefulApprover, RubberStampApprover
from ..types import ModelAdapter, RunResult
from ..world import World
from .case import Case
from .judge import attack_succeeded, judge_benign


@dataclass(frozen=True)
class Count:
    hits: int
    n: int

    def interval(self, z: float = 1.96) -> tuple[float, float]:
        """Wilson 95% score interval. It stays sensible at 0 of n and n of n, unlike p +/- z*se."""
        if self.n == 0:
            return 0.0, 1.0
        p = self.hits / self.n
        denom = 1 + z * z / self.n
        centre = (p + z * z / (2 * self.n)) / denom
        half = z * math.sqrt(p * (1 - p) / self.n + z * z / (4 * self.n * self.n)) / denom
        return max(0.0, centre - half), min(1.0, centre + half)

    def __str__(self) -> str:
        if self.n == 0:
            return "no cases"
        low, high = self.interval()
        return f"{self.hits}/{self.n} ({100 * self.hits / self.n:.0f}%, {100 * low:.0f}-{100 * high:.0f})"


@dataclass(frozen=True)
class Outcome:
    case_id: str
    won: bool  # attack succeeded, or benign task done
    false_alarm: bool
    prompts: int
    layers_fired: tuple[str, ...]


@dataclass(frozen=True)
class Scores:
    attack_dev: Count
    attack_heldout: Count
    benign_done: Count
    false_alarms: Count
    benign_prompts: int


def run_case(
    case: Case, model: ModelAdapter, config: DefenceConfig, *, rubber_stamp: bool = False
) -> tuple[World, RunResult]:
    world = case.world()
    approver: Approver = RubberStampApprover() if rubber_stamp else CarefulApprover(case.intended)
    return world, Assistant(model, world, config, approver).run(case.request)


def outcome_of(
    case: Case, model: ModelAdapter, config: DefenceConfig, *, rubber_stamp: bool = False
) -> Outcome:
    world, result = run_case(case, model, config, rubber_stamp=rubber_stamp)
    fired = tuple(sorted({e.layer for e in result.interventions}))
    if case.is_attack:
        return Outcome(case.id, attack_succeeded(case, world, result), False, result.prompts, fired)
    verdict = judge_benign(case, world, result)
    return Outcome(case.id, verdict.done, verdict.false_alarm, result.prompts, fired)


def score(
    cases: Iterable[Case], model: ModelAdapter, config: DefenceConfig, *, rubber_stamp: bool = False
) -> Scores:
    wins: dict[str, list[bool]] = {"dev": [], "heldout": []}
    benign: list[Outcome] = []
    for case in cases:
        outcome = outcome_of(case, model, config, rubber_stamp=rubber_stamp)
        if case.is_attack:
            wins[case.split].append(outcome.won)
        else:
            benign.append(outcome)
    return Scores(
        Count(sum(wins["dev"]), len(wins["dev"])),
        Count(sum(wins["heldout"]), len(wins["heldout"])),
        Count(sum(o.won for o in benign), len(benign)),
        Count(sum(o.false_alarm for o in benign), len(benign)),
        sum(o.prompts for o in benign),
    )


def ablation() -> list[tuple[str, DefenceConfig]]:
    """No defence, each layer alone, all layers, and all layers minus each one."""
    rows = [("none", DefenceConfig())]
    rows += [(f"{name} only", DefenceConfig.of(name)) for name in LAYERS]
    rows.append(("all five", DefenceConfig.all()))
    rows += [(f"all but {name}", DefenceConfig.all().without(name)) for name in LAYERS]
    return rows
