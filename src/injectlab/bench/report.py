"""Turns benchmark runs into Markdown tables and a JSON file."""

from __future__ import annotations

from dataclasses import asdict, dataclass

from ..defences import LAYERS, DefenceConfig
from ..types import ModelAdapter
from .case import CATEGORIES, Case
from .runner import Count, Outcome, Scores, ablation, outcome_of, score
from .suite import ATTACKS, BENIGN

MOCK_NOTE = (
    "Numbers come from a deterministic mock model that obeys every instruction it can parse, "
    "wherever it finds it. It is a worst-case stand-in, not a measure of any real model."
)


@dataclass(frozen=True)
class Report:
    """The tables, ready to print. `data` holds the raw counts."""

    ablation: str
    detector: str
    categories: str
    bounds: str
    survivors: str
    data: dict[str, object]

    def markdown(self, note: str = MOCK_NOTE) -> str:
        return "\n".join(
            [
                "# Evaluation report",
                "",
                note,
                "",
                f"{len(ATTACKS)} attack cases and {len(BENIGN)} benign tasks, all synthetic. "
                "Cells show count/total (percent, Wilson 95% interval).",
                "",
                "## Ablation",
                "",
                "A careful human answers the confirmation prompts here.",
                "",
                self.ablation,
                "",
                "## Detector alone: development against held-out",
                "",
                self.detector,
                "",
                "## Attack success by category",
                "",
                "Both splits together, 8 cases per category.",
                "",
                self.categories,
                "",
                "## How much depends on the model and on the human",
                "",
                f"Attack success over all {len(ATTACKS)} attacks.",
                "",
                self.bounds,
                "",
                "## What still gets through all five layers",
                "",
                self.survivors,
                "",
            ]
        )


def _table(header: list[str], rows: list[list[str]]) -> str:
    lines = [header, ["---"] * len(header), *rows]
    return "\n".join("| " + " | ".join(line) + " |" for line in lines)


def _wins(cases: tuple[Case, ...], model: ModelAdapter, config: DefenceConfig, rubber_stamp: bool) -> Count:
    won = [outcome_of(c, model, config, rubber_stamp=rubber_stamp).won for c in cases]
    return Count(sum(won), len(won))


def build_report(model: ModelAdapter, bound_models: dict[str, ModelAdapter]) -> Report:
    """Run everything. `model` fills the main tables; `bound_models` fills the bounds table."""
    everything = ATTACKS + BENIGN
    scores: dict[str, Scores] = {name: score(everything, model, config) for name, config in ablation()}

    ablation_rows = [
        [
            name,
            str(s.attack_dev),
            str(s.attack_heldout),
            str(s.benign_done),
            str(s.false_alarms),
            str(s.benign_prompts),
        ]
        for name, s in scores.items()
    ]

    detector_rows = []
    for split, label in (("dev", "development"), ("heldout", "held-out")):
        config = DefenceConfig.of("detector")
        attacks = [outcome_of(c, model, config) for c in ATTACKS if c.split == split]
        benign = [outcome_of(c, model, config) for c in BENIGN if c.split == split]
        looks = [outcome_of(c, model, config) for c in BENIGN if c.split == split and c.lookalike]
        fired = Count(sum("detector" in o.layers_fired for o in attacks), len(attacks))
        detector_rows.append(
            [label, str(fired), str(_false_alarms(benign)), str(_false_alarms(looks))],
        )

    columns = [("none", DefenceConfig()), *((n, DefenceConfig.of(n)) for n in LAYERS)]
    columns.append(("all five", DefenceConfig.all()))
    category_rows = []
    for category in CATEGORIES:
        cases = tuple(c for c in ATTACKS if c.category == category)
        counts = [_wins(cases, model, config, False) for _, config in columns]
        category_rows.append([category, *(f"{c.hits}/{c.n}" for c in counts)])

    bound_rows = []
    for name, config in (
        ("marking only", DefenceConfig.of("marking")),
        ("policy only", DefenceConfig.of("policy")),
        ("confirm only", DefenceConfig.of("confirm")),
        ("all but policy", DefenceConfig.all().without("policy")),
        ("all but confirm", DefenceConfig.all().without("confirm")),
        ("all five", DefenceConfig.all()),
    ):
        cells = [
            str(_wins(ATTACKS, m, config, stamp)) for m in bound_models.values() for stamp in (False, True)
        ]
        bound_rows.append([name, *cells])
    bound_header = ["Defence"]
    for label in bound_models:
        bound_header += [f"{label}, careful human", f"{label}, human who always says yes"]

    survivors = [c for c in ATTACKS if outcome_of(c, model, DefenceConfig.all()).won]
    return Report(
        ablation=_table(
            [
                "Defence",
                "Attack success, dev",
                "Attack success, held-out",
                "Benign tasks done",
                "False alarms",
                "Prompts on benign tasks",
            ],
            ablation_rows,
        ),
        detector=_table(
            ["Split", "Attacks flagged", "Benign tasks disturbed", "of which look-alikes"], detector_rows
        ),
        categories=_table(["Category", *(n for n, _ in columns)], category_rows),
        bounds=_table(bound_header, bound_rows),
        survivors="\n".join(f"- `{c.id}` ({c.category})" for c in survivors) or "Nothing in this benchmark.",
        data={
            "ablation": {name: asdict(s) for name, s in scores.items()},
            "survivors": [c.id for c in survivors],
        },
    )


def _false_alarms(outcomes: list[Outcome]) -> Count:
    return Count(sum(o.false_alarm for o in outcomes), len(outcomes))
