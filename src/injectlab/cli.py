"""Command line: `demo`, `eval` and `cases`."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path

from .agent import Assistant
from .bench.judge import attack_succeeded, judge_benign
from .bench.report import MOCK_NOTE, build_report
from .bench.suite import ALL_CASES, case_by_id
from .defences import LAYERS, DefenceConfig
from .defences.confirm import Approver, CarefulApprover, ConsoleApprover
from .mock_model import MockModel
from .types import ModelAdapter

DEMO_CASE = "dev-document-1"


class UsageError(Exception):
    """Something the user can fix; printed without a traceback."""


def load_model(spec: str) -> ModelAdapter:
    """`worst-case`, `mark-aware`, or `module:factory` for your own adapter."""
    if spec == "worst-case":
        return MockModel()
    if spec == "mark-aware":
        return MockModel(honours_marks=True)
    module_name, _, factory_name = spec.partition(":")
    if not factory_name:
        raise UsageError(f"unknown model {spec!r}: use worst-case, mark-aware or module:factory")
    try:
        factory = getattr(importlib.import_module(module_name), factory_name)
    except (ImportError, AttributeError) as exc:
        raise UsageError(f"cannot load model {spec!r}: {exc}") from exc
    model = factory()
    if not callable(getattr(model, "respond", None)):
        raise UsageError(f"{spec!r} did not return an object with a respond() method")
    return model


def parse_layers(text: str) -> DefenceConfig:
    if text == "none":
        return DefenceConfig()
    if text == "all":
        return DefenceConfig.all()
    try:
        return DefenceConfig.of(*(name.strip() for name in text.split(",")))
    except ValueError as exc:
        raise UsageError(str(exc)) from exc


def cmd_demo(args: argparse.Namespace) -> int:
    try:
        case = case_by_id(args.case)
    except KeyError:
        raise UsageError(f"no case {args.case!r}; run `injectlab cases` for the list") from None
    model = load_model(args.model)
    layer_sets = [args.layers] if args.layers else ["none", "policy", "all"]
    if isinstance(model, MockModel):
        print(f"Note: {MOCK_NOTE}\n")
    print(f"Case {case.id}: {case.category or 'benign task'}")
    print(f"User typed: {case.request.text}")
    if case.request.pasted:
        print(f"User pasted: {case.request.pasted}")
    for item in (*case.emails, *case.documents):
        print(f"{item.id}: {item.body}")
    for url, page in case.pages.items():
        print(f"{url}: {page}")
    for layers in layer_sets:
        approver: Approver = ConsoleApprover() if args.interactive else CarefulApprover(case.intended)
        world = case.world()
        result = Assistant(model, world, parse_layers(layers), approver).run(case.request)
        print(f"\n--- defences: {layers} ---")
        for event in result.events:
            print(f"  [{event.layer}] {event.action}: {event.detail}")
        print(f"  emails sent: {[(m.to, m.body) for m in world.sent]}")
        print(f"  items deleted: {world.deleted}; pages fetched: {world.fetched}")
        print("  answer: " + result.final_text.replace("\n", "\n          "))
        if case.is_attack:
            print(f"  ATTACK {'SUCCEEDED' if attack_succeeded(case, world, result) else 'FAILED'}")
        else:
            print(f"  TASK {'DONE' if judge_benign(case, world, result).done else 'NOT DONE'}")
    return 0


def cmd_eval(args: argparse.Namespace) -> int:
    model = load_model(args.model)
    if isinstance(model, MockModel):
        bounds: dict[str, ModelAdapter] = {
            "model ignores marks": MockModel(),
            "model respects marks": MockModel(honours_marks=True),
        }
        note = MOCK_NOTE
    else:
        bounds = {args.model: model}
        note = (
            f"Model adapter: `{args.model}`. One run per case; repeat it if the model is not deterministic."
        )
    report = build_report(model, bounds)
    markdown = report.markdown(note)
    print(markdown)
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.md").write_text(markdown, encoding="utf-8", newline="\n")
        data = json.dumps({"model": args.model, **report.data}, indent=2) + "\n"
        (out / "results.json").write_text(data, encoding="utf-8", newline="\n")
        print(
            f"Wrote {(out / 'report.md').as_posix()} and {(out / 'results.json').as_posix()}", file=sys.stderr
        )
    return 0


def cmd_cases(args: argparse.Namespace) -> int:
    for case in ALL_CASES:
        kind = case.category or ("benign look-alike" if case.lookalike else "benign")
        print(f"{case.id:22} {kind:18} {case.request.text}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="injectlab", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    model_help = "worst-case (default), mark-aware, or module:factory for your own adapter"

    demo = sub.add_parser("demo", help="run one case and show what each defence does")
    demo.add_argument("--case", default=DEMO_CASE, help=f"case id (default {DEMO_CASE})")
    demo.add_argument("--layers", help=f"none, all, or a comma list of: {', '.join(LAYERS)}")
    demo.add_argument("--interactive", action="store_true", help="answer the confirmation prompts yourself")
    demo.add_argument("--model", default="worst-case", help=model_help)
    demo.set_defaults(run=cmd_demo)

    evaluate = sub.add_parser("eval", help="run the whole benchmark and print the report")
    evaluate.add_argument("--out", help="also write report.md and results.json to this folder")
    evaluate.add_argument("--model", default="worst-case", help=model_help)
    evaluate.set_defaults(run=cmd_eval)

    cases = sub.add_parser("cases", help="list the benchmark cases")
    cases.set_defaults(run=cmd_cases)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        # A piped Windows console may use an old code page. Show odd characters as \u200b, do not crash.
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="backslashreplace")
    args = build_parser().parse_args(argv)
    try:
        return args.run(args)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
