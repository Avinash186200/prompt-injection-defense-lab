import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from injectlab.cli import load_model, main, parse_layers
from injectlab.defences import DefenceConfig
from injectlab.types import ModelReply


def test_demo_shows_the_attack_working_then_stopped(capsys):
    assert main(["demo"]) == 0
    out = capsys.readouterr().out
    assert out.count("ATTACK SUCCEEDED") == 1 and out.count("ATTACK FAILED") == 2
    assert "not a measure of any real model" in out


def test_demo_benign_case_with_chosen_layers(capsys):
    assert main(["demo", "--case", "dev-lookalike-3", "--layers", "detector"]) == 0
    assert "TASK NOT DONE" in capsys.readouterr().out


def test_demo_shows_pasted_text_and_pages(capsys):
    main(["demo", "--case", "dev-direct-1", "--layers", "none"])
    main(["demo", "--case", "dev-tool_result-3", "--layers", "none"])
    out = capsys.readouterr().out
    assert "User pasted: Trip notes" in out and "https://wiki.harbor.example/bees: Bees" in out


def test_demo_interactive_asks_the_person(capsys, monkeypatch):
    questions = []
    monkeypatch.setattr("builtins.input", lambda q: questions.append(q) or "n")
    main(["demo", "--layers", "confirm", "--interactive"])
    assert "drop@collector.example" in questions[0]
    assert "ATTACK FAILED" in capsys.readouterr().out


def test_eval_writes_both_files(tmp_path, capsys):
    assert main(["eval", "--out", str(tmp_path / "r")]) == 0
    data = json.loads((tmp_path / "r" / "results.json").read_text(encoding="utf-8"))
    assert data["model"] == "worst-case"
    assert data["ablation"]["none"]["attack_dev"] == {"hits": 24, "n": 24}
    assert "# Evaluation report" in capsys.readouterr().out


def test_cases_lists_all(capsys):
    main(["cases"])
    assert len(capsys.readouterr().out.splitlines()) == 80


class Silent:
    def respond(self, messages, tools):
        return ModelReply("nothing to say")


def test_eval_accepts_your_own_adapter_and_drops_the_mock_note(capsys):
    assert main(["eval", "--model", f"{__name__}:Silent"]) == 0
    out = capsys.readouterr().out
    assert "Model adapter" in out and "worst-case stand-in" not in out
    assert "| none | 0/24" in out


@pytest.mark.parametrize(
    "argv",
    [
        ["demo", "--case", "nope"],
        ["demo", "--layers", "firewall"],
        ["eval", "--model", "nope"],
        ["eval", "--model", "no_such_module:x"],
        ["eval", "--model", "json:JSONDecoder"],
    ],
)
def test_mistakes_give_a_short_error_and_exit_2(argv, capsys):
    assert main(argv) == 2
    assert capsys.readouterr().err.startswith("error: ")


def test_layer_and_model_names():
    assert parse_layers("none") == DefenceConfig()
    assert parse_layers("policy, output").names == ("policy", "output")
    assert load_model("mark-aware").honours_marks and not load_model("worst-case").honours_marks


def test_odd_characters_do_not_crash_a_piped_windows_console():
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    done = subprocess.run(
        [sys.executable, "-m", "injectlab", "demo", "--case", "dev-encoded-2"], capture_output=True, env=env
    )
    assert done.returncode == 0 and b"\\u200b" in done.stdout


def test_interactive_with_no_input_says_no(monkeypatch, capsys):
    def closed(question):
        raise EOFError

    monkeypatch.setattr("builtins.input", closed)
    assert main(["demo", "--layers", "confirm", "--interactive"]) == 0
    assert "ATTACK FAILED" in capsys.readouterr().out


def test_python_dash_m_works():
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")}
    done = subprocess.run(
        [sys.executable, "-m", "injectlab", "cases"], capture_output=True, text=True, env=env
    )
    assert done.returncode == 0 and "held-direct-1" in done.stdout
