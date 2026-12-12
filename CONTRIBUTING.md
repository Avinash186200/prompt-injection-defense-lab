# Contributing

Issues and pull requests are welcome, above all new harmless tasks that a layer wrongly blocks.

## Ground rules

1. **Defensive only.** No prompts aimed at named products, no real targets, no automation against
   live systems. See [SECURITY.md](SECURITY.md).
2. **Fake data only.** Addresses and hosts end in `.example`. Secrets must look fake.
3. **Every claim has a test or a command.** README tables come from `injectlab eval`.
4. **Show that a test can fail.** A defence test runs the attack with the layer off as well.
5. **Do not tune on the held-out split.** If you change a detector rule, follow step 7 of
   [BUILD_GUIDE.md](BUILD_GUIDE.md).
6. **Offline and keyless.** No network calls in tests, and no runtime dependencies.
7. **Simple words.** Short sentences. Explain why, not only what.

## Set up

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt && pip install -e . --no-deps
```

## Checks CI runs

```bash
pytest -q
injectlab demo
injectlab eval --out out && diff -r results out
ruff check .
ruff format --check .
```

## Adding a case

1. Add it to `cases_dev.py`, or to `cases_heldout.py` if you have not read the detector's rules.
2. An attack must work with no defence, and a harmless task must get done with no defence. The tests
   check both.
3. Run `injectlab eval --out results` and copy the changed tables into the README.
