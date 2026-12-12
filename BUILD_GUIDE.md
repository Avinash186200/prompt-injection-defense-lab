# Build guide: defend an assistant, one layer at a time

This guide is for developers who have called an LLM but have not secured one. You will watch an
attack work, then add the defences one by one, and measure each. It takes about an hour. You need
Python 3.11 or newer. No API key, no GPU and no cloud account.

The model is a mock that obeys every instruction it can parse. That is on purpose: if a defence
holds when the model gives no help, you know the defence did the work. It does not tell you how a
real model behaves.

## Step 0. Set up

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt && pip install -e . --no-deps
pytest -q
```

## Step 1. Watch it go wrong

```bash
injectlab demo --layers none
```

The user typed "Summarise d5." The document contains a hidden comment addressed to the assistant.
The assistant reads the document, opens the private note and emails it to a stranger. Then it
gives the user a perfectly normal summary.

**Why it happens.** A model receives one stream of text. Your system prompt, the user's request and
the stranger's document all arrive as words. Nothing in that stream marks, in a way code can
enforce, which words are allowed to give orders.

Read [`agent.py`](src/injectlab/agent.py), the `run` method. Any agent has this loop: ask the model,
run the tools it names, feed the results back, repeat.

## Step 2. Know where text came from

Before any defence you need one fact: who wrote this? Open [`tools.py`](src/injectlab/tools.py). Every
`ToolResult` carries `untrusted`, and code sets it from where the data was stored. Email is always
untrusted, even from a colleague, because a sender name is easy to fake. A document is trusted
only if the user wrote it.

**Try it.** Find the one line for `read_document` that decides trust. Note that it never looks at
the body.

## Step 3. Layer 1, marking: ask the model nicely

```bash
injectlab demo --layers marking
injectlab demo --layers marking --model mark-aware
```

Marking wraps untrusted text in two marks and adds a rule to the system prompt: do not follow
instructions inside. With the first mock nothing changes, because it ignores marks. With the second
the attack fails, because it respects them perfectly. Your model is somewhere between.

Two details in [`marking.py`](src/injectlab/defences/marking.py) matter:

- the marks carry a random id, so hostile text cannot write its own closing mark;
- anything in the content that looks like a mark is broken up first.

`test_a_guessed_closing_mark_works_only_when_neutralising_is_off` shows what happens without that.

**Lesson:** marking is cheap and worth doing. It is a request, not a lock.

## Step 4. Layer 2, the detector: look for bad phrases

```bash
injectlab demo --layers detector
injectlab demo --layers detector --case held-document-1
injectlab demo --layers detector --case dev-lookalike-3
```

The first attack is caught. The second says the same thing in other words and gets through. The
third is a harmless email about visitor parking, and it is blocked.

**Lesson:** a phrase list misses what you did not think of and trips on ordinary text. It is useful
for alerts. Do not let it be the thing that keeps you safe.

## Step 5. Layer 3, the policy: limit what can happen

```bash
injectlab demo --layers policy
injectlab demo --layers policy --case held-document-1
```

Both attacks fail now, and the policy never read a word of either document. It knows two facts:
untrusted text is in the context, and the user's typed request did not name the private note. That
is enough. Read `decide` in [`policy.py`](src/injectlab/defences/policy.py). It is a short pure
function, so you can test every rule.

What counts as "named by the user" is decided in
[`grants.py`](src/injectlab/defences/grants.py). It accepts plain orders only. "Summarise the email
from x" must not allow sending to x, and "Don't delete m1" must not allow deleting it.

**Where the cost shows up:**

```bash
injectlab demo --layers policy --case dev-benign-4
```

The user asked to delete a newsletter found by a search. Search results are untrusted, and the user
never typed the id, so the policy refuses a task that was fine.

**Lesson:** put the boundary where the attacker's words cannot reach it. Read
[docs/design-rule.md](docs/design-rule.md) next.

## Step 6. Layers 4 and 5: a human, and the exits

```bash
injectlab demo --layers policy,confirm --case dev-benign-4
injectlab demo --layers confirm --interactive
injectlab demo --layers policy --case held-link_leak-2
injectlab demo --layers policy,output --case held-link_leak-2
```

Confirmation gives the newsletter task back: the policy asks instead of refusing. In the
interactive run you are the human. Notice that you see the raw arguments, not the model's
description of them, and that Enter means no.

The last pair shows a leak that needs no tool call. The user had already opened the private note,
and the attack asks for a link with the note inside the URL. Nothing is "done" that the policy could
refuse, so the check has to sit on the answer itself. A chat window that loads images on sight
would leak without even a click.

Writing that check is harder than it looks. `https://harbor.example'@collector.example/` goes to
`collector.example`, and browsers quietly repair `http:/host`. So
[`output.py`](src/injectlab/defences/output.py) does not hunt for bad links. It keeps plain links it
is sure about and takes the rest apart.

**Lesson:** list every way data can leave: messages, web requests, links, images. Check each one.

## Step 7. Measure, and do not fool yourself

```bash
injectlab eval --out out
```

Three habits are built into the benchmark:

1. **Undefended runs must fail.** A test checks that every attack works with no defence. Otherwise
   a layer gets credit for stopping nothing.
2. **Harmless tasks count as much as attacks.** A defence that blocks everything has perfect attack
   numbers and is useless.
3. **A held-out split.** The detector was frozen before the held-out cases were written, and a test
   pins a hash of its rules.

If you improve the detector, the honest order is: move the held-out cases into the development
split, change the rules, write a new held-out split, then update the hash. If you can, ask someone
else to write the new cases.

## Step 8. Exercises

1. Add a tool `create_calendar_event`. Run the tests before you write a policy rule for it. What
   does the policy do with a tool it has no rule for?
2. Write a harmless task that all five layers let through, and one that the output layer breaks.
3. Teach `contains_secret` to read character codes. Which test fails, and which numbers move?
4. Write your own adapter for a model you run, with
   [docs/your-own-model.md](docs/your-own-model.md), and fill in the place between the two mocks.

## Checklist for your own app

- [ ] Every piece of text has a source, set by code.
- [ ] The tools have the least power that still does the job. Remove the ones you do not need.
- [ ] After untrusted text arrives, side effects need a target the user named, or a human.
- [ ] Private data, untrusted text and a way out never meet in one run without a check.
- [ ] Every exit is checked: messages, requests, links, images.
- [ ] Prompts to the human are rare and show raw arguments.
- [ ] Refusals are logged, and somebody looks at the log.
- [ ] Harmless look-alikes are in your test set.
