# Roadmap

What we plan to add next, roughly in order.

## Next

- **A held-out split by somebody else.** The most useful improvement. One author wrote the detector
  and both splits.
- **Task success under attack.** Today we score attacks by whether they win. We also want to know
  whether the user's own task still got done while the attack was being stopped.
- **Grants from structured input.** Pass recipients and ids as fields, next to the typed text, and
  drop the sentence patterns.

## Later

- **Per-value taint.** Track which argument came from which source, not only whether the whole
  context is tainted. That should give back some of the tasks the policy refuses.
- **Split reader and planner.** One model call reads untrusted text and has no tools. Another plans
  and never sees the raw text.
- **Memory that carries taint** between runs.
- **Source display.** Show each claim next to where it came from, as a partial answer to tampering.

## Not planned

- A collection of jailbreaks, or anything that searches for new ones automatically.
- Attacks against named products or live systems.
- A leaderboard of real models. Results depend on the date, the settings and the prompts.
