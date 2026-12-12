# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-12

### Added

- A toy inbox and document assistant with six fake tools and a one-method model adapter.
- Two deterministic mock models: worst case, and one that respects content marks perfectly.
- Five defence layers with separate switches: marking, detector, tool policy with taint tracking,
  human confirmation, and output checks.
- A synthetic benchmark of 48 attacks in six categories and 32 harmless tasks, split into
  development and held-out.
- An ablation report with Wilson intervals, results by category, and bounds for the model and the
  human.
- Fixes from a review before release, with each reported string kept as a test. The grants parser
  took "the email from x" as permission to send to x, and missed some forms of "don't". The output
  layer read the host of some malformed links differently from a browser. The judge reused the
  defences' parsers and could not see their mistakes. None of this changed the benchmark numbers,
  so the benchmark did not cover it.
- `injectlab demo`, `injectlab eval` and `injectlab cases`.
- A beginner's build guide, a threat model, the design rule, the method, and a guide to testing your
  own model.
