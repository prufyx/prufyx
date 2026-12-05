### Added

- `kindval` claims v4 with the `addon-hop` kind: an add-on chart upgraded in place between two versions under named values, with seed objects and probes, a hop run contract, decision rules, reason codes and findings. A hop is blocked only on a deterministic diagnosis; a slow or not-ready release is never a blocker on one run. A v1 or v2 results file is unchanged.
- `kindval evaluate --records DIR` writes a test record (`prufyx.io/test-record/v2`) for every decided hop claim. No subcommand runs a hop yet; a record is reference evidence from kind, and nothing in the CLI or the shipped knowledge reads one.
