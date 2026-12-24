### Fixed

- `scan` no longer answers `STEPWISE_PASS` for an upgrade that the project does not allow in one step, such as Longhorn or Crossplane across two minor releases, or Velero 1.19 from below 1.18. It says first that the direct step is not allowed, what to go through, and names the source. No finding and no exit code changes.
