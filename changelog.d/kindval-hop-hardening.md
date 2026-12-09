### Changed

- `kindval` hop runs and test records refuse an `architecture` or `containerRuntimeVersion` outside a closed shape, and hop results refuse unbounded or unredacted not-ready, rejection and seed-object names and malformed `crds.removed`/`crds.leftover` entries.
- `kindval` refuses a seed object that names a member twice or names `apiVersion`, `kind`, `metadata`, `after`, `metadata.name` or `metadata.namespace` in another case, and a hop run file that names a member twice or holds data after the run.
- `kindval evaluate --records` creates each record file only when none of its name exists, and removes the files it wrote when a write fails midway.
- `addon-hop` results that agree within each line but differ across lines are `undetermined` with the new reason `lines-disagree`; `possible-timing` stays for results of one line that disagree. A claim whose every result is stale or in the future reports no `nodeImageDigest`.
