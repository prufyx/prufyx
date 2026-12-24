### Changed

- Change of released behaviour: nothing read is never a green check. When
  nothing of the input was read or checked (only unrendered templates, only
  files that are not manifests, only objects no check covers, or no targeted
  component that is checked), `scan --fail-on blocked` now exits `11` instead of
  `0`, and the GitHub Action fails the step under `fail-on: blocked`. Only
  `none` lets it pass. The JSON report marks it with `summary.nothingChecked`;
  a consumer that validates reports against the earlier schema, which allows no
  other field in `summary`, refuses a marked report.
