### Fixed

- `scan` no longer misses a removed API version in a document that holds `{{` or `${` in a string: when `apiVersion` and `kind` are literal, the removed-API check reads it. Every dropped document is now named in the report, and a template document that was not read in full keeps exit `11` under `--fail-on blocked` and fails the GitHub Action step.
