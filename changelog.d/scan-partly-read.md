### Fixed

- `scan` no longer misses a removed API version in a document that holds `{{` or `${` in a string: when `apiVersion` and `kind` are literal, the removed-API check reads it. Every dropped document is now named in the report and keeps the verdict from PASS. Under `--fail-on blocked` and in the GitHub Action, a partly read document does not change the exit code; a template document or file that is not read keeps exit `11` and fails the step. A scan whose only documents are partly read checked nothing of the input, so it keeps exit `11` too.
