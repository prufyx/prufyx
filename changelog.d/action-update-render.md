### Added

- The GitHub Action has a new input, `update-render`, off by default. With `update-pr`, it renders both sides of an update pull request with the runner's `helm` for `prufyx compare`; for a raw `Deployment` or `StatefulSet` manifest it compares the base file with the same file holding the new image tag. A `prufyx` without `compare` answers `UNKNOWN`. See `cli/docs/github-action.md`.
