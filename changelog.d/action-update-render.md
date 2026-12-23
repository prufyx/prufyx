### Added

- The GitHub Action has a new input, `update-render`, off by default. With `update-pr`, it renders both sides of an update pull request with the runner's `helm` for `prufyx compare`. A released program has no `compare`, so the step answers `UNKNOWN`. See `cli/docs/github-action.md`.
