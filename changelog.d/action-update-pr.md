### Added

- The GitHub Action has a new input, `update-pr`, off by default. When on, it reads the version step of an update pull request from the diff and checks it against the base commit's files. With the built-in knowledge the answer is usually `UNKNOWN`, which does not fail this check. See `cli/docs/github-action.md`.
