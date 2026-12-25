### Added

- `prufyx compare` reads the installed and the proposed manifests and says what the step would break, as BLOCKED or UNKNOWN with the number of checks done. See `cli/docs/render-compare.md`. When nothing was compared, `--fail-on blocked` does not give exit 0.
