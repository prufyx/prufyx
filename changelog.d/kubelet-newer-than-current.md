### Fixed

- `scan`, `plan` and the component configuration check no longer pass when a declared kubelet is on a newer minor than the control plane you run now (`--from`). The answer is UNKNOWN, or BLOCKED where something else already blocks; `scan` and the check name both versions (with `--format json` the check writes that sentence to standard error). Declare the kubelet versions your nodes run now, not the ones you plan.
