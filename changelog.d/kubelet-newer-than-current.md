### Fixed

- `scan` and the component configuration check no longer pass when a declared kubelet is on a newer minor than the control plane you run now (`--from`). The answer is UNKNOWN, or BLOCKED where something else already blocks; `scan` and the human-readable output of the check name both versions. Declare the kubelet versions your nodes run now, not the ones you plan.
