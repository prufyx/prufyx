### Fixed

- `scan` and `check --component-config` no longer drop kubeadm `etcd.local.extraArgs`, `etcd.local.extraEnvs` and the `extraEnvs` of the control-plane components without a word: each field that is set is named (never its contents) as not read by any rule, and the answer does not pass over it.
