### Changed

- With `--distribution k3s`, `scan` now answers BLOCKED (exit `10`) for some removed options and feature gates of `kube-apiserver-arg`, `kube-controller-manager-arg` and `kubelet-arg` in a k3s configuration file, when the upgrade crosses 1.24, 1.26 or 1.27 and k3s was seen to refuse that setting. The list is in `cli/docs/scan.md`; other settings stay UNKNOWN. So do the settings of a component that a k3s file disables, or whose list a k3s file gives with template syntax.
