### Changed

- `scan` now answers BLOCKED (exit `10`) instead of UNKNOWN (exit `11`) when the upgrade crosses a release at which a Kubernetes component was seen not to start with a feature gate that its command line sets (`--feature-gates` in `command`/`args` of a container running its image, distribution `official_upstream`). 190 gates of `kube-apiserver`, `kube-controller-manager`, `kube-scheduler`, `kubelet` and `kube-proxy` have such a record, 950 component and gate pairs. Gates set in a configuration file or through kubeadm, and every other gate, are UNKNOWN as before.
