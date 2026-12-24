### Changed

- `scan` now answers BLOCKED (exit `10`) for a removed command-line option or feature gate with a recorded refusal that is written in kubeadm `extraArgs` (`ClusterConfiguration`, `InitConfiguration`, `JoinConfiguration`; map and list forms), when the upgrade crosses the removal, the distribution is `official_upstream` and no cluster configuration names another image registry or build.
- `scan` now names the removed feature gates set in `featureGates` of a `KubeletConfiguration` or `KubeProxyConfiguration`, and the removed options and gates of k3s and RKE2 configuration files (`kube-apiserver-arg`, `kubelet-arg` and the like). They stay UNKNOWN, except the k3s settings of the entry on k3s configuration files.
