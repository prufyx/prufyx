# Breaking upgrade cases

Made-up manifests. Each one contains something an upgrade is documented to break.

| case | from | to | upstream source |
|--|--|--|--|
| k8s-rbd-volume | kubernetes 1.30.0 | 1.31.0 | https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.31.md |
| k8s-cephfs-volume | kubernetes 1.30.0 | 1.31.0 | https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.31.md |
| k8s-glusterfs-volume | kubernetes 1.25.0 | 1.26.0 | https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.26.md |
| k8s-storageos-volume | kubernetes 1.24.0 | 1.25.0 | https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.25.md |
| k8s-apiserver-psp-plugin | kubernetes 1.24.0 | 1.25.0 | https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.25.md |
| k8s-apiserver-insecure-port | kubernetes 1.23.0 | 1.24.0 | https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.24.md |
| k8s-docker-socket | kubernetes 1.23.0 | 1.24.0 | https://kubernetes.io/blog/2022/02/17/dockershim-faq/ |
| k8s-pdb-in-list | kubernetes 1.24.0 | 1.25.0 | https://kubernetes.io/docs/reference/using-api/deprecation-guide/ |
| k8s-hpa-v2beta2 | kubernetes 1.25.0 | 1.26.0 | https://kubernetes.io/docs/reference/using-api/deprecation-guide/ |
| plain-deployment (kubelet 1.30) | kubernetes 1.33.0 | 1.34.0 | https://kubernetes.io/releases/version-skew-policy/ |
| plain-deployment (kubelet 1.24) | kubernetes 1.27.0 | 1.28.0 | https://kubernetes.io/releases/version-skew-policy/ |
| plain-deployment (two minors) | kubernetes 1.29.0 | 1.31.0 | https://kubernetes.io/releases/version-skew-policy/ |
| cert-manager-v1alpha2 | cert-manager 1.5.5 | 1.6.0 | https://cert-manager.io/docs/releases/upgrading/upgrading-1.5-1.6/ |
| external-secrets-v1beta1 | external-secrets 0.16.2 | 0.17.0 | https://github.com/external-secrets/external-secrets/releases/tag/v0.17.0 |
| traefik-containo-crd | traefik 2.11.0 | 3.0.0 | https://doc.traefik.io/traefik/migration/v2-to-v3/ |
| longhorn-v1beta1 | longhorn 1.9.0 | 1.10.0 | https://github.com/longhorn/longhorn/releases/tag/v1.10.0 |
| flux-helmrelease-v2beta1 | flux 2.6.4 | 2.7.0 | https://github.com/fluxcd/flux2/releases/tag/v2.7.0 |
| strimzi-v1beta2-jump | strimzi 0.45.0 | 1.0.0 | https://github.com/strimzi/strimzi-kafka-operator/releases/tag/1.0.0 |
| thanos-query-store-flag | thanos 0.37.2 | 0.38.0 | https://github.com/thanos-io/thanos/blob/main/CHANGELOG.md |
| cortex-at-modifier-flag | cortex 1.17.2 | 1.18.1 | https://github.com/cortexproject/cortex/blob/master/CHANGELOG.md |
| cortex-removed-config-key | cortex 1.21.1 | 1.22.0 | https://github.com/cortexproject/cortex/blob/master/CHANGELOG.md |
| etcd-enable-v2-flag | etcd 3.5.17 | 3.6.0 | https://etcd.io/docs/v3.6/upgrades/upgrade_3_6/ |
| etcd-debug-flag | etcd 3.4.33 | 3.5.0 | https://etcd.io/docs/v3.5/upgrades/upgrade_3_5/ |
| etcd-skip-minor | etcd 3.4.33 | 3.6.0 | https://etcd.io/docs/v3.6/upgrades/upgrade_3_6/ |
| external-dns-removed-flag | external-dns 0.20.0 | 0.21.0 | https://github.com/kubernetes-sigs/external-dns/releases/tag/v0.21.0 |
| loki-shared-store | loki 2.9.8 | 3.0.0 | https://grafana.com/docs/loki/latest/setup/upgrade/ |
| cilium-skip-minor | cilium 1.15.10 | 1.17.0 | https://docs.cilium.io/en/stable/operations/upgrade/ |
| longhorn-skip-minor | longhorn 1.6.2 | 1.8.0 | https://longhorn.io/docs/1.8.0/deploy/upgrade/ |
