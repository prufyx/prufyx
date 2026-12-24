# Check a removed-setting row yourself

`scan` blocks on a removed option or feature gate only where the program itself
was seen to refuse it. The entries are in
[kubernetes-removed.json](../internal/scanrun/data/kubernetes-removed.json).
This page shows how to repeat one. You need Docker and no cluster: every start
below has no network.

## What "seen" means

Each entry that blocks was started as two separate runs on two machines, one
`linux/amd64` and one `linux/arm64`. In both runs the older release took the
setting and went on past reading its options, and the newer release refused to
start and named the setting. For a feature gate, one run gave each name one
value (`true`, or `false` for a few) and the other gave both, so a gate set to
`false` usually rests on one of the two runs. The date in the entry is the day
of the runs. A start like this tests how the program reads its options; it does
not test a working cluster.

## From a row to a command

| In the row | In the command |
| --- | --- |
| `seen[].component` | the image and the program name, for example `kube-controller-manager` |
| `seen[].accepted` | the release that takes the setting, image tag `v<accepted>` |
| `seen[].refused` | the release that refuses it, image tag `v<refused>` |
| `seen[].name` (carrier `flag`) | the option, `--<name>=<value>` |
| `names[]` (carrier `feature-gate`) | the gate, `--feature-gates=<gate>=true`; one `seen` entry covers every name of the row for its component |
| `seen[].message` | the refusal to look for; `NAME` and `VALUE` stand for the gate and its value |
| `distributionSeen[]` | the same for k3s: `distribution`, the option or gate in `name`, a gate's `value` |

The control plane images are `registry.k8s.io/<component>:v<release>`. Each
check below ends with the same three commands: wait for the program to stop,
read the last lines of its log, remove the container. Repeat the check with the
tag of the other release.

## An option

The row for `pod-eviction-timeout` of `kube-controller-manager`: taken by
1.26.15, refused by 1.27.0.

```sh
docker run -d --name row-check --network none --cap-drop ALL --security-opt no-new-privileges registry.k8s.io/kube-controller-manager:v1.26.15 kube-controller-manager --pod-eviction-timeout=5m
docker wait row-check
docker logs --tail 3 row-check
docker rm row-check
```

1.26.15 reads the option and fails only later, for lack of a cluster:
`invalid configuration: no configuration has been provided`. With
`v1.27.0` in place of `v1.26.15` the log has
`Error: unknown flag: --pod-eviction-timeout`.

## A feature gate

The row for `CSIMigration` of `kube-controller-manager`, the same two releases:

```sh
docker run -d --name row-check --network none --cap-drop ALL --security-opt no-new-privileges registry.k8s.io/kube-controller-manager:v1.26.15 kube-controller-manager --feature-gates=CSIMigration=true
docker wait row-check
docker logs --tail 3 row-check
docker rm row-check
```

1.26.15 ends with the same missing-configuration message. 1.27.0 ends with
`unrecognized feature gate: CSIMigration`.

For `kube-apiserver` leave out `--cap-drop ALL`: its binary carries a file
capability. Without a network 1.25.16 then takes `--logtostderr=true` and
stops at `Unable to find suitable network address`, and 1.26.0 says
`Error: unknown flag: --logtostderr`.

## The kubelet

There is no kubelet image in `registry.k8s.io`. The entries were measured with
the kubelet inside the `kindest/node` image of each release; the commands below
use the official release binary, which needs a Debian base. Use `amd64` in
place of `arm64` on an x86 machine; these commands were run on `arm64`.

```sh
curl -fsSL -o kubelet-1.25.16 https://dl.k8s.io/release/v1.25.16/bin/linux/arm64/kubelet
curl -fsSL -o kubelet-1.26.15 https://dl.k8s.io/release/v1.26.15/bin/linux/arm64/kubelet
chmod 0755 kubelet-1.25.16 kubelet-1.26.15
docker run -d --name row-check --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 65534 -v "$PWD/kubelet-1.25.16:/kubelet:ro" debian:12-slim /kubelet --logtostderr=true
docker wait row-check
docker logs --tail 3 row-check
docker rm row-check
```

1.25.16 warns that `--logtostderr` is deprecated and fails later, at
`mkdir /var/lib/kubelet: read-only file system`. With `kubelet-1.26.15` the log
ends with `failed to parse kubelet flag: unknown flag: --logtostderr`.

## k3s with a configuration file

The `distributionSeen` entry for `logtostderr` of `kube-apiserver` on k3s. The
file [k3s-config.yaml](../testdata/row-check/k3s-config.yaml) holds:

```yaml
kube-apiserver-arg:
  - logtostderr=true
```

Run from the root of a clone of this repository:

```sh
docker run -d --name row-check --init --network none --cap-drop ALL --security-opt no-new-privileges -v "$PWD/cli/testdata/row-check/k3s-config.yaml:/etc/rancher/k3s/config.yaml:ro" rancher/k3s:v1.25.16-k3s4 server --disable-agent --disable-cloud-controller --node-ip 127.0.0.1 --advertise-address 127.0.0.1 --flannel-backend none
```

1.25.16 stays up. Wait a minute, then read the log with `docker logs row-check`
and search it for `logtostderr`: it warns that the option is deprecated. Remove
the container with `docker rm -f row-check`. Then start the next release:

```sh
docker run -d --name row-check --init --network none --cap-drop ALL --security-opt no-new-privileges -v "$PWD/cli/testdata/row-check/k3s-config.yaml:/etc/rancher/k3s/config.yaml:ro" rancher/k3s:v1.26.15-k3s1 server --disable-agent --disable-cloud-controller --node-ip 127.0.0.1 --advertise-address 127.0.0.1 --flannel-backend none
docker wait row-check
docker logs --tail 3 row-check
docker rm row-check
```

The log ends with `Error: unknown flag: --logtostderr`.
