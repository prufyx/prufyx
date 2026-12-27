# Kubernetes component configuration check

This route is built to check local Kubernetes component configuration against
reviewed rules for settings a Kubernetes minor release removed: command-line
flags, feature gates, component configuration file versions and values,
admission plugins, in-tree cloud providers, and a small set of
pod-specification fields (in-tree volume sources, alpha seccomp annotations,
static-pod API references). In this release those checks are not enabled: the
route decides the version skew of the kubelet from the kubelet versions you
declare, and the `human` report says "removed-flag, plugin and feature-gate
checks are not enabled for kubernetes components in this release".
It never contacts a cluster or runs a component. It reads only the local files
you list, keeps none of their paths, argument values or contents, and evaluates
only rules that a maintainer has published for the minor line the transition
crosses. With no published rule for that line the result is `UNKNOWN`.

```sh
prufyx check cncf --project kubernetes --component-config selection.yaml \
  --from 1.23.17 --to 1.24.0 --distribution official_upstream \
  --now "$(date -u +%Y-%m-%dT%H:%M:%SZ)" [--component-config-digest SHA256] \
  [--format human|json]
```

Exit codes follow every other check: `10` when a reviewed rule is `BLOCKED`,
`0` when every evaluated rule is `PASS`, `11` when anything stays `UNKNOWN`
(including when no rule exists for the transition, and, when the result would
otherwise be 0, when a kubeadm `ClusterConfiguration` sets a field that no
rule reads, such as `etcd.local.extraArgs` or an `extraEnvs` field), `2` for
invalid input and `3` for an integrity failure. The aggregate whole-upgrade
assessment is always `UNKNOWN`.

## Selection document

The selection document and every file it names must be regular files with
an owner-only mode (`0600` or stricter, for example `0400`), at most 1 MiB each, named by absolute, clean paths with no
symbolic link. JSON is accepted wherever YAML is.

```yaml
apiVersion: prufyx.io/kubernetes-component-config/v1alpha1
kind: ComponentConfigSelection
# Scopes whose listed sources are every source of that scope's arguments and
# configuration, on every node or instance in the target environment.
complete: [kube-apiserver, kube-controller-manager, kube-scheduler, kubelet, kube-proxy, kubeadm, static-pods, workloads]
declarations:
  linuxNodeCgroupV1: false   # optional: does any Linux node use cgroup v1?
  # minimumKubeletVersion: "1.33.2"  # optional: lowest kubelet version of any node as it runs now, x.y.z (prufyx scan: --kubelet-version-min)
  # maximumKubeletVersion: "1.34.0"  # optional, mixed fleet: highest kubelet version, x.y.z
  # kubeletNoConfigFile: true  # optional: no kubelet uses --config
  # kubeletNoConfigDir: true   # optional: no kubelet uses --config-dir
sources:
- {scope: kube-apiserver, format: pod-manifest, path: /abs/kube-apiserver.yaml, staticPod: true}
- {scope: kube-controller-manager, format: pod-manifest, path: /abs/kube-controller-manager.yaml, staticPod: true}
- {scope: kube-scheduler, format: pod-manifest, path: /abs/kube-scheduler.yaml, staticPod: true}
- {scope: kube-scheduler, format: scheduler-config, path: /abs/scheduler-config.yaml}
- {scope: kubelet, format: kubelet-env, path: /abs/kubeadm-flags.env}
- {scope: kubelet, format: kubelet-config, path: /abs/kubelet-config.yaml}
- {scope: kube-proxy, format: pod-manifest, path: /abs/kube-proxy-daemonset.yaml}
- {scope: kube-proxy, format: kube-proxy-config, path: /abs/kube-proxy-configmap.yaml}
- {scope: kubeadm, format: kubeadm-config, path: /abs/kubeadm.yaml}
- {scope: static-pods, format: pod-manifest, path: /abs/etcd.yaml}
- {scope: workloads, format: manifests, path: /abs/rendered.yaml, digest: "sha256:..."}
```

### Kubelet configuration files

On kubeadm nodes `--config` is set in the systemd drop-in
(`KUBELET_CONFIG_ARGS`), not in `kubeadm-flags.env`, so an environment file
that names no `--config` does not show that the kubelet reads no configuration
file. Facts that read kubelet configuration (the memory swap behaviour,
feature gates, `failCgroupV1`) are therefore unknown unless one of these holds:

- a `kubelet-config` source (or a KubeletConfiguration embedded in a supplied
  kubeadm document) is listed; or
- `declarations.kubeletNoConfigFile: true` states that no kubelet uses a
  configuration file; or
- the kubelet scope lists no source at all and is declared `complete`.

When the kubelet arguments name `--config-dir`, those facts are also unknown
unless at least one `kubelet-dropin` source is listed, or
`declarations.kubeletNoConfigDir: true` states that no kubelet uses a drop-in
directory. A declaration contradicted by a named `--config` or `--config-dir`,
or by a listed source, is treated as unresolved. Facts that read only
command-line options are unaffected.

A scope listed in `complete` with no sources declares that the scope has no
arguments or configuration at all, for example `kube-proxy` on a cluster that
does not run kube-proxy. Declare completeness only when it is true: it is the
one statement that lets absence become `PASS`.

A source may carry `digest` to pin its exact bytes; a mismatch is an integrity
failure. `--component-config-digest` pins the selection document itself.

| Scope | Formats |
|---|---|
| `kube-apiserver` | `pod-manifest`, `args`, `admission-config` |
| `kube-controller-manager` | `pod-manifest`, `args` |
| `kube-scheduler` | `pod-manifest`, `args`, `scheduler-config` |
| `kubelet` | `kubelet-env`, `args`, `kubelet-config`, `kubelet-dropin` |
| `kube-proxy` | `pod-manifest`, `args`, `kube-proxy-config` |
| `kubeadm` | `kubeadm-config` |
| `static-pods` | `pod-manifest` |
| `workloads` | `manifests` |

Formats:

- `pod-manifest`: one v1 Pod, or an apps/v1 DaemonSet, Deployment or
  StatefulSet. Exactly one container must have an explicit `command` whose
  first element is the component binary (`kube-apiserver` or a path ending in
  it); its remaining command and `args` are the component arguments. With
  `staticPod: true`, or under the `static-pods` scope, the manifest (a v1 Pod)
  is also a static pod for the field-level checks.
- `args`: a flat YAML or JSON list of argument strings, without the binary.
- `kubelet-env`: an environment file such as `kubeadm-flags.env`,
  `/etc/default/kubelet` or `/etc/sysconfig/kubelet`. Every assigned value is
  split on whitespace. Shell expansion (`$`, backticks, backslashes, nested
  quotes) leaves the file unresolved.
- `kubelet-config`, `kube-proxy-config`, `scheduler-config`: the component's
  configuration document, or, for the kubelet and kube-proxy, the v1 ConfigMap
  that carries it (`data.kubelet`, `data["config.conf"]`). Several documents
  may be listed.
- `kubelet-dropin`: one file of the directory named by the kubelet's
  `--config-dir`, a KubeletConfiguration fragment. List every file of the
  directory, one source each.
- `admission-config`: an AdmissionConfiguration, or a standalone webhook
  admission configuration that one of its plugins loads by `path`.
- `kubeadm-config`: kubeadm documents (`kubeadm.k8s.io` v1beta1 to v1beta4),
  optionally with embedded KubeletConfiguration and KubeProxyConfiguration, or
  the `kubeadm-config` ConfigMap. `extraArgs` and `kubeletExtraArgs` are read as
  a string map up to v1beta3 and as a `name`/`value` list from v1beta4; the
  other form for a version leaves the file unresolved. They add to the
  kube-apiserver, kube-controller-manager, kube-scheduler and kubelet scopes.
- `manifests`: rendered manifests, multi-document YAML or a v1 List. Pod
  specifications are found at any depth (Pods, workload templates, CronJob job
  templates, and custom resources that embed a pod template).

## How a result is decided

In this release the fact registry declares none of the per-setting predicates
below, from the flags to the pod-specification fields, so none of them is
evaluated and no rule decides them: the `human` report says "removed-flag,
plugin and feature-gate checks are not enabled for kubernetes components in
this release". The version-skew predicate is the one this route decides.
Each reviewed predicate yields one fact:

- **present** (rule `BLOCKED`) when any supplied source shows the removed
  setting, even if other sources are missing;
- **absent** (rule `PASS`) only when every scope the predicate reads is listed
  in `complete` and every source in those scopes was fully understood;
- **unknown** (rule `UNKNOWN`) otherwise.

A missing source is never read as absence. In particular:

- Flags are matched by long-option name after normalising `_` to `-`
  (`--flag`, `--flag=value`, `--flag value`). Every token is examined. A bare
  `--` or `-`, templating markers (`{{`, `${`), YAML anchors, aliases or custom
  tags, and keys that differ from the expected spelling only by case leave the
  source unresolved. A value containing `$(VAR)` is decided at runtime and is
  unknown.
- Feature gates are read from `--feature-gates` and from `featureGates` in
  kubelet and kube-proxy configuration. A removed gate is rejected by every
  Kubernetes component, so absence needs all five component scopes complete.
- When a component's arguments name `--config` (or the API server's
  `--admission-control-config-file`) and no configuration document was
  supplied for it, predicates over that configuration stay unknown.
- Predicates that a kubelet gate can switch back (gitRepo volumes in 1.33,
  static-pod API references in 1.34) block when the kubelet scope is
  complete and no kubelet source sets that gate to the value that switches
  the behaviour back, or to a value that cannot be read; either one anywhere
  leaves the result unknown, because the selection does not map kubelet
  settings to the nodes that run the pods. A gate set to the other value
  still blocks when the kubelet scope is complete.
- The cgroup v1 predicate (1.35) needs `declarations.linuxNodeCgroupV1`.
  `false` passes. `true` blocks when a kubelet source sets `failCgroupV1` (or
  `--fail-cgroupv1`) to true, or when the kubelet scope is complete and no
  source overrides it; it passes when every occurrence sets it to `false` and
  the kubelet scope is complete. An undeclared node fact stays unknown.
- The version-skew predicate needs `declarations.minimumKubeletVersion`, the
  lowest kubelet version of any node, written `x.y.z` (strip any distribution
  build suffix). The predicate applies to every one-minor control plane upgrade; reviewed
  rules exist for targets 1.33 to 1.37 only; on other targets a kubelet older
  than the limit still blocks (below), and nothing else about the skew is a pass
  without a declared version. The predicate is
  true when that kubelet is more than three minor versions older than `--to`
  (two below 1.25), or when the highest kubelet is newer than it, as the
  upstream version-skew policy allows. The highest kubelet is
  `declarations.maximumKubeletVersion` when you declare it (optional, `x.y.z`,
  not below the minimum, refused without the minimum), else the minimum. So a
  mixed fleet with minimum 1.34 and maximum 1.37 that targets 1.36.0 is
  unsupported, and the same fleet without the maximum is not flagged. Without
  the minimum the fact is not emitted and the rule stays `UNKNOWN`. Declare the
  versions the nodes run now: when the highest kubelet is on a newer minor than
  `--from` and the target alone does not block it, the rule stays `UNKNOWN`,
  because a kubelet must never be newer than the control plane. A kubelet older
  than the limit for `--to` blocks (exit `10`) with or without a rule under
  `--distribution official_upstream`; under any other distribution the age
  limit itself does not block: the exit is `11`, or stays `10` when a
  published rule already blocks. One exactly three minors behind (1.25 or
  newer) leaves the fact unresolved (exit `11`), because the policy also
  says "within 2 minor versions of the new API server version" before
  `kube-apiserver` is upgraded. The check says which
  (with `--format json` on standard error). With `--input`, an input that
  declares the skew unsupported blocks even where no rule of the transition
  reads it, and one that states nothing about it is never exit `0`.
  A BLOCKED result means unsupported by the upstream version-skew policy, not
  a broken cluster: kind validation showed such clusters still join and run;
  the policy gives no support for them. Limits:
  1. Mixed fleet: only the minimum and the maximum are declared; nodes in
     between are not inspected, and no node is observed.
  2. Multi-minor jumps: each published rule covers one minor pair. A jump such
     as 1.32 to 1.36 is not evaluated: every skew rule stays UNKNOWN, so
     check each minor step.
  3. The policy is minor-based and the patch level is ignored: a maximum of
     1.36.1 against a target of 1.36.0 is not newer.
  4. It does not cover mixed-version control planes, kube-proxy or kubectl.
  Source: the upstream version-skew policy
  (`content/en/releases/version-skew-policy.md` in kubernetes/website at the
  pinned commit 2f160d9ce5f5808e98eac26a1bc05e4894b0c269, lines 53-56).
- Control-plane minor skips: 28 reviewed rules, one per pair of a start line
  1.29 to 1.35 and a target line two or more lines above it up to 1.37, say
  that `kube-apiserver` must not skip minor versions when upgrading (even in
  single-instance clusters). A direct jump such as `--from 1.33.2 --to 1.37.1`
  is BLOCKED, and the next action names the order to follow (1.34, 1.35, 1.36),
  one hop at a time. The rules read the declared control plane versions only:
  no fact, no node and no highly available control plane is observed, and
  BLOCKED means outside the upstream version-skew policy, not a broken
  cluster. A patch jump inside a line and a one-minor hop are not theirs;
  pairs outside the table (a start below 1.29, a target above 1.37) stay
  UNKNOWN. They read no fact, so the generic `check cncf --project kubernetes
  --from --to` decides them; the native-input family selection does not run
  them. Source: the same upstream page, lines 189-193. The same page says in
  its upgrade-order section (lines 178-179) that kubelets are "within 2 minor
  versions" of the new API server, while lines 53-56 allow three; the kubelet
  rules above cite lines 53-56.
- `--distribution` other than `official_upstream` keeps every fact unknown:
  vendor builds may keep removed settings.

### Supplying kubelet versions (version-skew evidence)

Two routes decide the kubelet skew rule from versions you declare: `prufyx scan`
and `check cncf --project kubernetes --component-config`. `assess` has no
kubelet version flags. Prufyx never contacts a cluster and does not collect
kubelet versions, so you read them yourself and declare only what is true.

Read the kubelet versions, for example from the `KUBELET VERSION` column of
`kubectl get nodes` (or each node's `kubelet --version`). Take the lowest and
the highest version in the fleet and write each as `x.y.z`, without a `v`
prefix or a distribution build suffix.

Route A: `prufyx scan`. Pass `--kubelet-version-min X.Y.Z` and, for a mixed
fleet, `--kubelet-version-max X.Y.Z`, or set `declarations.kubernetes.minimumKubeletVersion`
and `declarations.kubernetes.maximumKubeletVersion` in `prufyx.yaml`. A flag
overrides the same key in the file. A maximum needs a minimum and is not below
it; any other value is a usage error (exit 2). The versions are applied to every
hop of the plan. Without the minimum every hop is a `DECLARATION_MISSING` gap,
with or without a published rule. See [scan.md](scan.md#declared-kubelet-versions) and
[scan-config.md](scan-config.md).

Route B: `check cncf --component-config`, below.

1. Put them in the selection document, together with at least one source and a
   `complete:` list (the document is not valid without a source):

   ```yaml
   apiVersion: prufyx.io/kubernetes-component-config/v1alpha1
   kind: ComponentConfigSelection
   complete: [kubelet]
   declarations:
     minimumKubeletVersion: "1.33.2"
     maximumKubeletVersion: "1.34.1"   # optional; omit when all nodes match
   sources:
   - {scope: kubelet, format: kubelet-config, path: /abs/kubelet-config.yaml}
   ```

2. Save it as an absolute path with mode `0600`, then run:

   ```sh
   prufyx check cncf --project kubernetes --component-config /abs/selection.yaml \
     --from 1.35.8 --to 1.36.0 --distribution official_upstream \
     --now "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
   ```

In this example the minimum, 1.33.2, is three minors behind 1.36.0, so the
answer is `UNKNOWN` (exit 11); with kubelets on 1.34 or newer the skew no longer
keeps it from passing.

Without `minimumKubeletVersion` the answer is `UNKNOWN`; that is the expected
answer when the evidence is missing, not an error. Declare the maximum only
when some node is newer than the minimum: the rule then also catches a kubelet
newer than the target control plane.

### Feature-gate and flag sets

Besides the per-setting predicates, the adapter can declare two set facts
for each of kube-apiserver, kube-controller-manager, kube-scheduler, kubelet
and kube-proxy (see [set-valued facts](contributing-rules.md#set-valued-facts-and-forbid_set_member)).
In this release the rule pack holds no rule over these sets either, so
nothing is decided from them: the `human` report says "removed-flag, plugin
and feature-gate checks are not enabled for kubernetes components in this
release". The facts:

| Fact | Members |
| --- | --- |
| `component.kubernetes.<component>_feature_gates_set` | every feature gate the component sets at all, from `--feature-gates` and from a kubelet or kube-proxy `featureGates` map |
| `component.kubernetes.<component>_flags_set` | every long command-line option the component is given, normalised as above |

`<component>` is `kube_apiserver`, `kube_controller_manager`,
`kube_scheduler`, `kubelet` or `kube_proxy`. Only gate and option names enter
the set; values never do. A gate set to `false` is still set: a component
refuses to start with an unrecognised gate whatever value it is given, so a
removed gate blocks either way. A gate entry without `=` or with a
non-boolean value is also set.

A set is declared complete only when its component scope is listed in
`complete` and every source of that scope was fully understood (for the
kubelet and kube-proxy feature-gate sets this includes the configuration
document rule above). Otherwise the set is declared with what was found and
marked incomplete, so a forbidden member still blocks but its absence stays
`UNKNOWN`. The sets over-approximate: every token spelling a long option
counts, even one another option might consume as its value. A name outside the
set member character set is left out and marks the set incomplete; a set of
more than 256 names is declared unsupported. A forbid_set_member rule over one
of these facts decides by its own reviewed transition, and like every fact here
a set is emitted only when the fact registry declares it and only for a
transition across one minor line. The registry declares the five
`feature_gates_set` facts; the `flags_set` facts are not declared yet.
`scan` and `check cncf --native-resource` do not supply these facts, so a
rule over them is decided only by this route.

Managed control planes usually hide API server, controller manager and
scheduler arguments. Leave those scopes out of `complete`; their rules then
stay `UNKNOWN` unless a supplied source shows a removed setting (in this
release no predicate over a removed setting is enabled, so the result stays
`UNKNOWN`).

## Limits

The check does not start a component, validate configuration beyond the
reviewed predicates, follow files a configuration references, resolve systemd
unit precedence, read secrets or kubeconfig files, or establish that an
upgrade is safe. Paths, argument values and raw documents are minimized out;
the report carries only the evaluated facts, rule identifiers, and pinned
upstream sources. External knowledge selection (`--knowledge-db`) and replay
are not available for this route yet.
