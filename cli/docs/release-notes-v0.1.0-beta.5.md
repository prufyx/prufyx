# Prufyx Community v0.1.0-beta.5

This release corrects wrong answers. v0.1.0-beta.4 could say PASS for an upgrade that breaks. If you used it on one of the inputs below, run the check again.

A PASS means only that the named rules and inputs passed. It never means that a whole upgrade is safe.

## Wrong answers of v0.1.0-beta.4, now corrected

| Your input | v0.1.0-beta.4 | v0.1.0-beta.5 |
|---|---|---|
| Manifests beside a Flux `HelmRelease` or `Kustomization`, an Argo CD `Application`, or a k3s `HelmChart` | PASS, exit code zero. What that object deploys was never read | In a `scan` of a Kubernetes upgrade: UNKNOWN, eleven. It names the file and asks for the rendered output |
| A clean manifest beside an object that carries a removed API version inside: a `ManifestWork`, a Fleet `Bundle`, a Crossplane `Object` or `Composition`, a k3s `HelmChartConfig` or an OpenShift `Template` | PASS, zero | In a `scan` of a Kubernetes upgrade: UNKNOWN, eleven. It names the file |
| `grafana.ini` with legacy alerting on, and a byte order mark at the start | PASS, zero | BLOCKED, ten |
| `grafana.ini` with legacy alerting on, and the key in quotes | PASS, zero | UNKNOWN, eleven |
| `kibana.yml` that still sets `xpack.reporting.roles.allow`, with a byte order mark, with braces after a comment line, or after a quoted value that goes over two lines | PASS, zero | BLOCKED, ten |
| A Helm values file given to `check project --project grafana` or `--project kibana` in place of `grafana.ini` or `kibana.yml` | PASS, zero, even when the values turn on the removed setting | Grafana: UNKNOWN, eleven, for a file that is not laid out as `grafana.ini`. Kibana: UNKNOWN, eleven, only in the check of `xpack.reporting.roles.allow`, when the file holds that key under another parent key. See the known wrong answers for the rest |
| An OpenTelemetry Collector file with the removed exporter written as `exporters::logging` | PASS, zero | UNKNOWN, eleven, for a file with `::` in any key |
| An OpenTelemetry Collector file with a byte order mark inside the file, in front of the removed key | PASS, zero | UNKNOWN, eleven |
| A Velero upgrade plan in which a custom resource definition of the older version `v1beta1` comes after the server | PASS, zero | UNKNOWN, eleven |
| Helm values of the chart `loki-distributed` given to `check project --project loki`, with `shared_store` of the compactor under `loki.structuredConfig` or `loki.config`, beside a top-level `compactor` block | PASS, zero. Loki v3.0 no longer knows that setting | UNKNOWN, eleven |
| A Loki file with `shared_store` under `tsdb_shipper` or `boltdb_shipper`, beside a top-level `compactor` section without it, given to `check project --project loki` | PASS, zero. Loki v3.0 no longer knows that setting | UNKNOWN, eleven |
| cert-manager values of a parent chart, with the removed key under `cert-manager` | PASS, zero | UNKNOWN, eleven |
| An object with a removed API version that the input's own kustomization deletes with a `$patch: delete` file | BLOCKED, ten, although the object is not applied | UNKNOWN, eleven, when the kustomization names both files |
| `grafana.ini` with spaces inside a section header, `[ alerting ]` | BLOCKED, ten, although Grafana does not read it as that section | UNKNOWN, eleven |

### See it yourself

A CronJob that is fine, beside a Flux release whose chart was never read. Save both as `demo/a.yaml`:

```yaml
apiVersion: batch/v1
kind: CronJob
metadata: {name: nightly, namespace: default}
spec:
  schedule: "@daily"
  jobTemplate: {spec: {template: {spec: {restartPolicy: Never, containers: [{name: c, image: "registry.example.com/c:1.0.0"}]}}}}
---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata: {name: prom}
```

```sh
chmod -R go-w demo
prufyx scan demo --from kubernetes=1.29.6 --to kubernetes=1.30.4 \
  --distribution official_upstream --resource-scope-complete \
  --target-api-apply-required --kubelet-version-min 1.29.6
```

v0.1.0-beta.4 ends with zero and says `PASS FOR THE DECLARED SCOPE`. v0.1.0-beta.5 ends with eleven, says `UNKNOWN` and names the file:

```
kubernetes   not rendered, so what it deploys was not checked: "demo/a.yaml" - render it (with helm template, kustomize build or the like) and scan the output
```

**What to do.** `scan` renders nothing and does not look inside these objects. Render charts and folders with `helm template` or `kustomize build` and scan the output. Take the manifests out of a `ManifestWork`, a `Bundle` or a similar object and scan them as files of their own. The same answer comes for a kustomize `Kustomization` or `Component`, an Argo CD `ApplicationSet`, a `ManifestWorkReplicaSet` and an `AddOnTemplate`.

**The limit.** This is a fixed list of kinds. An object of another kind that deploys others is not recognised, and a scan beside it can still say PASS. The [scan guide](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.5/cli/docs/scan.md#deployer-objects) has the list.

## Known wrong answers that stay

These inputs can still get a PASS that is wrong:

- **Loki: Helm values given to the check of `shared_store`.** Two forms are left: the flag `-boltdb.shipper.compactor.shared-store` under `extraArgs` of a top-level `compactor` block; and values with their own `loki:` block beside `compactor`, when the chart sets `shared_store` by itself and your file does not show it. Give the check the configuration file that Loki reads, and look at the flags of the container yourself.
- **cert-manager values under another name.** `check cert-manager-values` does not read values under a sub-chart alias, for example `cm:`, or under `global:`. A removed key there still gives PASS. Check the values of the cert-manager chart in a file of their own.
- **A file of another kind given as `kibana.yml`.** `kibana.yml` has no mark of its own. A file that is not a `kibana.yml` and does not hold the removed key still gives PASS. The check for upgrades to 9.5.3 does not look for another layout at all. Give it the settings file that Kibana reads.
- **Another INI file given as `grafana.ini`.** A file with section headers and `key = value` lines is read as `grafana.ini` and can give PASS. Give it the settings file that Grafana reads.

These inputs get a BLOCKED that is wrong:

- **A patch file that no kustomization in the input names together with its object** can give BLOCKED as if it were applied. Render the manifests first, then scan the output.
- **A cert-manager values file that sets `prometheus.servicemonitor.path` to `null`** gives BLOCKED, although Helm drops such a key. Remove the line.

This blocker is answered UNKNOWN:

- **A Kyverno `UpdateRequest` of version `kyverno.io/v1beta1`, on the way to Kyverno 1.16.0.** That version no longer serves it, but Prufyx answers UNKNOWN, not BLOCKED. Change its `apiVersion` to `kyverno.io/v2` before the upgrade.

Names in look-alike letters:

- **A key or a resource name in other letters is another name.** Prufyx does not take a Cyrillic or Greek letter for the Latin one that looks the same. In the six cases we ran, for Prometheus and the OpenTelemetry Collector, the answer was UNKNOWN. It also does not take `Velero.IO` for `velero.io`: a definition with the name in capitals is not checked, and the answer can be PASS.

Limits of `compare`:

- **`compare` does not report a renamed object as one removed and one added.** It pairs the documents of a file by their position. When it finds no version change, it prints `no upgrade step in this change; nothing was compared`, names the file as not checked and ends with zero. That zero is not a PASS.
- **`compare` does not read a bare whole number as a version.** A change of `PG_MAJOR` from fifteen to sixteen gives the same two lines and ends with zero.

What our last test before this release found. It made more than eighteen hundred comparisons on custom resources and one hundred and thirty-nine on Kubernetes, and gave more than ten thousand altered inputs to one hundred and sixty-nine of two hundred and twenty-nine rules. No answer was a wrong PASS and none was a wrong BLOCKED. What it did find:

- **A note on the order of versions can be missing.** For etcd, Harbor, Contour, Cilium and MariaDB Operator, some limits in Prufyx are looser than the upstream text on which version may follow which. Read the upstream upgrade page before you skip a version. In the twelve upgrades we tried for this, of Ceph, etcd and MariaDB Operator, none got a PASS. For Harbor, Contour and Cilium we tried none.
- **Some answers on custom resources say less than they could.** For Cilium, OpenFunction and a Percona operator, five answers were UNKNOWN where our test expected another one. For Strimzi, two answers were BLOCKED, which is right, but one removed kind was not named.
- **Some definitions of ten projects were not read.** Our test did not read them, so their answers on custom resources were not compared: actions-runner-controller, devfile, educates-training-platform, enroute, falco-operator, istio-operator, kbind, kuberhealthy, ovn-kubernetes and yaks.
- **Two messages about knowledge packages are not exact.** An altered package was refused with exit code two in place of three, and nothing of it was installed. The status of the local knowledge can say integrity failure where it should say that the knowledge is too new for this prufyx.

## What you can do now

- **Find Kubernetes options that stop a component from starting.** `scan` can now say BLOCKED when your manifests start `kube-apiserver`, `kube-controller-manager`, `kube-scheduler`, `kubelet` or `kube-proxy` with an option or a feature gate that the new version refuses. We ran the components at both versions; for an option, the finding quotes the refusal word for word, such as `Error: unknown flag: --scheduler-name`. The records cover the steps from Kubernetes v1.20 to v1.37. Before, `scan` said UNKNOWN.

  It blocks only when it can be sure what runs: `--distribution official_upstream`, a container whose `command` or `args` begin with the name of the component, and an image of that name with a tag like `v1.29.6`, not older than the `--from` line. A container that has only the options in `args`, without the name, stays UNKNOWN. So does a kube-proxy with `--config`, for its feature gates.

  It also blocks on `extraArgs` of the control plane and `kubeletExtraArgs` in kubeadm files, but not inside Cluster API objects. Gates in a `KubeletConfiguration` or `KubeProxyConfiguration` file are named and stay UNKNOWN. The [scan guide](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.5/cli/docs/scan.md#options-a-component-was-seen-to-refuse) has every condition.

- **The same for some k3s settings.** With `--distribution k3s`, `scan` blocks on some settings of a k3s `config.yaml` when the upgrade crosses v1.24, v1.26 or v1.27. The [scan guide](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.5/cli/docs/scan.md#k3s-and-rke2-configuration-files) has the list.

- **Find the two removed flags of `thanos receive` and `thanos store` on the way to more releases of Thanos v0.42.** To 0.42.5 the check can now say BLOCKED from 0.37.2, 0.38.0, 0.39.2, 0.40.1 and 0.41.0. To 0.42.1, 0.42.2 and 0.42.3 it can from 0.41.0 only. It never says PASS for these four: without the flags the answer is UNKNOWN.

- **Twenty-two more projects are known by their custom resources:** airunway, cartographer, cloudtty, db-operator, devfile, enroute, etcd-druid, kairos, katib, kubeorbit, notaryproject-ratify, opensearch-k8s-operator, openstack-resource-controller, ovn-kubernetes, sap-btp-service-operator, snapscheduler, substrate, tempo-operator, traefik-helm-chart, valkey-operator, vals-operator and yaks. Prufyx now knows which project such a resource belongs to. This is not yet a rule for their upgrades.

## What changes in your pipeline

- **A run that was green can fail.** A removed option or feature gate that its component refuses ends with exit code ten under every `--fail-on` value, also `none`.
- **Deployer objects:** a `scan` of a Kubernetes upgrade that ended with zero now ends with eleven when the input holds one. With `--fail-on blocked` it still ends with zero when something else was checked. That zero is not a PASS.
- **Files with marks of a template tool** (Go, Jinja, ERB, Terraform and others), also inside a comment: `scan` does not block on an option, gate or setting in such a file. It names it and stays UNKNOWN. Scan the rendered files.
- `compare` now names a removed option as an option, not as an API version.

## Rules and dates

- Thirty rules that would have ended in January are renewed until 2027-03-23. Their conditions did not change. Three Kubernetes rules on removed API versions are renewed until 2027-02-20. The first of the built-in rules ends on 2027-02-03. After its date a rule answers UNKNOWN, unless newer knowledge has been published and you install it with `prufyx db update`.
- **What the answers on custom resources rest on.** Prufyx reads the definition files of a project. It does not see a definition that a program creates from its own code. We searched the code of the forty-nine projects for which we hold such knowledge, at the newest version of each release line, but not the third-party code they bundle. In sixteen of them the program itself installs or changes definitions. For these, automated programs compared that code with the files in two separate passes, at the first and the last patch of each release line. The patches between were not compared, and in some projects not every field was compared. We found no published answer that changes. Two are not finished. Antrea: only one of the two passes is complete. Kyverno: its rules are withdrawn at present, so Prufyx answers UNKNOWN for it. An answer speaks only of the project's own definitions, not of those of other projects that it can install. Radius, for example, can install Contour and cert-manager.
- Two rules cited wrong lines and are corrected: Prometheus `remote_write` over the second version of HTTP, and the metrics address of the OpenTelemetry Collector.
- The README no longer says that a person read each rule. The cited source was checked in our own process, mostly by automated programs.

## If you still use v0.1.0-beta.1 or v0.1.0-beta.2

Please upgrade. They refuse a whole knowledge package when it holds a project they do not know, and print only `knowledge package verification failed`.

## Install

The [install command for Linux](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.5/README.md#see-it-in-a-minute) checks the download before it installs.

<!-- release-notes:begin -->

Changes from `v0.1.0-beta.4` (44259fe17a94) to `v0.1.0-beta.5` (de2d4af8903a), computed by `prufyx-maintainer release-notes` from the data files of the two trees. No figure or list below is typed by hand.

### Summary

| Measure | v0.1.0-beta.4 | v0.1.0-beta.5 | Change |
| --- | --- | --- | --- |
| Projects catalogued with retained public sources | 58 | 58 | 0 |
|   of them source-only, no check | 12 | 12 | 0 |
| Projects with at least one executable check | 67 | 67 | 0 |
| CNCF source rules, active | 257 | 265 | +8 |
| CNCF projects with a rule | 53 | 53 | 0 |
| Rules for non-CNCF projects | 51 | 51 | 0 |
| Non-CNCF projects with a rule | 10 | 10 | 0 |
| Line attestations | 390 | 392 | +2 |
| Kubernetes minors with a line attestation | 18 | 18 | 0 |
| Projects with a release-line snapshot (README coverage block) | 258 | 258 | 0 |
| Upgrades between consecutive release lines | 1216 | 1216 | 0 |
| A/B decided (whole release-line pair; Kubernetes served-API only pairs excluded) | 114 | 114 | 0 |
| Kubernetes served-API (decided) | 5 | 5 | 0 |
| Rule for one exact version pair only (S) | 32 | 32 | 0 |
| Listed, not judged (L) | 16 | 16 | 0 |
| Gap (G) | 1049 | 1049 | 0 |

The release-line figures come from the coverage counts files (`cli/docs/generated/coverage-counts.json`) of the two releases, generated by `prufyx-maintainer coverage readme`.

### Coverage since the previous release

previous = tag `v0.1.0-beta.4`, commit 44259fe17a94, counts sha256 `ce64c5f67e02a0a68b5ea5ccb9beffb6af5f135434bca0f7d4a4420860aab6fa`; current counts sha256 `063b2fe79777483902c676485b7509024fd7bb6ff8140535593d7715d53f06ef`.

The counts carry the number of valid rules per project, not rule ids, so rules added are the per-project change of that number.

Projects added (0): none

Projects removed (0): none

In projects present in both releases: upgrade pairs added 2, removed 2, decided pairs gained 2, lost 2. Valid rules in all projects: 257 -> 265 (+8).

| Project | Pairs added | Pairs removed | Decided gained | Decided lost | Valid rules |
| --- | --- | --- | --- | --- | --- |
| `tekton` | 2 | 2 | 2 | 2 | 1 -> 1 (0) |
| `thanos` | 0 | 0 | 0 | 0 | 7 -> 15 (+8) |

- `tekton` gained a decision: 1.18 -> 1.19 (- -> A)
- `tekton` gained a decision: 1.19 -> 1.20 (- -> A)
- `tekton` lost a decision: 1.13 -> 1.14 (A -> -)
- `tekton` lost a decision: 1.14 -> 1.15 (A -> -)

### Projects added to the support inventory (0)

No project was added.

### Catalogued projects that gained their first executable check (0)

None.

### Onboarding batches (2 approved, 22 project entries)

- batch `ob-20261228-4`, decision `approve`:
  - `cartographer` (community, new): proof pair v0.8.0 to v2.0.0
  - `devfile` (cncf, new): proof pair v2.2.0 to v2.3.0
  - `kairos` (cncf, new): proof pair v4.8.0 to v4.9.0
  - `katib` (community, new): proof pair v0.18.0 to v0.19.0
  - `kubeorbit` (community, new): proof pair v0.1.1 to v0.2.0
  - `opensearch-k8s-operator` (community, new): proof pair v2.8.0 to v3.0.0
  - `ovn-kubernetes` (cncf, new): proof pair v1.3.0 to v1.4.0
  - `snapscheduler` (community, new): proof pair v3.4.0 to v3.5.0
  - `substrate` (community, new): proof pair v1.0.0 to v1.1.0
  - `valkey-operator` (community, new): proof pair v0.6.0 to v0.7.0
- batch `ob-20261231-5`, decision `approve`:
  - `airunway` (community, new): proof pair v0.7.0 to v0.8.0
  - `cloudtty` (community, new): proof pair v0.8.0 to v0.9.0
  - `db-operator` (community, new): proof pair v1.10.0 to v2.2.2
  - `enroute` (community, new): proof pair v0.12.0 to v1.0.0
  - `etcd-druid` (community, new): proof pair v0.39.0 to v0.40.0
  - `notaryproject-ratify` (community, new): proof pair v1.3.0 to v1.4.0
  - `openstack-resource-controller` (community, new): proof pair v2.5.0 to v2.6.0
  - `sap-btp-service-operator` (community, new): proof pair v0.11.0 to v0.12.0
  - `tempo-operator` (community, new): proof pair v0.24.0 to v0.25.0
  - `traefik-helm-chart` (community, new): proof pair v43.3.0 to v43.4.0
  - `vals-operator` (community, new): proof pair v0.15.0 to v0.16.0
  - `yaks` (community, new): proof pair v0.19.0 to v0.20.0

Only approved batches are counted. A project entry names the project and the proof pair of versions the batch rests on; it does not by itself add a project to the catalogue (see the support inventory list above).

### Projects with custom-resource version checks (140)

- added: `airunway` (community): 1 CRD group
- added: `cartographer` (community): 1 CRD group
- added: `cloudtty` (community): 1 CRD group
- added: `db-operator` (community): 1 CRD group
- added: `devfile` (cncf): 1 CRD group
- added: `enroute` (community): 1 CRD group
- added: `etcd-druid` (community): 1 CRD group
- added: `kairos` (cncf): 1 CRD group
- added: `katib` (community): 1 CRD group
- added: `kubeorbit` (community): 1 CRD group
- added: `notaryproject-ratify` (community): 1 CRD group
- added: `opensearch-k8s-operator` (community): 2 CRD groups
- added: `openstack-resource-controller` (community): 1 CRD group
- added: `ovn-kubernetes` (cncf): 1 CRD group
- added: `sap-btp-service-operator` (community): 1 CRD group
- added: `snapscheduler` (community): 1 CRD group
- added: `substrate` (community): 1 CRD group
- added: `tempo-operator` (community): 1 CRD group
- added: `traefik-helm-chart` (community): 1 CRD group
- added: `valkey-operator` (community): 1 CRD group
- added: `vals-operator` (community): 1 CRD group
- added: `yaks` (community): 1 CRD group

### Rules by project (8 added, 0 removed)

| Catalogue | Project | Added | Removed | Rules now |
| --- | --- | --- | --- | --- |
| CNCF | `thanos` | 8 | 0 | 15 |

Counts include rules that are withdrawn; withdrawn rules are not used and are listed below.

### Rules newly withdrawn (0)

None.

### Line attestations by project (1)

- `tektoncd/pipeline`: 8 now; new lines 1.19, 1.20

### Versions newly covered by attestations (including new lines) (2)

Versions listed in line attestations; not an upgrade verdict.

- `tektoncd/pipeline`: 10 newly covered versions: 1.12.4, 1.12.5, 1.12.6, 1.15.6, 1.15.7, 1.15.8, 1.18.1, 1.18.2, 1.19.0, 1.20.0
- `volcano-sh/volcano`: 2 newly covered versions: 1.14.7, 1.15.4

### Re-derived line attestations (6)

- `cilium/cilium`: lines 1.16, 1.17; extractor 2.7.0 -> 2.21.0
- `koordinator-sh/koordinator`: lines 1.4, 1.5, 1.6, 1.7, 1.8; extractor 2.15.0 -> 2.21.0
- `kumahq/kuma`: lines 2.10, 2.11, 2.12, 2.13, 2.14; extractor 2.7.0 -> 2.21.0
- `prometheus/prometheus`: lines 2.14, 2.15, 2.16, 2.17, 2.18, 2.19, 2.20, 2.21, 2.22, 2.23, 2.24, 2.25, 2.26, 2.27, 2.28, 2.29, 2.30, 2.31; extractor 1.0.0 -> 1.0.0
- `tektoncd/pipeline`: lines 1.13, 1.14, 1.15, 1.16, 1.17, 1.18; extractor 2.7.0 -> 2.21.0
- `volcano-sh/volcano`: lines 1.11, 1.12, 1.13, 1.14, 1.15; extractor 2.7.0 -> 2.21.0

### Kubernetes minors

Lines with a line attestation (18): 1.20, 1.21, 1.22, 1.23, 1.24, 1.25, 1.26, 1.27, 1.28, 1.29, 1.30, 1.31, 1.32, 1.33, 1.34, 1.35, 1.36, 1.37. New since `v0.1.0-beta.4`: none.

### How to read these figures

A catalogued project is not tested coverage: a catalogue entry says Prufyx holds retained public sources for the project, and only an executable check can block an upgrade. Decided means a valid rule or attestation covers every version of both release lines, so the answer is BLOCKED or UNKNOWN, never a whole-upgrade PASS; decided is not safe. An exact-pair rule decides only the versions it names. A line attestation says which rules were derived for a release line, not that an upgrade into it is safe. The metrics are defined in `cli/docs/coverage-report.md`.

<!-- release-notes:end -->
