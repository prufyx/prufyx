# Prufyx Community v0.1.0-beta.3

**`v0.1.0-beta.1` and `v0.1.0-beta.2` can say PASS for a Kubernetes upgrade although they did not understand your files, and `v0.1.0-beta.2` also for a step of Ceph or mariadb-operator that the project does not support.** Please upgrade the program: new knowledge alone does not correct this.

A PASS covers only the rules and the inputs that were evaluated. It never means that a whole upgrade is safe.

## Correct these first

- `scan` said PASS for a Kubernetes upgrade although it had seen no Kubernetes object at all, for example only custom resources. It now says UNKNOWN and asks for the files that hold your workloads. The same holds for `check cncf --project kubernetes --native-resource`.
- `scan` left out a document that looked like its own configuration even when it held other content, for example a list with an object of a removed API. It is now named, and the answer is not PASS. What is wrapped inside such a document is still not judged: supply it as a list or as documents of its own.
- A second, different `ScanConfig` (the kind of document in a `prufyx.yaml` file) among the files was left out without a word. It is now named, and the answer is not PASS. An exact copy of the chosen one changes nothing.
- `scan` said PASS when a declared kubelet was newer than the control plane you run now. Kubernetes does not support that, even before the upgrade begins. The answer is now UNKNOWN and names both versions. **`--kubelet-version-min` and `--kubelet-version-max` now mean the versions your nodes run now**, not the ones you plan for after the upgrade.
- `scan` said PASS for upgrades to Kubernetes `v1.32` and earlier although a declared kubelet was too old for the new control plane. The answer is now BLOCKED, by one rule for all targets: a kubelet may be at most three minor versions older than the new control plane, and at most two when it is older than `v1.25`. Exactly three behind is UNKNOWN: Kubernetes supports it, but asks for at most two before the control plane is upgraded. The same holds for an upgrade over several minors that ends there, and for `check cncf --input` when the file itself says that the kubelet is outside the supported range.
- Without a kubelet version, `scan` said PASS for these upgrades and named the missing check only among the limits. It now says UNKNOWN and asks you to state the version, as it already did for later targets.
- `check cncf --native-resource` said PASS for a Kubernetes upgrade although it cannot know your kubelet version. When nothing blocks, it now says UNKNOWN and points to `prufyx scan` with `--kubelet-version-min` and `--kubelet-version-max`. A BLOCKED answer stays BLOCKED.
- `scan` looked at API versions, but not at other things that Kubernetes removes: volume types such as `rbd`, `cephfs` and `glusterfs`, the `PodSecurityPolicy` admission plugin, options such as `--insecure-port`, or, on the step to `v1.24`, the path to the Docker socket of a node. It said PASS although a file used one of them. When your files use something from [our list](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.3/cli/docs/scan.md#removed-things-other-than-api-versions) that the target release no longer has, the answer is now UNKNOWN. It names the thing, the place in your files, the release that removed it and the source. Feature gates set for a Kubernetes component also give UNKNOWN when the minor version changes: check those by hand.
- `scan` could say PASS for a Kubernetes upgrade over several minor versions, for example `v1.29` to `v1.32`, as if it were one step. The control plane moves one minor version at a time. The answer is now UNKNOWN and its first line names the versions to go through, or BLOCKED when one of the steps breaks.
- `check project` and `check batch` ended with PASS for steps that the project does not support, for example Ceph from `15.2.17` straight to `20.2.4`, where Ceph asks for a release in between, or mariadb-operator from `25.8.4` to `25.10.4`, where no version is to be skipped. The PASS was for one check of your settings, and the line below it said that the whole upgrade was UNKNOWN. But the answer did not name the missing step, and the exit code was zero. The answer is now UNKNOWN when we know such a limit and the step does not keep it, goes back to an older release, or names a version that our list of that project's releases does not hold (such as mariadb-operator `25.0.0`). It names the limit and its source. That includes Ceph `17.2.7` to `18.2.0`: `18.2.0` was published before `17.2.7`, and Ceph supports only the upgrade to the latest `v18.2` release. A BLOCKED stays BLOCKED. `scan` answered UNKNOWN for such a step as a whole. But for some older steps of mariadb-operator, for example `0.34.0` to `0.35.1`, it showed a PASS within its one check of custom-resource versions; it no longer does.
- We know such limits for Ceph, Cilium, Contour, etcd, Harbor and mariadb-operator only. For every other project these two commands do not check the order of versions: read the upgrade notes of the project.
- The knowledge in this release still holds thirteen rules and three statements about release lines that do not know these limits. The program checks the limit first, so none of them can end in a PASS for such a step. We will correct the entries themselves in a later update of the knowledge.

**What to do:** do not rely on a PASS from an earlier release. Run every scan or check that ended with PASS again with this release, with the same files and options as before.

**How to get it:** the [install command for Linux](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.3/README.md#see-it-in-a-minute) checks the download before it installs.

## Changed exit codes

For `scan`, zero is a PASS for the declared scope, ten is BLOCKED, eleven is UNKNOWN. For `check`, zero says only that the rules it ran passed; with `--strict-exit` that answer ends with fourteen instead.

| Input | beta.2 | beta.3 |
|---|---|---|
| Kubernetes upgrade, no Kubernetes object in the files | zero | eleven |
| a `ScanConfig` with other content in it, or one inside a list | zero | eleven |
| a second, different `ScanConfig`, or `--config` naming one file while another is among the files | zero | eleven |
| a declared kubelet on a newer minor than the control plane you run now, and not too new for the target | zero, when all else passed | eleven |
| a declared kubelet too old for the target, on steps to `v1.32` and earlier | zero, when all else passed | ten |
| no kubelet version stated, on steps to `v1.32` and earlier | zero, when all else passed | eleven, with the request to state it |
| `check cncf --native-resource` for a Kubernetes upgrade, where no kubelet version can be stated | zero, when all else passed | eleven, with the way to state it in `prufyx scan` |
| a declared kubelet of `v1.25` or newer, exactly three minors older than the target | zero, when all else passed | eleven, naming both upstream sentences |
| the files use a volume type, plugin, option or other part that the target release no longer has | zero, when all else passed | eleven, naming it |
| a Kubernetes upgrade over several minor versions | zero, when all else passed | eleven, or ten when one of the steps breaks |
| `check project` or `check batch`, for a step that does not keep a known limit of the project | zero, when all else passed | eleven, naming the limit |
| the version comes from a label alone, and no container image confirms it | judged from the label: ten or eleven | eleven, with the request to state `--from`. **A BLOCKED can be lost here until you state it** |
| the version label and the image disagree | judged from the label | eleven, naming both versions |
| a project that Prufyx lists but `scan` knows nothing about, for example `traefik`, `loki` or `grafana` | two, the whole call refused | eleven; the other components are answered as usual, so ten when one of them is BLOCKED |
| a healthy knowledge database, and every component of the call set aside | integrity failure | eleven |

The table is for the default, `--fail-on unknown`. With `--fail-on blocked` an UNKNOWN still ends with zero; with `--fail-on none` a BLOCKED does too. A note says that this is not a PASS. One exception: a report with a gap `API_VERSION_NOT_SERVED` or `REMOVED_IN_TARGET` keeps its exit code. The GitHub Action also fails on an UNKNOWN with such a gap, unless `fail-on` is `none`. A pipeline with `--fail-on blocked` that failed on a version taken from a label alone can now go green. State your versions with `--from NAME=VERSION`.

## Also new

- The GitHub Action takes `kubelet-version-min` and `kubelet-version-max`. **If you use the Action for a Kubernetes upgrade, set the first one to the lowest kubelet version your nodes run now.** Without it the answer is UNKNOWN, and the Action fails on UNKNOWN unless you changed `fail-on`.
- A version that `scan` finds by itself now says in which workload and file it was read.

## Projects and coverage

- New comparisons of release lines for cert-manager, CloudNativePG, Istio, Kuberhealthy, Longhorn, OpenKruise, Rook and Velero. Each can only say that custom-resource versions stay served. Kuberhealthy from `v2.6` to `v2.7` is counted below as decided, but it does not help you if you use its own resources of that time (`comcast.github.io`): `scan` does not know that group and answers UNKNOWN.

<!-- release-notes:begin -->

Changes from `v0.1.0-beta.2` (aba49d835a1c) to `v0.1.0-beta.3` (b48933ba0d7b), computed by `prufyx-maintainer release-notes` from the data files of the two trees. No figure or list below is typed by hand.

### Summary

| Measure | v0.1.0-beta.2 | v0.1.0-beta.3 | Change |
| --- | --- | --- | --- |
| Projects catalogued with retained public sources | 58 | 58 | 0 |
|   of them source-only, no check | 12 | 12 | 0 |
| Projects with at least one executable check | 67 | 67 | 0 |
| CNCF source rules, active | 257 | 257 | 0 |
| CNCF projects with a rule | 53 | 53 | 0 |
| Rules for non-CNCF projects | 51 | 51 | 0 |
| Non-CNCF projects with a rule | 10 | 10 | 0 |
| Line attestations | 358 | 392 | +34 |
| Kubernetes minors with a line attestation | 18 | 18 | 0 |
| Projects with a release-line snapshot (README coverage block) | 258 | 258 | 0 |
| Upgrades between consecutive release lines | 1216 | 1216 | 0 |
| A/B decided (whole release-line pair; Kubernetes served-API only pairs excluded) | 86 | 116 | +30 |
| Kubernetes served-API (decided) | 5 | 5 | 0 |
| Rule for one exact version pair only (S) | 34 | 32 | -2 |
| Listed, not judged (L) | 16 | 16 | 0 |
| Gap (G) | 1075 | 1047 | -28 |

The release-line figures come from the coverage counts files (`cli/docs/generated/coverage-counts.json`) of the two releases, generated by `prufyx-maintainer coverage readme`.

### Coverage since the previous release

previous = tag `v0.1.0-beta.2`, commit aba49d835a1c, counts sha256 `529f480e9de4afcae36d3692898282f010eef7d5308b15220f256617fec609eb`; current counts sha256 `23d0d7cfd6f7ed6290ea0a3bd36e0b2c3a8f93bfe160b947238b9dcb3578a5a5`.

The counts carry the number of valid rules per project, not rule ids, so rules added are the per-project change of that number.

Projects added (0): none

Projects removed (0): none

In projects present in both releases: upgrade pairs added 2, removed 2, decided pairs gained 31, lost 2. Valid rules in all projects: 257 -> 257 (0).

| Project | Pairs added | Pairs removed | Decided gained | Decided lost | Valid rules |
| --- | --- | --- | --- | --- | --- |
| `cert-manager` | 1 | 1 | 4 | 0 | 0 -> 0 (0) |
| `cloudnativepg` | 0 | 0 | 5 | 0 | 1 -> 1 (0) |
| `crossplane` | 1 | 1 | 2 | 1 | 3 -> 3 (0) |
| `gateway-api (community)` | 0 | 0 | 0 | 1 | 0 -> 0 (0) |
| `istio` | 0 | 0 | 3 | 0 | 1 -> 1 (0) |
| `kuberhealthy` | 0 | 0 | 3 | 0 | 0 -> 0 (0) |
| `longhorn` | 0 | 0 | 3 | 0 | 1 -> 1 (0) |
| `openkruise` | 0 | 0 | 5 | 0 | 0 -> 0 (0) |
| `rook` | 0 | 0 | 1 | 0 | 11 -> 11 (0) |
| `velero` | 0 | 0 | 5 | 0 | 2 -> 2 (0) |

- `cert-manager` gained a decision: 1.17 -> 1.18 (G -> A)
- `cert-manager` gained a decision: 1.18 -> 1.19 (G -> A)
- `cert-manager` gained a decision: 1.19 -> 1.20 (G -> A)
- `cert-manager` gained a decision: 1.20 -> 1.21 (G -> A)
- `cloudnativepg` gained a decision: 1.26 -> 1.27 (G -> A)
- `cloudnativepg` gained a decision: 1.27 -> 1.28 (G -> A)
- `cloudnativepg` gained a decision: 1.28 -> 1.29 (G -> A)
- `cloudnativepg` gained a decision: 1.29 -> 1.30 (S -> A)
- `cloudnativepg` gained a decision: 1.30 -> 1.31 (G -> A)
- `crossplane` gained a decision: 2.3 -> 2.4 (G -> A)
- `crossplane` gained a decision: 2.4 -> 2.5 (- -> A)
- `crossplane` lost a decision: 1.20 -> 2.0 (B -> -)
- `gateway-api (community)` lost a decision: 1.6 -> 1.7 (A -> G)
- `istio` gained a decision: 1.27 -> 1.28 (G -> A)
- `istio` gained a decision: 1.28 -> 1.29 (G -> A)
- `istio` gained a decision: 1.31 -> 1.32 (G -> A)
- `kuberhealthy` gained a decision: 2.6 -> 2.7 (G -> A)
- `kuberhealthy` gained a decision: 3.0 -> 3.1 (G -> A)
- `kuberhealthy` gained a decision: 3.1 -> 3.2 (G -> A)
- `longhorn` gained a decision: 1.10 -> 1.11 (G -> A)
- `longhorn` gained a decision: 1.11 -> 1.12 (G -> A)
- `longhorn` gained a decision: 1.12 -> 1.13 (G -> A)
- `openkruise` gained a decision: 1.4 -> 1.5 (G -> A)
- `openkruise` gained a decision: 1.5 -> 1.6 (G -> A)
- `openkruise` gained a decision: 1.6 -> 1.7 (G -> A)
- `openkruise` gained a decision: 1.7 -> 1.8 (G -> A)
- `openkruise` gained a decision: 1.8 -> 1.9 (G -> A)
- `rook` gained a decision: 1.16 -> 1.17 (G -> A)
- `velero` gained a decision: 1.14 -> 1.15 (G -> A)
- `velero` gained a decision: 1.15 -> 1.16 (G -> A)
- `velero` gained a decision: 1.16 -> 1.17 (G -> A)
- `velero` gained a decision: 1.17 -> 1.18 (S -> A)
- `velero` gained a decision: 1.18 -> 1.19 (G -> A)

### Projects added to the support inventory (0)

No project was added.

### Catalogued projects that gained their first executable check (0)

None.

### Onboarding batches (1 approved, 9 project entries)

- batch `ob-20261222-3`, decision `approve`:
  - `multigres-operator` (community, new): proof pair v0.10.0 to v0.11.0
  - `namespace-configuration-operator` (community, new): proof pair v1.1.0 to v1.2.0
  - `node-healthcheck-operator` (community, new): proof pair v0.12.0 to v5.8.0
  - `open-feature-operator` (community, new): proof pair v0.8.0 to v0.9.0
  - `provider-helm` (community, new): proof pair v1.5.0 to v1.6.0
  - `scylla-operator` (community, new): proof pair v1.23.0 to v1.24.0
  - `spicedb-operator` (community, new): proof pair v1.26.0 to v1.27.0
  - `trickster` (cncf, new): proof pair v2.1.0 to v2.2.0
  - `volsync` (community, new): proof pair v0.16.0 to v0.17.0

Only approved batches are counted. A project entry names the project and the proof pair of versions the batch rests on; it does not by itself add a project to the catalogue (see the support inventory list above).

### Projects with custom-resource version checks (118)

- added: `multigres-operator` (community): 1 CRD group
- added: `namespace-configuration-operator` (community): 1 CRD group
- added: `node-healthcheck-operator` (community): 1 CRD group
- added: `open-feature-operator` (community): 1 CRD group
- added: `provider-helm` (community): 2 CRD groups
- added: `scylla-operator` (community): 1 CRD group
- added: `spicedb-operator` (community): 1 CRD group
- added: `trickster` (cncf): 1 CRD group
- added: `volsync` (community): 1 CRD group

### Rules by project (0 added, 0 removed)

No rule was added or removed.

### Rules newly withdrawn (0)

None.

### Line attestations by project (9)

- `cert-manager/cert-manager`: 5 now; new lines 1.17, 1.18, 1.19, 1.20, 1.21
- `cloudnative-pg/cloudnative-pg`: 6 now; new lines 1.26, 1.27, 1.28, 1.29, 1.30, 1.31
- `crossplane/crossplane`: 2 now; new lines 2.4, 2.5
- `istio/istio`: 4 now; new lines 1.27, 1.28, 1.29, 1.32
- `kuberhealthy/kuberhealthy`: 3 now; new lines 2.7, 3.1, 3.2
- `longhorn/longhorn`: 3 now; new lines 1.11, 1.12, 1.13
- `openkruise/kruise`: 5 now; new lines 1.5, 1.6, 1.7, 1.8, 1.9
- `rook/rook`: 1 now; new lines 1.17
- `velero-io/velero`: 5 now; new lines 1.15, 1.16, 1.17, 1.18, 1.19

### Versions newly covered by attestations (including new lines) (10)

Versions listed in line attestations; not an upgrade verdict.

- `cert-manager/cert-manager`: 36 newly covered versions: 1.16.0, 1.16.1, 1.16.2, 1.16.3, 1.16.4, 1.16.5, 1.17.0, 1.17.1, 1.17.2, 1.17.3, 1.17.4, 1.18.0, 1.18.1, 1.18.2, 1.18.3, 1.18.4, 1.18.5, 1.18.6, 1.19.0, 1.19.1, 1.19.2, 1.19.3, 1.19.4, 1.19.5, 1.19.6, 1.20.0, 1.20.1, 1.20.2, 1.20.3, 1.20.4, 1.20.5, 1.21.0, 1.21.1, 1.21.2, 1.21.3, 1.21.4
- `cloudnative-pg/cloudnative-pg`: 28 newly covered versions: 1.25.0, 1.25.1, 1.25.2, 1.25.3, 1.25.4, 1.26.0, 1.26.1, 1.26.2, 1.26.3, 1.27.0, 1.27.1, 1.27.2, 1.27.3, 1.27.4, 1.28.0, 1.28.1, 1.28.2, 1.28.3, 1.28.4, 1.29.0, 1.29.1, 1.29.2, 1.29.3, 1.30.0, 1.30.1, 1.30.2, 1.30.3, 1.31.0
- `crossplane/crossplane`: 15 newly covered versions: 2.3.0, 2.3.1, 2.3.2, 2.3.3, 2.3.4, 2.3.5, 2.3.6, 2.3.7, 2.3.8, 2.4.0, 2.4.1, 2.4.2, 2.4.3, 2.4.4, 2.5.0
- `istio/istio`: 51 newly covered versions: 1.26.0, 1.26.1, 1.26.2, 1.26.3, 1.26.4, 1.26.5, 1.26.6, 1.26.7, 1.26.8, 1.27.0, 1.27.1, 1.27.2, 1.27.3, 1.27.4, 1.27.5, 1.27.6, 1.27.7, 1.27.8, 1.27.9, 1.28.0, 1.28.1, 1.28.2, 1.28.3, 1.28.4, 1.28.5, 1.28.6, 1.28.7, 1.28.8, 1.28.9, 1.28.10, 1.29.0, 1.29.1, 1.29.2, 1.29.3, 1.29.4, 1.29.5, 1.29.6, 1.29.7, 1.29.8, 1.29.9, 1.29.10, 1.31.0, 1.31.1, 1.31.2, 1.31.3, 1.31.4, 1.31.5, 1.31.6, 1.32.0, 1.32.1, 1.32.2
- `kuberhealthy/kuberhealthy`: 35 newly covered versions: 2.6.0, 2.7.0, 2.7.1, 3.0.0, 3.0.1, 3.0.2, 3.0.3, 3.0.4, 3.0.5, 3.0.6, 3.0.7, 3.0.8, 3.0.9, 3.0.10, 3.0.11, 3.0.12, 3.0.13, 3.0.14, 3.0.15, 3.0.16, 3.0.17, 3.0.18, 3.0.19, 3.0.20, 3.0.21, 3.0.22, 3.0.23, 3.0.33, 3.1.0, 3.2.0, 3.2.1, 3.2.2, 3.2.3, 3.2.4, 3.2.5
- `kubernetes-sigs/gateway-api`: 1 newly covered versions: 1.7.1
- `longhorn/longhorn`: 13 newly covered versions: 1.10.0, 1.10.1, 1.10.2, 1.10.5, 1.11.0, 1.11.1, 1.11.2, 1.11.3, 1.12.0, 1.12.1, 1.12.2, 1.13.0, 1.13.1
- `openkruise/kruise`: 29 newly covered versions: 1.4.0, 1.4.2, 1.5.0, 1.5.1, 1.5.2, 1.5.3, 1.5.4, 1.5.5, 1.6.0, 1.6.1, 1.6.2, 1.6.3, 1.6.4, 1.7.0, 1.7.1, 1.7.2, 1.7.3, 1.7.4, 1.7.5, 1.8.0, 1.8.1, 1.8.2, 1.8.3, 1.8.4, 1.8.5, 1.9.0, 1.9.1, 1.9.2, 1.9.3
- `rook/rook`: 20 newly covered versions: 1.16.0, 1.16.1, 1.16.2, 1.16.3, 1.16.4, 1.16.5, 1.16.6, 1.16.7, 1.16.8, 1.16.9, 1.17.0, 1.17.1, 1.17.2, 1.17.3, 1.17.4, 1.17.5, 1.17.6, 1.17.7, 1.17.8, 1.17.9
- `velero-io/velero`: 18 newly covered versions: 1.14.0, 1.14.1, 1.15.0, 1.15.1, 1.15.2, 1.16.0, 1.16.1, 1.16.2, 1.17.0, 1.17.1, 1.17.2, 1.18.0, 1.18.1, 1.18.2, 1.18.3, 1.18.4, 1.18.5, 1.19.0

### Re-derived line attestations (2)

- `kubernetes-sigs/gateway-api`: lines 1.4, 1.6, 1.7; extractor 2.16.0 -> 2.21.0
- `prometheus/prometheus`: lines 0.20, 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 1.8, 2.2, 2.3, 2.5, 2.6, 2.7, 2.8, 2.9, 2.10, 2.11, 2.12, 2.13; extractor 1.0.0 -> 1.0.0

### Kubernetes minors

Lines with a line attestation (18): 1.20, 1.21, 1.22, 1.23, 1.24, 1.25, 1.26, 1.27, 1.28, 1.29, 1.30, 1.31, 1.32, 1.33, 1.34, 1.35, 1.36, 1.37. New since `v0.1.0-beta.2`: none.

### How to read these figures

A catalogued project is not tested coverage: a catalogue entry says Prufyx holds retained public sources for the project, and only an executable check can block an upgrade. Decided means a valid rule or attestation covers every version of both release lines, so the answer is BLOCKED or UNKNOWN, never a whole-upgrade PASS; decided is not safe. An exact-pair rule decides only the versions it names. A line attestation says which rules were derived for a release line, not that an upgrade into it is safe. The metrics are defined in `cli/docs/coverage-report.md`.

<!-- release-notes:end -->

## A correction in our own words

Until now the README and the site said that a person had read the evidence of the rules marked `reviewed`. We looked through our own records, and they do not show that. What is true: every rule cites a commit, a file and lines, and for these rules the cited source was checked in our own process, mostly by automated programs. We cannot show for each rule that a person read it. One sentence near the top of the README is written by our own generator and still says the old thing in this release; it will be corrected in a later one. No verdict changes with this correction.

## Known limits

- For a project without a limit in our list, `check project` and `check batch` do not check the order of versions.
- `scan` names an upgrade order limit less well than `check project` and `check batch`. For Ceph it only says that it knows nothing about the project. For mariadb-operator, on a step over several versions, its reason can name a version you did not ask for, such as `1.0.0`. The answer UNKNOWN is right in both cases.
- `check cncf --via` answers UNKNOWN when the whole way crosses a limit, also if each of your steps is allowed. Check each step on its own.
- `scan` does not find a version when the image comes from a mirror under another path, for example `registry.example.com/team/controller`. State it with `--from NAME=VERSION`.
- Our list of removed parts was made from the Kubernetes changelogs by keyword, so it can miss one. `scan` sees only the files you give it: not the kubelet options in a systemd unit, the operating system or the container runtime of a node, nor your CI scripts. The [scan guide](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.3/cli/docs/scan.md#removed-things-other-than-api-versions) names what it does not find.
- Finished helm output that holds a literal `${...}`, for example a Grafana dashboard in a ConfigMap, is called an unrendered template, and the answer is UNKNOWN. We know no way round it yet.
- The local database of `v0.1.0-beta.2` can be too old for this release: scans then end with exit three until you run `prufyx db update`.
- If a `prufyx db update` is stopped in the middle, for example by a power cut, or if it meets an expired package because our feed stood still or your clock is wrong, the local database can stay unusable: every scan and every later update then ends with exit three. Remove the database directory and update again, or use `--knowledge=embedded`. A removed directory also forgets which knowledge was the newest you had.
- Built-in rules end by date, at most ninety days after their check. After that the answer for them is UNKNOWN until you run `prufyx db update`.
