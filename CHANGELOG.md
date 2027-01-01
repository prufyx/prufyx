# Changelog

All notable user-visible changes to Prufyx are recorded here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

<!-- release-notes:begin -->

<!-- release-notes:end -->

## [0.1.0-beta.5] - 2027-01-02

<!-- release-notes:begin -->

<!-- release-notes:end -->

v0.1.0-beta.4 could answer `PASS` for a Kubernetes upgrade over charts it never read. v0.1.0-beta.5 answers `UNKNOWN` when the input holds an object that deploys them, names the files and asks for the rendered output.

### Changed

- Evidence dates of 19 reviewed rules are renewed after the cited upstream text was read again (10 CNCF rules and 9 community project rules); rule bodies and sources are unchanged.
- Two withdrawn Harbor installer rules (2.10 and 2.11 to 2.15) get a later evidence end; they stay withdrawn and give no verdict.
- `scan` now answers BLOCKED (exit `10`) instead of UNKNOWN (exit `11`) when the upgrade crosses a release at which a Kubernetes component was seen not to start with a feature gate that its command line sets. This needs `--feature-gates` with `true` or `false`, in a container whose command line starts with the component's name (the first word of `command`, or of `args` where there is no `command`) and whose image is that component at a release not older than the current line; kube-proxy without `--config`; distribution `official_upstream`, no pre-release, and evidence bases that include `empirical`, as the default does. 190 gates of `kube-apiserver`, `kube-controller-manager`, `kube-scheduler`, `kubelet` and `kube-proxy` have such a record, 949 component and gate pairs. Gates set in a configuration file, and every other use of a removed gate, are UNKNOWN, except as said in the entries on kubeadm and k3s. A blocked gate or option exits `10` under every `--fail-on` value, also where `--fail-on blocked` or `none` gave `0` before.
- `scan` now answers BLOCKED (exit `10`) instead of UNKNOWN (exit `11`) when the upgrade crosses the removal of a command-line option and the manifests give that option to a Kubernetes component that was seen to refuse it, on the component's own command line. That is a container whose command line starts with the component's name (the first word of `command`, or of `args` where there is no `command`) and whose image is that component at a release not older than the current line, with the option spelled as upstream spells it; distribution `official_upstream`, no pre-release, and evidence bases that include `empirical`, as the default does. The finding quotes the refusal word for word, names the release that accepted the option and the one that refused it, and links the upstream changelog. 134 options of `kube-apiserver`, `kube-controller-manager`, `kube-scheduler`, `kubelet` and `kube-proxy` have such a record. For kubeadm `extraArgs` see the entry on configuration files; every other use of a removed option is UNKNOWN. A removed option is now also named in the inline patch of a `kustomization.yaml` without a `kind`, and in a JSON patch of a Cluster API `KubeadmConfig` whose last path segment or value names it. A block is also left out when the file of the object holds a mark of a template anywhere, a comment included, by one rule for what can add, remove or repeat lines (the marks of Go, Jinja, ERB, Terraform, Mustache and Handlebars; in a manifest or a node file also a comment by its form, such as `#@` of ytt or `#if` of Velocity): every document of the file, and only for the removed option, gate or setting, each named as held in a gap. A script searched as text that holds such a mark is not read whole either: UNKNOWN, the file named, and exit `11` also under `--fail-on blocked`. A shell variable, `$VAR` or `${VAR}`, in a comment after a space (`# $VAR`) is no mark: where it stands as the value of a key the scan reads, the gap that names the key applies.
- `scan` now answers BLOCKED (exit `10`) for a removed command-line option or feature gate with a recorded refusal that is written in kubeadm `apiServer`, `controllerManager` or `scheduler` `extraArgs` (`ClusterConfiguration`) or in `kubeletExtraArgs` (`InitConfiguration`, `JoinConfiguration`), in the form of its `apiVersion` (a map up to `v1beta3`, a list in `v1beta4`) with every entry of that section readable, and not inside a Cluster API object, when the upgrade crosses the removal, the distribution is `official_upstream` and no cluster configuration names another image registry or build, or a `kubernetesVersion` older than the current line. `container-runtime` and `pod-infra-container-image` stay UNKNOWN there, because kubeadm removes them itself during the upgrade; the fix of a kubelet finding also names `/var/lib/kubelet/kubeadm-flags.env`.
- `scan` now names the removed feature gates set in `featureGates` of a `KubeletConfiguration` or `KubeProxyConfiguration`, and the removed options and gates of k3s and RKE2 configuration files (a file named `config.yaml`, or a `.yaml` or `.yml` file of a `config.yaml.d` directory; `kube-apiserver-arg`, `kubelet-arg` and the like). They stay UNKNOWN, except the k3s settings of the entry on k3s configuration files.
- With `--distribution k3s`, `scan` now answers BLOCKED (exit `10`) for some removed options and feature gates of `kube-apiserver-arg`, `kube-controller-manager-arg` and `kubelet-arg` in a k3s configuration file, when the upgrade crosses 1.24, 1.26 or 1.27 and k3s was seen to refuse that setting. The file is one by its name and place: `config.yaml`, or a `.yaml` or `.yml` file of a `config.yaml.d` directory. Any other document without a kind that carries these keys, a file of values of a chart for example, is not read as one: it stays UNKNOWN, named as configuration that is not read, and holds a block. The list is in `cli/docs/scan.md`; other settings stay UNKNOWN. So does a setting when a k3s file gives the same key without it (a key ending in `+` only adds to the list), or, for a feature gate, when a list of the component gives feature gates that do not set it to `true`. So do the settings of a component that a k3s file disables, or whose list a k3s file gives with template syntax (a gap names the key, and the answer stays exit `11` also under `--fail-on blocked`), and all of them when an input that may be a k3s file is not read, for example one that does not parse or is SOPS-encrypted. A file that certainly is no input by its name (`.yamllint`, `.yamlfmt`, a backup or the swap file of an editor) holds nothing.
- Three Kubernetes served API removal rules (the `rbac.authorization.k8s.io/v1beta1` removal in 1.22 and the `policy/v1beta1` PodDisruptionBudget and PodSecurityPolicy removals in 1.25) are derived again from the pinned upstream files and are valid until 2027-02-20.
- Eighteen Prometheus line attestations that would have stopped being valid on 2027-01-28 are derived again from the pinned upstream files and are valid until 2027-03-31.
- Five Kuma line attestations (2.10 to 2.14) that would have stopped being valid on 2027-01-28 are derived again from the pinned upstream files and are valid until 2027-03-31.
- Five Koordinator line attestations (1.4 to 1.8) that would have stopped being valid on 2027-02-01 are derived again from the pinned upstream files and are valid until 2027-03-31.
- Two Cilium line attestations (1.16 and 1.17) that would have stopped being valid on 2027-01-26 are derived again from the pinned upstream files and are valid until 2027-03-31.
- Two Crossplane rules, for the CompositionRevision and EnvironmentConfig API versions that are no longer served in the upgrade from 1.20 to 2.0, would have stopped being valid on 2027-01-28. They are derived again from the pinned upstream files and are valid until 2027-03-31.
- Thirty reviewed rules that would have stopped being valid between 2027-01-26 and 2027-01-30 are renewed until 2027-03-23. Their conditions are unchanged. Two cited line ranges of the Prometheus remote-write HTTP/2 rule are corrected to the lines that show the `enable_http2` field and the Prometheus 3.14.0 `remote_write` parser. The cited end lines of `receive.go` and `store.go` in nine Thanos flag rules no longer point one line past the end of the file. The pinned commits and file digests are unchanged.
- `extract apply --renew-attestations` now renews a mechanical rule at the same extractor build when only `derivedAt`, `reviewedAt` and `validUntil` differ. The sources and everything else must be equal, the new `derivedAt` and `validUntil` must be later than the stored ones, `reviewedAt` must equal `derivedAt`, and the lease must not be longer than the stored one. A rule or line attestation of the same build that differs only in those dates and would not end later is kept exactly as stored and listed as kept. Any other difference refuses the whole merge, as before. At the same build, a line attestation with new releases is now refused when it would end earlier than the stored one.
- The Tekton (1.13 to 1.18) and Volcano (1.11 to 1.15) line attestations are derived again from the pinned upstream files and are valid until 2027-04-01. Line attestations for Tekton 1.19 and 1.20 are added, and the release-line snapshot of these two projects is read again from their tags.
- Seven withdrawn rules have later evidence dates, valid until 2027-03-30. All seven stay withdrawn and still answer UNKNOWN: `cilium.crd-version-removal.ciliumnodeconfigs-cilium-io.1-19-0-to-1-20-0`, `cilium.nonempty-requires-crd-maxitems.1-18-13-to-1-19-7`, `cilium.nonempty-requires-rejected.1-19`, `contour.gateway-v1alpha1-removed.1-19-0-to-1-20-0`, `cri-o.artifact-short-name-rejected.1-35`, `kyverno.crd-version-removal.updaterequests-kyverno-io.1-15-0-to-1-16-0` and `kyverno.reports-chunk-size-removed.1-13`. The two custom-resource version rules among them are now recorded as reviewed instead of mechanically derived.

### Fixed

- `scan` passed (exit `0`), beside at least one clean manifest, over a removed API version carried inside an object that applies it: a `ManifestWork`, `ManifestWorkReplicaSet` or `AddOnTemplate`, a Fleet `Bundle`, a Crossplane `Object` or `Composition`, a k3s `HelmChartConfig` or an OpenShift `Template`. A Kubernetes upgrade over such an object is now `UNKNOWN`, with the file named. The custom-resource sets use the same list of carriers, and so are incomplete beside a kustomize `Component`, an OpenShift `Template`, a `ManifestWorkReplicaSet`, an `AddOnTemplate` or a namespaced Crossplane `Object` too.
- `scan --chart` passed a removed-values rule on a parent chart's values that hold a removed key under the chart's name. When the values have a root key equal to the chart name, or a key the rules name under another key (an alias, `global`), no values rule passes: it is `UNKNOWN`. A refused key at the top level still blocks, and so does a required key that stands nowhere in the values. With a one-word key name (for example `enabled`), the same word below another key makes the values rules `UNKNOWN`.
- `compare` no longer calls a removed option or feature gate of a Kubernetes component a refused API version: the finding names the option, and where nothing else blocks, the BLOCKED line says that a program does not start.
- `scan` blocked on a removed API version of an object that the input's own kustomization deletes with a `$patch: delete` file. Now the object and the patch are left out, and the answer is `UNKNOWN` unless something else blocks. This holds when the kustomization names the patch without a `target` (under `patches` or `patchesStrategicMerge`) and lists the object's file under `resources` itself, every document of the patch file is such a delete, no kustomization also lists the patch file under `resources`, the two agree in `apiVersion`, `kind`, namespace and name, no other kustomization of the input takes that file without deleting the object, and no file that may be a kustomization is left unread.
- The Grafana check read some forms of `grafana.ini` differently from Grafana. Earlier versions could answer `PASS` for a file with a quoted key, a byte order mark or a value over several lines that hid a section header, although legacy alerting was on, and `BLOCKED` for a header with spaces inside it or for lines inside a multi-line value, where it was not. A byte order mark at the start is now skipped. A child section such as `[alerting.x]` can set a key of `[alerting]` and was ignored. Child sections of `alerting`, quoted keys, padded headers and multi-line values now answer `UNKNOWN`.
- Some checks passed on a YAML file in which an invisible character made a setting read differently from what the screen shows. The OpenTelemetry Collector, Argo CD resource exclusions and Prometheus Alertmanager checks, and `scan` for Prometheus Alertmanager settings, now answer `UNKNOWN` when such a file holds, after its first character, a byte order mark, a NUL, one of the line breaks U+0085, U+2028 or U+2029, or a carriage return with no line feed after it, even in a comment. A byte order mark at the very start of the file is still ignored.
- The Velero upgrade plan check passed a plan that also held a `velero.io` CustomResourceDefinition, or one whose group cannot be read, written under an `apiextensions` version other than `v1`. Such a plan is now `UNKNOWN`; a plan whose `v1` definitions already stand in the wrong order is still `BLOCKED`.
- The Kibana check for `xpack.reporting.roles.allow` (8.18.0 to 9.0.0) could answer `PASS` although the file held the key: when `kibana.yml` started with a byte order mark, when it was written as a flow mapping `{...}` behind a comment line or a document mark, when its lines ended in a carriage return alone, or when the key stood beside an indented first line. Kibana reads these files. A byte order mark at the start is now skipped, a carriage return ends a line, and a flow mapping that holds the key, as one dotted name or fully nested, answers `BLOCKED`, alone or behind comment lines. Behind a document mark (`--- {...}`) the answer is `UNKNOWN`. A second byte order mark and the other forms this check does not read answer `UNKNOWN`; a flow mapping that is not JSON and does not hold the key answers `UNKNOWN` behind a comment and is still refused otherwise.
- The same check could answer `PASS` when a quoted value went on over lines at a lower indent and its second line looked like a key, which hid the key written after it. Before it says the key is absent, the check now also reads the file with a YAML library; a YAML file the library does not read answers `UNKNOWN`.
- The OpenTelemetry Collector checks (0.110.0 to 0.111.0) could answer `PASS` for a configuration with a key such as `exporters::logging`, which the Collector reads as nesting. A file with `::` in any key now answers `UNKNOWN`.
- The Grafana check could answer `PASS` for a `grafana.ini` with a carriage return that no line feed follows, and the Kubernetes component check could count a removed kubelet flag as absent for such an environment file. Both files, and files holding a NUL byte, are now not decided. Lines ending in carriage return and line feed are read as before.
- The Grafana and Kibana checks could answer `PASS` for a file that is not the settings file of the project, for example a Helm values file. For Grafana, a file without a `[section]` header, or with a line before the first header that is not `key = value`, is now not read; another INI-like file that passes this test is still read and can answer `PASS`. For Kibana this is repaired only in part, in the `xpack.reporting.roles.allow` check: a file that holds that key under another parent key, inside a quoted text in its dotted spelling or beside a nested `kibana.yml` is not read. A `kibana.yml` has no layout marker, so a file of another kind that holds none of these is still read as `kibana.yml` and can answer `PASS`; so is a JSON file that the YAML library cannot read (for example one with surrogate pair escapes), and one whose quoted text spells the key as nested lines. The 9.5.3 status check does not look for another layout. A file refused for its layout answers `UNKNOWN` and names `INPUT_NOT_IN_PROJECT_SETTINGS_FILE_LAYOUT_NOT_READ`.
- The Kibana checks could read a setting out of a comment when the file held a Unicode line or paragraph separator or a next-line character, which the YAML reader of Kibana does not treat as the end of a line. A Kibana file holding one of these now answers `UNKNOWN`.
- The Loki compactor check answers `UNKNOWN` when `shared_store` is set in a place the check does not read. For a file with a top-level `compactor` section it used to answer `PASS`. This covers Helm values files that carry the Loki configuration under `loki.structuredConfig` or `loki.config`, and the `shared_store` setting of the `boltdb_shipper` and `tsdb_shipper` sections (these two also used to answer `PASS`). A file whose top-level `compactor` section sets `shared_store` still answers `BLOCKED`. For a Helm values file, pass the plain Loki configuration file to get an answer.
- The OpenTelemetry Collector 0.110.0 to 0.111.0 internal metrics rule now cites the lines that hold the 0.110.0 default metrics address (`:8888`). The pinned commit, the file digest and the rule's condition and dates are unchanged.
- QA gate, CRD oracle: a listed community project without data is accepted only with the answer `scan` gives for it (exit 11 and a report that names the project and the pair as not checked, with nothing else claimed). The earlier refusal, and any other answer, is an error; exit 0 is a wrong pass and exit 10 a mismatch.
- QA gate: exit 2 (call not understood) where an answer is expected is now an error. A name no list holds must still be refused.
- `scan` no longer passes a Kubernetes upgrade over an input that holds a kustomize, Flux, k3s or Argo CD deployer object (for example a `HelmRelease` or an `Application`). It answers `UNKNOWN`, names the files and asks for the rendered output; removed API versions in the other manifests still block.
- `check cert-manager-values` passed on a parent chart's values that hold a removed key under `cert-manager`. A values file with that root key is now `UNKNOWN`, unless a removed key at the top level blocks it. Known limit: `check` does not read values written under another name for this chart (a sub-chart alias, for example `cm:`) or under `global:`, and can answer `PASS` on them.

### Security

- The knowledge gate now asks for an owner approval when a change turns line attestation on or changes an attesting target, unless an admitted onboarding batch of the same change decides that target; of the batches, only an owner-signed one can turn attestation on, and a bot approval never admits an attesting target.
- The knowledge gate now treats the code it is built from, and the approval signer, as gate files. A bot approval of a core gate file is admitted only when it binds one exact commit, on the unsigned head the other required checks succeeded and the Knowledge gate check failed on the missing gate approval only, two readings are claimed and an announcement naming every changed file has stood 12 hours; bot approvals of rules, line attestations and members must name the pull request's unsigned head.
- The knowledge gate now treats embedded data that decides a verdict and that no automation writes as gate files, and counts an added, removed or changed row of the data the automation writes as a loosening change.

### Documentation

- The version-coverage table of the README covers the projects of the release-line snapshot that the table does not mark as community. The text no longer calls them CNCF-catalog projects, because nothing here proves the CNCF status of each. No figure changes.
- The sentences the README generator writes about how rules were established and when they stop being valid no longer say that a person read or reviewed the rules. The dated correction note stays, without its sentence about the generated text.

## [0.1.0-beta.4] - 2026-12-26

<!-- release-notes:begin -->

Changes from `v0.1.0-beta.3` (0f4066c445bc) to `v0.1.0-beta.4` (5115a240fb6b), computed by `prufyx-maintainer release-notes` from the data files of the two trees. No figure or list below is typed by hand.

#### Summary

| Measure | v0.1.0-beta.3 | v0.1.0-beta.4 | Change |
| --- | --- | --- | --- |
| Projects catalogued with retained public sources | 58 | 58 | 0 |
|   of them source-only, no check | 12 | 12 | 0 |
| Projects with at least one executable check | 67 | 67 | 0 |
| CNCF source rules, active | 257 | 257 | 0 |
| CNCF projects with a rule | 53 | 53 | 0 |
| Rules for non-CNCF projects | 51 | 51 | 0 |
| Non-CNCF projects with a rule | 10 | 10 | 0 |
| Line attestations | 392 | 390 | -2 |
| Kubernetes minors with a line attestation | 18 | 18 | 0 |
| Projects with a release-line snapshot (README coverage block) | 258 | 258 | 0 |
| Upgrades between consecutive release lines | 1216 | 1216 | 0 |
| A/B decided (whole release-line pair; Kubernetes served-API only pairs excluded) | 116 | 114 | -2 |
| Kubernetes served-API (decided) | 5 | 5 | 0 |
| Rule for one exact version pair only (S) | 32 | 32 | 0 |
| Listed, not judged (L) | 16 | 16 | 0 |
| Gap (G) | 1047 | 1049 | +2 |

The release-line figures come from the coverage counts files (`cli/docs/generated/coverage-counts.json`) of the two releases, generated by `prufyx-maintainer coverage readme`.

#### Coverage since the previous release

previous = tag `v0.1.0-beta.3`, commit 0f4066c445bc, counts sha256 `23d0d7cfd6f7ed6290ea0a3bd36e0b2c3a8f93bfe160b947238b9dcb3578a5a5`; current counts sha256 `ce64c5f67e02a0a68b5ea5ccb9beffb6af5f135434bca0f7d4a4420860aab6fa`.

The counts carry the number of valid rules per project, not rule ids, so rules added are the per-project change of that number.

Projects added (0): none

Projects removed (0): none

In projects present in both releases: upgrade pairs added 0, removed 0, decided pairs gained 0, lost 2. Valid rules in all projects: 257 -> 257 (0).

| Project | Pairs added | Pairs removed | Decided gained | Decided lost | Valid rules |
| --- | --- | --- | --- | --- | --- |
| `antrea` | 0 | 0 | 0 | 2 | 0 -> 0 (0) |

- `antrea` lost a decision: 2.5 -> 2.6 (A -> G)
- `antrea` lost a decision: 2.6 -> 2.7 (A -> G)

#### Projects added to the support inventory (0)

No project was added.

#### Catalogued projects that gained their first executable check (0)

None.

#### Onboarding batches (0 approved, 0 project entries)

No onboarding batch was added.

#### Projects with custom-resource version checks (118)

No project was added or removed.

#### Rules by project (0 added, 0 removed)

No rule was added or removed.

#### Rules newly withdrawn (0)

None.

#### Line attestations by project (1)

- `antrea-io/antrea`: 3 now; removed lines 2.6, 2.7

#### Versions newly covered by attestations (including new lines) (0)

Versions listed in line attestations; not an upgrade verdict.

No attestation covers a version that the previous tree did not.

#### Re-derived line attestations (0)

No attestation of an existing line was derived again.

#### Kubernetes minors

Lines with a line attestation (18): 1.20, 1.21, 1.22, 1.23, 1.24, 1.25, 1.26, 1.27, 1.28, 1.29, 1.30, 1.31, 1.32, 1.33, 1.34, 1.35, 1.36, 1.37. New since `v0.1.0-beta.3`: none.

#### How to read these figures

A catalogued project is not tested coverage: a catalogue entry says Prufyx holds retained public sources for the project, and only an executable check can block an upgrade. Decided means a valid rule or attestation covers every version of both release lines, so the answer is BLOCKED or UNKNOWN, never a whole-upgrade PASS; decided is not safe. An exact-pair rule decides only the versions it names. A line attestation says which rules were derived for a release line, not that an upgrade into it is safe. The metrics are defined in `cli/docs/coverage-report.md`.

<!-- release-notes:end -->

### Added

- `prufyx compare` takes `--project-image COMPONENT=REPOSITORY`, as `prufyx scan` does, so that the rules of cortex, prometheus or thanos are asked about images from your own registry. A result resting on the declaration says so, the declaration never removes a finding or counts an application as checked, and another project's own repository is refused.

### Fixed

- `prufyx compare` no longer says "not written" of a side a finding is not read from, or "no check judges them" of a label that lies in a field a finding is about.
- `prufyx compare --before DIR --after DIR` is a second form of `compare`: it answers one change of a repository from two folders, with a text, Markdown or JSON report. Unlike `compare --old --new`, which runs no program, it runs your `helm` and `kustomize`; the flags of the two forms cannot be mixed. It takes `--fail-on blocked|unknown|none` with the meaning it has for `scan`, and defaults to `unknown`. The same form backs a new Action input, `compare` (off by default), and a GitLab CI component. A CI step or job passes `blocked` by default, so it fails on BLOCKED and not on the UNKNOWN of a comparison. When something was there to compare and was not, the command and the CI step or job fail under `blocked` too; only `none` lets them pass. A change with no upgrade step passes, and its report says that nothing was compared. Changed files that are no YAML are not read for versions: the report says how many and names them, and each fails the check unless it is application source, a build file, a Dockerfile, an image or an editor setting that no deployment reads. With a target, a change with no upgrade step still fails when a changed manifest uses an API version the target does not serve. In the Action it runs without `paths` and without a scan before it, and without `to` it still says what changes. It builds kustomize folders that name local files only, and takes charts from public OCI registries. It applies the inline patches and image overrides of a Flux release's `postRenderers` with kustomize. See `cli/docs/compare-repository.md` and the two "put it into my repository" pages beside it.
- `prufyx compare` reads the installed and the proposed manifests and says what the step would break, as BLOCKED or UNKNOWN with the number of checks done. See `cli/docs/render-compare.md`. When nothing was compared, `--fail-on blocked` does not give exit 0.
- `prufyx scan` reads the removed command-line flag rules of Cortex and Thanos from your rendered manifests: it finds the container by its image (which must carry the target version) and reads its command and args with the same reader as `prufyx check cncf`. A flag that is present blocks; the rule passes only when every recognised workload was read and none holds it. Variables, Secrets, shell lines, scripts, unread documents, workload kinds that are not read and custom resources that may create workloads leave the rule undecided with the reason. Each answer names the workloads it is about and counts the containers of no known project, and `--project-image COMPONENT=REPOSITORY` ties a mirror to its component; it only adds to the answer (no finding goes, no rule passes on the declaration alone, and another project's own repository is refused). The rules about the flags you run now stay undecided, and the upgrade as a whole is never reported as checked.
- `prufyx scan` decides the reviewed Prometheus configuration-key rules from the `prometheus.yml` in a ConfigMap that the Prometheus container of your rendered manifests mounts and names with `--config.file`. It answers UNKNOWN with the reason when that file cannot be followed exactly, or when jobs, alertmanager mappings or the remote-write `HTTP/2` need give different answers. The rest of the Prometheus upgrade stays unchecked, so the scan never passes it.

### Changed

- Withdrawn: the custom-resource version line reviews of Antrea 2.6 and 2.7, which the current extractor cannot derive again. For these lines `prufyx scan` answers UNKNOWN, never PASS, for custom-resource versions, also with a local knowledge database whose review is dated no later than the start of 2026-12-06 (UTC).
- Upgrades of Volcano into 1.14 or 1.15, KubeMod into 0.19, Strimzi into 1.0 and KEDA into 2.18 are no longer called passed; where a rule would have passed such a step, the answer names what is open, with its upstream source (a Job that applying the new manifests cannot change; `status.storedVersions`, which is not checked; the `type` setting of the KEDA cpu and memory scaler triggers, which 2.18.0 refuses and no check reads). `scan` prints no PASS line for them, and in `check` a claim on such a step that read PASS reads UNKNOWN. With the built-in knowledge and no `--require-basis`, `check cncf --project strimzi` on converted manifests gave exit `11` before and gives exit `11` now. BLOCKED answers are unchanged.
- A result about custom-resource versions alone, for one step or for the steps of a longer upgrade, now ends with "custom-resource versions only; the upgrade itself is not decided" when neither a reviewed path policy nor an upstream limit on the order of versions checks the step. In JSON the same words open the result's `scope`. No status, verdict or exit code changes.
- A knowledge package now always names the oldest supported client as its `minClientVersion`, no longer only when it carries the listed attestation family. A client older than that release reads the field first, changes nothing and answers "upgrade prufyx to >= <version>" (exit 15), keeping the knowledge it already has. One case differs: `v0.1.0-beta.1` and `v0.1.0-beta.2` check the targets before the index, so a package that lists a community project they do not know is an integrity failure (exit 3) for them, not the upgrade refusal; they keep their knowledge in that case too. The publisher refuses to build a package when the oldest supported client is empty or not a version, and refuses one whose oldest supported client is below `v0.1.0-beta.3`, the first release that reads the present form of the data. Builders without a client policy keep their bytes.
- `prufyx-maintainer evidence repin` accepts `--chart-sources`, `--chart-sources-out` and `--pinned-lines` to renew the reviewed rows of `cli/internal/chartidentity/data/chart-sources.json` when every cited line span is byte-identical at a strictly newer patch release on the pinned release line of the cited commit. The weekly evidence renewal workflow hands the table to the tool and carries a renewed table into its pull request, outside the signed statement chain, so that pull request keeps its human review.
- Change of released behaviour: nothing read is never a green check. When
  nothing of the input was read or checked (only unrendered templates, only
  files that are not manifests, only objects no check covers, or no targeted
  component that is checked), `scan --fail-on blocked` now gives exit `11` instead of
  exit `0`, and the GitHub Action fails the step under `fail-on: blocked`. Only
  `none` lets it pass. An input of only chart values or only custom resources
  usually needs `--helm-values-complete` or `--resource-scope-complete` (or the
  same declaration in `prufyx.yaml`) to be decided, and so to count as checked.
  The JSON report marks it with `summary.nothingChecked`;
  a consumer that validates reports against the earlier schema, which allows no
  other field in `summary`, refuses a marked report.
- Projects under BUSL, SSPL or the Elastic licence are now accepted for onboarding. The licence is shown as a label, and only facts, versions, paths, links and short quotes that prove a fact are published. Proprietary or unlicensed projects are still not accepted, and the offline bundle validator does not accept these licence identifiers yet.
- The program's words about how rules are checked are corrected. Earlier releases printed that rules of basis `reviewed` were reviewed by a maintainer. The code, the rules and their sources are open. Every rule names the exact source lines it rests on, and programs check that those lines are there: before a change is accepted and again every night. One person, the maintainer, answers for the project. For rules marked reviewed, the cited source was checked in our own process, mostly by automated programs; we cannot show for each rule that a person read it.
- JSON consumers: the two values `PACKAGED_MAINTAINER_REVIEWED_SOURCE_RULES_NOT_RUNTIME_PROOF` and `PACKAGED_MAINTAINER_REVIEWED_EXTERNAL_PROJECT_RULES_NOT_RUNTIME_PROOF` of `sourceAuthority` keep their names in this release; the name does not mean that a person read each rule. Verdicts, exit codes, field names, reason codes and `--require-basis` are unchanged.
- The word `reviewed` stays in the output (for example "N reviewed rules") in this release. It stays as the name of the basis; it does not say that a person read the rule.
- Some `nextAction`, reason and `limitations` texts and human output lines have new wording; match on status and reason codes, not on text. Replaying a JSON report that another release saved can end with exit `2` and a message that the wording changed, in both directions; the decisions are not in question. Make a new report.

### Fixed

- A thing the target removed that no rule blocks is now listed under Findings by `compare`; before, it held the exit code without being printed.
- `prufyx db update` no longer locks the local knowledge database after a package whose signed metadata has expired. When the signed metadata of a package has expired, and the package brings no new root, it is refused as expired (exit `3`, reason `KNOWLEDGE_PACKAGE_METADATA_EXPIRED`), so the next current package imports. An expired package that also brings a new root still ends as an integrity failure. Before, the refusal was a bare integrity failure that left a marker behind, and every later package was refused until the database directory was removed.
- When only the targets have expired, on a database that already holds a state, the package is not used, but its newer timestamp and snapshot are recorded as before. A package whose timestamp or snapshot is not newer than the expired one is refused as a rollback. Until a newer package is imported the local database is not used: `scan` and `check` without `--knowledge-db` answer from the knowledge built into the program, with a warning, and with `--knowledge-db` they are refused. When the timestamp or snapshot has expired nothing is written, and checks go on as before.
- The text of a refusal tells what the database is in, not only what the run did. `prufyx db update` reads the database before it runs. The first refusal says that the newer signatures were recorded. A second refusal with the same package records nothing, and says that the database already waits for a newer package. When nothing waits, it says that nothing was changed. `prufyx db import`, and `db update` with `--package-out` or another profile, do not read the database. After a refusal that recorded nothing they say that this run changed nothing, that the database may still wait for a newer package, and that `prufyx db status` shows it.
- The warning that `scan` and `check` print when the trust state is ahead of the selection now names an ordinary cause first: a package with expired signed metadata, and `prufyx db update` later, when a newer package is published. It still names a newer program and a changed selection, and still says to treat the state as tampering when no expired package and no other program explains it. Removing the database directory comes last, with its price: it also resets the protection against older knowledge.
- A first import that was stopped and is retried with the same package after it expired, or by a build that cannot read it, now keeps its marker, so a newer package imports afterwards; the verification clock is never set back. Until then `scan` and `check` that use the database are refused; `--knowledge=embedded` uses the knowledge built into the program. The texts for an expired package and for a package this build cannot read say so for such a database. Before, the second text said that the embedded knowledge stays in use. A stopped update over a good database is named the same way, and `prufyx db status` says that `scan` and `check` refuse it. `prufyx db import` does not read the database, so its text claims nothing about it and points to `prufyx db status`.
- A package that differs from a stopped, unfinished import now replaces that import's marker instead of being refused for ever, once it has passed every check and is about to be written. A trust state the stopped import had already accepted stays a floor: a package with an older role, or the same version with other content, is still refused before anything is written. A damaged or tampered database is still refused with exit `3`; a state directory that a stopped import left unfinished no longer blocks the replacement of an older database when nothing refers to it.
- When a stopped import must be finished and its package has expired, the text says that the same package cannot finish it, and that a newer signed package is the way on. This holds for `db import` and `db update`. When a newer package is refused the same way, the text points to `prufyx db status`. `prufyx db status` cannot see the package, so it names both ways: the same package while it is still current and this build can read it, and a newer package when it has expired or cannot be read. For the known limit below, which `db status` can see from the marker (it holds an accepted state and there is no current pointer), it names the removal of the database directory and its price instead.
- Known limit: a first import that was stopped after its first trust state was accepted and before the pointer to it was written still refuses a different package, and once its own package has expired nothing can finish it; removing the database directory is the way out.

### Documentation

- The two printed answers of the quickstart and of the scan guide no longer show an old digest of the built-in knowledge; the place is left open, because it changes with that knowledge.
- `scan` and `check --component-config` no longer drop kubeadm `etcd.local.extraArgs`, `etcd.local.extraEnvs` and the `extraEnvs` of the control-plane components without a word: each field that is set is named (never its contents) as not read by any rule, and the answer does not pass over it.
- Wrong sentence fixed: `scan` called finished rendered output "unrendered templates" when a ConfigMap or a Prometheus rule held literal `${...}` or a dashboard placeholder such as `{{pod}}`. These are now read: string values directly under `data` of a ConfigMap may hold `${...}` and a bare `{{name}}`; the `expr`, `annotations` and `labels` of a PrometheusRule may hold `${...}`, and annotations and labels also Prometheus alert templates. Strings under the keys `command`, `args`, `image`, `name`, `apiVersion` and `kind` are excepted, as the check reads them. A ConfigMap value is still left unread when it names a Kubernetes component configuration or kubeconfig kind or API group, has a `kind` or `apiVersion` key, or has a line that starts with a variable or a placeholder. One limit stays: a variable or placeholder later on a line is taken as plain text. A substitution that adds keys, lines or objects there is not seen, also when it stays on one line. Scan the output after substitution. Keys, names, labels and every other field are still left unread, and the answer now says which field it was.
- This changes exit codes for pipelines: an input held back only by such text can now exit `0` where it gave exit `11`.
- Wrong sentence fixed: `scan` said a project "is not in the catalog" when the catalog lists it without a component identity (`curiefense`). It now says the project is in the catalog and that scan reads no knowledge about it yet.
- The published Prometheus 2.55.1 to 3.14.0 scrape-key and Alertmanager API rules are now decided. Before, `check cncf` answered UNKNOWN for that pair.
- `scan` no longer answers `STEPWISE_PASS` for an upgrade that the project does not allow in one step, such as Longhorn, Crossplane or Velero across two minor releases, or Crossplane v2 from below v1.20. It says first that the direct step is not allowed and names the source. A way to go through is named only where a pinned upstream page supports it (Velero: into v1.17, v1.18 or v1.19); otherwise it says the step could not be confirmed. It also names the upgrade order limit for etcd (into 3.6) and for Harbor (into 2.15). The JSON report has a new optional field, `stepNotAllowed`, on a jump; a reader that validates against the older schema strictly may refuse it. No finding and no exit code changes.
- `scan` no longer misses a removed API version in a document that holds `{{` or `${` in a string: when `apiVersion` and `kind` are literal, the removed-API check reads it. Every dropped document is now named in the report and keeps the verdict from PASS. Under `--fail-on blocked` and in the GitHub Action, a partly read document does not change the exit code; a template document or file that is not read keeps exit `11` and fails the step. A scan whose only documents are partly read checked nothing of the input, so it keeps exit `11` too.
- A local knowledge database is no longer taken for older than the built-in knowledge for thanos, cortex and falco. Before, the newest review of these three projects sat on a release-note removal rule, which no database can carry, so every database counted as older for them. `scan` and `check cncf` then used the built-in knowledge for all projects of that run, ignored a newer blocker or a withdrawal in the database, and printed "run `prufyx db update`", which could not help. Now only the rules a database can carry are compared. A database with newer evidence is used, a database with the same content as the built-in knowledge is reported as identical, and one that is really older is still reported as older. The built-in removal rules of these projects still apply, with the database or without.
- A step that skips a version upstream asks for is no longer a PASS for etcd
  3.6 (from below 3.5.32) and 3.7 (from below 3.6.11), Harbor 2.16 (from below
  2.14.0), Contour 1.24 (from below 1.23.2), Ceph 18.2 (from below 17.2.0) and
  Ceph 19.2 (from below 17.2.0). The answer is `UNKNOWN` and names the limit
  and its upstream source.
- `scan` now names the upgrade order limit of a project it holds no knowledge for, as `check project` does. For Ceph from `15.2.17` to `20.2.4` it says that upstream's steps to `20.2` start at `18.2.0` or later and cites the source, besides saying that it knows nothing about Ceph. For a project whose limit the route breaks at a step in between, such as mariadb-operator, the reason now speaks of the step you asked for, from and to as you gave them, not of the version where the route stops. The answer stays UNKNOWN and the exit code does not change.

### Documentation

- The `scan` guide lists `--knowledge` and `--max-memory-profile` and no longer names a replay option that `scan` does not have. The exit code guide lists exit code `11` of `prepare` and `db status`, exit code `12` of `db update` and exit code `15` of `db update`, `db import` and `db verify`. The pinned times of the project check examples are inside the time window of the built-in knowledge, and the pages state that window instead of a warning the program does not give. The GitHub Action guide no longer says that no release exists and gives the right default of `fail-on`. The README says that `scan` evaluates kubelet version skew from declared kubelet versions.
- The example pages under `cli/examples` and three guides (quickstart, community checks, CNCF source preview) pin `--now 2026-12-25T00:00:00Z`, so the commands on them give the answers the pages state. The old September and October times fell before the last review of the embedded knowledge and gave `UNKNOWN` where the pages said `BLOCKED`. The printed-commands test now also runs the commands of every example page and fails when an example page pins a time before the one in its list.

## [0.1.0-beta.3] - 2026-12-24

<!-- release-notes:begin -->

Changes from `v0.1.0-beta.2` (aba49d835a1c) to `v0.1.0-beta.3` (b48933ba0d7b), computed by `prufyx-maintainer release-notes` from the data files of the two trees. No figure or list below is typed by hand.

#### Summary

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

#### Coverage since the previous release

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

#### Projects added to the support inventory (0)

No project was added.

#### Catalogued projects that gained their first executable check (0)

None.

#### Onboarding batches (1 approved, 9 project entries)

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

#### Projects with custom-resource version checks (118)

- added: `multigres-operator` (community): 1 CRD group
- added: `namespace-configuration-operator` (community): 1 CRD group
- added: `node-healthcheck-operator` (community): 1 CRD group
- added: `open-feature-operator` (community): 1 CRD group
- added: `provider-helm` (community): 2 CRD groups
- added: `scylla-operator` (community): 1 CRD group
- added: `spicedb-operator` (community): 1 CRD group
- added: `trickster` (cncf): 1 CRD group
- added: `volsync` (community): 1 CRD group

#### Rules by project (0 added, 0 removed)

No rule was added or removed.

#### Rules newly withdrawn (0)

None.

#### Line attestations by project (9)

- `cert-manager/cert-manager`: 5 now; new lines 1.17, 1.18, 1.19, 1.20, 1.21
- `cloudnative-pg/cloudnative-pg`: 6 now; new lines 1.26, 1.27, 1.28, 1.29, 1.30, 1.31
- `crossplane/crossplane`: 2 now; new lines 2.4, 2.5
- `istio/istio`: 4 now; new lines 1.27, 1.28, 1.29, 1.32
- `kuberhealthy/kuberhealthy`: 3 now; new lines 2.7, 3.1, 3.2
- `longhorn/longhorn`: 3 now; new lines 1.11, 1.12, 1.13
- `openkruise/kruise`: 5 now; new lines 1.5, 1.6, 1.7, 1.8, 1.9
- `rook/rook`: 1 now; new lines 1.17
- `velero-io/velero`: 5 now; new lines 1.15, 1.16, 1.17, 1.18, 1.19

#### Versions newly covered by attestations (including new lines) (10)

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

#### Re-derived line attestations (2)

- `kubernetes-sigs/gateway-api`: lines 1.4, 1.6, 1.7; extractor 2.16.0 -> 2.21.0
- `prometheus/prometheus`: lines 0.20, 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 1.8, 2.2, 2.3, 2.5, 2.6, 2.7, 2.8, 2.9, 2.10, 2.11, 2.12, 2.13; extractor 1.0.0 -> 1.0.0

#### Kubernetes minors

Lines with a line attestation (18): 1.20, 1.21, 1.22, 1.23, 1.24, 1.25, 1.26, 1.27, 1.28, 1.29, 1.30, 1.31, 1.32, 1.33, 1.34, 1.35, 1.36, 1.37. New since `v0.1.0-beta.2`: none.

#### How to read these figures

A catalogued project is not tested coverage: a catalogue entry says Prufyx holds retained public sources for the project, and only an executable check can block an upgrade. Decided means a valid rule or attestation covers every version of both release lines, so the answer is BLOCKED or UNKNOWN, never a whole-upgrade PASS; decided is not safe. An exact-pair rule decides only the versions it names. A line attestation says which rules were derived for a release line, not that an upgrade into it is safe. The metrics are defined in `cli/docs/coverage-report.md`.

<!-- release-notes:end -->

### Added

- The repository authority file names the repository of sixteen projects of the release-line snapshot that the landscape data gives no address for: cluster-api, eck-operator, external-dns, fluent-bit, gateway-api, grafana, kong-ingress-controller, kube-state-metrics, kueue, loki, metrics-server, mongodb-kubernetes, node-feature-discovery, percona-postgresql-operator, prometheus-operator and rancher. Their release lines can now be re-pinned from the tags of those repositories.
- Custom-resource version line attestations for cert-manager 1.17 to 1.21, Velero 1.15 to 1.19 and Rook 1.17, derived with the current extractor from pinned tags. None lists a rule, so each can only give a pass within custom-resource versions. They end on 2027-03-22.
- Custom-resource version line attestations for CloudNativePG 1.26 to 1.31, Istio 1.27, 1.28, 1.29 and 1.32, Kuberhealthy 2.7, 3.1 and 3.2, and OpenKruise 1.5 to 1.9, derived with the current extractor from pinned tags. None lists a rule, so each can only give a pass within custom-resource versions. They end on 2027-03-22.
- Custom-resource version line attestations for Longhorn 1.11, 1.12 and 1.13, derived with the current extractor from pinned tags. None lists a rule, so each can only give a pass within custom-resource versions. They end on 2027-03-22.
- `scan` gives a named answer for a patch upgrade inside one reviewed release line of a custom-resource project: every custom-resource version served at the earlier release is also served at the later one, in the reviewed install paths. Manifests are not judged by it and the exit code does not change.
- The knowledge gate admits the renewal of a reviewed upgrade-path policy with an owner approval for exactly the renewed record: only its review date and end date may move later. `approval sign --subject pathPolicy` signs it.
- `prufyx project-file check` checks a maintainer's `.prufyx-project.yaml` (form, named places and, with `--tags`, a place for every tag). Nothing reads the file into an answer yet.
- `prufyx scan` lists a `ProjectSources` document as omitted instead of evaluating it.

### Changed

- Knowledge packages can now list community projects that a client does not know. A client from the community floor release on, when it reads the package at all, keeps such a project as signed bytes, never evaluates or answers for it, and reports how many projects it does not know. The integrity checks that hold for any target (signed length and hash, the index entry, bounded JSON, the envelope's capability, revision and purpose) still apply to each target; the rule digest, the records flag, the evidence expiry and the ownership of an unknown project are not compared. Until the oldest supported client is at that floor, the knowledge publisher leaves out the community projects that client does not know and counts them in the publish receipt, and it refuses to publish when it cannot tell what the oldest supported client knows. A left-out project is missing for newer clients too, until the oldest supported client moves up. A project that moved from the community table into the landscape is left out the same way, because that client refuses it under the CNCF path, and the receipt fields `communityProjectsExcluded` and `communityProjectsLeftOut` count it too.
- `scan` again decides custom-resource versions on the Crossplane upgrade from 2.3 to 2.4, and now also from 2.4 to 2.5: the extractor derives both release lines from upstream source and finds no version that stops being served. The answer covers that family only, so the upgrade as a whole stays `UNKNOWN`. The pinned release-line snapshot now holds Crossplane 2.5.0 and the newest patch releases. In the decided figure the upgrades 2.3 to 2.4 and 2.4 to 2.5 are newly counted, and 1.20 to 2.0 leaves the window of the last five upgrades.
- Renewed the served-API list record of Gateway API release line 1.7 and added release 1.7.1 to it, so an upgrade to 1.7.1 with matching target definitions is now covered. Its served lists equal those of 1.7.0. The new end date is 2027-03-24. In the README coverage table the decided pairs for Gateway API go from three to two, because the pinned list of release lines still names only 1.7.0 for line 1.7.
- Re-derived the evidence of twenty-two line attestations that end on 2027-01-21: Prometheus 0.20 to 2.13 (twenty lines) and Gateway API 1.4 and 1.6. Rule lists, releases and cited sources are unchanged; the recorded derivation time, the extractor build and the end date change. The new end date is 2027-03-23. The other records due for renewal follow in later changes.
- The pinned release-line snapshot holds the current tags of cert-manager, Istio and Kuberhealthy, so that the coverage report can count the reviewed upgrades into their newest releases. Two more upgrades are counted as decided: Istio 1.31 to 1.32 and Kuberhealthy 3.1 to 3.2 are newly counted, each within custom-resource versions. cert-manager 1.20 to 1.21 is now counted too, but its total does not change: cert-manager 1.22 is released, so the window of the last five upgrades moves forward, 1.16 to 1.17 leaves it, and 1.21 to 1.22 is not decided.
- Onboarding batches: the signer and the knowledge gate now refuse a new batch
  in which any project reports no confirmed claim, or a refuted one. Batches
  already merged are not affected.
- The reviewed Kubernetes upgrade-path policy (one minor version at a time) is renewed: reviewed 2026-12-24, valid until 2027-03-24. Its cited source is unchanged.
- `prufyx scan` no longer refuses the whole call for a project name that Prufyx lists but that `scan` has no knowledge for (for example `traefik`, `loki`, `grafana`, `prometheus-operator`, or a community project without data). That component is reported UNKNOWN with a `COMPONENT_NOT_COVERED` gap and its release notes as the next step; every other component is evaluated exactly as without it, the call is never a PASS, and the call exits `11` unless something else is BLOCKED. For a project that also has a `prufyx check project` route, the next step names `prufyx check project --project NAME --help` as a separate check and does not claim that it covers the upgrade. A name that no list holds (a typing error, `kube-prometheus-stack`) is still refused with exit 2 and the closest names. Prufyx lists a name when the CNCF catalogue, the community projects of the custom-resource table, the projects of `prufyx check project` or the projects of the README coverage table hold it; the last list is generated from the coverage data, and a test fails when it is stale or when a project of the README table is unknown to `scan`.
- A custom resource whose owner `scan` has no knowledge for no longer says "pass --from OWNER=<current> --to OWNER=<target>", a command that `scan` refused; it says that `scan` has no knowledge about the owner.

### Fixed

- `prufyx db update` now replaces a local knowledge database made by another prufyx version that this build cannot read (another engine capability, or a minimum version above the build). Before, such a database was intact and correctly signed, but `scan` stopped with exit `3` and `db update` refused to replace it with the same exit. The database counts as an older one only when every signed file is still present and unchanged and the stored package verifies under its own trust material, so a damaged or tampered database is still refused with exit `3`. Rollback protection is unchanged: an older package, an older project or an older signed metadata is still refused. The error shown for a database that cannot be used now says what `db update` can and cannot repair and prints the directory to remove, with what removing it costs (it resets the protection against older knowledge). A changed digest in `trust/current.json` now reports an integrity failure (exit `3`) instead of an invalid-input one (exit `2`).
- `prufyx scan` no longer takes the current version of a project from an `app.kubernetes.io/version` or `helm.sh/chart` label alone. The label counts only when the regular containers of the same pod template agree with it; for a project the image table has rows for, only a recognised image confirms it (a mirror or another product with the same name makes scan ask for `--from`). If the image runs another version, nothing is detected, a `VERSION_CONFLICT` gap is added and a note names both versions. A confirmed label is also held against every other document of the manifests, whatever its kind, that runs an image of the same project (also under another registry spelling, or on a mirror whose last two path segments are those of a listed or confirming repository) at another or an unreadable version. A label that no image confirms now gets a note that says so. A detected version now also gets two notes: the first workload it was read from (kind, namespace/name and file, redacted with `--redact`), and that another installation scan does not recognise is not compared. Before, a Helm chart that kept an old label after you set a newer image tag could make scan judge the wrong starting version and report BLOCKED.
- Reject intake status values with trailing newlines and stop posting or editing status comments when the feed expires during processing.
- Report operational failures while reading an issue as errors; missing, deleted and transferred issues are skipped.
- A broken or unparsable response fails only the request it answers; the remaining issues are still processed.
- The signed knowledge feed can be read again by v0.1.0-beta.1 and v0.1.0-beta.2. Before, these releases refused every new package with exit 15 ("knowledge capability mismatch"), because the engine capability of a package must equal the capability of the client and the packages of newer builds never did. The publisher now writes the base capability of the engine into the package index, and a client whose own base capability is equal reads the package, imports it and answers from it. A client that does not match, such as v0.1.0-beta.0, still refuses the package cleanly with exit 15. The publisher refuses to build a package when it cannot compute the base capability.
- `scan`, `plan` and the component configuration check no longer pass when a declared kubelet is on a newer minor than the control plane you run now (`--from`). The answer is UNKNOWN, or BLOCKED where something else already blocks; `scan` and the check name both versions (with `--format json` the check writes that sentence to standard error). Declare the kubelet versions your nodes run now, not the ones you plan.
- The Kubernetes kubelet version-skew policy now applies to every upgrade step, also where no published skew rule covers it (targets 1.32 and below, and patch steps). A declared kubelet older than the limit (three minor versions, two for a kubelet below 1.25) is BLOCKED; before, `scan` and `check cncf --input` could answer PASS.
- A declared kubelet exactly three minor versions behind the target (1.25 and newer) is UNKNOWN on every step, because the policy says two things there: "up to three minor versions older" and, before upgrading kube-apiserver, `within 2 minor versions of the new API server version`. Before, a published rule could pass it.
- With no kubelet version declared, a step is UNKNOWN for every target. Declare it with `--kubelet-version-min`; `check cncf --input` needs the skew fact stated as true or false.
- With signed knowledge (`--knowledge-db`, also in `check batch` and replay) the same answers apply as with the built-in knowledge; before, a kubelet skew declared unsupported or not stated could exit 0.
- `check cncf --project kubernetes --native-resource` takes no kubelet version, so a step its rules pass is now UNKNOWN (exit 11); it names `prufyx scan --kubelet-version-min` and `--kubelet-version-max`. A blocker is still BLOCKED (exit 10).
- The report says kubelet skew was evaluated only when a declared version was compared.
- Test data: renamed five golden files that had an apostrophe in their name and a folder called `aux`. Go refuses both in a module download, so the CLI module could not be installed by its address.
- The decided figure in the README coverage block now equals the A/B cells of its table. In the coverage report the sentence leaves Kubernetes served-API upgrades out of the decided figure and names them apart; a line under the Fleet table, whose A and B cells still include them, says how many they are.
- Release notes snapshot: a content-bound onboarding file (`cb-<change digest>.json`, no `batchId`) is now read as the batch `cb-<first 12 of the digest>` from the change its name names; before, the first such file on main made the snapshot fail with "no batchId". A content-bound file with no change for its name, or an unreadable one, is still an error.
- Wrong answer fixed: `scan` could report PASS for a Kubernetes upgrade whose manifests use something the target removed, for example the `rbd`, `cephfs`, `glusterfs` or `storageos` volume types, the `PodSecurityPolicy` admission plugin, `--insecure-port`, or a host path to the Docker socket across `1.24`. The released `0.1.0-beta.2` has this fault. Each is now a `REMOVED_IN_TARGET` gap and the answer is UNKNOWN, never BLOCKED; a volume type redirected to a CSI driver is a `RULE_NOT_DECIDED` gap on the upgrade that crosses its removal.
- The other component options, admission and scheduler plugins, configuration formats and fields, annotations and credential plugins removed between `1.22` and `1.37` are named the same way ([the table, with sources](cli/internal/scanrun/data/kubernetes-removed.json)); the list was made from upstream changelogs by keyword and can miss one. A feature gate set by a Kubernetes component is UNKNOWN across a release line.
- This changes exit codes: such a `scan` now exits `11` where it exited `0`, and a blocked scan still exits `10`. A `REMOVED_IN_TARGET` gap keeps its exit code under every `--fail-on` value and fails the GitHub Action step unless `fail-on` is `none`.
- Wrong answer fixed: `scan` could report PASS for a Kubernetes upgrade over several minor releases, which is not one step. It is now UNKNOWN (exit `11`, gap `NOT_ONE_STEP`) with the releases to go through in the first line, or BLOCKED when a step breaks.
- `prufyx scan` with a knowledge database (`--knowledge-db`, or the database found by itself after `prufyx db update`) no longer answers "KNOWLEDGE INTEGRITY FAILURE" for a healthy database when every component of the call is set aside, for example only `--to linkerd=edge-24.11.8` (a version of another scheme). The database is verified as in every other scan and the answer is UNKNOWN with the gap of the component, exit `11`. A damaged, foreign, expired or rolled back database is still refused with the same reason as before.
- `prufyx scan` no longer reports an ordinary installation as `VERSION_CONFLICT` when its workloads carry a `helm.sh/chart` label of a chart of the project that the reviewed chart table cannot translate into an application version (for example external-secrets: the main workload, the webhook and the cert controller all carry the same chart label, and the main workload's label and image say the same version). Such a label never confirms a version; it is silent only when the same label value also sits on a workload whose label the image confirmed. Any other untranslated chart label (alone, with another chart version, or beside a confirmed workload that does not carry it) is still an unusable signal and still makes a conflict. An image or label that disagrees is still a conflict.
- Wrong answer fixed: `scan` could report PASS while part of its input had been dropped. A document with the `ScanConfig` apiVersion and kind was left out even when it held other top-level keys, for example an `items` array with an object of a removed API. The released 0.1.0-beta.2 has this fault. Such a document is now omitted only when all its top-level keys belong to the configuration format and it is not a List item; otherwise it is read like any other, so unread `items` and a paginated List give UNKNOWN.
- Wrong answer fixed: a second `ScanConfig` among the inputs (for example one with its own target beside the chosen `prufyx.yaml`) was left out without a word, and `scan` could report PASS. Every `ScanConfig` other than the one the scan reads, omitted or not, is now named in a gap, so the answer is not PASS. The released 0.1.0-beta.2 has this fault. A file with the same bytes as the chosen one raises no gap.
- This changes exit codes: `scan .` with a second `ScanConfig` in the input, or `--config` naming one file while another is in the input, now exits non-zero (11 by default) where it exited 0.
- Wrong answer fixed: `scan` could report PASS for a Kubernetes upgrade when it had evaluated no object of the Kubernetes API groups, for example an input of custom resources only. That is now UNKNOWN, with the next step "no object of the Kubernetes API groups in the input; add the manifests of your workloads". Other components keep their own results. An input with at least one Kubernetes object is unchanged.
- This changes an exit code for pipelines: a Kubernetes `scan` whose input has no Kubernetes API objects now exits 11 where it exited 0. `--fail-on blocked` or `none` still exits 0, with the note that this is not a PASS. With a blocker elsewhere in the scan the exit is 10. The Kubernetes hops of such a scan read PARTIAL and no Kubernetes rule is listed as passed.
- This changes an exit code for pipelines: `check cncf --project kubernetes --native-resource` on an input with no object of the Kubernetes API groups (custom resources only) now exits 11 with the same next step, where it used to exit 0 (exit 14 with `--strict-exit`). An input with at least one Kubernetes object is unchanged.
- Fixed: `scan` asked for commands the program then refused. Its next steps no longer print `prufyx check cncf` without the inputs that command needs; where checks can be listed they name `prufyx catalog cncf --project NAME`. A project the catalog lists without a component identity (`curiefense`) is no longer refused: it is UNKNOWN with a gap, never a pass, so such a call now exits 11, or exits 10 with a blocker elsewhere, where it was refused as invalid input. `--fail-on blocked` or `none` then exits 0, with the note that this is not a PASS.
- Fixed: the GitHub Action had no way to state the kubelet versions, so every Kubernetes upgrade step in it was UNKNOWN. New inputs `kubelet-version-min` and `kubelet-version-max` are passed to `scan` as the flags of the same name; `scan` itself refuses a malformed value. Left empty, nothing changes and no version is assumed.
- Wrong answer fixed: `check project` and `check batch` could end with a scoped PASS (exit `0`) for a pair of versions that the project does not support as one step, for example Ceph `15.2.17` to `20.2.4` or mariadb-operator `25.8.4` to `25.10.4`, because their rules cover settings of an exact pair and not the order of versions. The released `0.1.0-beta.2` has this fault. The answer is now UNKNOWN (exit `11`) with the limit and its source; BLOCKED is unchanged. `scan` no longer shows a PASS within its check of custom-resource versions for such a step (for example mariadb-operator `0.34.0` to `0.35.1`), and names the limit. Limits are known for Ceph, Cilium, Contour, etcd, Harbor and mariadb-operator only.

### Documentation

- The knowledge download guide now states that `prufyx db update` with no arguments is available from `v0.1.0-beta.0`, and explains that the `UNPINNED` build label and the `OPERATOR_PROVISIONED` receipt label do not describe the knowledge root pin.
- Beta.3 corrects PASS answers that were wrong in beta.1 and beta.2: for files that hold objects not built into Kubernetes, and for kubelet versions that do not fit.
- README: the hardware sponsorship table lists the GPU target that the website already shows.
- The scan documentation now says that `scan` has no chart values rule yet, so a declared chart upgrade answers UNKNOWN, names the one narrow chart values check that does ship (`check cert-manager-values`, cert-manager 1.20.3 to 1.21.1), and drops a stale expiry date.
- SECURITY.md and the key management page now describe the published beta releases and the pinned knowledge root; the onboarding request form says what `NOT_REVIEWED` means.
- The README, the contributor and maintainer documents and the issue templates now say what our review of a rule is: the cited source is checked in our own process, mostly by automated programs, and we cannot show for each rule that a person read it.

## [0.1.0-beta.2] - 2026-12-18

<!-- release-notes:begin -->

Changes from `v0.1.0-beta.1` (6703b7bf4ae5) to `v0.1.0-beta.2` (a283409d2831), computed by `prufyx-maintainer release-notes` from the data files of the two trees. No figure or list below is typed by hand.

#### Summary

| Measure | v0.1.0-beta.1 | v0.1.0-beta.2 | Change |
| --- | --- | --- | --- |
| Projects catalogued with retained public sources | 58 | 58 | 0 |
|   of them source-only, no check | 12 | 12 | 0 |
| Projects with at least one executable check | 67 | 67 | 0 |
| CNCF source rules, active | 260 | 257 | -3 |
| CNCF projects with a rule | 53 | 53 | 0 |
| Rules for non-CNCF projects | 51 | 51 | 0 |
| Non-CNCF projects with a rule | 10 | 10 | 0 |
| Line attestations | 329 | 358 | +29 |
| Kubernetes minors with a line attestation | 18 | 18 | 0 |
| Projects with a release-line snapshot (README coverage block) | 79 | 258 | +179 |
| Upgrades between consecutive release lines | 395 | 1216 | +821 |
| A/B decided (whole release-line pair; Kubernetes served-API only pairs excluded) | 74 | 86 | +12 |
| Kubernetes served-API (decided) | 5 | 5 | 0 |
| Rule for one exact version pair only (S) | 38 | 34 | -4 |
| Listed, not judged (L) | 18 | 16 | -2 |
| Gap (G) | 260 | 1075 | +815 |

The release-line figures come from the coverage counts files (`cli/docs/generated/coverage-counts.json`) of the two releases, generated by `prufyx-maintainer coverage readme`.

#### Coverage since the previous release

previous = tag `v0.1.0-beta.1`, commit 6703b7bf4ae5, counts sha256 `e47db739bc2279111dd5c93b18c3316f178ededd880f3b4ea9de4e6dce04b035`; current counts sha256 `529f480e9de4afcae36d3692898282f010eef7d5308b15220f256617fec609eb`.

The counts carry the number of valid rules per project, not rule ids, so rules added are the per-project change of that number.

Projects added with at least one decided upgrade (3): `kubean`, `kubevela`, `radius`

Projects added to the release-line snapshot: release list known, no decided upgrade, not tested coverage (176): `aeraki-mesh`, `agones`, `akri`, `apicurio-registry`, `armada`, `artifact-hub`, `athenz`, `atlantis`, `backstage`, `bank-vaults`, `bfe`, `bootc`, `bpfman`, `brigade`, `cadence-workflow`, `capsule`, `carina`, `cartography`, `carvel`, `cdk-for-kubernetes-cdk8s`, `cedar`, `chaos-mesh`, `chaosblade`, `cloudevents`, `clusternet`, `clusterpedia`, `composefs`, `confidential-containers`, `connect-rpc`, `container2wasm`, `containerssh`, `copa`, `cozystack`, `curve`, `curvine`, `dalec`, `devfile`, `devspace`, `devstream`, `drasi`, `easegress`, `eraser`, `fabedge`, `fluid`, `fonio`, `grpc`, `hami`, `headlamp`, `hexa`, `higress`, `holmesgpt`, `hwameistor`, `hyperlight`, `inclavare-containers`, `inspektor-gadget`, `interlink`, `k0s`, `k3s`, `k8sgpt`, `kagent`, `kai-scheduler`, `kairos`, `kaito`, `kanister`, `kbind`, `kcl`, `kcp`, `kepler`, `keptn`, `keylime`, `kgateway`, `kitops`, `ko`, `konveyor`, `kpt`, `krator`, `krkn`, `krustlet`, `kserve`, `kuadrant`, `kuasar`, `kube-burner`, `kube-ovn`, `kube-rs`, `kube-vip`, `kubearmor`, `kubeclipper`, `kubedl`, `kubeelasti`, `kubefleet`, `kuberhealthy`, `kubescape`, `kubestellar`, `kubewarden`, `kudo`, `kured`, `kusionstack`, `lima`, `litmus`, `llm-d`, `logging-operator-kube-logging`, `loxilb`, `merbridge`, `meshery`, `metal3-io`, `microcks`, `modelpack`, `network-service-mesh`, `nmstate`, `nocalhost`, `notary-project`, `oauth2-proxy`, `open-cluster-management`, `open-policy-containers`, `open-service-mesh`, `open-workflow-specification`, `openchoreo`, `openebs`, `openelb`, `openeverest`, `openfeature`, `openfunction`, `opengemini`, `openmetrics`, `opentofu`, `opentracing`, `operator-framework`, `oras`, `oscal-compass`, `ovn-kubernetes`, `oxia`, `paralus`, `parsec`, `perses`, `pipecd`, `piraeus-datastore`, `podman-container-tools`, `podman-desktop`, `porter`, `pravega`, `ratify`, `rkt`, `runme-notebooks`, `schemahero`, `score`, `sealer`, `sermant`, `serverless-devs`, `service-mesh-interface-smi`, `service-mesh-performance`, `shipwright`, `slimfaas`, `slimtoolkit`, `sops`, `spiderpool`, `spin`, `spinkube`, `stacker`, `superedge`, `telepresence`, `teller`, `tikv`, `tinkerbell`, `tokenetes`, `tremor`, `trickster`, `urunc`, `vineyard`, `virtual-kubelet`, `visual-studio-code-kubernetes-tools`, `wasmcloud`, `wasmedge-runtime`, `werf`, `xline`, `youki`, `zot`

Projects removed (0): none

In projects present in both releases: upgrade pairs added 24, removed 24, decided pairs gained 4, lost 2. Valid rules in all projects: 260 -> 257 (-3).

| Project | Pairs added | Pairs removed | Decided gained | Decided lost | Valid rules |
| --- | --- | --- | --- | --- | --- |
| `argo-cd` | 1 | 1 | 0 | 0 | 7 -> 7 (0) |
| `buildpacks` | 5 | 5 | 0 | 0 | 1 -> 1 (0) |
| `cloudnativepg` | 1 | 1 | 0 | 0 | 1 -> 1 (0) |
| `cortex` | 1 | 1 | 0 | 0 | 7 -> 7 (0) |
| `emissary-ingress` | 1 | 1 | 0 | 0 | 1 -> 1 (0) |
| `external-secrets` | 1 | 1 | 0 | 0 | 0 -> 0 (0) |
| `harbor` | 1 | 1 | 0 | 1 | 9 -> 9 (0) |
| `istio` | 1 | 1 | 0 | 0 | 1 -> 1 (0) |
| `jaeger` | 1 | 1 | 0 | 0 | 6 -> 6 (0) |
| `k8gb` | 1 | 1 | 0 | 0 | 0 -> 0 (0) |
| `kubevirt` | 1 | 1 | 0 | 0 | 1 -> 1 (0) |
| `kyverno` | 1 | 1 | 0 | 1 | 7 -> 0 (-7) |
| `opa` | 1 | 1 | 0 | 0 | 6 -> 6 (0) |
| `openfga` | 1 | 1 | 0 | 0 | 2 -> 2 (0) |
| `prometheus` | 2 | 2 | 0 | 0 | 15 -> 15 (0) |
| `spire` | 1 | 1 | 0 | 0 | 2 -> 2 (0) |
| `strimzi` | 1 | 1 | 3 | 0 | 11 -> 11 (0) |
| `submariner` | 1 | 1 | 1 | 0 | 0 -> 0 (0) |
| `velero` | 1 | 1 | 0 | 0 | 2 -> 2 (0) |

- `harbor` lost a decision: 2.10 -> 2.11 (B -> -)
- `kyverno` lost a decision: 1.15 -> 1.16 (B -> G)
- `strimzi` gained a decision: 1.1 -> 1.2 (G -> A)
- `strimzi` gained a decision: 1.2 -> 1.3 (G -> A)
- `strimzi` gained a decision: 1.3 -> 1.4 (- -> A)
- `submariner` gained a decision: 0.24 -> 0.25 (- -> A)

#### Projects added to the support inventory (0)

No project was added.

#### Catalogued projects that gained their first executable check (1)

- `kubevela` (KubeVela)

#### Onboarding batches (1 approved, 22 project entries)

- batch `ob-20261215-2`, decision `approve`:
  - `actions-runner-controller` (community, new): proof pair v0.26.0 to v0.27.0
  - `aerospike-kubernetes-operator` (community, new): proof pair v4.6.0 to v4.7.0
  - `argocd-commenter` (community, new): proof pair v1.20.0 to v1.21.0
  - `argocd-rbac-operator` (community, new): proof pair v0.1.0 to v0.2.0
  - `arkmq-org-broker-operator` (community, new): proof pair v2.1.0 to v2.2.0
  - `atlas-operator` (community, new): proof pair v0.9.0 to v0.10.0
  - `ceph-s3-operator` (community, new): proof pair v0.2.0 to v0.3.0
  - `chisel-operator` (community, new): proof pair v0.6.0 to v0.7.0
  - `cluster-operator` (community, new): proof pair v2.22.0 to v2.23.0
  - `clusterpedia` (cncf, new): proof pair v0.8.0 to v0.9.0
  - `crownlabs` (community, new): proof pair v0.15.0 to v0.16.0
  - `dynatrace-operator` (community, new): proof pair v1.10.0 to v1.11.0
  - `educates-training-platform` (community, new): proof pair 3.7.0 to 3.8.0
  - `falco-operator` (community, new): proof pair v0.4.0 to v0.5.0
  - `hermes-operator` (community, new): proof pair v0.1.1 to v0.2.0
  - `istio-operator` (community, new): proof pair v2.16.0 to v2.17.0
  - `kamaji` (community, new): proof pair 26.11.2-edge to 26.12.2-edge
  - `konveyor` (cncf, new): proof pair v0.9.0 to v0.11.0
  - `kubernetes-nmstate` (community, new): proof pair v0.86.0 to v0.87.0
  - `kubevirt` (cncf, new): proof pair v1.9.0 to v1.10.0
  - `kuperator` (community, new): proof pair v0.6.0 to v0.7.0
  - `lbconfig-operator` (community, new): proof pair v0.6.0 to v0.7.0

Only approved batches are counted. A project entry names the project and the proof pair of versions the batch rests on; it does not by itself add a project to the catalogue (see the support inventory list above).

#### Projects with custom-resource version checks (109)

- added: `actions-runner-controller` (community): 1 CRD group
- added: `aerospike-kubernetes-operator` (community): 1 CRD group
- added: `argocd-commenter` (community): 1 CRD group
- added: `argocd-rbac-operator` (community): 1 CRD group
- added: `arkmq-org-broker-operator` (community): 1 CRD group
- added: `atlas-operator` (community): 1 CRD group
- added: `ceph-s3-operator` (community): 2 CRD groups
- added: `chisel-operator` (community): 1 CRD group
- added: `cluster-operator` (community): 1 CRD group
- added: `clusterpedia` (cncf): 2 CRD groups
- added: `crownlabs` (community): 1 CRD group
- added: `dynatrace-operator` (community): 1 CRD group
- added: `educates-training-platform` (community): 6 CRD groups
- added: `falco-operator` (community): 2 CRD groups
- added: `hermes-operator` (community): 1 CRD group
- added: `istio-operator` (community): 1 CRD group
- added: `kamaji` (community): 1 CRD group
- added: `konveyor` (cncf): 2 CRD groups
- added: `kubernetes-nmstate` (community): 1 CRD group
- added: `kubevirt` (cncf): 3 CRD groups
- added: `kuperator` (community): 1 CRD group
- added: `lbconfig-operator` (community): 1 CRD group

#### Rules by project (4 added, 0 removed)

| Catalogue | Project | Added | Removed | Rules now |
| --- | --- | --- | --- | --- |
| CNCF | `kubevela` | 4 | 0 | 4 |

Counts include rules that are withdrawn; withdrawn rules are not used and are listed below.

#### Rules newly withdrawn (7)

- `kyverno.crd-version-removal.updaterequests-kyverno-io.1-15-0-to-1-16-0`
- `kyverno.reports-chunk-size-removed.1-13`
- `kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-14-5`
- `kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-15-3`
- `kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-16-4`
- `kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-17-2`
- `kyverno.reports-chunk-size-unsupported-at-1-19-1-from-1-18-2`

#### Line attestations by project (11)

- `1password/onepassword-operator`: 2 now; new lines 1.8, 1.9
- `aquasecurity/trivy-operator`: 6 now; new lines 0.37
- `fluent/fluent-operator`: 3 now; new lines 3.12
- `kubean-io/kubean`: 7 now; new lines 0.41
- `mariadb-operator/mariadb-operator`: 3 now; new lines 0.35, 0.36, 0.38
- `mongodb/mongodb-kubernetes`: 9 now; new lines 1.15, 1.16, 1.17
- `operator-framework/operator-lifecycle-manager`: 4 now; new lines 0.43, 0.44, 0.45, 0.46
- `percona/percona-server-mysql-operator`: 1 now; new lines 1.2
- `radius-project/radius`: 6 now; new lines 0.57, 0.58, 0.59, 0.60, 0.62, 0.63
- `ricoberger/vault-secrets-operator`: 5 now; new lines 1.24, 1.25
- `strimzi/strimzi-kafka-operator`: 5 now; new lines 0.50, 0.51, 1.2, 1.3, 1.4

#### Versions newly covered by attestations (including new lines) (14)

Versions listed in line attestations; not an upgrade verdict.

- `1password/onepassword-operator`: 6 newly covered versions: 1.7.0, 1.7.1, 1.8.0, 1.8.1, 1.9.0, 1.9.1
- `aquasecurity/trivy-operator`: 2 newly covered versions: 0.36.1, 0.37.0
- `fluent/fluent-operator`: 1 newly covered versions: 3.12.0
- `kedacore/keda`: 2 newly covered versions: 2.21.1, 2.21.2
- `kubean-io/kubean`: 4 newly covered versions: 0.40.2, 0.40.3, 0.40.4, 0.41.0
- `mariadb-operator/mariadb-operator`: 8 newly covered versions: 0.34.0, 0.35.0, 0.35.1, 0.36.0, 0.37.0, 0.37.1, 0.38.0, 0.38.1
- `mongodb/mongodb-kubernetes`: 3 newly covered versions: 1.15.0, 1.16.0, 1.17.0
- `nginx/kubernetes-ingress`: 1 newly covered versions: 5.7.1
- `operator-framework/operator-lifecycle-manager`: 5 newly covered versions: 0.42.0, 0.43.0, 0.44.0, 0.45.0, 0.46.0
- `percona/percona-server-mysql-operator`: 2 newly covered versions: 1.1.0, 1.2.0
- `radius-project/radius`: 13 newly covered versions: 0.56.0, 0.56.1, 0.57.0, 0.57.1, 0.58.0, 0.59.0, 0.60.0, 0.60.1, 0.60.2, 0.61.0, 0.61.1, 0.62.0, 0.63.0
- `ricoberger/vault-secrets-operator`: 10 newly covered versions: 1.23.0, 1.23.1, 1.23.2, 1.24.0, 1.24.1, 1.24.2, 1.24.3, 1.24.4, 1.24.5, 1.24.6
- `strimzi/strimzi-kafka-operator`: 10 newly covered versions: 0.49.0, 0.49.1, 0.50.0, 0.50.1, 0.51.0, 1.1.0, 1.2.0, 1.3.0, 1.3.1, 1.4.0
- `submariner-io/submariner`: 2 newly covered versions: 0.23.5, 0.24.3

#### Re-derived line attestations (14)

- `ansible/awx-operator`: lines 2.15, 2.16, 2.17, 2.18, 2.19; extractor 2.7.0 -> 2.21.0
- `antrea-io/antrea`: lines 2.3, 2.4, 2.5; extractor 2.15.0 -> 2.21.0
- `aquasecurity/trivy-operator`: lines 0.32, 0.33, 0.34, 0.35, 0.36; extractor 2.7.0 -> 2.18.0
- `coredns/coredns`: lines 1.5, 1.7, 1.8, 1.10, 1.11, 1.12, 1.13, 1.14, 1.15; extractor 1.0.0 -> 1.0.0
- `cyclops-ui/cyclops`: lines 0.20, 0.21; extractor 2.7.0 -> 2.21.0
- `fluent/fluent-operator`: lines 3.10, 3.11; extractor 2.7.0 -> 2.18.0
- `kedacore/keda`: lines 2.17, 2.18, 2.19, 2.20, 2.21; extractor 2.5.0 -> 2.21.0
- `kubean-io/kubean`: lines 0.35, 0.36, 0.37, 0.38, 0.39, 0.40; extractor 2.15.0 -> 2.21.0
- `kubeswift-io/kubeswift`: lines 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10, 0.11, 0.12, 0.13, 0.14, 0.15, 0.16, 0.17, 0.18, 0.19, 0.20, 0.21, 0.22, 0.23, 0.24, 0.25, 0.26; extractor 2.16.0 -> 2.18.0
- `mongodb/mongodb-kubernetes`: lines 1.9, 1.10, 1.11, 1.12, 1.13, 1.14; extractor 2.7.0 -> 2.21.0
- `nginx/kubernetes-ingress`: lines 5.3, 5.4, 5.5, 5.6, 5.7; extractor 2.7.0 -> 2.18.0
- `ricoberger/vault-secrets-operator`: lines 1.26, 1.27, 1.28; extractor 2.15.0 -> 2.21.0
- `submariner-io/submariner`: lines 0.23, 0.24, 0.25; extractor 2.14.0 -> 2.18.0
- `theupdateframework/python-tuf`: lines 0.12, 0.14, 0.16, 0.17, 0.18, 0.19, 0.20, 1.1, 2.1, 3.1, 5.1; extractor 1.0.0 -> 1.0.0

#### Kubernetes minors

Lines with a line attestation (18): 1.20, 1.21, 1.22, 1.23, 1.24, 1.25, 1.26, 1.27, 1.28, 1.29, 1.30, 1.31, 1.32, 1.33, 1.34, 1.35, 1.36, 1.37. New since `v0.1.0-beta.1`: none.

#### How to read these figures

A catalogued project is not tested coverage: a catalogue entry says Prufyx holds retained public sources for the project, and only an executable check can block an upgrade. Decided means a valid rule or attestation covers every version of both release lines, so the answer is BLOCKED or UNKNOWN, never a whole-upgrade PASS; decided is not safe. An exact-pair rule decides only the versions it names. A line attestation says which rules were derived for a release line, not that an upgrade into it is safe. The metrics are defined in `cli/docs/coverage-report.md`.

<!-- release-notes:end -->

### Added

- Mechanical release-line attestations for the `crd.custom_resource_versions` family, derived with `crd.version-removal` 2.18.0: onepassword-operator 1.8 and 1.9, mariadb-operator 0.35, 0.36 and 0.38, radius 0.57 to 0.60, 0.62 and 0.63, Operator Lifecycle Manager 0.43 to 0.46, and percona-server-mysql-operator 1.2 (sixteen lines, five projects). No rules are added.
- Limits: these attestations cover only which custom-resource versions each release line serves, not field or schema changes and not the safety of an upgrade as a whole. Not attested: onepassword-operator 1.10 to 1.12 (the full tree holds files the extractor does not read), mariadb-operator 0.37 (v0.37.0 drops the definitions from the OLM manifests outside the listed paths), radius 0.61 (the `recipes.radapp.io` definition is absent in v0.61.x; the effect on upgraded clusters is not established), Operator Lifecycle Manager 0.42 (pair withheld), and percona-server-mysql-operator 1.1 and 1.3 (excluded end-to-end test files changed between releases).
- `kindval` scenario files for the newest two upgrade pairs of jaeger (2.20 to 2.21, 2.21 to 2.22): published chart packages pinned by digest, chart defaults, a ready-condition probe on the default workload plus readable and writable probes.
- kindval: hop scenarios (chart-defaults) for harbor 2.13 to 2.15 and kyverno 1.17 to 1.19, two pairs each, chart packages pinned by sha256.
- Refusals recorded as a judgement, no scenario written, and this PR adds no code that emits them: cilium (not-an-addon-hop-on-kind, the chart replaces the cluster network plugin), istio base chart (judgement, not tested: no-ready-condition-probe, the chart holds no workload; the repository index was not fetchable, HTTP 403), longhorn (judgement, not tested: no-ready-condition-probe, needs node-level storage tooling that a kind node lacks).
- Object names come from the chart naming helpers and are not confirmed by a render.
- `kindval` claims v4 with the `addon-hop` kind: an add-on chart upgraded in place between two versions under named values, with seed objects and probes, a hop run contract, decision rules, reason codes and findings. A hop is blocked only on a deterministic diagnosis; a slow or not-ready release is never a blocker on one run. A v1 or v2 results file is unchanged.
- `kindval evaluate --records DIR` writes a test record (`prufyx.io/test-record/v2`) for every decided hop claim. A record is reference evidence from kind, and nothing in the CLI or the shipped knowledge reads one.
- `kindval hop` runs the add-on upgrade hops of a v4 claims file on a kind cluster: it installs the from chart, seeds objects, probes readiness, upgrades the release in place with the same values, probes again and writes the hop run file that `evaluate` reads.
- It refuses a chart repository that is private, numeric, wildcard-DNS or resolves to a non-public address before any fetch to the named host, requires both chart packages pinned by sha256 (a mismatch is `chart-digest-mismatch`), passes helm and kubectl a closed environment, and redacts every free text before the run is written.
- The eight add-on hop controls now have their chart: nine small packages carried by the tool, built the same way every time.
- The runner was tested with fakes of kind, helm and kubectl. It was first run on a disposable test cluster on 2026-12-18; no results are published as records yet.
- `kindval` hop scenario files for the two newest prometheus upgrade pairs (3.13 to 3.14, 3.14 to 3.15) under the chart defaults, with the prometheus-community server chart pinned by package digest.
- opentelemetry, thanos and vitess get no scenario file: no chart that installs under its defaults, or no public chart repository.
- `kindval` hop scenario files (claims v4, values profile `chart-defaults`, no values override) for the two newest upgrade pairs of coredns, kube-state-metrics, metrics-server and ingress-nginx: eight files under `cli/internal/tools/kindval/scenarios/<project>/`.
- Each scenario pins both chart packages by sha256, names only seed objects without `data` or `stringData`, and lists probes the contract defines. fluent-bit is refused with the reason `no-ready-condition-probe`: under chart defaults its workload has no readiness condition to probe.
- A test decodes every scenario strictly and refuses a non-public repository, a missing or malformed digest, a `data` member and another profile.
- KubeVela: four mechanical rules block an upgrade from the 1.8 line to the 1.9 line while manifests still use `core.oam.dev/v1alpha2` of Application, ApplicationRevision, ComponentDefinition or TraitDefinition, which 1.9 no longer serves. Upgrades from 1.7 to 1.8 stay `UNKNOWN`: the CRD sources do not show whether EnvBinding was removed or moved.
- QA gate, rules oracle: minimum source versions (etcd 3.6, Harbor 2.15, Cilium 1.19, Contour 1.20, Ceph 20.2) are checked on every run of the rules suite, in both rule packs. An embedded data file or rules file that the gate has not classified, or cannot read, is an error. A rule that can PASS and covers an older source for one of these lines is a wrong PASS, and so is a probed upgrade from an older source that passes with every checked condition declared safe. An unreadable rule or an inconclusive probe is an error. The Cilium minimum is derived from upstream text that names no version. Two upstream limits that one minimum cannot express are checked the same way: Ceph upgrades to a release older than the source release, and mariadb-operator upgrades below 26.0.0 that skip a release or name an unlisted one.
- `prufyx-maintainer release-docs regen --root DIR --mode unreleased`: it regenerates the README coverage regions, the preview counts and `cli/docs/generated/coverage-counts.json`, and with `--release-blocks` (release cut) also the generated blocks of the unreleased notes file and CHANGELOG entry, with the same code the check uses, so a data change needs no hand commit. It is deterministic and idempotent, writes only inside the generated blocks and the counts file, restores the written files when it returns an error, reads no network, and refuses a root that is not the top level of a git work tree. With `--release-blocks` it needs the tags fetched and refuses a shallow clone, more than one notes file without a tag, and an untagged version that is not higher than every local version tag.
- `prufyx-maintainer release-docs check --mode unreleased --blocks-base COMMIT`: the README coverage regions and the counts file must be current, while a generated release notes or CHANGELOG block may stay as the base commit has it; any other difference in a block fails. CI passes the base commit of its event. The `release` and `cut` modes require every block to be current, as before. Rendered blocks containing raw markup, links, control characters or a `## ` heading are refused, and the command ignores inherited git settings and replace refs.
- The release-docs check requires the marker pair of the CHANGELOG `[Unreleased]` entry, when present, to be empty. An onboarding batch may change `cli/docs/generated/coverage-counts.json` only to its regeneration from the proposed data. The release notes and coverage report renderers are now gate paths.
- `prufyx-maintainer release-freshness --due-before <time> --json` lists every embedded evidence entry that ends before the given time (kind, identifier, end date, whether it is mechanical, reviewed or unknown, and the ISO week of its end date), read-only and from the same evidence the release gate checks; the gate mode is unchanged.
- hoprecord: a reference-only format and checker for upgrade-test records of add-on hops on a kind cluster. It is display-only and never an input of a decision. One run alone is a hold, a record needs two runs from two distinct runners, and readiness is derived from the stage and probe results, never read from a word in the run file. Nothing calls it yet and no record is published.
- kindval: a `kindval verify` subcommand that asks the hop record checker whether a written record holds, over local files only, and prints one line (ADMIT, HOLD or REFUSE with a closed reason, exit 0, 3 or 4). The runner names come from a registry kept by the operator of the boxes, looked up by the digest of each run file; it shows that two run files were registered to two box instances, not a proof of two machines. Reference-only and display-only; no real run was verified, nothing is published.
- kindval: a writer and a `kindval record` subcommand that turn two finished add-on hop runs from two distinct runners, plus the claims file, into a hop record, or hold with a closed reason. It is reference-only and display-only: it never decides, it is not an input of any decision, and a kind cluster result is not production fidelity. Nothing is published and no record is added to the knowledge.
- kindval: hop scenarios (chart-defaults) for argo-cd 3.3 to 3.4 and 3.4 to 3.5. They are inputs for a hop run on a kind cluster; a hop result is a test-cluster result, not production fidelity, and no test record is published.

### Changed

- The Istio CRD target declares that `pkg/config/schema/metadata.yaml` defines no CustomResourceDefinition (checked at every release), so a change to that code-generation list no longer keeps an Istio line from attestation. The reviewed exclusion of the whole `tests/integration/pilot/testdata/` directory is narrowed to its two MCS API templates: the Gateway API and inference extension copies there are in Kubernetes-reserved API groups and are left out by the default rule, and any other definition in the directory now blocks attestation.
- The CRD version extractor (2.18.0) no longer stops a release or reports a conflict for an `apiextensions.k8s.io/v1beta1` definition that sits beside the `v1` definition of the same name, group and kind, in the listed paths or elsewhere in the repository. The v1 definition is the source; the v1beta1 one is recorded (the `legacy` member of an inventory; in the scan a `legacy-copy` finding with the reason `v1beta1-superseded`), and such a pair is not attested. Every other v1beta1 shape keeps its earlier outcome.
- `crd.version-removal` 2.21.0: a release-line pair is no longer kept from being attested when a later release drops a definition that only a file under a tree the extractor proved to be a test or example tree carried, changes the bytes of a file of that tree, deletes, renames or moves a copy of the listed definitions, or carries a definition outside the listed paths at another path than an earlier release did, and a Helm chart dependency or remote kustomize resource named by a file inside such a tree no longer keeps the tree blocking. A tree the proof cannot clear, a file that serves a version the listed definition does not serve, a changed file under a reviewed exclusion and a served version that a file drops in place (whatever another file serves, and also when the file ends up as a copy of the listed definition) are compared as before. The version number 2.20.0 is left unused; a change that lands after this one takes a number above 2.21.0.
- The CRD version extractor (2.19.0) no longer refuses the attestation of a release line for a changed excluded file when both releases prove that it is a decoded kustomization or `Chart.yaml` that defines no custom resource and names the exact same external references. The path and both `SHA-256` digests of the change are recorded under `completeness.excludedChanges`. Every other changed excluded file keeps its refusal.
- The Helm values extractor (1.5.0) derives a placeholder claim from the chart metadata file itself. On a target without an anchor mapping, a chart version that differs from the release version is bound to it only when the comment block directly above the `version` key states that the version is set or replaced at build or release time, corroborated by either `0.0.0` or `v0.0.0` beside no other `appVersion`, or by an equal `appVersion` in the same file; a declared version that is the version of a release of the pair's two lines withholds whatever the comment says. When `Chart.yaml` is absent, a single `Chart.<word>.yaml` file is read in its place; two or more such files, or `Chart.yaml` beside one, fail closed. Each binding records the matched file, line and comment in the pair proof, in derived candidate descriptions (file and line only) and in an informational ledger entry. A bare `0.0.0` without that comment, a mismatch outside the rule, a wrong chart name and a mapped target keep their refusals. Verified on one fixture pair each for cert-manager (`1.20.0 -> 1.21.0`) and the Istio gateway chart (`1.31.5 -> 1.32.1`).
- `kindval` hop runs and test records refuse an `architecture` or `containerRuntimeVersion` outside a closed shape, and hop results refuse unbounded or unredacted not-ready, rejection and seed-object names and malformed `crds.removed`/`crds.leftover` entries.
- `kindval` refuses a seed object that names a member twice or names `apiVersion`, `kind`, `metadata`, `after`, `metadata.name` or `metadata.namespace` in another case, and a hop run file that names a member twice or holds data after the run.
- `kindval evaluate --records` creates each record file only when none of its name exists, and removes the files it wrote when a write fails midway.
- `addon-hop` results that agree within each line but differ across lines are `undetermined` with the new reason `lines-disagree`; `possible-timing` stays for results of one line that disagree. A claim whose every result is stale or in the future reports no `nodeImageDigest`.
- The pinned release-line snapshot has a fixed path, `coveragereport/data/lines-pinned.json`. The merge gate admits a change of it only as a re-pin it reproduces itself: no project removed, no date moved back or past the gate's date, every project with a later capture date equal to the base entry united with the tags of its repository, and every new project listed in the base branch's CNCF landscape list and equal to what its repository's tags give. Anything else is refused; projects that only lag their tags are all named in one run as late or incomplete. An admitted re-pin is stated on the pass line with the number of refreshed and added projects, and the added projects are named.
- `prufyx-maintainer coverage repin` builds such a re-pin from captured tag listings and names the projects it adds. With `--recheck-tags-dir` it holds back the projects the second listing does not confirm and reports them as late or incomplete.
- The release notes name an added project with no decided upgrade apart from the others: release list known, no decided upgrade, not tested coverage.
- The README coverage block and the coverage report state the decided upgrades as counts, with the number of projects and upgrades that have a known release list and no decided upgrade. A known release list is not tested coverage.
- The release-line snapshot is refreshed from the catalogue repositories' tags, read on 2026-12-15 and confirmed by a second listing (it replaces the earlier lines-2026-12-12.json re-pin): one hundred seventy-nine projects are added at snapshot level and fifty-nine pinned projects carry new lines or releases. Five projects (crossplane, dapr, keda, tekton, volcano) keep their previous entry because newer releases would undo decided pairs; their line attestations name the releases of the previous snapshot. A listed release is a fresh version list, not tested coverage. The previous pin files are untouched. The canonical lines file, the README block and coverage-counts.json follow.
- `prufyx-maintainer target-draft generate` reads byte-identical copies of a definition file as one source (the path first in byte order) when the rules carry no `installPaths` or `installSurface`, and reports the others as `identical-copy`. Copies that differ in any byte still end in the stop `duplicate-crd`. The path read is chosen by byte order only and need not be the copy users install. If the copies drift apart at a later tag, only a new `generate` run with that tag stops; a difference limited to the schema or storage flag of a copy that is not read is not detected by derive or `verify-pr`.
- Renewed 27 line attestations by re-deriving them with the current extractor builds against the same pinned tags (the extractor build changed since the earlier attestations: the code digest changed for all 27 lines and the extractor version for 7 of them): CoreDNS 9, python-tuf 11, AWX Operator 5 and Cyclops 2. Each run was re-derived byte for byte before it was applied. The new end dates are 16 February 2027 (Cyclops), 3 March (AWX Operator), 9 March (python-tuf) and 16 March (CoreDNS).
- Renewed 15 line attestations by re-deriving them with the current extractor builds against the same pinned tags (the extractor build changed since the earlier attestations: the code digest and the extractor version changed for all 15 lines) (Kubean 6, MongoDB Kubernetes 6 and Vault Secrets Operator 3), and added 6 attestations: Kubean 0.41 (including 0.40.4 in its line 0.40), MongoDB Kubernetes 1.15, 1.16 and 1.17, and Vault Secrets Operator 1.24 and 1.25. The two Vault Secrets Operator lines had been withdrawn earlier and are attested again, so they leave the withdrawn-line test table. Each run was re-derived byte for byte before it was applied. The new end dates are 23 February 2027 (Kubean and MongoDB Kubernetes) and 3 March 2027 (Vault Secrets Operator).
- Renewed the 10 Strimzi custom-resource version-removal rules by re-derivation with extractor 2.21.0 (new end 16 March 2027). The remediation advice text of these 10 rules changed to the wording of the current extractor: it now asks to verify a completed storage migration before removing old status.storedVersions, then to migrate manifests and clients to the v1 API, and to follow the supported controller migration or investigate before the upgrade.
- Strimzi lines 0.50, 0.51, 1.2 and 1.3 had been withdrawn earlier; they are attested again by this re-derivation, together with line 1.4 (they are not new release lines), so the four lines leave the withdrawn-line list of the extractor batch and its test table. Strimzi line 1.1 stays withdrawn.
- Renewed 8 line attestations by re-deriving them with the current extractor builds against the same pinned tags (the extractor build changed since the earlier attestations: the code digest and the extractor version changed for all 8 lines): KEDA 2.17 to 2.21 (5) and Antrea 2.3 to 2.5 (3). The new end dates are 16 February 2027 (Antrea) and 23 February 2027 (KEDA).
- Re-derived the 19 Kubernetes served-API lists for lines 1.19 to 1.37 from the pinned OpenAPI specification (new end 18 March 2027).
- Refreshed the pinned coverage snapshot of KEDA to the current upstream tags (releases 2.21.1 and 2.21.2 added to line 2.21); no other project changed. This keeps the KEDA upgrade pairs decided, as the renewed KEDA attestations require.
- Renewed the evidence dates of 46 CNCF project rules and 13 community project rules that were due to expire between 13 and 25 January 2027: CNCF rules for Kubernetes (13), Argo CD (3), Prometheus (4), Falco (4), Harbor, Jaeger, OpenCost, Rook and Vitess (2 each), Cortex (2), and Cloud Custodian, CoreDNS, Envoy, in-toto, NATS, OPA, OpenFGA, SPIRE, Thanos and Velero (1 each); community rules for MariaDB Operator (4), Grafana, Kibana and OpenSearch (2 each), and Argo Workflows, Ceph and Fluent Bit (1 each).
- How each rule was checked: for rules citing a tagged upstream commit, the commit still carries its tag, the cited file at it hashes to the recorded digest, and the cited line span is inside the file. For the 14 rules citing an untagged commit (13 Kubernetes website, 1 Velero), the commit exists, is reachable from the upstream default branch, and the cited file at it hashes to the recorded digest. For the 5 rules citing a release-notes page pinned to a commit (Cortex 2, Falco 2, Thanos 1), the page was fetched again and matches the recorded digest with the cited lines present.
- This shows that the pinned source is unchanged; it does not compare against a newer release line. Rule bodies and sources are unchanged. The new end dates are 9 and 16 March 2027, and 15 March 2027 for one community rule.
- Renewed six chart source rows (cert-manager, external-secrets, Istio gateway, KEDA chart, MetalLB and OpenTelemetry Collector) at newer release commits of the same cited text; the cited lines are unchanged except MetalLB and OpenTelemetry Collector, whose cited line spans moved with the same text. New end date 12 March 2027.
- kindval record: `--out` is created and never replaced, and the command refuses to start when it exists. The cases the record checker refuses print REFUSE and the checker's reason instead of HOLD, and exit 4.

### Fixed

- `kindval hop` records definitions that a release registers at run time and removes them at cleanup, so such a hop is no longer cleanup-failed; six more cluster-scoped kinds are refused as seeds.
- The runner tests cover a server dry run of an object that a create made; the docs say that on a chart digest mismatch the name, version and `appVersion` recorded are the claim's.
- The seven Kyverno rules are withdrawn: the UpdateRequest `v1beta1` removal rule for 1.15.0 to 1.16.0, the `reportsChunkSize` rule for 1.12.5 to 1.13.0, and the five `reportsChunkSize` rules from 1.14.5, 1.15.3, 1.16.4, 1.17.2, and 1.18.2 to 1.19.1. The upstream upgrade guide does not support a direct upgrade from previous versions installed with the YAML manifests, and no input names the install method, so the scoped PASS these rules gave was wrong for a YAML installation. Those transitions now report UNKNOWN, including the cases they used to report as blocked.
- The release-line snapshot is re-pinned as lines-2026-12-11.json so that submariner carries 0.23.5, 0.24.3 and the new line 0.25 (0.25.0), read from the upstream tag listings with `coverage lines-from-tags`. Line attestations count only when their releases equal the snapshot's releases exactly; the attestations re-derived from the current tags name 0.23.1 to 0.23.5 and 0.24.0 to 0.24.3, which the previous pin did not list. Only the submariner entry differs from the previous pin (also in the canonical lines file); capturedOn and pinnedOn are unchanged, so the evaluation clock is unchanged. The previous pin file is untouched.
- Refuse cached evidence renewal after a failed repository refresh or a mismatched release baseline, including saved worklists supplied to human reattestation.
- The KIND-VAL CRD check no longer drops documents silently: an incomplete or repeated definition, an unlisted object, or a cited file without a definition now refuses the release instead of letting a missing definition read as a removed API version. Objects that are left out are counted per file in the run record (`skipped`).
- QA gate, CRD oracle: a `List` document, a document that is not a mapping, another `apiextensions.k8s.io` document that is not a CustomResourceDefinition, a definition that is neither `apiextensions.k8s.io/v1` nor a complete `v1beta1` one with a `spec.versions` list, or a definition repeated by name, by group and kind, or by version is now an error instead of being skipped or merged.
- QA gate, live probe: a definition set that cannot be applied or established is now an error instead of a skip.
- QA gate, rules oracle: a rule counts as reached only when the report holds its own `BLOCKED` claim (a withdrawn rule: its own withdrawn claim). In pull-request mode every changed rule that the head still ships, or every rule when the change cannot be narrowed, must be reached; otherwise it is an error. A head rule file that is unreadable or repeats a rule id is an error.

### Security

- The QA batch gate refuses a change to either upstream repository of a CRD version target, including its remote repository, and requires a new target to use repositories trusted in the same role, listed by the operator or covered by a signed batch.
- Target files are read strictly, so the gate scripts and the extractor cannot read different targets from the same bytes.
- The CRD oracle uses a clone, cached or just made, only when its origin is the declared repository, the kind probe does the same for its cached clone, and the oracle refuses a batch binding whose target or target-file digest differs.
- Gate mode refuses a blank sandbox prefix before anything runs, and an existing run directory is refused.
- The gate knows a second source token for the rows of the repository authority file, `project-registry`, and holds its rows to a rule that applies to every signer: no replacement, no repository another slug names, the row scope of a slug, at most 20 rows, the file alone in its change. A bot row may not carry the token. The token is provenance only; the digest is defined in the coverage report guide.

## [0.1.0-beta.1] - 2026-12-08

The block below is generated by `prufyx-maintainer release-notes` (see `cli/docs/releasing.md`); do not edit it by hand. The entries after it are written by hand.

<!-- release-notes:begin -->

Changes from `v0.1.0-beta.0` (70f67cac4a3b) to `v0.1.0-beta.1` (577f24841ef9), computed by `prufyx-maintainer release-notes` from the data files of the two trees. No figure or list below is typed by hand.

#### Summary

| Measure | v0.1.0-beta.0 | v0.1.0-beta.1 | Change |
| --- | --- | --- | --- |
| Projects catalogued with retained public sources | 58 | 58 | 0 |
|   of them source-only, no check | 11 | 12 | +1 |
| Projects with at least one executable check | 67 | 67 | 0 |
| CNCF source rules, active | 252 | 260 | +8 |
| CNCF projects with a rule | 53 | 53 | 0 |
| Rules for non-CNCF projects | 42 | 51 | +9 |
| Non-CNCF projects with a rule | 10 | 10 | 0 |
| Line attestations | 104 | 329 | +225 |
| Kubernetes minors with a line attestation | 18 | 18 | 0 |
| Projects with a release-line snapshot (README coverage block) | 78 | 79 | +1 |
| Upgrades between consecutive release lines | 390 | 395 | +5 |
| A/B decided (whole release-line pair; Kubernetes served-API only pairs excluded) | 38 | 74 | +36 |
| Kubernetes served-API (decided) | 5 | 5 | 0 |
| Rule for one exact version pair only (S) | 40 | 38 | -2 |
| Listed, not judged (L) | 0 | 18 | +18 |
| Gap (G) | 307 | 260 | -47 |

The release-line figures come from the coverage counts files (`cli/docs/generated/coverage-counts.json`) of the two releases, generated by `prufyx-maintainer coverage readme`.

The figures for `v0.1.0-beta.0` in this section are approximate: that release has no counts file, so they were recomputed from its rules with the current pinned release lines.

#### Coverage since the previous release

previous = tag `v0.1.0-beta.0`, commit 70f67cac4a3b, counts sha256 `db6de7abaa93a36e8222da29b908b688add5d17bfa1a1f3ad9f5bc9b4d8a98c3`; current counts sha256 `e47db739bc2279111dd5c93b18c3316f178ededd880f3b4ea9de4e6dce04b035`.

The counts carry the number of valid rules per project, not rule ids, so rules added are the per-project change of that number.

Projects added (9): `burrito (community)`, `chaosblade-operator (community)`, `furiko (community)`, `github-actions-runner-operator (community)`, `k8s-cleaner (community)`, `kmesh`, `kubemod (community)`, `movetokube-postgres-operator (community)`, `ollama-operator (community)`

Projects removed (0): none

In projects present in both releases: upgrade pairs added 0, removed 0, decided pairs gained 50, lost 13. Valid rules in all projects: 252 -> 260 (+8).

| Project | Pairs added | Pairs removed | Decided gained | Decided lost | Valid rules |
| --- | --- | --- | --- | --- | --- |
| `antrea` | 0 | 0 | 5 | 0 | 0 -> 0 (0) |
| `cert-manager` | 0 | 0 | 0 | 2 | 0 -> 0 (0) |
| `cilium` | 0 | 0 | 0 | 0 | 4 -> 1 (-3) |
| `contour` | 0 | 0 | 5 | 0 | 1 -> 0 (-1) |
| `dapr` | 0 | 0 | 3 | 0 | 1 -> 1 (0) |
| `dex` | 0 | 0 | 5 | 0 | 0 -> 0 (0) |
| `envoy` | 0 | 0 | 4 | 0 | 6 -> 10 (+4) |
| `etcd` | 0 | 0 | 0 | 0 | 10 -> 9 (-1) |
| `falco` | 0 | 0 | 4 | 0 | 6 -> 10 (+4) |
| `gateway-api (community)` | 0 | 0 | 3 | 0 | 0 -> 0 (0) |
| `harbor` | 0 | 0 | 4 | 0 | 7 -> 9 (+2) |
| `k8up` | 0 | 0 | 5 | 0 | 0 -> 0 (0) |
| `koordinator` | 0 | 0 | 5 | 0 | 0 -> 0 (0) |
| `nats` | 0 | 0 | 2 | 0 | 6 -> 8 (+2) |
| `openkruise` | 0 | 0 | 0 | 2 | 0 -> 0 (0) |
| `openyurt` | 0 | 0 | 3 | 0 | 0 -> 1 (+1) |
| `strimzi` | 0 | 0 | 0 | 4 | 11 -> 11 (0) |
| `submariner` | 0 | 0 | 2 | 0 | 0 -> 0 (0) |
| `velero` | 0 | 0 | 0 | 5 | 2 -> 2 (0) |

- `antrea` gained a decision: 2.2 -> 2.3 (G -> A)
- `antrea` gained a decision: 2.3 -> 2.4 (G -> A)
- `antrea` gained a decision: 2.4 -> 2.5 (G -> A)
- `antrea` gained a decision: 2.5 -> 2.6 (G -> A)
- `antrea` gained a decision: 2.6 -> 2.7 (G -> A)
- `cert-manager` lost a decision: 1.19 -> 1.20 (A -> G)
- `cert-manager` lost a decision: 1.20 -> 1.21 (A -> G)
- `contour` gained a decision: 1.28 -> 1.29 (G -> A)
- `contour` gained a decision: 1.29 -> 1.30 (G -> A)
- `contour` gained a decision: 1.30 -> 1.31 (G -> A)
- `contour` gained a decision: 1.31 -> 1.32 (G -> A)
- `contour` gained a decision: 1.32 -> 1.33 (G -> A)
- `dapr` gained a decision: 1.16 -> 1.17 (G -> A)
- `dapr` gained a decision: 1.17 -> 1.18 (G -> A)
- `dapr` gained a decision: 1.18 -> 1.19 (G -> A)
- `dex` gained a decision: 2.41 -> 2.42 (G -> A)
- `dex` gained a decision: 2.42 -> 2.43 (G -> A)
- `dex` gained a decision: 2.43 -> 2.44 (G -> A)
- `dex` gained a decision: 2.44 -> 2.45 (G -> A)
- `dex` gained a decision: 2.45 -> 2.46 (G -> A)
- `envoy` gained a decision: 1.35 -> 1.36 (G -> B)
- `envoy` gained a decision: 1.36 -> 1.37 (G -> B)
- `envoy` gained a decision: 1.37 -> 1.38 (G -> B)
- `envoy` gained a decision: 1.39 -> 1.40 (G -> B)
- `falco` gained a decision: 0.41 -> 0.42 (G -> B)
- `falco` gained a decision: 0.42 -> 0.43 (G -> B)
- `falco` gained a decision: 0.43 -> 0.44 (G -> B)
- `falco` gained a decision: 0.44 -> 0.45 (G -> B)
- `gateway-api (community)` gained a decision: 1.3 -> 1.4 (G -> A)
- `gateway-api (community)` gained a decision: 1.5 -> 1.6 (G -> A)
- `gateway-api (community)` gained a decision: 1.6 -> 1.7 (G -> A)
- `harbor` gained a decision: 2.10 -> 2.11 (G -> B)
- `harbor` gained a decision: 2.11 -> 2.12 (G -> B)
- `harbor` gained a decision: 2.12 -> 2.13 (G -> B)
- `harbor` gained a decision: 2.13 -> 2.14 (G -> B)
- `k8up` gained a decision: 2.11 -> 2.12 (G -> A)
- `k8up` gained a decision: 2.12 -> 2.13 (G -> A)
- `k8up` gained a decision: 2.13 -> 2.14 (G -> A)
- `k8up` gained a decision: 2.14 -> 2.15 (G -> A)
- `k8up` gained a decision: 2.15 -> 2.16 (G -> A)
- `koordinator` gained a decision: 1.3 -> 1.4 (G -> A)
- `koordinator` gained a decision: 1.4 -> 1.5 (G -> A)
- `koordinator` gained a decision: 1.5 -> 1.6 (G -> A)
- `koordinator` gained a decision: 1.6 -> 1.7 (G -> A)
- `koordinator` gained a decision: 1.7 -> 1.8 (G -> A)
- `nats` gained a decision: 2.11 -> 2.12 (G -> B)
- `nats` gained a decision: 2.14 -> 2.15 (G -> B)
- `openkruise` lost a decision: 1.7 -> 1.8 (A -> G)
- `openkruise` lost a decision: 1.8 -> 1.9 (A -> G)
- `openyurt` gained a decision: 1.3 -> 1.4 (G -> A)
- `openyurt` gained a decision: 1.4 -> 1.5 (G -> A)
- `openyurt` gained a decision: 1.5 -> 1.6 (G -> A)
- `strimzi` lost a decision: 0.50 -> 0.51 (A -> G)
- `strimzi` lost a decision: 1.0 -> 1.1 (A -> G)
- `strimzi` lost a decision: 1.1 -> 1.2 (A -> G)
- `strimzi` lost a decision: 1.2 -> 1.3 (A -> G)
- `submariner` gained a decision: 0.22 -> 0.23 (G -> A)
- `submariner` gained a decision: 0.23 -> 0.24 (G -> A)
- `velero` lost a decision: 1.13 -> 1.14 (A -> G)
- `velero` lost a decision: 1.14 -> 1.15 (A -> G)
- `velero` lost a decision: 1.15 -> 1.16 (A -> G)
- `velero` lost a decision: 1.16 -> 1.17 (A -> G)
- `velero` lost a decision: 1.17 -> 1.18 (A -> S)

#### Projects added to the support inventory (1)

- `openyurt` (OpenYurt): executable check

#### Catalogued projects that gained their first executable check (0)

None.

#### Onboarding batches (0 approved, 0 project entries)

No onboarding batch was added.

#### Projects with custom-resource version checks (87)

No project was added or removed.

#### Rules by project (24 added, 0 removed)

| Catalogue | Project | Added | Removed | Rules now |
| --- | --- | --- | --- | --- |
| CNCF | `envoy` | 4 | 0 | 10 |
| CNCF | `falco` | 4 | 0 | 10 |
| CNCF | `harbor` | 4 | 0 | 11 |
| CNCF | `nats` | 2 | 0 | 8 |
| CNCF | `openyurt` | 1 | 0 | 1 |
| community-project | `mariadb-operator` | 9 | 0 | 10 |

Counts include rules that are withdrawn; withdrawn rules are not used and are listed below.

#### Rules newly withdrawn (7)

- `cilium.crd-version-removal.ciliumnodeconfigs-cilium-io.1-19-0-to-1-20-0`
- `cilium.nonempty-requires-crd-maxitems.1-18-13-to-1-19-7`
- `cilium.nonempty-requires-rejected.1-19`
- `contour.gateway-v1alpha1-removed.1-19-0-to-1-20-0`
- `etcd.v2-proxy-flags-removed.3-6`
- `harbor.installer-with-chartmuseum-flag-removed.2-10-to-2-15`
- `harbor.installer-with-chartmuseum-flag-removed.2-11-to-2-15`

#### Line attestations by project (30)

- `antrea-io/antrea`: 5 now; new lines 2.3, 2.4, 2.5, 2.6, 2.7
- `cert-manager/cert-manager`: 0 now; removed lines 1.20, 1.21
- `chaosblade-io/chaosblade-operator`: 4 now; new lines 1.4, 1.6, 1.7, 1.8
- `coredns/coredns`: 9 now; new lines 1.5, 1.7, 1.8, 1.10, 1.11, 1.12, 1.13, 1.14, 1.15
- `dexidp/dex`: 5 now; new lines 2.42, 2.43, 2.44, 2.45, 2.46
- `evryfs/github-actions-runner-operator`: 5 now; new lines 0.7, 0.8, 0.9, 0.10, 0.11
- `fluent/fluentd`: 17 now; new lines 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 1.8, 1.9, 1.10, 1.11, 1.12, 1.15, 1.17, 1.18, 1.19, 1.20
- `furiko-io/furiko`: 3 now; new lines 0.1, 0.2, 0.3
- `gianlucam76/k8s-cleaner`: 5 now; new lines 0.20, 0.21, 0.22, 0.23, 0.24
- `in-toto/in-toto`: 8 now; new lines 1.1, 1.2, 1.3, 1.4, 2.1, 2.2, 2.3, 3.1
- `k8up-io/k8up`: 5 now; new lines 2.12, 2.13, 2.14, 2.15, 2.16
- `kmesh-net/kmesh`: 2 now; new lines 1.1, 1.2
- `koordinator-sh/koordinator`: 5 now; new lines 1.4, 1.5, 1.6, 1.7, 1.8
- `kubean-io/kubean`: 6 now; new lines 0.35, 0.36, 0.37, 0.38, 0.39, 0.40
- `kubemod/kubemod`: 5 now; new lines 0.17, 0.18, 0.19, 0.20, 0.21
- `kubernetes-sigs/gateway-api`: 3 now; new lines 1.4, 1.6, 1.7
- `kubeswift-io/kubeswift`: 23 now; new lines 0.22, 0.23, 0.24, 0.25, 0.26
- `movetokube/postgres-operator`: 4 now; new lines 2.1, 2.2, 2.3, 2.4
- `nekomeowww/ollama-operator`: 5 now; new lines 0.6, 0.7, 0.8, 0.9, 0.10
- `openfga/openfga`: 18 now; new lines 0.1, 1.2, 1.7, 1.9, 1.10, 1.11, 1.12, 1.13, 1.14, 1.15, 1.16, 1.17, 1.18, 1.19, 1.20, 1.21, 1.22, 1.23
- `openkruise/kruise`: 0 now; removed lines 1.8, 1.9
- `openyurtio/openyurt`: 3 now; new lines 1.4, 1.5, 1.6
- `padok-team/burrito`: 5 now; new lines 0.11, 0.12, 0.13, 0.14, 0.15
- `projectcontour/contour`: 5 now; new lines 1.29, 1.30, 1.31, 1.32, 1.33
- `prometheus/prometheus`: 90 now; new lines 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10, 0.11, 0.12, 0.13, 0.14, 0.15, 0.16, 0.17, 0.18, 0.20, 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 1.8, 2.2, 2.3, 2.5, 2.6, 2.7, 2.8, 2.9, 2.10, 2.11, 2.12, 2.13, 2.14, 2.15, 2.16, 2.17, 2.18, 2.19, 2.20, 2.21, 2.22, 2.23, 2.24, 2.25, 2.26, 2.27, 2.28, 2.29, 2.30, 2.31, 2.32, 2.33, 2.34, 2.35, 2.36, 2.38, 2.39, 2.40, 2.41, 2.42, 2.43, 2.44, 2.46, 2.47, 2.48, 2.49, 2.50, 2.51, 2.52, 2.53, 2.54, 2.55, 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 3.9, 3.11, 3.12, 3.13, 3.14, 3.15, 3.16
- `ricoberger/vault-secrets-operator`: 3 now; new lines 1.26, 1.27, 1.28
- `strimzi/strimzi-kafka-operator`: 0 now; removed lines 0.50, 0.51, 1.1, 1.2, 1.3
- `submariner-io/submariner`: 3 now; new lines 0.23, 0.24, 0.25
- `theupdateframework/python-tuf`: 11 now; new lines 0.12, 0.14, 0.16, 0.17, 0.18, 0.19, 0.20, 1.1, 2.1, 3.1, 5.1
- `velero-io/velero`: 0 now; removed lines 1.14, 1.15, 1.16, 1.17, 1.18

#### Versions newly covered by attestations (including new lines) (27)

Versions listed in line attestations; not an upgrade verdict.

- `antrea-io/antrea`: 21 newly covered versions: 2.2.0, 2.2.1, 2.2.2, 2.3.0, 2.3.1, 2.3.2, 2.4.0, 2.4.1, 2.4.2, 2.4.3, 2.4.4, 2.4.5, 2.5.0, 2.5.1, 2.5.2, 2.5.3, 2.6.0, 2.6.1, 2.6.2, 2.6.3, 2.7.0
- `chaosblade-io/chaosblade-operator`: 11 newly covered versions: 1.3.0, 1.4.0, 1.5.0, 1.6.0, 1.7.0, 1.7.1, 1.7.2, 1.7.3, 1.7.4, 1.7.5, 1.8.0
- `coredns/coredns`: 52 newly covered versions: 1.4.0, 1.5.0, 1.5.1, 1.5.2, 1.6.0, 1.6.1, 1.6.2, 1.6.3, 1.6.4, 1.6.5, 1.6.6, 1.6.7, 1.6.8, 1.6.9, 1.7.0, 1.7.1, 1.8.0, 1.8.1, 1.8.2, 1.8.3, 1.8.4, 1.8.5, 1.8.6, 1.8.7, 1.9.0, 1.9.1, 1.9.2, 1.9.3, 1.9.4, 1.10.0, 1.10.1, 1.11.0, 1.11.1, 1.11.3, 1.11.4, 1.12.0, 1.12.1, 1.12.2, 1.12.3, 1.12.4, 1.13.0, 1.13.1, 1.13.2, 1.14.0, 1.14.1, 1.14.2, 1.14.3, 1.14.4, 1.14.5, 1.14.6, 1.14.7, 1.15.0
- `dapr/dapr`: 3 newly covered versions: 1.17.19, 1.18.10, 1.19.1
- `dexidp/dex`: 11 newly covered versions: 2.41.0, 2.41.1, 2.42.0, 2.42.1, 2.43.0, 2.43.1, 2.44.0, 2.45.0, 2.45.1, 2.46.0, 2.46.1
- `evryfs/github-actions-runner-operator`: 20 newly covered versions: 0.6.0, 0.7.0, 0.8.0, 0.8.1, 0.8.2, 0.8.3, 0.8.4, 0.8.5, 0.8.6, 0.9.0, 0.9.1, 0.9.2, 0.9.3, 0.9.4, 0.10.0, 0.10.1, 0.10.2, 0.10.3, 0.11.0, 0.11.1
- `fluent/fluentd`: 88 newly covered versions: 1.0.0, 1.0.1, 1.0.2, 1.1.0, 1.1.1, 1.1.2, 1.1.3, 1.2.0, 1.2.1, 1.2.2, 1.2.3, 1.2.4, 1.2.5, 1.2.6, 1.3.0, 1.3.1, 1.3.2, 1.3.3, 1.4.0, 1.4.1, 1.4.2, 1.5.0, 1.5.1, 1.5.2, 1.6.0, 1.6.1, 1.6.2, 1.6.3, 1.7.0, 1.7.1, 1.7.2, 1.7.3, 1.7.4, 1.8.0, 1.8.1, 1.9.0, 1.9.1, 1.9.2, 1.9.3, 1.10.0, 1.10.1, 1.10.2, 1.10.3, 1.10.4, 1.11.0, 1.11.1, 1.11.2, 1.11.3, 1.11.4, 1.11.5, 1.12.0, 1.12.1, 1.12.2, 1.12.3, 1.12.4, 1.14.0, 1.14.1, 1.14.2, 1.14.3, 1.14.4, 1.14.5, 1.14.6, 1.15.0, 1.15.1, 1.15.2, 1.15.3, 1.16.0, 1.16.1, 1.16.2, 1.16.3, 1.16.4, 1.16.5, 1.16.6, 1.16.7, 1.16.8, 1.16.9, 1.16.10, 1.16.11, 1.17.0, 1.17.1, 1.18.0, 1.19.0, 1.19.1, 1.19.2, 1.19.3, 1.19.4, 1.20.0, 1.20.1
- `furiko-io/furiko`: 5 newly covered versions: 0.0.1, 0.1.0, 0.2.0, 0.2.1, 0.3.0
- `gianlucam76/k8s-cleaner`: 7 newly covered versions: 0.19.0, 0.19.1, 0.20.0, 0.21.0, 0.22.0, 0.23.0, 0.24.0
- `in-toto/in-toto`: 16 newly covered versions: 1.0.0, 1.0.1, 1.1.0, 1.1.1, 1.2.0, 1.3.0, 1.3.1, 1.3.2, 1.4.0, 2.0.0, 2.1.0, 2.1.1, 2.2.0, 2.3.0, 3.0.0, 3.1.0
- `k8up-io/k8up`: 11 newly covered versions: 2.11.0, 2.11.1, 2.11.2, 2.11.3, 2.12.0, 2.13.0, 2.13.1, 2.14.0, 2.15.0, 2.16.0, 2.16.1
- `kmesh-net/kmesh`: 3 newly covered versions: 1.0.0, 1.1.0, 1.2.0
- `koordinator-sh/koordinator`: 8 newly covered versions: 1.3.0, 1.4.0, 1.4.1, 1.5.0, 1.6.0, 1.6.1, 1.7.0, 1.8.0
- `kubean-io/kubean`: 16 newly covered versions: 0.34.0, 0.34.1, 0.34.2, 0.35.0, 0.35.1, 0.36.0, 0.37.0, 0.38.0, 0.39.0, 0.39.1, 0.39.2, 0.39.3, 0.39.4, 0.39.5, 0.40.0, 0.40.1
- `kubemod/kubemod`: 9 newly covered versions: 0.16.0, 0.17.0, 0.17.1, 0.18.0, 0.18.1, 0.19.0, 0.19.1, 0.20.0, 0.21.0
- `kubernetes-sigs/gateway-api`: 10 newly covered versions: 1.3.0, 1.4.0, 1.4.1, 1.5.0, 1.5.1, 1.6.0, 1.6.1, 1.6.2, 1.6.3, 1.7.0
- `kubeswift-io/kubeswift`: 8 newly covered versions: 0.21.3, 0.22.0, 0.23.0, 0.24.0, 0.24.1, 0.25.0, 0.25.1, 0.26.0
- `movetokube/postgres-operator`: 6 newly covered versions: 2.0.0, 2.1.0, 2.2.0, 2.3.0, 2.3.1, 2.4.0
- `nekomeowww/ollama-operator`: 21 newly covered versions: 0.5.0, 0.5.1, 0.5.2, 0.5.3, 0.5.4, 0.6.0, 0.7.0, 0.7.1, 0.8.0, 0.9.1, 0.10.0, 0.10.1, 0.10.2, 0.10.3, 0.10.4, 0.10.5, 0.10.6, 0.10.7, 0.10.8, 0.10.9, 0.10.10
- `openfga/openfga`: 75 newly covered versions: 0.0.1, 0.0.2, 0.1.0, 0.1.1, 0.1.2, 0.1.3, 0.1.4, 0.1.5, 0.1.6, 0.1.7, 1.1.0, 1.1.1, 1.2.0, 1.6.0, 1.6.1, 1.6.2, 1.7.0, 1.8.0, 1.8.1, 1.8.2, 1.8.3, 1.8.4, 1.8.5, 1.8.6, 1.8.7, 1.8.8, 1.8.9, 1.8.10, 1.8.11, 1.8.12, 1.8.13, 1.8.14, 1.8.15, 1.8.16, 1.9.0, 1.9.2, 1.9.3, 1.9.4, 1.9.5, 1.10.0, 1.10.1, 1.10.2, 1.10.3, 1.10.4, 1.10.5, 1.11.0, 1.11.1, 1.11.2, 1.11.3, 1.11.4, 1.11.5, 1.11.6, 1.12.0, 1.12.1, 1.13.0, 1.13.1, 1.14.0, 1.14.1, 1.14.2, 1.15.0, 1.15.1, 1.16.0, 1.16.1, 1.17.0, 1.17.1, 1.18.0, 1.18.1, 1.18.2, 1.18.3, 1.19.0, 1.20.0, 1.21.0, 1.22.0, 1.22.1, 1.23.0
- `openyurtio/openyurt`: 14 newly covered versions: 1.3.0, 1.3.1, 1.3.2, 1.3.3, 1.3.4, 1.4.0, 1.4.1, 1.4.2, 1.4.3, 1.4.4, 1.5.0, 1.5.1, 1.6.0, 1.6.1
- `padok-team/burrito`: 9 newly covered versions: 0.10.0, 0.11.0, 0.11.1, 0.11.2, 0.12.0, 0.13.0, 0.14.0, 0.14.1, 0.15.0
- `projectcontour/contour`: 43 newly covered versions: 1.28.0, 1.28.1, 1.28.2, 1.28.3, 1.28.4, 1.28.5, 1.28.6, 1.28.7, 1.28.8, 1.29.0, 1.29.1, 1.29.2, 1.29.3, 1.29.4, 1.29.5, 1.30.0, 1.30.1, 1.30.2, 1.30.3, 1.30.4, 1.30.5, 1.31.0, 1.31.1, 1.31.2, 1.31.3, 1.31.4, 1.31.5, 1.31.6, 1.32.0, 1.32.1, 1.32.2, 1.32.3, 1.32.4, 1.32.5, 1.33.0, 1.33.1, 1.33.2, 1.33.3, 1.33.4, 1.33.5, 1.33.6, 1.33.7, 1.33.8
- `prometheus/prometheus`: 242 newly covered versions: 0.3.0, 0.4.0, 0.5.0, 0.6.0, 0.7.0, 0.8.0, 0.9.0, 0.10.0, 0.11.0, 0.11.1, 0.12.0, 0.13.0, 0.13.1, 0.13.2, 0.13.3, 0.13.4, 0.14.0, 0.15.0, 0.15.1, 0.16.0, 0.16.1, 0.16.2, 0.17.0, 0.18.0, 0.19.0, 0.19.1, 0.19.2, 0.19.3, 0.20.0, 1.0.0, 1.0.1, 1.0.2, 1.1.0, 1.1.1, 1.1.2, 1.1.3, 1.2.0, 1.2.1, 1.2.2, 1.2.3, 1.3.0, 1.3.1, 1.4.0, 1.4.1, 1.5.0, 1.5.1, 1.5.2, 1.5.3, 1.6.0, 1.6.1, 1.6.2, 1.6.3, 1.7.0, 1.7.1, 1.7.2, 1.8.0, 1.8.1, 1.8.2, 2.1.0, 2.2.0, 2.2.1, 2.3.0, 2.3.1, 2.3.2, 2.4.0, 2.4.1, 2.4.2, 2.4.3, 2.5.0, 2.6.0, 2.6.1, 2.7.0, 2.7.1, 2.7.2, 2.8.0, 2.8.1, 2.9.0, 2.9.1, 2.9.2, 2.10.0, 2.11.0, 2.11.1, 2.11.2, 2.12.0, 2.13.0, 2.13.1, 2.14.0, 2.15.0, 2.15.1, 2.15.2, 2.16.0, 2.17.0, 2.17.1, 2.17.2, 2.18.0, 2.18.1, 2.18.2, 2.19.0, 2.19.1, 2.19.2, 2.19.3, 2.20.0, 2.20.1, 2.21.0, 2.22.0, 2.22.1, 2.22.2, 2.23.0, 2.24.0, 2.24.1, 2.25.0, 2.25.1, 2.25.2, 2.26.0, 2.26.1, 2.27.0, 2.27.1, 2.28.0, 2.28.1, 2.29.0, 2.29.1, 2.29.2, 2.30.0, 2.30.1, 2.30.2, 2.30.3, 2.30.4, 2.31.0, 2.31.1, 2.31.2, 2.32.0, 2.32.1, 2.33.0, 2.33.1, 2.33.2, 2.33.3, 2.33.4, 2.33.5, 2.34.0, 2.35.0, 2.36.0, 2.36.1, 2.36.2, 2.37.0, 2.37.1, 2.37.2, 2.37.3, 2.37.4, 2.37.5, 2.37.6, 2.37.7, 2.37.8, 2.37.9, 2.38.0, 2.39.0, 2.39.1, 2.39.2, 2.40.0, 2.40.1, 2.40.2, 2.40.3, 2.40.4, 2.40.5, 2.40.6, 2.40.7, 2.41.0, 2.42.0, 2.43.0, 2.43.1, 2.44.0, 2.45.0, 2.45.1, 2.45.2, 2.45.3, 2.45.4, 2.45.5, 2.45.6, 2.46.0, 2.47.0, 2.47.1, 2.47.2, 2.48.0, 2.48.1, 2.49.0, 2.49.1, 2.50.0, 2.50.1, 2.51.0, 2.51.1, 2.51.2, 2.52.0, 2.53.0, 2.53.1, 2.53.2, 2.53.3, 2.53.4, 2.53.5, 2.54.0, 2.54.1, 2.55.0, 2.55.1, 3.0.0, 3.0.1, 3.1.0, 3.2.0, 3.2.1, 3.3.0, 3.3.1, 3.4.0, 3.4.1, 3.4.2, 3.5.0, 3.5.1, 3.5.2, 3.5.3, 3.5.4, 3.5.5, 3.6.0, 3.7.0, 3.7.1, 3.7.2, 3.7.3, 3.8.0, 3.8.1, 3.9.0, 3.9.1, 3.10.0, 3.11.0, 3.11.1, 3.11.2, 3.11.3, 3.12.0, 3.13.0, 3.13.1, 3.13.2, 3.13.3, 3.13.4, 3.13.5, 3.14.0, 3.15.0, 3.15.1, 3.16.0
- `ricoberger/vault-secrets-operator`: 10 newly covered versions: 1.25.0, 1.25.1, 1.26.0, 1.26.1, 1.26.2, 1.27.0, 1.27.1, 1.27.2, 1.27.3, 1.28.0
- `submariner-io/submariner`: 11 newly covered versions: 0.22.0, 0.22.1, 0.22.2, 0.23.1, 0.23.2, 0.23.3, 0.23.4, 0.24.0, 0.24.1, 0.24.2, 0.25.0
- `theupdateframework/python-tuf`: 23 newly covered versions: 0.11.0, 0.11.1, 0.12.0, 0.12.1, 0.12.2, 0.13.0, 0.14.0, 0.15.0, 0.16.0, 0.17.0, 0.18.0, 0.18.1, 0.19.0, 0.20.0, 1.0.0, 1.1.0, 2.0.0, 2.1.0, 3.0.0, 3.1.0, 3.1.1, 5.0.0, 5.1.0

#### Re-derived line attestations (3)

- `dapr/dapr`: lines 1.14, 1.15, 1.16, 1.17, 1.18, 1.19; extractor 2.7.0 -> 2.8.0
- `kubernetes/kubernetes`: lines 1.20, 1.21, 1.22, 1.23, 1.24, 1.25, 1.26, 1.27, 1.28, 1.29, 1.30, 1.31, 1.32, 1.33, 1.34, 1.35, 1.36, 1.37; extractor 1.3.0 -> 1.3.0
- `kubeswift-io/kubeswift`: lines 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10, 0.11, 0.12, 0.13, 0.14, 0.15, 0.16, 0.17, 0.18, 0.19, 0.20, 0.21; extractor 2.7.0 -> 2.16.0

#### Kubernetes minors

Lines with a line attestation (18): 1.20, 1.21, 1.22, 1.23, 1.24, 1.25, 1.26, 1.27, 1.28, 1.29, 1.30, 1.31, 1.32, 1.33, 1.34, 1.35, 1.36, 1.37. New since `v0.1.0-beta.0`: none.

#### How to read these figures

A catalogued project is not tested coverage: a catalogue entry says Prufyx holds retained public sources for the project, and only an executable check can block an upgrade. Decided means a valid rule or attestation covers every version of both release lines, so the answer is BLOCKED or UNKNOWN, never a whole-upgrade PASS; decided is not safe. An exact-pair rule decides only the versions it names. A line attestation says which rules were derived for a release line, not that an upgrade into it is safe. The metrics are defined in `cli/docs/coverage-report.md`.

<!-- release-notes:end -->

### Added

- `prufyx check cncf --project P --input FILE --via V1,V2 --now T` checks an upgrade over several versions: every hop of the path you declare (current, V1, V2, proposed) is evaluated with the same rules and facts as a single check, and the end-to-end pair is evaluated too. The answer lists each hop and one overall verdict: `BLOCKED` (exit 10) if any hop is blocked, `PASS` (exit 0) only if every hop has a deciding rule and passes, otherwise `UNKNOWN` (exit 11); a hop with no rule is never counted as a pass. `--format json` writes `prufyx.io/cncf-chain-check/v1alpha1`. Prufyx never invents an intermediate version, and the facts of the input are the same on every hop.
- Add an explicit `plan --declared-state` preview that binds bounded authored reference artifacts and adjacent stages to fresh embedded Kubernetes, Cilium and cert-manager scoped evaluations. Missing context, ordering and runtime evidence remain UNKNOWN; existing blockers are preserved. This mode neither executes transitions nor establishes whole-upgrade safety.
- `extract/crdschema` now implements the extractor interface for one project: a pair is decided for the whole release line (the result of the first releases is used only when every other release of both lines has the same fields and enum values), the pair proof is the result itself with its ledger at the top level, and a pair with any withheld item is recorded as not attested. It emits no rule and is not registered in any pack, so no scan result changes.
- Extractor library for removed CRD fields and enum values (`extract/crdschema`) and the shared set-member encoder it uses (`extract/membercode`). It compares the CRD files of two pinned commits and reports only removals it can prove; version-specific changes, possible renames, preserved-unknown subtrees, conversion webhooks, unprovable YAML and members that cannot be encoded exactly leave the result incomplete. Not wired into any pack, registry or rule yet, so no scan result changes.
- Allow explicit verified local knowledge selection for the existing MariaDB Operator 26.3.0 to 26.6.0 Galera prerequisite canary, with a separate capability and frozen rule admission. Embedded defaults remain unchanged; this adds no published evidence or newly decided pair.
- Coverage metric v2 (Decided Pair Coverage) in the README coverage block, shown beside the v1 table: cells per fact family for the last two upgrades of tiered projects, a declared and a reachable share, and a per-family table. A cell counts only with a line attestation; a cell whose fact the shipped client cannot produce is never in the reachable share.
- Include source evidence and available input references for staged results in JSON upgrade plans.
- `prufyx-maintainer project validate --request FILE` checks an onboarding request (v1 or v2) offline, and a "Project onboarding request" issue form maps to `project init`.
- Added a bounded source check for Antrea's four multicluster installation modes. Line attestation refuses changed source recipes, unknown modes and mode-specific API removals even when another mode retains the API.
- Added a source-bound installed-dependency check for the two pinned multicluster service APIs without assigning their shared group to Antrea.
- `prufyx-maintainer approval sign --rules-file FILE` signs the approvals of many rules in one run: the owner confirms the exact list once (on the terminal, or with `--expect-count` and `--expect-list-digest`), the key is read once, and either every record is written or none. `--dry-run` prints the list and its digest without reading a key. Each record is the one `approval sign` writes for that rule alone.
- Add a draft reader for the Artifact Hub changes annotation of Helm charts: it proposes removed or deprecated flags and values keys as review leads with a verbatim quote and file span, never as mechanical evidence, and withholds anything it cannot parse or attribute.
- The change-list row proposer also tries the per-line path `CHANGELOG/{line}-CHANGELOG.md`. Every existing check is unchanged and no row is added by this change.
- `prufyx-maintainer changelog entries`: for one reviewed component and one release tag it reads the changelog entry through the offline mirror (or a fixture tree) and prints a deterministic manifest: the entry (source, section span and digest, structure, one digested item per list item or paragraph) or the typed reason the tag is withheld. It makes no classification and no disposition, reads no network, writes no file, and refuses unknown or repeated flags. The reviewed target table is empty, so every component is refused until a row is reviewed.
- A pinned changelog entry reader (inert library): for a reviewed target and a release tag it reads the changelog file at that tag's own commit, finds the tag's single entry, proves its section bounds and that every line is a heading, a blank, a link definition or inside one digested item, and withholds anything else with a typed reason. It is not an extractor, makes no attestation and is not wired into any command.
- Read per-release-line and per-version changelog files at the tag commit with the same tiling, residue and bound rules as a single changelog file; any other path template is refused.
- A new line-attestation family, `changelog.listed_entries`, and one extractor per reviewed changelog row (`changelog.listed.<project>`, in `prufyx-maintainer extract list`). For the line a pair ends in, it attests that every final release of the line has a listed entry at its own release commit. It lists and judges nothing: a record names no rule, it is never a pass (no scan reads it yet), and the coverage report counts such a pair as listed in the changelog row (status stays G, never A or B, never decided). The member projects are derived from the reviewed rows (`targets.json`), and the coverage report now receives them, so the README line reports how many projects have a changelog target. A row of a form the reader does not read, or a line with one missing entry, attests nothing and gets a typed reason.
- `prufyx-maintainer chart-api-surface` reads a pinned chart archive statically and writes a measurement ledger of every apiVersion and kind the chart can produce, with file and line, a conditional flag per entry and typed withheld codes for shapes it cannot list. An optional per-line check against the Kubernetes served-API lists reports would-block, would-pass or withheld. It is a measurement only: it writes no rule, no attestation and no verdict.
- Add the pair comparison and extractor of the command line flag scanner: flags removed between two pinned release trees are proposed as removal candidates only when both scans are complete, the component's flag fact is registered and no registration or string literal of the name remains in the newer tree; everything else is recorded in the pair ledger. The extractor attests nothing and is not registered in the maintainer catalog.
- Add the command line flag scanner for Go sources: it reads registered flag names from the standard flag package, pflag, cobra, urfave and kingpin, withholds a binary's set when any registration cannot be proven, and encodes members through the shared member encoder.
- `prufyx check project --project mariadb-operator` now also checks two exact release pairs, `0.38.1` to `25.0.0` and `25.8.4` to `25.10.4`, against nine reviewed MariaDB CRD field rules (one retyped field and eight removed fields). A complete caller-selected MariaDB resource that still sets a removed or retyped key is blocked; each rule cites the CRD and API source lines at both release tags. The rules cover only those keys of the MariaDB kind, never other kinds, Helm values, flags, migration steps or whole-upgrade safety.
- Add the configuration key walker for Go sources: from a reviewed root type it lists the key paths of a yaml, json or mapstructure document, withholds the set when a type cannot be proven (custom unmarshaller, free-form map, ambiguous name, key collision, unresolvable type), and encodes keys through the shared member encoder.
- `prufyx-maintainer coverage readme --json-out FILE` writes the report, the inventory counts and the block digest the README coverage block is rendered from, so other documents can render from the same data.
- Maintainer extractor `crd.version-removal` 2.9.0: a reviewed exclusion of YAML or JSON files (one file or a pattern, never a directory) can declare `"defines": "none"`, and the scan checks that claim at every release. A file that is strictly decodable, holds no template syntax, no definition, no `apiextensions.k8s.io` document, no mapping that names the kind and has a `spec`, no manifest inside a string, and is no kustomization or chart is class `no-definition`, which does not block attestation. A file that fails a check keeps its class (or is `unread`) and blocks, but never withholds a pair. The install-surface guard still voids such an entry for every referrer but `//go:embed`. The loader refuses the value with `copies` or `prePatch`, on a directory, on a name other than `.json`, `.yaml` or `.yml`, on a kustomization, `Chart.yaml`, `requirements.yaml` or `values.yaml` name, and under an earlier entry that would place its files. No target uses it yet: rules, records and attestations change only by the extractor version and the code digests.
- Maintainer extractor `crd.version-removal` 2.12.0: a target may declare a generation kustomization (`"generation"`): a kubebuilder kustomization whose build output is committed under a listed path and whose own resources are not in the tree. Its directory becomes a declared definition directory, so the patch fragments below it (annotation and conversion patches of one definition) are read, each only by its bytes and only for a definition of the listed paths; the declaration decides no version. A reviewed exclusion of one `.cue` file can pin a read-only source by content digest (`"pinned": {"sha256": [...]}`): the file is an excluded finding of reason `pinned-source` while its digest holds, no template syntax and no `apiextensions.k8s.io` text, and void otherwise; the pin relaxes only the `//go:embed` check of the install-surface guard. The loader refuses malformed declarations and pins, and the target guard lists an added or changed declaration or pin. No target uses either yet: the reviewed KubeVela data (generation declaration and the pinned adopt template, expected to give four `crd.version-removal` rules for 1.8 to 1.9 after the factory re-derives it) follows in a separate change; rules, records and attestations change only by the extractor version and the code digests.
- Add a guarded CRD source-profile attestation format and exact target-artifact matching before a scoped family PASS. Missing or conflicting target profiles remain UNKNOWN; no additional coverage data is included.
- The CRD version extractor recognizes a narrowly reviewed optional `literalKustomization` target declaration. It remains inactive until a separately reviewed target declaration and derived knowledge change; it adds no rules, records, attestations, or coverage by itself.
- Maintainer extractor `crd.version-removal` 2.11.0: a reviewed exclusion of one file can pin a vendored third-party bundle by content digest (`"foreign": {"groups": [...], "sha256": [...]}`). At every release the scan checks that the file has one of the pinned digests, decodes strictly within 1 MiB without template syntax, holds only definitions of the declared other API groups and kinds that are no definition, and names no API group the project itself defines anywhere. Only then is a plain `resources` kustomization that names exactly that file no longer a reference that voids the entry; every other referrer, a kustomization with any other key, and a kustomization above a patched one still void it. The loader refuses patterns, directories, upper-case extensions, kustomization and chart names, missing or malformed digests and groups, and combinations with `copies`, `prePatch` or `defines`; the target guard lists a changed pin as a changed exclusion. No target uses it yet: rules, records and attestations change only by the extractor version and the code digests.
- Internal: the CRD schema extractor for Argo CD is now listed by the maintainer extract command. It reads only the tags of the target's own prefixes, starts at the target's first reviewed line, and records the items it withheld next to each pair. It attests nothing and publishes no rule or fact.
- Internal: the CRD schema ledger item charset no longer accepts "=", matching the shared extract framework ledger. No crd.schema ledger item is built with "="; an item that contains it (for example a file path) is recorded as a ledger fault instead of aborting the run.
- Internal: a mapper from the reviewed CRD version targets to CRD schema targets that refuses every feature the schema extractor cannot honour yet (exclusions, channels, remote sources, non-default tag prefixes or path rules). It is not wired to any command.
- The CRD version extractor can now prove that a test or example directory is not an install source and stop letting its CRD-like files block attestation of a pair. A directory name only nominates a tree; the tree is cleared only when no install surface and no file the scan does not read could name it, at every release of both lines, and the proof is recorded in the scan. Any doubt leaves the files blocking with a typed reason. It runs only in extraction runs that attest, never in an onboarding dry run, and writes nothing to target files.
- Expose strict CRD description-marker validation for local source classifiers.
- Distribution records in a knowledge pack can now carry optional `lifecycle` (announced support dates with an explicit precision and an opt-in flag next to any extended-support date), `channels` and `deprecations` lists, checked by the same strict validator and evidence rules as the rest of the record. They are advisory only, no shipped pack uses them, and no scan reads them yet.
- Add an inert extractor for deprecation markers in the Envoy API protos: a text-only parser lists deprecated fields, messages, enums and enum values (with the deprecated-at-minor-version and disallowed-by-default annotations) as draft candidates, and states a field removal mechanically only when a later version reserves both its number and its name. Nothing in the registry, the knowledge data or the factory uses it yet.
- `evidence reattest prepare --mode automated` accepts `--max-rules N` (1 to 500) to cap the rules renewed in one statement; the remaining due rules stay listed as deferred. An empty capped statement is refused.
- Add a kube-version scope to the helmvalues withheld ledger: a chart pair whose kubeVersion is absent, not a single lower bound, lacks the `-0` suffix, or cannot be classified is now listed with one of four reasons instead of silently yielding no rule.
- Add a draft reader for Istio release note fragments: it proposes removed or deprecated flags, fields and CRD kinds as review leads with a verbatim quote and file span, never as mechanical evidence, and withholds anything it cannot parse or attribute.
- An upgrade through several minor lines of a project whose change lists are in the knowledge now prints the per-hop table too: a hop with a valid, current change-list record shows ATTENTION and cites each release's change list (source, commit, digest, line span), a hop without one is undecided and says why, and no hop is ever a pass. The verdict and the exit code are unchanged. Nothing is shown until the knowledge carries change-list records.
- An upgrade of a custom-resource project through several minor lines is answered from the hops of the stepwise path instead of one direct hop that no rule covers: a blocked hop makes the jump BLOCKED and names the rule, every hop is listed with its own status, and STEPWISE_PASS is given only when every hop is decided PASS on one object set (the report stays UNKNOWN and never claims a direct jump). Plans print a per-hop table for every route of several hops, Kubernetes included.
- Kubernetes routes of several minor lines get a jump status in scan and plan output, composed from their hops by the same rules as other jumps (BLOCKED citing the blocked hop, ATTENTION citing notices, STEPWISE_PASS only when every hop is decided PASS on the same object content and install profile, otherwise UNKNOWN with the per-hop table). The verdict and exit code are unchanged.
- Add an inert scanner for Kubernetes API lifecycle markers: it reads the introduced, deprecated and removed release markers of each API type from a pinned source tree (mechanical only when all three parse cleanly, appear once and are ordered), and lists field and type deprecations as drafts that need review. Nothing calls it yet.
- `prufyx-maintainer knowledge-packet` assembles a daily signing packet from a local git repository and a pull request input file: the merged pull requests since the last published source commit, each classified as data, non-data or trust-path, with its exact-head gate line and data-review verdict (anything not in the strict form is listed as unverified), the rule, attestation and project deltas and the README number deltas, as a markdown summary and a JSON artifact with content and packet digests. It signs nothing, uses no network, and is not yet wired into any workflow.
- Read KubeVirt CRD constructor declarations from reviewed, pinned source and dependency routing, withholding releases when their source closure changes.
- Check content-pinned legacy foreign CRD identities without relaxing the decoder for a project's own definitions.
- Fourteen reviewed target-line rules, each covering one release-line pair on both sides: Falco 0.41 to 0.42, 0.42 to 0.43, 0.43 to 0.44 and 0.44 to 0.45 (five removed CLI spellings), Envoy 1.35 to 1.36, 1.36 to 1.37, 1.37 to 1.38 and 1.39 to 1.40 (v2 xDS transport rejected), Harbor 2.10 to 2.11, 2.11 to 2.12, 2.12 to 2.13 and 2.13 to 2.14 (docker-compose installer `--with-chartmuseum` rejected), and NATS 2.11 to 2.12 and 2.14 to 2.15 (ASCII spaces in server, cluster and gateway names rejected). Each rule is backed by a source read, recorded in the rule's description, that covers every release tag of both lines existing at review time; later patch releases of those lines are included by the range. These are target checks: they say nothing about when the behavior changed, keep their configuration predicates, and any version outside the two lines stays UNKNOWN.
- `evidence repin` records where a moved citation went (`movedTo`) only for a unique, guarded move on the head of the pinned tag's release line, and `evidence reattest` renews a rule whose cited bytes only moved in a human statement, rewriting just the cited place, the digest, the url and revision, and the evidence dates; the verifier and the knowledge gate recompute every guard from the retained files, automated mode refuses it, and every such rule is in the review sample.
- A new example, `examples/old-to-latest/`, shows `prufyx plan` over a long Kubernetes route (1.29.15 to 1.36.0): every hop is COVERED once the complete apply set and the lowest kubelet version are declared, and the plan stays UNKNOWN because hop actions and node rolls are not checked. The docs explain why a single kubelet declaration cannot span 1.29 to 1.37.0 and how to plan that route in legs. A golden test pins the hop statuses.
- `prufyx-maintainer onboard-bundle seal DIR` writes the bundle receipt (per-file digests and `bundleSha256`) with the same digest function the validator uses, so no digest is written by hand. The receipt is an integrity record of the file bytes only, not provenance. Seal refuses a bundle with any other finding, a field over 2000 characters, a non-ASCII character outside quotes, or more than 512 KiB in total, and replaces a stale receipt only with `--force-reseal`, printing what changed.
- Added offline unsigned registry metadata preparation for new-project owner onboarding proposals, preserving all other pack bytes and retaining the existing approval and source-proof requirements.
- Add a draft reader for OpenTelemetry changelog fragments: it proposes flags and config keys that breaking or deprecation fragments call removed or deprecated as review leads with a verbatim quote and file span, never as derived evidence, and withholds anything it cannot parse or attribute.
- A rule whose claim is a fixed from-to transition cited at immutable commits can hold a pinned lease (`evidence.lease: "pinned"`) and then no longer turns `UNKNOWN` when its review window ends; its freshness reads `pinned`. A pinned lease is set only by a signed human reattestation statement (`evidence reattest prepare --pin`), is checked by the knowledge gate, and is kept honest by `evidence repin --pinned-only`, which exits non-zero when a pinned citation drifts on its release line. `knowledge_age` counts pinned rules in their own bucket instead of as an expiry.
- `prufyx plan --to <app>=newest-covered` resolves for an application only when the knowledge has both a complete, current reviewed line attestation and a current reviewed upgrade path policy for it. It then targets the newest line with a complete reviewed rule set, at that line's newest attested patch version, and never emits a PASS stage. Otherwise it exits 2 and names what is missing (for example "no reviewed upgrade path policy for dapr: give an exact version with --to dapr=X.Y.Z"). An explicit `--to <app>=X.Y.Z` without a path policy is still planned as one hop, now with a note saying so. Kubernetes behaviour is unchanged.
- Maintainer tooling: pure extractors that turn committed release excerpts of k3s and kind into provider-version to Kubernetes-version mapping rows. Only final releases map, pre-releases and releases without a stated mapping stay unknown, kind rows are marked non-production, and any unparsable or conflicting input fails closed with a typed drift error and no output. Not wired into any pack or scan yet.
- Public storage and an offline validator for anchored provider lifecycle excerpts (size-capped, host-allowlisted, paraphrase-only where the licence is unknown), citable through the existing commit-pinned source evidence. No fetcher and no new data collection.
- Maintainer-side extractors that turn committed provider excerpts into lifecycle rows of the distribution record shape: upstream Kubernetes release data (schedule, end-of-life list, stable marker) and the Amazon EKS release calendar (markdown and HTML forms). They read excerpts only, never fetch, and reject any changed header, unparsable row, empty or prerelease input with a typed drift error and no partial output. Nothing reads them yet and no shipped pack changes.
- `scan` and `plan` accept `--distribution eks`, `gke`, `aks` or `k3s` (and the same value in `prufyx.yaml`). A provider is not evaluated as upstream Kubernetes (the Kubernetes rules treat it as not covered, like `custom_build`), and the report adds advisory provider facts: support end against `--now` (the standard end is the deadline, extended support is shown as paid and never assumed), forced-upgrade date only when recorded, and typed UNKNOWN rows with a next action when the record is absent, stale, undated or in conflict. They never produce a pass and never change a verdict or exit code. The evaluation is present; no provider data is published yet, so today every provider line reads UNKNOWN.
- Maintainer tooling: pure extractors that turn the GKE release schedule page and release-notes feed, and the AKS supported-versions page and release list, into provider lifecycle rows of the distribution record shape. Page parsing is strict (exact header set, every row and cell, one bad row is a typed drift error with no partial output); precision is day, month, quarter or tbd per row; extended support always carries the opt-in flag; preview builds are prerelease and never a release fact. Derivation reads committed paraphrase excerpts only, offline. Not wired into any registry, pack or scan; no shipped data uses it.
- Knowledge gate rules for provider lifecycle rows of a distribution record: a row is admitted only when the extractor compiled into the gate re-derives it byte for byte from committed excerpts that are already on the base, with the same freshness window as other mechanical records, and only while the oldest supported client can read provider facts. The first introduction of the section needs an owner approval; applicability statements stay refused. No extractor is compiled in yet, so the gate admits no provider row. No data, no new command option and no new data collection.
- `knowledge-publish release` splits role expiries (targets and snapshot up to 21 days, timestamp up to 14 days) and under the explicit `--ci` flag (never implied by `GITHUB_ACTIONS` or `CI`) refuses before signing on any digest mismatch, a missing `--expires`, a replayed run attempt or an unverifiable previous package; new `refresh-timestamp`, `live-state`, `deploy-guard` and `content-digest` subcommands keep a package fresh with the timestamp key alone and check publish state.
- `knowledge-publish content-digest` and the `release` result now report `evidenceExpiresAt` (the evidence bundle expiry, canonical UTC), so a release plan can be capped by it; an absent or non-canonical evidence expiry is refused.
- `knowledge-publish release --first-release` now only chooses a fresh index layout (first publication or an engine capability change) and no longer implies that there is no previous package. The new `--no-live-package` declares that no package is live at all; it is the only way `--ci` signs without `--previous-package` and its digest, and it is refused together with them. Capability and recovery releases can therefore sign in CI over a verified live package.
- `prufyx-maintainer qa-report` generates `cli/docs/generated/qa-e2e.json` and `qa-e2e.md`, a display-only report of Prufyx runs against real upgrades on kind clusters (result versus oracle per check, with reason codes and digests). It reads the run results through a closed schema, copies only allowlisted fields, and `--check` fails when the committed files are stale. It changes no verdict.
- `prufyx-maintainer approval verify --onboarding-signature` checks only the signature of an onboarding batch and prints the artifact paths and digests it commits to. It grants no admission.
- The QA batch gate accepts a new CRD version target repository when a signed onboarding batch added by the same change commits to the target file, with the signature verified by the maintainer tool built from the base tree.
- Rule documents can opt in, by schema, to a contract in which a ranged rule's "release boundary not reviewed" answer for a hop is replaced when an exact reviewed rule decides the same check on the exact declared pair. The ranged claim stays UNKNOWN with the new reason `RULE_BOUNDARY_COVERED_BY_EXACT_RULE` and names the covering rule; the covering rule alone carries the verdict. Documents on earlier schemas replay byte for byte and keep the previous answer. No shipped rule document uses the new schema yet.
- `prufyx-maintainer range-propose` compares the cited source spans of exact-pair rules at every release tag of local bare clones and writes unreviewed candidate ranges, plus a list of rules that need review or were refused. The check is span-stable only: behaviour, a later reintroduction and the effect on decisions are not checked. It uses no network and changes no rule pack.
- `prufyx-maintainer release-docs check` refuses release notes, CHANGELOG entries and README text whose generated blocks differ from their regeneration or that carry a hand-typed number or coverage claim; CI runs it for every unpublished release notes file and the release workflow runs it as a job every other job needs.
- `prufyx-maintainer release-notes` now lists, per project, the patch versions that attestations newly cover, including versions of new release lines (a listing in line attestations, not an upgrade verdict), and the line attestations that were derived again (extractor version, digest or derivation time changed) with the extractor versions before and after. The output is derived from the two data trees only.
- `prufyx-maintainer target-draft generate` drafts a CRD version target from a local git checkout and a list of final release tags, with no network access. It writes the two halves of one target (half A without attestation or exclusions, half B with attestation and the pinned exclusions), a table row, a changelog text and a report naming the rule behind every decision. Paths reached through symbolic links into vendored directories become explicit paths, exclusions are emitted only when a pinned rule names them and the tree matches it, and a judgment no rule covers (a documentation-only definition source, an unpinned third-party bundle, an unreadable definition shape, a reserved or foreign-owned group) ends in a named stop with the next action. The target files are written in the exact on-disk format of the shipped targets, because they are embedded in the extractor and covered by its code digest. A foreign-group file is accepted as a third-party copy only under the extractor's default-excluded directories; anywhere else it needs a pinned rule or ends in the stop `foreign-copy-unpinned`. `--compare-a` and `--compare-b` compare the draft with a reviewed target byte for byte and exit 1 on any difference, and `--compare-report` compares the facts digest of a reviewed report. When older tags are withheld the window shrinks: the report and the command print `WARNING window-shrunk` (exit 0), and `--strict-window` turns it into the stop `window-shortened`. The drafts are written into a temporary directory and renamed, so a failed or mismatching run leaves the output directory empty. The rules file may carry an optional `installPaths` list (exact files or directory prefixes, each with a reviewed reason and evidence): only definition files under those paths are read as the target, every other definition file is listed in report.json as a `non-install-copy` (path, groups, count) instead of ending in a duplicate or unreadable stop, an entry that matches nothing at a tag is the stop `install-path-matches-nothing`, and a reserved or foreign-owned group inside a chosen file still stops. A rules file without `installPaths` behaves exactly as before.
- `prufyx-maintainer target-draft generate`: an `installPaths` entry in the rules file may carry `optional: true` with `absentTags`, for one exact definition file that older tags of the window do not carry. At a listed tag the entry is tolerated only when its absence is verified in the full local Git tree (lazy fetch disabled); a symbolic link, submodule, unreadable or opaque tree entry or a file used as a parent directory ends in the stops `optional-path-link` or `optional-path-unverifiable`, a file present at a listed tag is `optional-path-present-at-absent-tag`, a file absent at an unlisted tag keeps the stop `install-path-matches-nothing`, and absence at the newest tag is `optional-absent-at-newest`. The report lists per tag whether each optional entry was read or verified absent, and the facts digest covers it. Rules files without an optional entry behave exactly as before.
- The `target-draft` rules file may carry an optional `pathFilter` list next to `installPaths`: anchored globs (the only wildcard is `*` inside one path segment; `**`, `?`, brackets and braces are refused), each with a reviewed reason, evidence and a required `expectFiles` (the exact number of files the entry matches at every tag, a positive integer pinned from reviewed evidence; a rules file without it is refused, and a different count is the stop `path-filter-count-mismatch`). A definition file under the chosen install paths that matches an entry is not read as the target; it is reported in report.json as a filtered copy (path, groups, tags, sorted and counted) and is part of the facts digest. An entry that matches nothing at a tag is the stop `path-filter-matches-nothing`. A filter never hides an unreadable file (the unreadable-shape stop stays). A filtered file is allowed only when every group it defines is a reserved or Kubernetes group or has a known other owner in the ownership index; a group the target reads or the index lists for this project is the stop `filter-hides-owned-group`, and a group with no single known owner is the stop `filter-hides-unowned-group`. Control characters and invalid `UTF-8` in globs and install paths are refused when the rules file is read, and the facts digest quotes any such value. Also, `pathFilter` without `installPaths` is refused when the rules file is read. A rules file without `pathFilter` produces the same output as before.
- `prufyx-maintainer target-draft generate`: an `installPaths` entry may carry a `role` and an inclusive tag range (`fromTag`, `toTag`) for a source that moves over time. Entries of one role must be disjoint, contiguous and cover the whole tag window exactly (`range-overlap`, `range-gap`, `range-not-covering-window`); inside its range an entry is mandatory (`range-path-absent-in-range`) and outside it the path must be absent from the full local Git tree (`range-path-present-out-of-range`); an unprovable path state is `range-path-unverifiable`. A range never combines with `optional`. The new option `--range-check-tags` applies the same check to every listed tag of each line, so a move in the middle of a line is seen. The emitted target lists the union of the paths read and its format is unchanged; `report.json` lists the entry selected per tag and the facts digest covers it. Rules files without a ranged entry behave exactly as before.
- `prufyx-maintainer target-draft record` records a bounded, canonical local half-A target-draft replay after exact expected target and table-row byte checks. It emits a base64 JSON envelope on stdout only and does not publish, approve, or establish upstream authority.
- Added an optional anchor mapping to the chart-values extractor: a pinned mapping from a product line to exactly one chart release, with named withhold reasons for lines with no or several candidate charts, for a side without a values schema and for an open schema. The OpenFGA chart is registered with three mapped lines and stays inert: it derives its pairs for the proof only and emits no rule, no attestation and no decided pair.

### Changed

- The custom-resource table lists `argoproj.io` for `argo-cd` by kind (`AppProject`, `Application`, `ApplicationSet`, the kinds of its `manifests/crds`) instead of as a whole group, so the group can be shared with Argo Workflows, Argo Rollouts and Argo Events once the table lists their kinds. An `argoproj.io` object of another kind (a `Rollout`, a `Workflow`) is attributed to no project and keeps the `argo-cd` custom-resource set incomplete, so a rule on that set answers UNKNOWN for a bundle that holds one.
- `prufyx check cert-manager-values` and the Prometheus agent-mode check now print `PASS (scoped)` like the other check routes, and the cert-manager route adds `Whole upgrade: not proven.` under a PASS headline (it was a bare `PASS` with the scope only ten lines below).
- `prufyx db status` without `--profile` now reports the default knowledge store (the one `db update` installs into) instead of exiting 2. When no store is installed it prints the age of the knowledge built into the binary (earliest active rule end date, expiry note) before the "no verified knowledge database is selected; checks use the embedded knowledge" line (exit 11).
- The per-project feed can read additions under an explicitly selected, policy-bound legacy forward contract. The canary profile remains exact only. Unknown rules are deferred without evaluator authority; whole-target semantic digests still bind, known-definition and reserved-identity collisions reject, and independent blockers remain visible. Default legacy exports retain their bytes; the new compatible export format is explicit and requires separately approved publication.
- `prufyx db status`, the import output and the scan report's `knowledgeStore` now say when the database holds a feed of a later release (`compat`, `unreadableProjects`); a scan reports a project whose target holds rules this build cannot evaluate with the gap `PROJECT_NOT_IN_KNOWLEDGE` (variant `rules-deferred`) instead of failing.
- The `Merge policy` check now refuses pull requests that contain merge commits or whose branch is not on the current `main` tip; update a branch with `git rebase origin/main`, never by merging `main` into it.
- Allow release-note data comparisons to omit the merged pull request list.
- `prufyx check cncf` on a project with release-note rules (cortex, falco, thanos) now says why it exits 2 when a declared flag name is not spelled as the project spells it (for example `Store.max-look-back-period`): the message names the spelling rule instead of only "check failed". The request is still refused; nothing about the verdict changes.
- `prufyx scan` PASS headline now names its scope: `PASS FOR THE DECLARED SCOPE (Kubernetes API versions in the supplied manifests only; not a whole-upgrade pass)`. Supplied documents of custom resources or kinds outside the Kubernetes API groups are listed under "Scope limits" (JSON `omissions`) as not evaluated.
- Enable Antrea CRD line attestation derivation with the mandatory multicluster service and network attachment definition sources. Source completeness, mode checks and shared API ownership checks remain required; this configuration change publishes no compatibility records.
- The reviewed changelog target rows of `prufyx-maintainer changelog entries` are now data in a closed-schema file (`targets.json`, schema `prufyx.io/changelog-targets/v1`) instead of Go code. Styles are names that map to fixed expressions in code, never free regular expressions; a table that does not match the schema is not loaded and every component is refused. The file is part of the extractor code digest. The six existing rows behave exactly as before.
- Default text output of `prufyx check` now shows, under each listed finding, its cited sources as repo path, short commit, line span and sha256 prefix (at most three per finding, then a pointer to `--format json`). Findings in a group of identical undecided actions and PASS rules are not listed by default, so their sources show only with `-v` and `--show-passes`. Output is cleaned and URLs lose credentials, query and fragment, so a source value cannot add report lines; JSON output and rule data are unchanged.
- Renewed the evidence of twenty-four CNCF project rules that were due to expire between 2027-01-07 and 2027-01-12: Kubernetes control plane minor-skip (sixteen), Cloud Custodian IAM access key json-diff (three), Argo CD plain-HTTP OCI repository (two), OPA, Prometheus and Rook (one each). Rule bodies and sources are unchanged. The new end date is 2027-03-03. The check behind this renewal was automated. For the sixteen Kubernetes rules, the cited version skew policy file is identical on the default branch of kubernetes/website to the file at the cited commit. For the other eight rules, the cited upstream tags still resolve to the cited commits, so the cited files at those tags are the cited ones; no default-branch comparison and no human re-reading is claimed for them.
- Renewed the evidence of the Argo Workflows 3.4.18 to 4.1.3 server base-href rule, which was due to expire in early January 2027. Only the review and end dates change; the rule body and its citations are unchanged. An automated comparison found that v4.1.7 differs from the cited v4.1.3 Dockerfile lines only in the base image digest; the citation stays on v4.1.3. The new end date is 3 March 2027.
- Renewed the evidence of two community-project rules that were due to expire in early January: the Argo Workflows 3.5 to 3.6 server base-href rule and the Kibana 9.2.8 to 9.5.3 status page rule. Rule bodies and cited sources are unchanged. The new end date is 2027-03-03.
- Renewed the evidence of one community-project rule that was due to expire on 2027-01-06: the Ceph 19.2.6 to 20.2.4 FileStore rule. The rule body and cited sources are unchanged. The new end date is 2027-03-03. The check behind this renewal was automated: the cited upstream tags still resolve to the cited commits, so the cited files at those tags are the cited ones. No default-branch comparison and no human re-reading is claimed for this rule.
- Renewed the evidence of the Loki 2.9.8 to 3.0.0 structured metadata rule, which was due to expire on 6 January 2027. The rule body and cited sources are unchanged. The new end date is 3 March 2027. The check behind this renewal was automated: the upstream tags v2.9.8 and v3.0.0 still resolve to the cited commits, and each of the eight cited files at those commits has the cited content digest. No default-branch comparison and no human re-reading is claimed for this rule.
- Renewed the evidence of three community-project rules that were due to expire between 2027-01-07 and 2027-01-12: the Argo Workflows 3.5.15 to 4.1.3 base-href rule, the Fluent Bit 5.0 to 5.1 `HTTP/2` target rule and the Grafana 13.1.5 to 13.2.1 legacy alerting rule. Rule bodies and sources are unchanged. The new end dates are 2027-02-26 (Fluent Bit) and 2027-03-03 (the other two). The check behind this renewal was automated: the cited upstream tags still resolve to the cited commits, so the cited files at those tags are the cited ones. No default-branch comparison and no human re-reading is claimed for these rules.
- The coverage report adds a changelog-attested row with typed gap reasons for projects with a changelog target. A pair decided only by the changelog family is counted in that row alone, not in the decided figures above it, and the report JSON carries `listedChangelog` per project and for the fleet.
- The knowledge gate (the required CI check) and onboarding admission now compare the published decided pairs, covered projects and per-project decided pairs of a change with the coverage baseline of the base branch, and refuse any drop that is not excused by a withdrawal already on the base branch. A withdrawal added in the same change does not count. The QA gate path is not wired yet (follow-up W0b).
- Nine CRD extractor targets now enable line attestation: burrito (five attestable pairs), chaosblade-operator (five), furiko (three), github-actions-runner-operator (five), k8s-cleaner (five), kmesh (two), kubemod (five), movetokube-postgres-operator (four, 2.0 through 2.4) and ollama-operator (five). The pair counts come from a dry run of the derive loop with attestation on: every scan was clean, nothing was withheld, and all hops are previous-minor. The change only turns the switch on; attested pairs appear only after the factory re-derives them and the resulting data change passes the QA gate and data review.
- The Crossplane CRD extractor target now enables line attestation. In a dry run of the derive loop, two of its five pairs are attestable (2.2 to 2.3 and 2.3 to 2.4); the three older pairs (1.20 to 2.0, 2.0 to 2.1, 2.1 to 2.2) stay unattested because the scan of the older tags still finds the reviewed package-metadata exclusion void. The change only turns the switch on; attested pairs appear only after the factory re-derives them and the resulting data change passes the QA gate and data review.
- The cyclops CRD extractor target now starts at release 0.19 (was 0.16). The releases 0.16 to 0.18 ship an empty generated stub definition (cyclops-ctrl/config/crd/bases/_.yaml, no group, no names) next to the real one, which the scan cannot read as a definition and which blocked every pair that touched them. From 0.19 on the stub is gone and the scan is clean. A dry run of the derive loop on the 0.19 start gives two attestable pairs (0.19 to 0.20 and 0.20 to 0.21), none withheld; line attestation was already on for this target. Attested pairs appear only after the factory re-derives them and the data change passes the QA gate and data review.
- The KubeVela CRD extractor target now carries the reviewed generation declaration (`config/crd/kustomization.yaml`) and the sha256-pinned `references/cli/adopt-templates/default.cue` exclusion, as data only. No rule, record or attestation changes in this change; the effect on the derived data follows from the factory derive and lands as a separate data change.
- Withdrawn: the custom-resource version line reviews of forty-two release lines. The current extractor no longer supports them. For these lines `prufyx scan` now answers UNKNOWN, never PASS, for custom-resource versions: cert-manager 1.17 to 1.21; chaosblade-operator 1.5; cloudnativepg 1.26 to 1.30; crossplane 2.3 and 2.4; istio 1.27 to 1.31; gateway-api 1.2, 1.3 and 1.5; longhorn 1.11 to 1.13; openkruise 1.5 to 1.9; vault-secrets-operator 1.24 and 1.25; rook 1.17; strimzi 0.50, 0.51, 1.1, 1.2 and 1.3; velero 1.14 to 1.18. The published rules are unchanged, so a version they say a release stops serving is still reported.
- This also applies to local knowledge databases: a database that still carries one of these line reviews, dated no later than 2026-12-06T00:00:00Z, answers UNKNOWN for that line too.
- Read bounded, inert Helm helper definitions during CRD source scans when the complete pinned chart proves they emit only whitespace or fail. Unresolved output, dependencies and template effects remain unsupported.
- The CRD version extractor (2.10.0) now reads a listed `apiextensions.k8s.io/v1beta1` definition as a source when it states `spec.versions` with boolean `served` and `storage` on every entry (and `spec.version`, when given, names the first entry). Its record carries `sourceApiVersion` and the cited lines. The `spec.version`-only form and every other incomplete v1beta1 shape stay withheld with the earlier reason; v1 records are unchanged.
- Extraction now leaves out of the comparison a CustomResourceDefinition under a default-excluded directory (test, e2e, examples, vendor, ...) whose group is a documentation name (example.com, example.org, example.net, or a name ending in .example, .test, .invalid or .localhost) or lies in a Kubernetes-reserved namespace the reviewed table does not give to the target. The definition is recorded with its file digest. Open-tree files, void or reviewed exclusions, templated, legacy, embedded or undecodable files, and any group the target's own inventory defines keep blocking attestation as before. Table validation now refuses a row that lists a documentation name.
- Enable reviewed Gateway API source profiles for its declared CRD channels.
- The reviewed image identity records are renewed. Eight records cite newer pinned upstream releases, and the table digest changes, so bundles captured with an earlier binary name a different image table.
- The `mariadb` image record is withdrawn because its cited source does not name the image repository. A `mariadb` server image now identifies nothing, and checks that depended on it are reported as not observable.
- A file refused for a deliberately unsupported YAML construct (anchors and aliases, merge keys, duplicate or non-string keys, nesting beyond the depth limit, oversized mappings and sequences) now names the construct, the file and the line, and says how to fix it. File names are escaped. What is admitted does not change and the exit code stays 2.
- An input that yields no documents (an empty directory, or files with only comments or empty documents) is now a usage refusal (exit 2) that says to pass rendered manifests, instead of an UNKNOWN result.
- Behaviour change for CI users of the GitHub Action (`scripts/action/run.sh`, `action.yml`): an empty manifest set (no documents read) used to end as a passing warning (UNKNOWN, exit 11 with `fail-on: blocked`); it now fails the step with exit 2, which is invalid input.
- The onboarding request form and the maintainer guide now say that a maintainer of a project not yet in Prufyx can open the issue to bring it in sooner. The issue is a request, not a coverage claim. Once the automatic check is enabled, maintainer status is checked from public maintainer files (otherwise invitation) and status updates appear as comments; until then the Prufyx maintainers check and reply by hand. The README states that the listed projects were added because they are part of CNCF and people use them, without maintainer endorsement.
- Issue templates that touch project onboarding now state that intake is for invited maintainers only and link the maintainer path. The maintainer project form says it is not accepted by the intake adapter.
- An upgrade across a major version is now listed hop by hop: the minor hops of the old major, one explicit major hop, and the minor hops of the new major. The major hop is undecided (`MAJOR_HOP_NOT_COVERED`) unless a reviewed rule scoped to it decides it, so such a jump is never a pass.
- A project that scan does not evaluate now lists the requested path hop by hop, each hop undecided with `COMPONENT_NOT_COVERED` and its next action, instead of `0 hops`. The verdict and exit code are unchanged.
- A major hop that is not decided by a rule scoped to it names the release lines the client does not know (`LINES_NOT_LISTED`); a wider-range rule that blocks, or a notice of one, makes the jump BLOCKED or ATTENTION, labelled as not scoped to the hop. No pass path is added.
- Enable Koordinator CRD line attestation extraction for eligible release transitions.
- Enable Kubean CRD line attestation derivation. This configuration change publishes no compatibility records.
- Renewed the evidence of the four Kubernetes kubelet version-skew rules for the 1.32 to 1.36 upgrade pairs, which were due to expire in early January. Rule bodies and cited sources are unchanged. The new end date is 2027-03-03.
- Enable Kuberhealthy CRD line attestation extraction for eligible release transitions.
- Re-derived three Kubernetes served-API removal rules and four Kubernetes line attestations that were due to expire on 2027-01-01. Rule bodies and cited sources are unchanged; the recorded derivation time and extractor code digest are updated. The new end date is 2027-03-04.
- Renewed the evidence of twenty-one Kubernetes served-API removal rules and fourteen Kubernetes line attestations that were due to expire in early January. Rule bodies and cited sources are unchanged. The new end dates are between 2027-01-28 and 2027-02-24. Eight further rules and four further line attestations keep their early January end dates and need a separate renewal.
- The Kueue CRD extractor target now lists six reviewed exclusions for files of its end-to-end test overlays (the cert-manager overlay and the MultiKueue Kubeflow overlay under `test/e2e/config`), each with per-tag evidence from the fifty-seven release tags 0.15.0 to 0.20.4. In a dry run of the scanner these files no longer block a clean scan; the Helm chart template files still do, so no Kueue pair is attestable yet and line attestation stays off. The change touches no extractor code and no table row.
- Raise the Longhorn CRD target floor to 1.10: the 1.9 to 1.10 hop cannot be attested because the full-tree scan finds unread files under `chart/templates/` at v1.9.0, v1.9.1 and v1.9.2; the 1.10 to 1.13 hops attest. This configuration change publishes no compatibility records.
- Raise the Longhorn CRD target floor to 1.9: the 1.8 to 1.9 hop cannot be attested because the chart-copy check cannot read the templated chart file `chart/templates/crds.yaml` at v1.9.0 (the listed `deploy/longhorn.yaml` itself is read); the 1.9 to 1.13 hops attest. This configuration change publishes no compatibility records.
- The mariadb-operator CRD extractor now enrolls the line pairs 0.34->0.35 through 0.37->0.38 for line attestation (minFrom 0.34); calendar-version and major hops stay unattested.
- Enable `1Password` Operator CRD line attestation derivation. This configuration change publishes no compatibility records.
- Allow Operator Lifecycle Manager fixture directories to be reviewed as non-installation sources when deriving CRD version evidence.
- A zero-padded twin of a release (v25.08.0 beside v25.8.0) at the same commit is now one release, kept under the canonical spelling, in both the crdversions extractor and the release completeness check of the knowledge gate (one shared rule, crdversions.FinalSet), instead of withholding the line. Twins at different commits, and a padded-only release beside any canonical-spelled release of the line, are still refused. Every crdversions code digest moves with this change, so the extractor digest re-derive of the knowledge data is a separate step.
- Publish CNCF knowledge only as an index and bounded project targets. Maintainer export, release and timestamp refresh default to `cncf-projects`; explicit single-target publication and new release plans are rejected. Existing single-target packages, plans and stores retain their reader behavior and limits.
- QA: the custom-resource oracle accepts UNKNOWN at the exact anchor of a removal rule only when that rule is listed in the
  oracle as withdrawn for an upstream source floor and the shipped rule table marks it withdrawn; a pass is still refused.
- QA: the custom-resource oracle honours a target's release ceiling only where the oracle itself lists the project,
  repository and value. It does not pair releases from the ceiling on, asks scan about them and accepts only an UNKNOWN
  that claims nothing, refuses a rule or line review that reaches the ceiling, and reports `UNKNOWN_ABOVE_CEILING`.
- The README coverage block shows one table per project with a column per form (A/B decided, k8s served-API, S, L listed not judged, G gap with its reason), each upgrade counted once under its strongest form and no summed headline; the community projects appear in it as a marked group. The counts file is schema v2 with a per-project forms table; v1 files stay readable.
- A published `crd-version-removal` rule whose only change is the advice text (`nextAction`) can now be renewed by `extract apply --renew-attestations`, for the rules on a fixed pending list and only when the extractor release version rises and the rule and its pinned sources are otherwise unchanged. The renewal is reported as `remediation-text` with the advice before and after; `knowledge-gate` marks a changed `nextAction` with the kind `remediation-text`. A test now requires published advice to match the extractor output.
- The evidence renewal workflow now opens its statement pull requests with a fine-grained token of the pinned knowledge bot account (`KNOWLEDGE_BOT_TOKEN`) instead of a GitHub App token, so the knowledge gate sees them as authored by `KNOWLEDGE_BOT_LOGIN`. The `pr` job refuses to write anything unless the token's login equals that variable.
- The pull request is authored by the bot account and merged through the normal merge train after the Knowledge gate; it is not auto-merged.
- An owner-signed onboarding batch can now add a reserved-namespace group record (`k8s.io`, `x-k8s.io`, `kubernetes.io`) together with the new project row that owns it. Existing records cannot change or go, and a record for any other project, an unsigned batch or a group the upstream repository does not declare is still refused.
- Raise the per-file input limit of `scan` and `plan` from 2 MiB to 8 MiB so a whole rendered chart with its CRDs can be scanned as one file. The node, document, file-count and 32 MiB total limits are unchanged. The refusal message now names the limit and says to split the input into several files in a directory.
- Raise the total input limits of `scan` and `plan` so a large rendered apply set (100 or more charts) and a cluster export of about 30000 objects can be scanned in one run: 256 MiB in all (was 32 MiB), 65536 documents (was 8192), 16384 files (was 2048) and 6000000 YAML nodes (was 500000). The limits are still fixed, memory stays under 2 GiB at the node limit, and a refusal names the limit and says to split the input into several runs. `--max-memory-profile small` lowers them (32 MiB, 2048 files, 8192 documents, 500000 nodes) for a machine with little memory; it can only lower them.
- Target-draft: patch-fragment handling and escalation after any typed stop are now always on; the install-path inference rerun stays internal.
- Re-derived the evidence of five Kubernetes served-API removal rules and of the OpenFGA and Prometheus changelog line attestations whose end dates fell in early January. Rule bodies, releases and cited sources are unchanged; only the recorded derivation time, the extractor code digest and the end date change. The new end date is 2027-03-07. Each re-derivation reproduces byte for byte from the pinned upstream files.

### Removed

- Target-draft flags `--skip-patch-fragments`, `--derive-duplicate-sources`, `--multi-prefix`, `--infer-install-paths` and `--check-install-path-copies` (the first is now the default, the others had no measured gain). The duplicate derivation is deleted; those trees keep the plain `duplicate-crd` stop.
- Enable Vault Secrets Operator CRD line attestation extraction for eligible release transitions.
- `prufyx check project` for argo-workflows now says the workload must be one JSON Deployment (with a conversion hint) when the input is YAML or malformed, and names the supported version pairs when the pair is unsupported.

### Fixed

- The coverage report's per-pair status (A) now applies the same release clause as the complete predicate to release-scoped fact families: a line attestation made at other releases than the snapshot's final releases of those lines no longer counts as decided in the README block.
- Clarify CRD version migration guidance for clients, storage, and controller-managed objects.
- Preserve independently known MariaDB Operator facts when another selected resource field is unsupported. Missing or ambiguous auto-update and invalid or ambiguous replication values remain unsupported; scoped checks retain UNKNOWN explanations and explicit false auto-update blockers under the reviewed Galera guards.
- Mark the order of multiple planned application upgrades as inferred when no reviewed order is available.
- Bind batch QA to fetched onboarding envelope projects, target artifacts and exact proof pairs; reject missing or altered execution evidence.
- Reject incomplete oracle reads, missing object findings, and scoped family passes hidden by an aggregate unknown or blocker in batch QA.
- Bind batch QA summaries to their invocation and reject summaries written by failed or timed-out runners.
- Declare versioned Kubernetes QA scope before execution, preserving range checks and blocking required excluded targets.
- Require bound Kubernetes and CRD inventories, retain failed source requests, and distinguish verified unavailable versions from transient or malformed upstream responses.
- Preserve publication failures despite diagnostic allow-lists, retain diff-required projects, and require complete object-bound scan evidence for Kubernetes plan stages.
- Verify Antrea's mandatory NetworkAttachmentDefinition source as a pinned installed dependency without assigning its shared API group to Antrea. Missing or changed dependency sources continue to withhold line attestations.
- `assess` no longer reports a component as absent when a workload image matched a reviewed component identity but could not be verified (for example an `index.docker.io/...` reference under profile v3). The collection is marked partial with `COMPONENT_VERSION_UNBOUND` and the affected checks are indeterminate, with the next action named.
- Beta user guide: install `curl` (or use `wget`) on minimal images, where to get the official knowledge root and its digest for `db verify`, and what a bare `db status` shows (including the `v0.1.0-beta.0` behaviour).
- Three Cilium rules are withdrawn: the nonempty fromRequires and toRequires rules for 1.18.6 to 1.19.0 and 1.18.13 to 1.19.7, and the removed CiliumNodeConfig v2alpha1 rule for 1.19.0 to 1.20.0. The upstream upgrade notes say to update to the latest patch release of the current version before attempting an upgrade, and none of these origins is that release, so the answer these rules gave for a direct upgrade was incomplete. Those transitions now report UNKNOWN, including the cases they used to report as blocked.
- The Contour 1.19.0 to 1.20.0 rule about Gateway API v1alpha1 resources is withdrawn. The upstream 1.20.0 upgrade guide requires a Contour older than 1.19.1 to be upgraded to 1.19.1 first, so the scoped PASS this rule gave from 1.19.0 was wrong. That transition now reports UNKNOWN, including the case it used to report as blocked.
- Restrict the CRD case-differing property-name exemption to real schema positions; keys under default, example, enum, const or extension data are still refused as case-folded duplicates.
- CRD removal extractor 2.17.0: a release line is no longer attested when a definition or served version can be lost without the extractor seeing it: in a file outside the listed paths, inside a string or nested object, under a reviewed exclusion, at the listed paths, or within the line's patch releases. The remaining limits are listed in the extractor documentation. Attestations made by earlier versions are not changed by this fix.
- The kbind target stops below 2.0.0, where upstream moved the definition files; upgrades that reach 2.0.0 answer UNKNOWN.
- Emit removal rules only for kinds uniquely attributed to the target project; retain unowned removal proof and refuse line attestations when removals lack unique target ownership. Read the Rook CSI manifest as a required source and enable eligible Rook served-version line attestations; unresolved removals and unread external dependencies still prevent attestation.
- The source citations of the withdrawn CRI-O 1.35 artifact short-name record now point at the reference code that CRI-O 1.35 imports and cover the whole short-name check. The record stays withdrawn.
- The etcd 3.5.17 to 3.6.0 rule about removed v2/proxy flags is withdrawn. The upstream 3.6 upgrade guide requires every 3.5 member to run 3.5.32 or later before the upgrade, so the scoped PASS this rule gave from 3.5.17 was wrong. That transition now reports UNKNOWN, including the case it used to report as blocked.
- The coverage evaluation clock of a tree now also follows the newest `derivedAt` or `reviewedAt` of its line attestations (never the wall clock), so a renewed or new attestation made after the snapshot was pinned counts as decided instead of failing the coverage floor on the clock alone. The merge gate refuses an attestation dated after its own time, and the README block names the clock when it is an attestation's time.
- The Harbor rules about the installer `--with-chartmuseum` option for 2.10.3 to 2.15.2 and 2.11.2 to 2.15.2 are withdrawn. The upstream 2.15 upgrade guide covers migration from 2.12.0 and later only, so the scoped PASS these rules gave was wrong. Those transitions now report UNKNOWN, including the case they used to report as blocked.
- A reviewed component image found only in an init container, an ephemeral container or a bare Pod is no longer reported absent. A ReplicaSet, Job or Pod can rely on its managing controller only when the exact image already has a public component row or an unbound omission; a rollout's old image is not hidden by a changed parent template. The collector also lists Pods; full API responses reach local process memory, while retained output contains only public summaries and bounded omissions.
- The release-line snapshot is re-pinned as lines-2026-11-11.json so that istio carries 1.30.8 and 1.31.4, the releases its 1.30 and 1.31 line attestations name; two istio pairs are decided again (decided pairs fifty-one to fifty-three). Only the istio entry differs from the previous pin; capturedOn and pinnedOn are unchanged, so the evaluation clock stays 2026-11-07.
- A jump across a major line is always typed: when the old side has no reviewed line after it and the target is the first line of the new major, the single hop is still reported as an undecided major hop (MAJOR_HOP_NOT_COVERED) with its next action instead of a bare unknown. The verdict and exit code are unchanged and the hop is never a pass.
- A Kubernetes hop that enters a line the declared kubelet versions are too old for is shown as ATTENTION with the exact minimum kubelet version to roll nodes to, not as a block of the stepwise path. The direct finding stays BLOCKED, the exit code is unchanged, and the finding carries a separate computed line with the exact declared and minimum kubelet versions (the rule wording is unchanged).
- Verify KubeVirt constructor group citations during onboarding using the pinned source profile and the existing source budgets.
- Scan and plan retain a cited minor change-list suffix after an unresolved major-upgrade prefix when one current admitted record binds its exact releases. Output names missing release-line and major-transition evidence, preserves UNKNOWN, and does not infer required upgrade stops.
- A CustomResourceDefinition whose schema declares two properties that differ only in letter case (the Prometheus operator CRDs declare proxyURL and proxyUrl) is no longer refused as invalid YAML, so a rendered kube-prometheus-stack chart is read. The case-folded duplicate check still applies to every other mapping, and exact duplicates are still refused.
- A file that parses but is refused by a structural rule or a bound is reported as not valid within the supported subset; only a file the YAML reader cannot parse because of template syntax is reported as unrendered templates.
- The release-line snapshot is re-pinned as lines-2026-11-17.json so that longhorn carries 1.12.2 and openkruise carries 1.9.3, the newest final releases of their lines, read from the upstream tag listings with `coverage lines-from-tags`. Line attestations for longhorn 1.12 and 1.13 and for openkruise 1.8 to 1.9 count only when their releases equal the snapshot's releases exactly; with the older pin they did not match. Only the longhorn and openkruise entries differ from the previous pin; capturedOn and pinnedOn are unchanged, so the evaluation clock is unchanged.
- Read resources whose kind ends in `List` without a top-level `items` field as resources.
- Explain unavailable MariaDB Operator auto-update settings using the selected native resource field in the report's top-level next action, while preserving the engine claim and its evidence.
- `prufyx-maintainer project init`/`sync` now selects the newest releases by version instead of the first releases in GitHub's list order: backports on older lines no longer displace the newest line, and projects with more than thirty releases no longer miss the newest ones. The release list is read in bounded pages (up to `10 x 100`), non-semver tags are skipped and counted, and equal versions spelled differently (`v1.0.0`, `1.0.0`) take one slot and are counted. Sync fails with RELEASE_LIST_CAP_REACHED when the cap ends the read before enough versions are found. When the cap is reached with enough versions found, the snapshot window is flagged `pageMayBeTruncated`: older pages could hold a newer version. Snapshots taken with the old window selection still verify.
- `make regenerate-pack-goldens` runs again: it no longer requires a pack digest pin that the tests do not have. It prints the pack digest at HEAD and in the working tree, and does not start when HEAD has no pack or a golden directory has uncommitted changes.
- `prufyx plan` no longer exits 2 with no output when one component is not in the catalog or has no scan knowledge yet. The known components are planned as before; the unknown one is listed as a plan gap with a typed reason (`COMPONENT_NOT_IN_CATALOG` or `COMPONENT_NOT_COVERED`) and the next action, and the plan verdict is at most UNKNOWN (exit 11, or exit 10 if another stage is blocked). Malformed versions and a missing target still exit 2.
- Nightly QA: stored count baselines and the stored oracle digest now move only on a green full run with no skipped suite. An alarmed or partial run keeps the previous values, including on the first run with no stored status.
- Nightly QA: an inconclusive run with nothing relevant changed no longer marks the commit as checked, so it is checked again.
- Classify Radius's external Flux unit-test CRD fixture outside its release API inventory.
- The README coverage block counts the dapr line attestations again. The lines snapshot keeps its 2026-10-31 capture date; only the dapr entry was re-captured on 2026-11-06 (it lists 1.17.19, 1.18.10 and 1.19.1), the other projects are the 2026-10-31 capture and no upstream recapture was done. A new `pinnedOn` field sets the date the block is evaluated on (2026-11-07, after the re-derivation) and the block prints it. A committed baseline test fails when the decided-pair or covered-project count falls without a named withdrawal, and a CI step refuses a pull request that lowers the baseline.
- The knowledge gate renders the README coverage region, the CRD sentence and the coverage floor from the change's own custom-resource table (read with the same bounded, strict, canonical reader as the onboarding checks) instead of the table compiled into the gate, so a batch that adds a community project publishes the community count of its head. A table that cannot be read fails the generated check; only an onboarding change may move the table together with its README, and the onboarding checks hold the catalog split to the signed batch. The table loader now refuses repeated member names and any data after the document.
- Release notes can update a selected changelog section while preserving earlier release history.
- The release-time pinned-citation check now passes the same repin baselines as the nightly check.
- A falco upgrade to 0.37.0 is no longer a scoped PASS for the removed config keys `outputs.rate` and `outputs.max_burst` while the deployment declares a command-line option that release also removed (`-u`/`--userspace`, `-k`, `-K`, `--k8s-api`, `--k8s-api-cert`, `--k8s-node`): the config-key set is then treated as not complete and the rules stay UNKNOWN.
- Report bounded API refusal metadata during evidence repinning without changing evidence classification or retry behavior.
- SARIF result limits keep errors before warnings and notes, preserving their report order and counting omitted results by level.
- Do not report DOCUMENTS_TEMPLATED for a CustomResourceDefinition whose openAPIV3Schema `description` text holds literal `{{` or `${`, such as the cloudnative-pg chart CRDs. Only string `description` values of schema nodes are exempt; keys, `default`, `enum`, `pattern`, `example`, names, every other field and every other kind are still reported, so the custom-resource set of a scanned input is no longer dropped for documentation text.
- `prufyx scan` now shows the custom resource list in the Markdown, SARIF and CSV outputs as well as text and JSON. Markdown has a `Custom resources` table (apiVersion, kind, object, status, reason, next step; the first fifty, then "and N more"). CSV has one `CUSTOM_RESOURCE` row per object (reason in `rule_id`, state in `title`, next step in `fix`). SARIF has a note-level result per not evaluated object with the rule id `prufyx/custom-resource/<reason>`, an error-level result for a blocked object (the blocking rule's own result; `prufyx/custom-resource/blocked` only when no finding result sits at its location), and the full list, including objects with no finding, in the run properties; an object with no finding is never a result or a pass. `--redact` applies as in the text output.
- Do not report DOCUMENTS_TEMPLATED for PrometheusRule alert annotation and label values that hold Prometheus alert templates such as `{{ $labels.instance }}` or `{{ $value }}`. Rendered kube-prometheus-stack manifests no longer degrade Kubernetes hops to PARTIAL. Any other template syntax, including Helm values, control actions, includes, keys and every other field, is still reported.
- `prufyx scan` now lists every custom resource of the input in a `CUSTOM RESOURCES` section and in the JSON `customResources` array, one entry per input document: evaluated (BLOCKED or NO_FINDING, never a pass; only when every hop's decided rules name that group and kind) or NOT_EVALUATED with a typed reason (`CR_COMPONENT_VERSION_UNKNOWN`, `CR_PAIR_NOT_COVERED`, `CR_KIND_NOT_COVERED_BY_RULES`, `CR_KIND_NOT_IN_KNOWLEDGE`) and the next action. Previously a scan given only a component pair, such as cert-manager, said nothing about its custom resources. Verdict and exit codes are unchanged. The list is in the text and JSON output only, not in markdown, SARIF or CSV. The JSON field `customResources` is new in the alpha schema; a strict reader that rejects unknown fields must be updated.
- `prufyx scan` and `prufyx plan` no longer stop with `KNOWLEDGE INTEGRITY FAILURE` (exit 3) for a custom-resource project whose declared versions equal the reviewed pair of one of its rules that requires an intermediate version and reads no fact of the custom-resource set, for example Velero 1.16.2 to 1.18.0. When the planned route stops on the line the rule names, it satisfies the rule and the scan reports the route as for any other pair. When it does not stop there, the scan names the rule in a gap under `COMPONENT_NOT_COVERED` and answers `UNKNOWN`. Such rules are still decided only by `check cncf`.
- Scan and plan now show cited change lists for listed single-minor upgrades. These hops are ATTENTION, never a pass; missing evidence and major-version crossings remain undecided.
- The target draft generator refuses a repository that is not in the canonical lower-case form the extractor's target loader requires (typed stop repo-not-canonical), before writing anything.
- It also refuses a component that is not pkg:github/<owner>/<name> of that repository (component-not-canonical) and an upstream block the table loader would refuse, including one on a CNCF row (upstream-not-canonical), before writing anything.
- The target draft generator now emits a group of a Kubernetes-reserved namespace in the custom-resource table row as a whole-group listing without kinds, the form table validation accepts, and marks an installPaths entry optional in the generated target exactly when the rules list it as optional and the reading proved it absent from the full tree at a window tag. A path removed at the newest tag stays a typed stop and is never marked.
- `db verify`, `db import` and `db update` now check package integrity (size and format bounds, archive digest, signature under the pinned root, signed digest of every project target) before reading the engine capability or any other manifest field. A package altered after signing is reported as an integrity failure instead of a capability mismatch; a correctly signed package this build cannot read still exits `15`.
- `prufyx plan` and `prufyx scan` no longer exit 2 when a project is given a well-formed version that is not `X.Y.Z`, such as `--to linkerd=edge-24.11.8`. The project becomes a `VERSION_SCHEME_UNSUPPORTED` gap (not compared, with the next action), the other projects are evaluated, and the verdict is at most UNKNOWN (exit 11, or exit 10 if another stage is blocked). Empty, over-long or malformed versions still exit 2.

### Security

- Bind constructed CNCF chain reports to their original input, project, ordered path and complete child reports; reject mutated or reconstructed chains as integrity failures before encoding.
- Require bound v2 evidence for new bot onboarding approvals, including exact Git trees, public change bytes, policy profile and real batch history; run bot admission before private-key access while preserving historical v1 verification and the existing manual owner route.
- A local knowledge database can no longer re-activate a rule that the binary holds as withdrawn: unless the database rule has a strictly later evidence review date, `check cncf`, `check batch` and `scan` evaluate it as withdrawn (`UNKNOWN`, `RULE_EVIDENCE_WITHDRAWN`). Restoring a withdrawn rule needs a new review date. A report that an earlier build made from such a rule does not replay on this build (knowledge integrity failure).
- Make the extractor run basis explicit and default-closed: a candidate is mechanical only with an explicit basis from an allowlisted mechanical extractor; drafts and needs-review leads are written to drafts.json, never to a pack, and the run manifest schema moves to v2.
- The QA batch gate refuses a change that removes, renames or retypes a CRD version target present at its base, and no longer treats an unreadable changed target as a deletion.
- The QA batch gate accepts only the main tip as its base, verified as the single merge base from a full fetch; a head behind main must be rebased, and a recorded green result turns stale when main moves.
- The nightly change listing no longer follows renames, so a file moved into an ignored path still lists its removal.
- Add Linux sealed-descriptor input adoption for supervised bot onboarding, with early cleanup and subprocess inheritance prevention.

### Documentation

- Document the custom-resource instance collector of the manifest intake: it keeps only allowlisted public spec paths and enum tokens as members and counts, never raw paths, values, names, `status` or Secret content, and marks a result incomplete when a document cannot be read or a wrapper object may hide custom resources. It is not yet connected to `scan` reports.
- Clarify how maintainers can submit onboarding bundles and prepare a private source snapshot.
- Add a synthetic multi-component upgrade plan example.
- Update the README to link to the published beta pre-release.
- The release tag rule for the listed changelog family has one named exception: `v0.1.0-beta.1` may hold the family although it is below the floor. Knowledge packages that carry the family refuse a client of that release as too new (exit `15`). No floor or publish check changes.
- The changelog entry reader now withholds the whole file, for every tag, when its reading of the headings, fenced code, HTML blocks or list items disagrees anywhere with an independent CommonMark parser, when a release heading is nested inside a list item or quote, or when a block crosses the section boundary. The conditions are listed in `docs/extractors/changelog.entries.md`.
- The knowledge update guide states that `db update --package-out` on an empty store needs `--bootstrap-root`, and the CNCF source preview describes the published feed and the automatic choice of a local knowledge database.
- The knowledge update docs and the beta release notes now state what a client refused with exit `15` misses: later renewals and withdrawals, so an older answer, including a `PASS`, may be wrong until its rule expires or prufyx is upgraded.
- Added a generated table of the Kubernetes versions that ten upstream projects declare per release line (chart `kubeVersion` or a published compatibility table), each row cited to the repository, tag, upstream-resolved commit, file path, lines and digests. It states what upstream declared, not support by Prufyx; minimums are never shown as ranges and projects with nothing citable are listed as not declared upstream. `prufyx-maintainer k8s-declared --check` verifies the committed files offline.
- Clarify which public project request form matches the onboarding request workflow and what its staged status does not establish.
- Document the maintainer submission steps, what is implemented versus planned (automatic status comments and import are planned), review and signature rules, licence and consent rules and what is never collected; state how the onboarding bundle validator refuses licence identifiers outside its allowlist.
- Add table-driven tests for refused licence identifiers (source-available, proprietary, variants, wrong types, missing field).
- Document that intake is for invited maintainers, the invite steps, and the one merge path the import accepts (merge commit of a pull request opened from a fork by the invited account), and correct the note on automatic import, which is live for bundle pull requests.
- A test now ties the committed coverage baseline to the numbers printed in the README coverage block: the baseline floors must equal the published numbers exactly (and the per-project floors must add up to the published decided pairs); a mismatch fails with a message on how to update the baseline deliberately.
- The README now has a Kubernetes distribution table with the exact state of each distribution (EKS, GKE, AKS, k3s, kind, upstream): version strings are recognised, no provider lifecycle fact is published yet. A test fails the build if the section claims production support, a guarantee or an unreviewed row.
- The README coverage block no longer shows the second metric section; it is still computed internally and is not published until a second fact family exists.

### Added (workflows)

- A weekly workflow that renews reviewed rules whose evidence still re-derives cleanly, signs the statement with the automation key in a protected environment, and opens a pull request for the knowledge gate to decide. A manual run is a dry run by default and touches no secret.
- Status replies for onboarding request issues without an installed App: a scheduled workflow reads the published intake status feed, checks every id against the live issue and posts one status comment per issue (edited in place on a state change). It never runs on an issue or comment event and changes no labels.
- The knowledge publish workflow refuses to advertise a new oldest-supported-client pin unless it names a published, immutable release whose tag points to the pinned commit on main and whose checksum file is attested by the release workflow; a lower pin than the last published one needs an explicit owner input. A client that cannot read the feed now also prints the release page.
- The knowledge gate no longer reads its App private key on merge queue runs, and the queue verifier refuses a pull request whose head is not in this repository.

## [0.1.0-beta.0] - 2026-11-02

The block below is generated by `prufyx-maintainer release-notes` (see `cli/docs/releasing.md`); do not edit it by hand. The entries after it are written by hand.

<!-- release-notes:begin -->

Changes from `v0.0.1-alpha.1` (a96744cd69a6) to `v0.1.0-beta.0` (0a58fd2c5741), computed by `prufyx-maintainer release-notes` from the data files of the two trees. No figure or list below is typed by hand.

#### Summary

| Measure | v0.0.1-alpha.1 | v0.1.0-beta.0 | Change |
| --- | --- | --- | --- |
| Projects catalogued with retained public sources | 58 | 58 | 0 |
|   of them source-only, no check | 11 | 11 | 0 |
| Projects with at least one executable check | 65 | 67 | +2 |
| CNCF source rules, active | 190 | 252 | +62 |
| CNCF projects with a rule | 53 | 53 | 0 |
| Rules for non-CNCF projects | 34 | 42 | +8 |
| Non-CNCF projects with a rule | 8 | 10 | +2 |
| Line attestations | 0 | 104 | +104 |
| Kubernetes minors with a line attestation | 0 | 18 | +18 |
| Projects with a release-line snapshot (README coverage block) | 55 | 78 | +23 |
| Upgrades between consecutive release lines | 275 | 390 | +115 |
| Decided for the whole release-line pair (A+B) | 0 | 46 | +46 |
| Rule for one exact version pair only (S) | 44 | 40 | -4 |
| Gap, no valid rule (G) | 231 | 304 | +73 |

The release-line figures are the README coverage block, generated on 2026-10-08 (v0.0.1-alpha.1) and 2026-10-31 (v0.1.0-beta.0) by `scripts/readme-coverage.sh`; the block comes from `prufyx-maintainer coverage report`.

#### Projects added to the support inventory (2)

- `airflow` (Apache Airflow): executable check
- `opensearch` (OpenSearch): executable check

#### Catalogued projects that gained their first executable check (0)

None.

#### Onboarding batches (8 approved, 54 project entries)

- batch `ob-20261016-2`, decision `approve`:
  - `dex` (cncf, new): proof pair v2.45.0 to v2.46.0
  - `k8gb` (cncf, new): proof pair v0.20.0 to v1.0.0
  - `k8up` (cncf, new): proof pair v2.15.0 to v2.16.0
  - `openyurt` (cncf, new): proof pair v1.6.0 to v1.7.0
  - `submariner` (cncf, new): proof pair v0.23.1 to v0.24.0
- batch `ob-20261016-3`, decision `approve`:
  - `logging-operator-kube-logging` (cncf, new): proof pair 6.8.0 to 6.9.0
  - `schemahero` (cncf, new): proof pair v0.25.0 to v0.26.0
- batch `ob-20261022-1`, decision `approve`:
  - `chaos-mesh` (cncf, new): proof pair v2.7.0 to v2.8.0
  - `eraser` (cncf, new): proof pair v1.3.0 to v1.4.0
  - `kanister` (cncf, new): proof pair 0.118.0 to 0.119.0
  - `kcp` (cncf, new): proof pair v0.32.0 to v0.33.0
  - `kubevela` (cncf, new): proof pair v1.10.0 to v1.11.0
  - `wasmcloud` (cncf, new): proof pair v2.10.0 to v2.11.0
- batch `ob-20261023-1`, decision `approve`:
  - `grafana-operator` (community, new): proof pair v5.24.0 to v5.25.0
  - `kubernetes-ingress` (community, new): proof pair v5.6.0 to v5.7.0
  - `opentelemetry-operator` (community, new): proof pair v0.161.0 to v0.162.0
  - `trivy-operator` (community, new): proof pair v0.35.0 to v0.36.0
- batch `ob-20261026-1`, decision `approve`:
  - `akri` (cncf, new): proof pair v0.13.8 to v0.14.0
  - `awx-operator` (community, new): proof pair 2.18.0 to 2.19.0
  - `cyclops` (community, new): proof pair v0.20.0 to v0.21.0
  - `fluent-operator` (community, new): proof pair v3.9.0 to v3.10.0
  - `kube-green` (community, new): proof pair v0.6.0 to v0.7.0
  - `kubestellar` (cncf, new): proof pair v0.29.0 to v0.30.0
  - `kubeswift` (community, new): proof pair v0.19.0 to v0.20.0
  - `operator-lifecycle-manager` (community, new): proof pair v0.45.0 to v0.46.0
  - `radius` (cncf, new): proof pair v0.60.0 to v0.61.0
  - `redis-operator` (community, new): proof pair v0.26.0 to v0.27.0
  - `sealed-secrets` (community, new): proof pair v0.40.0 to v0.41.0
- batch `ob-20261027-2`, decision `approve`:
  - `kuberhealthy` (cncf, new): proof pair v2.7.0 to v3.0.0
  - `mariadb-operator` (community, new): proof pair 26.6.0 to 26.10.0
  - `openchoreo` (cncf, new): proof pair v1.2.0 to v1.3.0
- batch `ob-20261028-5`, decision `approve`:
  - `burrito` (community, new): proof pair v0.14.0 to v0.15.0
  - `furiko` (community, new): proof pair v0.2.0 to v0.3.0
  - `k6-operator` (community, new): proof pair v1.6.0 to v1.7.0
  - `k8s-cleaner` (community, new): proof pair v0.23.0 to v0.24.0
  - `kmesh` (cncf, new): proof pair v1.1.0 to v1.2.0
  - `kubean` (cncf, new): proof pair v0.38.0 to v0.39.0
  - `metal3-io` (cncf, new): proof pair v0.13.0 to v0.14.0
  - `onepassword-operator` (community, new): proof pair v1.11.0 to v1.12.0
  - `vault-secrets-operator` (community, new): proof pair v1.27.0 to v1.28.0
- batch `ob-20261030-2`, decision `approve`:
  - `cass-operator` (community, new): proof pair v1.32.0 to v1.33.0
  - `chaosblade-operator` (community, new): proof pair v1.7.0 to v1.8.0
  - `datadog-operator` (community, new): proof pair v1.30.0 to v1.31.0
  - `function-mesh` (community, new): proof pair v0.29.0 to v0.30.0
  - `github-actions-runner-operator` (community, new): proof pair v0.10.0 to v0.11.0
  - `kbind` (cncf, new): proof pair v0.7.0 to v0.8.0
  - `kubemod` (community, new): proof pair v0.20.0 to v0.21.0
  - `moco` (community, new): proof pair v0.37.0 to v0.38.0
  - `movetokube-postgres-operator` (community, new): proof pair 2.3.0 to 2.4.0
  - `ollama-operator` (community, new): proof pair v0.9.1 to v0.10.0
  - `openfunction` (cncf, new): proof pair v1.1.0 to v1.2.0
  - `percona-server-mysql-operator` (community, new): proof pair v1.2.0 to v1.3.0
  - `renovate-operator` (community, new): proof pair 6.6.0 to 6.7.0
  - `temporal-operator` (community, new): proof pair v0.21.0 to v0.22.0

Only approved batches are counted. A project entry names the project and the proof pair of versions the batch rests on; it does not by itself add a project to the catalogue (see the support inventory list above).

#### Projects with custom-resource version checks (87)

The from-release has no table file; all 87 projects are listed.

- `akri` (cncf): 1 CRD group
- `antrea` (cncf): 2 CRD groups
- `argo-cd` (cncf): 1 CRD group
- `awx-operator` (community): 1 CRD group
- `burrito` (community): 1 CRD group
- `cass-operator` (community): 2 CRD groups
- `cert-manager` (cncf): 2 CRD groups
- `chaos-mesh` (cncf): 1 CRD group
- `chaosblade-operator` (community): 1 CRD group
- `cilium` (cncf): 1 CRD group
- `cloudnativepg` (cncf): 1 CRD group
- `cluster-api` (community): 3 CRD groups
- `contour` (cncf): 1 CRD group
- `crossplane` (cncf): 5 CRD groups
- `cyclops` (community): 1 CRD group
- `dapr` (cncf): 1 CRD group
- `datadog-operator` (community): 1 CRD group
- `dex` (cncf): 1 CRD group
- `eck-operator` (community): 12 CRD groups
- `eraser` (cncf): 1 CRD group
- `external-secrets` (cncf): 2 CRD groups
- `fluent-operator` (community): 2 CRD groups
- `function-mesh` (community): 1 CRD group
- `furiko` (community): 1 CRD group
- `gateway-api` (community): 1 CRD group
- `github-actions-runner-operator` (community): 1 CRD group
- `grafana-operator` (community): 1 CRD group
- `istio` (cncf): 4 CRD groups
- `k6-operator` (community): 1 CRD group
- `k8gb` (cncf): 2 CRD groups
- `k8s-cleaner` (community): 1 CRD group
- `k8up` (cncf): 1 CRD group
- `kanister` (cncf): 1 CRD group
- `karmada` (cncf): 8 CRD groups
- `kbind` (cncf): 1 CRD group
- `kcp` (cncf): 6 CRD groups
- `keda` (cncf): 2 CRD groups
- `kmesh` (cncf): 1 CRD group
- `kong-ingress-controller` (community): 1 CRD group
- `koordinator` (cncf): 5 CRD groups
- `kube-green` (community): 1 CRD group
- `kubean` (cncf): 1 CRD group
- `kubemod` (community): 1 CRD group
- `kuberhealthy` (cncf): 1 CRD group
- `kubernetes-ingress` (community): 4 CRD groups
- `kubestellar` (cncf): 1 CRD group
- `kubeswift` (community): 10 CRD groups
- `kubevela` (cncf): 2 CRD groups
- `kueue` (community): 1 CRD group
- `kuma` (cncf): 1 CRD group
- `kyverno` (cncf): 4 CRD groups
- `logging-operator-kube-logging` (cncf): 2 CRD groups
- `longhorn` (cncf): 1 CRD group
- `mariadb-operator` (community): 1 CRD group
- `metal3-io` (cncf): 1 CRD group
- `metallb` (cncf): 1 CRD group
- `moco` (community): 1 CRD group
- `mongodb-kubernetes` (community): 3 CRD groups
- `movetokube-postgres-operator` (community): 1 CRD group
- `node-feature-discovery` (community): 1 CRD group
- `ollama-operator` (community): 1 CRD group
- `onepassword-operator` (community): 1 CRD group
- `openchoreo` (cncf): 1 CRD group
- `openfunction` (cncf): 2 CRD groups
- `openkruise` (cncf): 2 CRD groups
- `opentelemetry-operator` (community): 1 CRD group
- `openyurt` (cncf): 4 CRD groups
- `operator-lifecycle-manager` (community): 1 CRD group
- `percona-postgresql-operator` (community): 2 CRD groups
- `percona-server-mysql-operator` (community): 1 CRD group
- `prometheus-operator` (community): 1 CRD group
- `radius` (cncf): 2 CRD groups
- `rancher` (community): 9 CRD groups
- `redis-operator` (community): 1 CRD group
- `renovate-operator` (community): 1 CRD group
- `rook` (cncf): 2 CRD groups
- `schemahero` (cncf): 2 CRD groups
- `sealed-secrets` (community): 1 CRD group
- `strimzi` (cncf): 2 CRD groups
- `submariner` (cncf): 1 CRD group
- `tekton` (cncf): 2 CRD groups
- `temporal-operator` (community): 1 CRD group
- `trivy-operator` (community): 1 CRD group
- `vault-secrets-operator` (community): 1 CRD group
- `velero` (cncf): 1 CRD group
- `volcano` (cncf): 8 CRD groups
- `wasmcloud` (cncf): 1 CRD group

#### Rules by project (95 added, 25 removed)

| Catalogue | Project | Added | Removed | Rules now |
| --- | --- | --- | --- | --- |
| CNCF | `cilium` | 1 | 0 | 4 |
| CNCF | `cortex` | 2 | 0 | 7 |
| CNCF | `crossplane` | 2 | 0 | 3 |
| CNCF | `falco` | 4 | 0 | 6 |
| CNCF | `kubernetes` | 62 | 25 | 63 |
| CNCF | `kyverno` | 1 | 0 | 7 |
| CNCF | `openfga` | 1 | 0 | 2 |
| CNCF | `spire` | 1 | 0 | 2 |
| CNCF | `strimzi` | 10 | 0 | 11 |
| CNCF | `thanos` | 1 | 0 | 7 |
| CNCF | `vitess` | 2 | 0 | 3 |
| community-project | `airflow` | 4 | 0 | 4 |
| community-project | `opensearch` | 4 | 0 | 4 |

Counts include rules that are withdrawn; withdrawn rules are not used and are listed below.

#### Rules newly withdrawn (0)

None.

#### Line attestations by project (18)

- `ansible/awx-operator`: 5 now; new lines 2.15, 2.16, 2.17, 2.18, 2.19
- `aquasecurity/trivy-operator`: 5 now; new lines 0.32, 0.33, 0.34, 0.35, 0.36
- `cert-manager/cert-manager`: 2 now; new lines 1.20, 1.21
- `cilium/cilium`: 2 now; new lines 1.16, 1.17
- `cyclops-ui/cyclops`: 2 now; new lines 0.20, 0.21
- `dapr/dapr`: 6 now; new lines 1.14, 1.15, 1.16, 1.17, 1.18, 1.19
- `fluent/fluent-operator`: 2 now; new lines 3.10, 3.11
- `kedacore/keda`: 5 now; new lines 2.17, 2.18, 2.19, 2.20, 2.21
- `kubernetes/kubernetes`: 18 now; new lines 1.20, 1.21, 1.22, 1.23, 1.24, 1.25, 1.26, 1.27, 1.28, 1.29, 1.30, 1.31, 1.32, 1.33, 1.34, 1.35, 1.36, 1.37
- `kubeswift-io/kubeswift`: 18 now; new lines 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.10, 0.11, 0.12, 0.13, 0.14, 0.15, 0.16, 0.17, 0.18, 0.19, 0.20, 0.21
- `kumahq/kuma`: 5 now; new lines 2.10, 2.11, 2.12, 2.13, 2.14
- `mongodb/mongodb-kubernetes`: 6 now; new lines 1.9, 1.10, 1.11, 1.12, 1.13, 1.14
- `nginx/kubernetes-ingress`: 5 now; new lines 5.3, 5.4, 5.5, 5.6, 5.7
- `openkruise/kruise`: 2 now; new lines 1.8, 1.9
- `strimzi/strimzi-kafka-operator`: 5 now; new lines 0.50, 0.51, 1.1, 1.2, 1.3
- `tektoncd/pipeline`: 6 now; new lines 1.13, 1.14, 1.15, 1.16, 1.17, 1.18
- `velero-io/velero`: 5 now; new lines 1.14, 1.15, 1.16, 1.17, 1.18
- `volcano-sh/volcano`: 5 now; new lines 1.11, 1.12, 1.13, 1.14, 1.15

#### Kubernetes minors

Lines with a line attestation (18): 1.20, 1.21, 1.22, 1.23, 1.24, 1.25, 1.26, 1.27, 1.28, 1.29, 1.30, 1.31, 1.32, 1.33, 1.34, 1.35, 1.36, 1.37. New since `v0.0.1-alpha.1`: 1.20, 1.21, 1.22, 1.23, 1.24, 1.25, 1.26, 1.27, 1.28, 1.29, 1.30, 1.31, 1.32, 1.33, 1.34, 1.35, 1.36, 1.37.

#### Merged pull requests (241)

- #71 crd.version-removal 2.0.0: release lines, full-tree scan, line-wide ranges, targets as data
- #74 Line attestations per component: crd.custom_resource_versions (scoped results in scan)
- #40 scan: --format csv
- #79 Knowledge targets carry records: line attestations, path policies, served-API lists per project
- #54 CLI help: short grouped overview, per-command help, optional colour
- #49 README: Support Prufyx (hardware sponsorship)
- #44 scan: --fail-on and --only-blocked
- #67 Batch approvals: one owner signature for up to 50 reviewed entries (BATCH-APPR)
- #85 REGISTRY-WAVE-1: register CRD facts for wave-1 projects
- #89 registry: Kubernetes feature-gate facts for k8s.feature-gate-removal
- #91 KIND-VAL: validate Prufyx knowledge against real API servers (kind)
- #93 kindval: decide version claims of releases without a pair claim
- #86 CRD-GEN wave 2: 11 add-on operators
- #87 CRD-GEN: read kubebuilder patch fragments and v1beta1 copies
- #88 COMMUNITY-CRD: community catalog for CRD targets + 10 add-on operators
- #90 COMMUNITY-KNOW: community knowledge paths (inert) + CRD parser/target fixes
- #96 engine: a non-comparable dependency version is UNKNOWN, never BLOCKED
- #100 extract: reviewed custom-resource table and extractor targets as embedded data files
- #101 extract: per-extractor code digests
- #97 crd.version-removal: templated chart CRDs read as checked copies, Go-defined CRDs named (2.4.0)
- #99 crd.version-removal: reviewed pre-patch bundles, inline patches, group-rename successors, knative-v tags (2.5.0)
- #94 engine: chart subjects and set-membership rules (inert)
- #95 extract: helm.values 1.0.0
- #98 extract: helm.values 1.1.0, values keys with dots become set members
- #102 scan: Helm chart values as a declared chart hop
- #103 Verdict-neutral notices over a Helm values-path set
- #104 Ranged chart rules over consecutive chart lines
- #105 kindval: verdicts, reason codes and canary controls (results v2)
- #119 knowledge: pin the owner approval key and the reattestation trust root
- #111 gate: additive fact-registry change admitted with an owner approval
- #114 knowledge gate: onboarding batches (owner-signed, data-only project onboarding)
- #122 gate: onboarding hardening and more scan finding classes in a batch proof
- #113 coverage: --window ALL and the complete predicate
- #121 CRD-GEN wave 3, batch 1: five CNCF projects (onboarding batch)
- #107 tests: state the shipped CNCF pack with and without the custom-resource version-removal batch
- #106 kindval: crd-field claims decided by strict server-side field validation
- #117 gate: empty-list line attestations for quiet lines, five admission conditions
- #125 coverage: lines snapshot 2026-10-17 with every release line
- #123 gate: raise the onboarding dry run's per-project budget to 250 REST requests and 3000 reads
- #126 knowledge: CRD version-removal rules for crossplane, kyverno, strimzi (re-derived)
- #118 knowledge: empty-list line attestations for nine quiet Kubernetes minors
- #120 knowledge: Kubernetes removals from the extractor, all lines 1.20 to 1.37 attested
- #131 extract: attest custom-resource versions for the keda, velero, cert-manager and cilium CRD targets
- #138 knowledge: quiet-line attestations for the keda and cert-manager CRD targets
- #139 knowledge: quiet-line attestations for the velero CRD target
- #134 cncfcheck: memoize the bundle per generation under the synthetic tag
- #135 knowledgegate: run tests in parallel
- #136 scanrun, cncfcheck: run independent tests in parallel
- #141 cli: clear usage errors for assess and check arguments
- #142 docs: quickstart leads with scan; verdicts and declarations pages
- #137 cncfcheck: memoize parsed rule documents and per-rule derivations
- #132 ci: shard build/test behind the Build, vet, test fan-in
- #133 ci: race detector per-package matrix, affected packages only on PRs
- #143 check: shared human report (verdict first, grouped findings, citations behind -v)
- #127 onecommand: scan tests for registry-matched images (grafana, velero, etcd)
- #144 check: object locations (file:line Kind ns/name) and --redact
- #145 cli: short help for check and prepare, generated per-project docs
- #116 check: citation and removal guard for CRD targets and the custom-resources table
- #146 docs: one-command-flow Run it shows the current assess usage errors
- #148 knowledge: attest the dapr, kuma and tekton CRD targets
- #150 kind-val.sh: --name-prefix for the cluster names
- #151 Onboarding unblock A: quiet custom-resource lines of any project, lowercase subject components
- #129 onecommand: do not show the tag of a digest-pinned image as an observed version
- #128 imageidentity: image identities for coredns, fluent-bit, keda, kibana, kyverno, loki
- #64 knowledge: correct the evidence of seven CNCF rules
- #149 registry: values-path set facts for the reviewed chart sources
- #154 knowledge: quiet-line attestations for the dapr and tekton CRD targets
- #152 crdversions: exclude the SPIRE quickstart sample from the istio scan
- #109 release: provenance and the draft release wait for the owner's approval
- #112 docs: generate the CNCF preview counts from the coverage sources; correct the Kubernetes removal list
- #124 CRD-GEN wave 3, batch 2: two CNCF projects (onboarding batch)
- #161 docs: kind-judge aggregate report 2026-10-22
- #167 knowledge: register the kubelet version-skew fact and the kubelet version declarations
- #66 Kubernetes 1.32–1.36: version-skew rules and fact registry
- #173 knowledge: register the openfga, spire and vitess facts
- #157 knowledge: reviewed rules for openfga, spire and vitess (no CRD target)
- #174 coverage: name the cert-manager component in the lines snapshot
- #153 knowledge: attest the longhorn CRD target
- #147 customresources: attribute by (api group, kind)
- #177 intake: accept Kubernetes manifests nested up to 64 levels (public CRDs such as cert-manager)
- #178 evidence repin and reattest: read and monitor served-API lists as records
- #156 knowledge: attest CloudNativePG CRD versions
- #169 ci: exempt prufyx-bot from the CLA check
- #181 ci: shard the slow test jobs
- #182 knowledge gate: admit mechanical served-API lists by re-derivation
- #184 maintainer: served-lists build, and tools accept the servedAPIs member
- #165 release-notes: generate what a release adds (CHANGELOG + release notes)
- #172 knowledge: Kubernetes 1.37 kubelet version-skew rule
- #166 extract apply: renew a mechanical attestation at a new extractor build
- #168 extract apply: --renew-attestations also renews mechanical rules
- #186 knowledge: served-API lists for Kubernetes 1.19 to 1.37
- #164 Admit community projects to line attestation and to onboarding batches
- #171 scan: a planned hop through the intermediate line satisfies require_intermediate_version in the whole-upgrade check
- #158 crdversions: ignore definitions of groups another project owns
- #189 knowledgegate: admit a new reviewed path policy with an owner approval (subject pathPolicy)
- #187 knowledge: reviewed upgrade-path policy sequential_minor for Kubernetes (draft)
- #190 extract: mongodb-kubernetes target attests its CRD version lines (WI-8b step 1)
- #193 tests: weekly batch simulation asserts the renewal gap, not a capped-rule count
- #191 knowledge: re-derive the cert-manager and dapr CRD line attestations (WI-8b shard 1)
- #197 coverage: lines snapshot 2026-10-23
- #162 test(kindval): true removal controls for the 1.36 to 1.37 hop
- #163 scan: Kubernetes pre-release versions (engine and parser, never a PASS)
- #159 Onboarding bundle intake by pull request
- #202 Publish the CNCF knowledge as per-project targets; judge size per target
- #200 knowledgegate: O4 compares the landscape repository with ASCII case folded
- #179 knowledge: onboarding batch ob-20261022-1 (6 CNCF CRD projects)
- #196 knowledge: Kubernetes control-plane no-minor-skip rules 1.29 to 1.37
- #203 extract: renew a held attestation when only its releases extend
- #194 scan: declared kubelet versions feed the kubelet skew rule
- #195 scan: evaluate fact-less mandatory-intermediate rules
- #201 onboard-bundle: scan object keys, fix private-IP false positive on versions with a dotted prefix
- #92 kubernetes: scan tests and docs for patch-level removals 1.32 to 1.37
- #185 docs: how to supply kubelet version evidence for the skew rule
- #206 kind-val: reason install-rejected for deterministic apiserver rejects of a CRD apply
- #207 kindval: diagnostic ladder for unknown-field install rejections
- #208 crdbatchids: accept the factory's mechanical custom-resource rules beside the batch
- #210 knowledgegate: retry an unclassified 403 once without the token
- #198 knowledge: onboarding batch ob-20261023-1 (4 community CRD projects)
- #209 knowledgegate: onboarding-bot key tier (code only)
- #213 supportinventory: leave notice rules out of the generic inventory
- #214 rulecheck: retry an unclassified 403 once without the token
- #211 crd.version-removal: calver-edge release scheme (edge-YY.M.N and YY.M.N-edge)
- #212 crd.version-removal: read a templated CRD whose spec is included from a chart file
- #216 knowledgegate: test the pre-tier key file from a fixed copy
- #215 knowledge: register the onboarding bot signing key
- #217 lineattest: make the community-member test fit a calendar component
- #220 onboarding: batch ob-20261026-1
- #222 docs: README coverage after onboarding batch ob-20261026-1
- #221 test: use reserved .invalid group for unknown-group fixtures
- #224 gate: admit generated README coverage block
- #226 gate: admit generated CNCF source preview counts
- #227 Add maintainer intake form and 'For project maintainers' page
- #228 knowledge: kubeswift line attestation flag
- #230 knowledgegate: let a human change land a generated-block renderer change
- #229 coverage: split the CRD version row into reviewed targets and published data
- #231 extract: five community custom resource targets attest their version lines
- #233 cncfcheck, communityapp: community tests no longer assume awx-operator ships no data
- #234 tests: no remaining test assumes a community project ships no data
- #235 knowledgegate: diagnose GitHub 403s and back off on secondary rate limits
- #237 knowledgegate: read repos of IP allow-listed orgs over anonymous git
- #238 tests: a custom-resource target may also be a community source-rule project
- #232 knowledge: factory batch ffb7abb53c7c (5 gate passes)
- #239 onboarding: batch ob-20261027-2
- #240 coveragereport: attribute attestations via the reviewed CRD target
- #242 ci(knowledge-gate): read-only GitHub App token for re-derivation
- #241 knowledge: factory batch 340c4fea3b16 (3 gate passes)
- #243 test(knowledge-gate): stricter secret checks in the workflow shape test
- #244 scan: detect current versions from manifest labels
- #250 onboarding: batch ob-20261028-5
- #247 knowledgegate: bot-tier onboarding 14 batches / 210 projects per 7 days (15 per batch unchanged)
- #252 plan: prufyx plan, staged multi-hop upgrade plan
- #258 knowledge-sign init: separate root passphrase
- #255 db update: no-flag update from the official feed, embedded-root plumbing
- #257 extract: renew a mechanical line attestation at the same build
- #253 codeowners: own cli/internal/knowledgepin
- #254 plan: --to kubernetes=newest-covered
- #260 knowledgegate: fix flaky supersede test race
- #265 fix(cncf): harbor --with-clair is rejected at 2.8.0, not PASS
- #263 scan: removed API no longer hidden by an alpha or unserved neighbour
- #262 Add the knowledge publish workflow and the root pin release check
- #268 cncfprepare: KubeVirt slirp/passt/macvtap and unknown interface keys are UNKNOWN, not PASS
- #267 Add evidence reattest keygen for the automation signing key
- #270 scan: multi-hop planning for custom-resource and Helm chart runs (UP-6a)
- #275 scan: do not claim nothing was evaluated when a hop produced a result
- #272 docs: beta tester guide, release notes skeleton, README beta banner
- #273 cncfprepare: etcd native argv with rejected or ignored flag values is UNKNOWN, not PASS
- #278 release: fail a tag build when the embedded knowledge expires within 30 days
- #251 knowledge: factory batch 0b525cca4cb3 (2 gate passes)
- #277 kubernetes component check: no REMOVED_SETTING_ABSENT when no removed-setting predicate ran
- #279 docs: mention newest-covered in the beta tester guide
- #276 knowledge: renew the cert-manager and dapr CRD line attestations (expire 2026-11-25)
- #280 Changelog fragments: stop CHANGELOG.md merge conflicts
- #282 kubernetes component check: KUBERNETES_COMPONENT_SKEW_ONLY when only the skew predicate ran
- #281 constraintengine: raise compiled registry fact cap from 256 to 2048
- #283 knowledge-publish: key files get a final newline; publisher doc fixes
- #284 knowledge: a per-project index may list up to 1024 project targets
- #285 Bound onboarding dry-run listings apart from file reads
- #288 cncfprepare: reword SETS_COMPLETE comment, make skew-only test assert the proposed facts
- #286 crd.version-removal: accept chart tag prefixes
- #291 crd.version-removal: read zero-padded minor in calendar release tags
- #292 coveragereport baseline: bot knowledge PRs no longer move it
- #293 knowledge: pin the official cncf-projects root
- #294 docs: README explains offline and online knowledge
- #295 extract: attest kyverno and mariadb-operator lines, read kubeswift from 0.1
- #299 release-notes: list projects of the custom-resource version table
- #298 db status: use the default store when --db-root is omitted
- #301 assess: exit with the declared-scope aggregate; upgradeplan: report UNKNOWN lowers plan
- #300 Release: publish .deb and .rpm assets for linux amd64/arm64
- #304 check cncf kubernetes native-resource: unserved API version is UNKNOWN, not PASS
- #308 knowledge: factory batch 5244d77c13e8 (3 gate passes)
- #314 coverage: lines snapshot 2026-10-30
- #305 scan: report skipped hidden directories and non-manifest files (no false PASS)
- #307 Go 1.26.10 toolchain, govulncheck CI job, tidy go.mod, drop knowledge-release workflow
- #303 Newer knowledge wins; expired local store falls back to embedded
- #302 Knowledge publish: oldest-supported-client gate
- #310 release: attest SHA256SUMS
- #312 docs: the official knowledge feed is live and the root is pinned
- #313 constraintengine: the stale-rule next action points to db update
- #315 docs: use hello@prufyx.com as the sponsorship contact
- #309 scan: chart route turns unread entries into gaps
- #317 Pinned --now must not hide real-time knowledge expiry
- #306 knowledge: too-new signed packages are rejected without recording trust (exit 15)
- #318 action: fail-on defaults to blocked,unknown
- #321 fix(db update): human header says already up to date when nothing imported
- #320 release: reproducible rpm build host, install cpio
- #311 docs: generate README rule-basis and validity claims from data; landscape licence
- #322 check cncf: headline states the verdict for UNKNOWN and BLOCKED
- #328 knowledge: factory batch 1bb1d9839816 (1 gate passes)
- #323 knowledge: scan and check fall back to embedded for a store this build cannot read
- #325 buildpacks: cross-check lifecycle Platform API labels against reviewed sets
- #327 docs: AGENTS.md for coding agents
- #326 release: install cpio when missing, record rpm cross-host dry run
- #324 docs: beta.0 release notes known limitations and generated tables
- #334 onboarding: batch ob-20261030-2
- #332 Knowledge publish self-check and weekly re-sign
- #331 ci: release dry run repeatable from CI
- #329 extract: attest dex, k8up, volcano, openyurt, submariner, openkruise and contour lines
- #336 knowledge: store fallback also triggers on release-stamped builds (QA-33)
- #337 docs: catalogued vs decided coverage; community-catalog projects not scannable in beta.0
- #340 knowledge publish: publish across an engine capability change; distinct capability-mismatch reason
- #341 ci: pin the oldest supported client to da54bad7 (capability-mismatch aware)
- #335 qa-auto: automated wrong-PASS oracle and kind probes after main merges
- #339 scan, check cncf: too-new --knowledge-db reports exit 15 with its own reason
- #342 docs: db status on an unreadable store (known limitation)
- #343 knowledge: factory batch f182ad13565f (2 gate passes)
- #347 projectprepare: effective-config preparers for airflow.cfg and opensearch.yml removed keys
- #344 knowledge: register set facts for flags and config keys of falco, thanos, cortex
- #345 knowledge: removal-crossing rules stay embedded-only (external envelopes, targets, store scan, store choice)
- #349 extract: attest percona-server-mysql-operator lines
- #350 ci: race detector also covers knowledgeauto and communityapp
- #353 cncfcheck: release-note sets refuse non-canonical case; unreviewed same-release removals stay UNKNOWN
- #352 Fail closed on uncovered opensearch settings; show preparer omissions
- #346 community: Airflow and OpenSearch removed-config-key source rules
- #354 Evaluate embedded crossing rules on every store path
- #348 knowledge: six release-note removal rules (falco, cortex, thanos), schema v1alpha11
- #351 qa-auto: permanent regression cases from an independent review (stage 4d)
- #356 docs+generator: numbers generated, decided split by family
- #358 qa-auto review cases: match the #348 release-note rules
- #359 ci: check the generated release-notes block against its regeneration
- #361 coverage: lines snapshot 2026-10-31
- #373 docs: beta.0 known limitation for knowledge updates after beta.1

#### How to read these figures

A catalogued project is not tested coverage: a catalogue entry says Prufyx holds retained public sources for the project, and only an executable check can block an upgrade. Decided means a valid rule or attestation covers every version of both release lines, so the answer is BLOCKED or UNKNOWN, never a whole-upgrade PASS; decided is not safe. An exact-pair rule decides only the versions it names. A line attestation says which rules were derived for a release line, not that an upgrade into it is safe. The metrics are defined in `cli/docs/coverage-report.md`.

<!-- release-notes:end -->

### Added

- `crd.version-removal` targets can name a chart tag prefix (`jenkins-`, `cluster-autoscaler-`), the tag form of a repository that releases several charts. A prefix is lower-case words joined by single dashes and ends in a dash; a tag is a release only when it is exactly the prefix and `X.Y.Z`, so the tags of a chart whose name extends the prefix are never read.
- Community-project source rules for two projects that had none: Apache Airflow `3.0.6` to `3.1.0` (four options the 3.1.0 release notes list as removed: `[webserver] instance_name_has_markup`, `[webserver] warn_deployment_exposure`, `[api] enable_xcom_deserialize_support`, `[scheduler] dag_stale_not_seen_duration`) and OpenSearch `2.19.7` to `3.0.0` (four deprecated `gateway` settings removed in 3.0.0). `prufyx check project --project airflow|opensearch --effective-config FILE` answers BLOCKED when the selected configuration sets a removed key, PASS (scoped to those keys) when the file is declared complete and precedence-resolved and sets none, and UNKNOWN otherwise. `--effective-config` must be the plain `airflow.cfg` or `opensearch.yml`; a Helm values file or ConfigMap that wraps it is UNKNOWN or invalid input.
- Effective-config preparers for the community projects Apache Airflow (`airflow.cfg`) and OpenSearch (`opensearch.yml`) that read the listed removed options and settings as a bool fact each. Input that wraps the file (Helm values, a ConfigMap) or whose spelling could change which key is meant is UNKNOWN, never PASS.
- `prufyx db update` now pins the official knowledge feed to its signing root (`sha256:11eff27032c4a3db126d030ae860e881e8e0dd1e7c37fcc4f10ef5fde70a326a`). With no flags it fetches the signed knowledge database from the official feed and refuses any package not signed from that root. See `cli/docs/knowledge-updates.md`.
- `crd.version-removal` reads release tags with a zero-padded minor (`v26.02.0`, `v26.06.2`) for projects of major 20 or more, as the release 26.2.0 and the line 26.2. A padded minor below major 20 (`v1.02.3`), a zero minor with a leading zero (`v20.00.0`) and any further zero padding (`v20.010.1`, `v26.02.00`) are still no release. A line with both a padded and a canonical tag (`v26.02.0` and `v26.2.0`) is ambiguous and is withheld.
- `scripts/qa-auto/review_cases.py` adds permanent regression cases to every qa-auto run (stage 4d): a removal-crossing rule must not turn into exit 0 through `--knowledge-db`, the automatic store choice, `check batch` or a same-id rule in the store (driven by a Go harness behind the `prufyx_qa_review` build tag, which no normal build or test run sets); an OpenSearch experimental key removed in 3.0.0, the Falco `-m` alias and a differently cased Cortex flag must not be a bare PASS; `check cncf --native-resource` must not PASS a resource at an API version the target no longer serves. Open findings are listed in `review-allow.json` in the qa-auto state directory, each with a tracking reference and a reason. A listed case that now passes raises an alarm until the entry is removed, so the list only shrinks and an empty list is the release gate. Only the known wrong PASS is suppressed for a listed case; a crash or other exit stays a mismatch. A missing or failing Go harness and any skipped case raise an error. Adjacent removals that no rule covers yet are reported as known gaps and cannot be listed.
- `scripts/qa-auto/` is an independent check that runs after every data or knowledge merge on main. It compares the served CRD versions at real upstream tags and the Kubernetes API surface of each minor with what `prufyx scan` and `prufyx plan` report, probes removed built-in APIs and live CRD dumps on a throwaway kind cluster, and raises an alarm on any wrong PASS.
- Six reviewed release-note removal rules for falco (`outputs.max_burst`, `outputs.rate`, flags `mesos-api`, `m`, `pmesos`, `pm`), cortex (flags `querier.compress-http-responses`, `store.max-look-back-period`) and thanos (flag `log.request.decision`). Each rule reads a caller-supplied flag or config-key set and blocks a deployment that still sets the removed member when it crosses the release. It never passes a hop it does not decide itself: a complete declared set without the member passes that rule on its own anchor hop only. Each cites the release-note line confirmed by a search of both pinned source trees. The CNCF rule pack moves to schema level `v1alpha11`.
- A seventh rule covers the falco 0.37.0 command-line options that release removed (`--userspace`/`-u`, `-k`/`--k8s-api`, `-K`/`--k8s-api-cert`, `--k8s-node`): a deployment that still passes one is blocked when it crosses 0.37.0.
- Fact registry: caller-supplied set facts for command-line flags (`component.<project>.cli_flags_set` for falco, thanos and cortex) and configuration keys (`component.falco.config_keys_set`). They are inert until a reviewed release-note rule reads them; no rule is added by this change.


- `prufyx db update` with no arguments fetches the official `cncf-projects` feed
  and installs it into the default store; `--package-out` is optional for that
  profile (packages are kept in `$XDG_DATA_HOME/prufyx/knowledge/packages/`, the
  newest two). The report shows the current and new revision and the expiry, says
  `already up to date` when nothing changed, and a feed that serves an older
  revision than installed exits `12` (`FEED_BEHIND`) instead of failing as an
  integrity error. The official feed is not published and the root pin is still
  empty, so this needs the owner's root ceremony before it works end to end. See
  `cli/docs/knowledge-updates.md`.
- `extract apply --renew-attestations` now renews a mechanical line attestation
  at the same extractor build when the releases are equal and only the times
  move (later `derivedAt`, `reviewedAt` equal to it, later `validUntil`; sources
  and every other field equal), as `cli/docs/line-attestations.md` already
  described. Quiet lines that have no new patch tag can stay covered. Anything
  else stays a collision. Maintainers only; the CLI's checks are unchanged.
- `prufyx-maintainer evidence reattest keygen` generates the automation signing
  key: an encrypted `<keyId>.key.pem` (mode 0600, the format `sign` reads) and a
  hex `<keyId>.pub` for `trust-root migrate --add-automation-key`. The passphrase
  comes from a file or an environment variable, never argv, and must be at
  least 16 characters. It never overwrites a file and prints only the key ID and
  public key.
- Beta tester guide, `cli/docs/beta-tester-guide.md`: install and verify, `scan`, `plan`, `check cncf`, reading `PASS`/`BLOCKED`/`UNKNOWN`, the knowledge database and how to report a wrong answer. The README status banner now says public beta.
- `prufyx scan` takes declared kubelet versions, `--kubelet-version-min` and
  `--kubelet-version-max` (or `minimumKubeletVersion` and `maximumKubeletVersion`
  under `declarations.kubernetes` in `prufyx.yaml`), and feeds them to the
  Kubernetes version-skew rules through the same predicate as
  `check cncf --component-config`. Without them each skew rule that applies to a
  hop is now a named gap, `DECLARATION_MISSING` with the flag to add, instead of
  "needs evidence that scan does not collect". The versions are declared, not
  observed: findings, `--show-passes` entries, the report footer and
  `provenance.kubeletVersions` say so. Invalid versions are a usage error (exit
  2); a version on another major, or a distribution other than
  `official_upstream`, leaves the rule `UNKNOWN` with a `DECLARATION_MISMATCH` gap
  that names the cause. See
  `cli/docs/scan.md`.
- The knowledge gate admits a NEW reviewed path policy (no record with that ID
  in the base) with an owner approval for exactly that record: subject
  `pathPolicy`, `ruleId` `path-policy.<hex>`, `scope` the component's package
  URL, `baseDigest` always `absent`. It is refused with a batch approval in the
  same change, and every existing path policy stays renewal-only (a changed,
  re-pinned or reactivated record, also a withdrawn one, is still refused).
  `prufyx-maintainer approval sign` and `verify` take `--subject pathPolicy
  --record ID` (verify needs `--base-root`). Before this a new path policy could
  not enter the pack at all.
- Knowledge: the first reviewed upgrade-path policy. The pack carries one
  `pathPolicies` record, `sequential_minor` for the Kubernetes control plane,
  citing the upstream version-skew policy (note on not skipping minor versions
  of `kube-apiserver`) at a pinned commit. `prufyx scan` now plans an upgrade
  across minor lines hop by hop for Kubernetes (`1.29.x` to `1.37.x` is eight
  hops) instead of reporting the gap `NO_REVIEWED_PATH_POLICY`; a record whose
  review lapses is the gap `PATH_POLICY_NOT_CURRENT`, never a direct hop.
- Maintainer command `prufyx-maintainer served-lists build --pack FILE --lines 1.19-1.37 --now RFC3339`
  derives the served-API lists of Kubernetes lines from the pinned upstream
  OpenAPI specification (the code the knowledge gate re-derives with) and writes
  them as the pack's `servedAPIs` member, moving the pack schema to the level
  they need. The support inventory accepts a pack with the member (it lists
  nothing for it), and `rule verify-citations` includes the lists' sources. No
  pack data changes.
- Maintainer command `prufyx-maintainer release-notes`: prints, or writes into a
  marked block of a Markdown file, what one revision adds over another
  (inventory projects, rules, line attestations, Kubernetes minors, approved
  onboarding batches, README coverage figures, merged pull requests), computed
  from the data files. It evaluates no rule. See `cli/docs/releasing.md`.
- `prufyx scan` accepts a Kubernetes pre-release version
  `X.Y.0-(alpha|beta|rc).N` (`--from`, `--to` and `prufyx.yaml`) and orders it
  as SemVer 2.0 does: below its release, on its own line. A scan that names
  one is never `SCOPE_COMPLETE_PASS`: it is `BLOCKED` when a reviewed rule
  blocks and `UNKNOWN` otherwise, labelled with `versionStage: "prerelease"`
  on the inventory entry and a note that findings are provisional until the GA
  release. Other components and every other suffix stay refused. No rule or
  knowledge changes; release inputs behave as before.
- `crd.version-removal` 2.7.0: a Helm template that holds a definition's header and includes its spec from a plain file of the chart (`{{ tpl (.Files.Get "...") . | nindent N }}`) is read when it has exactly that shape; the included file is read as the spec, named in the inventory and not taken for a file of its own by the scan. Any other template stays unreadable.
- `crd.version-removal` 2.6.0: a target may name the release scheme `calver-edge` (tags `edge-YY.M.N` and `YY.M.N-edge`, engine version `YY.M.N`, calendar lines) instead of `tagPrefixes`; line attestations, the release completeness check and the coverage report take the previous line from `lineattest.PreviousLine` (`YY.1` follows `(YY-1).12` for such a component); the lines snapshot accepts an optional `scheme` member. No target uses it yet.
- `scripts/kind-val.sh --name-prefix P` names the clusters `P-<line>` (default `prufyx-kind`, unchanged), so several runs (each with its own prefix and `--out`) can share one Docker host; their cluster creations take turns where `flock` exists (`--create-lock`).
- CNCF knowledge: 13 custom-resource version-removal rules (`crd.version-removal`)
  for Crossplane (2), Kyverno (1) and Strimzi (10), each forbidding a
  custom-resource version the target release no longer serves, and Strimzi
  line attestations for the lines 0.50, 0.51, 1.1, 1.2 and 1.3. Pack revision
  `cncf-2026-09-13.8` is unchanged; `check cncf` and `scan` can now block such
  an upgrade where the declared custom resources still use a removed version.
- Knowledge gate: a change that adds fact definitions to the CNCF fact registry
  (and so moves the pack's `registryDigest`) is admitted with an owner approval
  of the new subject `registryDigest`, signed and checked with
  `prufyx-maintainer approval sign|verify --subject registryDigest`. The gate
  reads the definitions from the base and head source without running the
  change's code and refuses any removed, retyped or moved definition, a digest
  that does not match, and any other top-level pack change in the same change.
  Existing gate decisions are unchanged.
- The embedded knowledge pack carries mechanical line attestations for every
  Kubernetes line from 1.20 to 1.37, which `scan` reads for those lines. Nine
  lines in which no served API was removed (1.20, 1.21, 1.23, 1.24, 1.28,
  1.30, 1.31, 1.35, 1.36) carry an empty rule list; the other nine (1.22,
  1.25, 1.26, 1.27, 1.29, 1.32, 1.33, 1.34, 1.37) list the served-API removal
  rules derived for them. A hop into an attested line no longer reports
  `LINE_NOT_ATTESTED` for removed APIs. The pack moves to schema `v1alpha4`;
  earlier builds refuse such a pack, so upgrade the CLI first. External
  knowledge keeps its format: only a records envelope carries attestations.
- Maintainer command `prufyx-maintainer docs-tables` (with `--check`): writes
  the tables of the reviewed custom-resource projects and of the
  `crd.version-removal` targets to `cli/docs/generated/` from the data compiled
  into Prufyx; the hand-written pages link to them. No check output changes.
- `prufyx scan` can check a Helm chart upgrade: `--chart PROJECT=NAME[@SOURCE]`
  (or `declarations.helm` in `prufyx.yaml`) declares that the project's
  `--from`/`--to` versions are chart versions, resolved through exactly one
  current row of the reviewed chart-source table, and `--helm-values FILE`,
  `--helm-set KEY=VALUE` and `--helm-values-complete` supply the values the
  release uses. Such a hop is checked only against the chart's rules about
  required and no longer accepted values keys and the Kubernetes version the
  chart needs (`--to kubernetes=` is then needed); application rules are
  never applied to it, application hops are unchanged, and the rest of the
  chart and application upgrade is always reported as not checked. Values
  files must be strict YAML; a key left `null` after the merge or values not
  declared complete keep required keys undecided. Values are never printed;
  the report identifies them by digest. The built-in knowledge carries no
  chart rule yet, so a chart hop is reported as not evaluated. The
  `scan-report-v1alpha1` JSON schema gained the optional members
  `inventory[].chart`, `paths[].chart`, `chart` in hop references,
  `findings[].keys` and `provenance.helmValues`; integrators who vendor the
  schema should refresh it.
- `prufyx check cncf` fact-family checks of an input that declares a
  component's `chart` are now served by that chart's rules only: a chart rule
  about another chart is never selected, and an application rule over the same
  facts is reported undetermined (`RULE_APP_VERSION_NOT_DECLARED`). Inputs
  without a declared chart are selected exactly as before.
- Knowledge paths for community-catalog projects (inert until a rule of one is
  published): the rule pack has its own schema level for entries of a
  community project (only `forbid_set_member` rules over the project's own
  custom-resource version set), the knowledge database carries a per-project
  target for it under `knowledge/community/projects/` (the shared index is
  then `v3`), and `check cncf --custom-resources`, `scan`, `catalog checks`,
  the support inventory and the scan report accept it, labelled as the
  community catalog in every output (a note in each scan format, `catalog` in
  the JSON report, the inventory and the rule listing). A community project is
  never in the CNCF catalogue, its counts or the corpus attestation, and it
  cannot carry a line review yet. Without a community rule in the knowledge
  nothing changes, except that a scan configuration file may now name a
  community project (the scan then refuses it, as `--to` does, instead of
  calling it unknown). The `scan-report-v1alpha1` JSON schema gained the
  optional member `inventory[].catalog` (`"community"`); integrators who vendor
  the schema should refresh it.
- Maintainer extractor `crd.version-removal` 2.3.0: a `{{` inside a CRD schema
  `description` is read as documentation (Cluster API's ClusterClass) while any
  other `{{` still makes the file a template; a target can switch to another
  repository from one release line on (Kong Ingress Controller reads
  `Kong/kubernetes-configuration` from 3.4, citations at full commits of that
  repository); a project with several install channels declares the one the
  rules are about and reads the others (Gateway API's standard and
  experimental channels), and a version another channel still serves is never
  forbidden.

- Community catalog for custom-resource versions: the reviewed
  custom-resource table now also lists projects outside the embedded CNCF
  landscape catalog, each labelled `community` (no CNCF status is asserted)
  and carrying its upstream repository and licence, cited from the licence
  file at a full commit. Ten community projects join it: Cluster API,
  Elastic Cloud on Kubernetes, Gateway API, Kong Ingress Controller, Kueue,
  MongoDB Controllers for Kubernetes, Node Feature Discovery, the Percona
  Operator for PostgreSQL, the Prometheus Operator and Rancher. Their
  custom-resource version sets are registered and their API groups are
  attributed to them, so their objects no longer keep other projects' sets
  incomplete; nothing about them is checked yet (`check cncf` and `scan`
  refuse a community project with a message saying so, and no rule or line
  review of one can be published). The maintainer extractor
  `crd.version-removal` gains the ten targets (`"catalog": "community"` in
  its target table; a community target never attests).
  The fact registry changes with the ten sets, so the embedded CNCF pack moves
  to revision `cncf-2026-09-13.8` (same rules; only the registry digest and the
  revision differ); external CNCF packs and knowledge databases built against
  the previous registry, including revision `cncf-2026-09-13.7`, are refused by
  this release until they are rebuilt.
- API groups in the namespaces Kubernetes reserves (`*.k8s.io`, `*.x-k8s.io`,
  `*.kubernetes.io`) are listed in the custom-resource table only through a
  reviewed ownership record (group, defining repository, owning project),
  never by suffix; overlaps are refused. `gateway.networking.k8s.io`
  (Gateway API) is such a group: it is now a custom-resource group of Gateway
  API, and `scan` no longer checks Gateway API objects against the list of
  APIs Kubernetes serves (nor counts them as alpha Kubernetes APIs), unless
  that list names the group.
- Maintainer extractor `helm.values` 1.0.0, registered once per reviewed chart
  as `helm.values.<project>.<chart>` (cert-manager, External Secrets Operator,
  the Istio gateway chart, KEDA, MetalLB and the OpenTelemetry Collector). It
  compares a chart's source at the first release of two consecutive release
  lines and derives anchor-only chart rules only where Helm itself refuses the
  upgrade: a raised `kubeVersion` lower bound (`require_component_version` on
  Kubernetes), keys the values schema newly requires with no default
  (`require_set_member`), and keys a closed schema object no longer admits
  (`forbid_set_member`). Removed or changed defaults and values the templates
  no longer reference are recorded in the proof, never as rules. Charts whose
  `Chart.yaml` carries a placeholder version at the release tag (cert-manager,
  Istio) are withheld. `extract inventory` prints a `helm-values` inventory for
  these ids. The chart-source table now holds a reviewed, cited row for each
  of these charts; only `rulecheck` reads it. It runs through
  `cli/internal/extract/chartrun`; its code digest covers the extractor
  framework, `chartrun` and its own package. No other extractor's code digest
  or output changes. See `cli/docs/extractors/helm.values.md`.

- Chart rules (not used by any shipped rule yet): a rule subject may name a
  Helm chart (`subject.chart`, a normalised repository URL and a chart name),
  and the new `require_set_member` operator passes only when a complete
  declared set holds every listed member, blocks when a complete set lacks one
  (the claim lists `missingMembers`), and is UNKNOWN otherwise. A chart rule
  applies only to a component declared through that same chart; an
  application rule never applies to a chart hop, which is UNDETERMINED
  (`RULE_APP_VERSION_NOT_DECLARED`). Documents with such a rule use rules
  schema `prufyx.io/deterministic-constraint-rules/v1alpha8` and pack schema
  `prufyx.io/cncf-source-rule-pack/v1alpha13`; documents without one are
  byte-identical and evaluate exactly as before. `rulecheck` admits a chart
  rule only from a mechanical extractor and only for a chart listed in the
  reviewed chart-source table. See `cli/docs/contributing-rules.md`.
- Extractor framework, chart extractors (not used by any extractor yet): a new
  package, `cli/internal/extract/chartrun`, runs extractors whose candidates
  name a chart in the rule subject and may carry a `require_component_version`
  dependency. It stamps, checks and writes runs exactly as the extractor
  framework does (same manifest schema, files and reads logs) and generates
  and engine-checks the vectors of chart `forbid_set_member`,
  `require_set_member` and a proposed-side `gte` dependency bound (the blocked
  vector's missing members are compared too). The framework's own files do
  not change and no other extractor imports the package, so the code digests
  of `k8s.feature-gate-removal`, `k8s.served-api-removal` and every
  `crd.version-removal.*` id do not move. A chart extractor's code digest
  covers the framework, `chartrun` and its own package.

- Set notices (no shipped rule uses them yet): two verdict-neutral operators
  over a declared set fact on a chart hop. `notice_set_member_present` is a
  NOTICE when a listed member is present (complete set or not; the claim
  lists `matchedMembers`); `notice_set_member_absent` is a NOTICE only when a
  complete set lacks a listed member (the claim lists `missingMembers`).
  Otherwise each is UNKNOWN, with the new reason `RULE_NOTICE_NOT_APPLICABLE`
  when a complete set gives it nothing to say; that claim prints nothing. Set
  notices are counted in `noticeRules`, never decide or change an aggregate,
  carry their own reason code and no verdict wording, and their members are
  never printed as forbidden or required members. Documents with one use rules
  schema `prufyx.io/deterministic-constraint-rules/v1alpha9` (scope contract
  `scope-completeness-contract-v8`) and pack schema
  `prufyx.io/cncf-source-rule-pack/v1alpha14`; documents without one keep
  their schema, digests and replay bytes. `rulecheck` admits a set notice
  only from a mechanical extractor, on a values-path set fact, with reason
  `HELM_VALUES_KEY_NOT_REFERENCED` (present) or `HELM_VALUES_DEFAULT_CHANGED`
  (absent), and a set notice carries no `appliesWhen`. See
  `cli/docs/contributing-rules.md`.

- Ranged chart rules (no shipped rule uses them yet): a chart rule may carry a
  `range` that widens it from its anchor pair to every release of two chart
  release lines, in one of two shapes only. Between consecutive lines of one
  major the range pins the later line's first release as a boundary
  (`PREVIOUS_MINOR_LINE`, `CHANGED_IN_RELEASE` or `REMOVED_IN_RELEASE`,
  `TARGET_SERIES`), so a hop that crosses it from outside the range is
  UNKNOWN with `RULE_RELEASE_BOUNDARY_NOT_REVIEWED`, never not applicable;
  between any other two lines each side is one whole line
  (`UPGRADE_FROM_SERIES`, `TARGET_SERIES`). Any other basis, a range on an
  operator other than `require_component_version`, `require_set_member` or
  `forbid_set_member`, a crossing and a severity are refused on a chart rule;
  set notices stay anchor-only. A hop matched through the range discloses it
  in `subjectMatch` and never makes the declared scope complete; a report
  seals that disclosure on a chart-rule claim only under the new contract. Documents
  with such a rule use rules schema
  `prufyx.io/deterministic-constraint-rules/v1alpha10` (scope contract
  `scope-completeness-contract-v9`) and pack schema
  `prufyx.io/cncf-source-rule-pack/v1alpha15`; a chart rule with a range under
  `v1alpha8` or `v1alpha9` is refused, and documents without one keep their
  schema, digests and replay bytes. `rulecheck` admits a ranged chart rule
  only from a mechanical extractor, in one of the two shapes, with each anchor
  the first release of its line. See `cli/docs/contributing-rules.md`.
- Maintainer extractor `helm.values` 1.3.0 ranges a Kubernetes minimum, newly
  required values or keys the schema no longer admits rule over both release
  lines of its pair when the same derivation, run on every final release of
  the earlier line against every final release of the later one, gives the
  same rule as the anchors, every release reads, each line has more than one
  final release, each anchor is the first release of its line and no tag
  outside the tag scheme (another prefix, a part over four digits, a tag
  without a commit) names a version of either line. Otherwise the rule stays
  anchor-only, as do all notices. The range covers every version of both
  lines, including releases without a matching tag and later patches; the
  proof covers only the tagged final releases it lists. The proof records the
  pair's range outcome and, per rule kind, the outcome, the number of release
  pairs checked and the first pair whose rule differs. A ranged rule's next
  action names the later line (`2.16.x`). The chart extractor runner
  (`internal/extract/chartrun`) carries a chart rule's range into the entry
  (`rule.range`) and leaves the decision to `rulecheck` and the engine: a
  range outside the chart-range shapes, or whose anchors are not the first
  releases of both lines, refuses the run. Only `helm.values` and `chartrun`
  source changed, so the code digest of every `helm.values.*` extractor
  changes and its earlier outputs must be derived again; no other
  extractor's code digest changes. See `cli/docs/extractors/helm.values.md`.

- KIND-VAL (maintainer tool, `cli/internal/tools/kindval` and
  `cli/scripts/kind-val.sh`): checks the Kubernetes knowledge against real
  API servers in kind clusters, one per release line: the served APIs
  against the removal table, scan verdicts for a corpus of removed-API
  manifests against server dry runs, and upstream CRD release pairs against
  supplied custom-resource claims. Writes machine-readable results (every
  claim confirmed, refuted or unevaluated) and a summary. Not part of the
  test suite. See [kind-val.md](cli/docs/kind-val.md).
  `kindval crd` also installs, on its own, a release that `crd-version`
  claims name and no pair covers, so those claims are decided instead of
  `undetermined`; a release that cannot be installed from the claim's
  evidence stays `undetermined` with the reason, a failed fetch or install is `error`.
  Results v2 (additive): a `prufyx.io/kind-val-claims/v2` claims file gives
  `prufyx.io/kind-val-results/v2`, where every claim also has a `verdict`
  (`confirmed-by-execution`, `refuted`, `undetermined`, `error`) and, unless
  confirmed, a `reason` from a closed list of codes. The run also decides
  reviewed control claims (known true and known false, embedded from
  `controls.json`, each value cited to an upstream file at a commit) for
  every kind it has; they are reported apart in `controls`, and when a
  control of a kind does not come out as expected on a line, every claim of
  that kind on that line is an `error` with reason `canary-failed` and a
  `HIGH` finding names the control. `kind-val.sh` still writes v1 claims and
  results by default; `--v2` opts in. A v1 claims file gives exactly the v1
  results as before.
  New claim kind `crd-field` (claims v1 and v2): a field-level change between
  two releases of a project's CRDs (`field-removed`, `field-required-added`,
  `field-type-changed`, `enum-value-removed`, `validation-tightened`) is
  decided by the API server's strict field validation. Within the run of the
  release pair, `kindval crd` reads the installed From schema from the
  cluster, builds a minimal object that sets only the claimed path, requires
  a server dry run (`--validate=strict`) to accept it at From, sends it again
  after To is applied in place and after a fresh install of To (which
  decides), and matches To's answer against a closed set of
  message patterns on the exact path. A refusal for another reason or on
  another path, a permissive schema, a path absent at From, a missing value
  or an object that cannot be built is `undetermined` with a reason code
  (`schema-permissive`, `path-not-in-from`, `value-missing`,
  `object-not-buildable`, `from-rejected`, `other-rejection`); `refuted`
  means only that To's CRD schema accepts the object (webhooks and
  controllers are not installed). The crd run file gains `fields` (additive);
  Schema-validation paths match in both array spellings (`[N]` and `.N`) and
  bracketed map keys; an accept while the path is absent from To's schema is
  `undetermined`; an in-place dry run with no answer leaves the fresh install
  to decide (no cross-check).
  reviewed `crd-field` controls join the controls file.

- Knowledge gate: the first attested update of a pack that holds an older schema
  is admissible. A change of the pack's top-level `schema` member is admitted
  only when it raises the schema to exactly the lowest level the pack's content
  requires, with nothing else changing at the top level, every rule and record
  change admitted by its own rules, and no trust material or registry change
  in the same pull request; every other pack-member change is still refused.
  Such a change is never eligible for automatic merging (the owner merges the
  first attested update of a pack). To retract a wrong attestation, withdraw it
  rather than deleting it; deleting the last record needs the owner path.

- Knowledge targets carry records: per-project CNCF targets (and the single
  target) now carry line attestations, upgrade-path policies and served-API
  lists, each record in the target of the project whose component it names.
  A target with records uses the envelope
  `prufyx.io/operator-cncf-knowledge/v1alpha2` and its index
  `prufyx.io/cncf-knowledge-index/v2` (entries flag `records: true`); a pack
  without records produces the same v1 bytes as before. Clients admit each
  record with the checks of the embedded pack and refuse a record in another
  project's target; binaries without this support refuse such a database
  rather than read it without its records. `scan --knowledge-db` reads
  served-API lists from the database. The knowledge gate's `targets/cncf`
  check now passes for a pack with records, and a new `records-trust` check
  refuses a change that changes records and trust material together.
  Distribution records still have no target and are refused.
- Line attestations per component: the fact family
  `crd.custom_resource_versions` covers, for each project of the
  custom-resource table, the rules over its own custom-resource version set.
  Its attestations carry a new `releases` member naming every release of both
  lines the derivation read, and cover a hop only between two of them. The
  maintainer extractor `crd.version-removal` 2.1.0 attests every line it
  derives completely (all releases, clean full-tree scan, line-wide rules, no
  removed definition) for the next minor line of the same major; the
  knowledge gate admits such an attestation only by re-deriving it, and
  cross-checks a reviewed one against the extractor of its own component.
  `scan` then reports, per hop, a family result (`PASS` or `BLOCKED` within
  `crd.custom_resource_versions` only, with the family's scope); the project
  is still never covered and the answer never `PASS` because of it. `check`
  routes keep the exit cap and now say they read no line review. The coverage
  report counts these attestations as A for the family. No attestation is
  shipped. Compatibility: once a pack carries such an attestation, every
  earlier build, including v0.0.1-alpha.1, refuses the whole pack (unknown
  family), fail-closed; upgrade the CLI first. A patch upgrade within a
  reviewed line has its own gap. See `cli/docs/line-attestations.md` and
  `cli/docs/custom-resources.md`.


- `prufyx scan --format csv`: a header row, a summary row (the verdict and the headline), then one row per blocking finding location (verdict, rule id, project, file, line, kind, namespace, name, title, fix), then one row per gap and, with passes shown, one per pass. Cells use the same escaping as the other formats and cells that could start a spreadsheet formula get a leading quote.
- Optional colour in help output only (bold headings, highlighted command
  names), on only when stdout is a terminal. `NO_COLOR`, `PRUFYX_COLOR=never`
  and `TERM=dumb` turn it off; `PRUFYX_COLOR=always` forces it on. Report
  output is never coloured.
- `prufyx scan --fail-on blocked|unknown|none` (default `unknown`, exit codes
  unchanged): `blocked` exits 0 for an undecided scan but still 10 for BLOCKED,
  `none` exits 0 for both. A suppressed exit 0 is not a PASS: `scan` prints a
  note on standard error whenever the flag changes a non-zero code. Usage (2)
  and integrity (3) errors are never suppressed, and neither is a scan whose
  manifests use an API version the target does not serve; the report is
  unchanged.
- `prufyx scan --only-blocked`: human and Markdown output list only BLOCKED
  findings and print one line counting the hidden items, but keep the gap for API
  versions the target does not serve; JSON and SARIF stay complete.
- `prufyx-maintainer corpus-attestation generate|check --tree DIR` attests the
  pack files of a checked-out tree (its root or its `cli/` directory) instead of
  the pack embedded in the binary, so a mechanical candidate can be re-attested
  locally. The output names its binding (`binding=tree:...` or `binding=embedded`).
  The command no longer needs a CLI root from the working directory when `--tree`
  is given. See `docs/knowledge-gate.md`.
- `prufyx-maintainer knowledge-targets check-size --tree DIR` checks the CNCF
  pack files of a checkout with the knowledge gate's measurement.
- `prufyx-maintainer evidence repin --fail-on-missing` (with `--source mirror`)
  exits 3, after writing the worklist and wants file, when files are missing from
  the mirror. The default exit code stays 0. With `--source http` the flag is
  refused.
- Community-project pack: support-range rules (`require_component_version`
  with `severity: "unsupported"`) and one-way notices (`notice_one_way`) are
  now accepted, with the same meaning as in the CNCF pack. New pack schema
  levels `prufyx.io/community-project-source-rule-pack/v1alpha3` (notices) and
  `v1alpha4` (support ranges, which admit notices); a pack with neither keeps
  `v1alpha1`/`v1alpha2` and loads as before. An `UNSUPPORTED` claim is never
  `PASS` and never `BLOCKED` and exits 11; notices are informational and left
  out of the exit code; `check project` prints a note for combinations outside
  a documented support range ("not verified, not shown to be broken"), prints
  applicable notices with their scope, and never words anything as safe. The
  native `check project` routes cannot declare a support range's dependency,
  so they list such a rule as not evaluated on this route (use `check batch`
  with the dependency declared, or check the cited source by hand) instead of
  turning a scoped PASS into an unresolvable UNKNOWN. In `check batch`, a
  community item treats `UNSUPPORTED` as unknown and ignores notices for its
  outcome, and the human output prints an item's applicable notices (with one
  scope line) and the support-range note, for both packs. The notice scope line
  and the evidence basis line are the same in both packs. `catalog checks`
  shows a rule's kind (one-way notice, support range). Admission is stricter: a
  notice or support range lists only the facts its `appliesWhen` reads, and a
  support range never depends on the project's own component. The generated
  support inventory counts support-range rules and notices separately from
  verdict rules, lists support ranges as their own `check batch` capability,
  and lists a project holding only notices or support ranges under its own
  state without counting it as executable. The shipped community pack holds
  neither kind yet.
- Image-based component detection (DETECT-1, phase 1): a reviewed registry
  (`cli/internal/imageidentity/data/image-sources.json`) maps container image
  repositories to projects and reads a version only from a tag that follows the
  entry's declared scheme. `assess` now classifies the projects it covers
  instead of reporting them as not observable. Unlisted, digest-only,
  operator-implied, distribution-built and mis-tagged images yield no version,
  and a component seen with an unknown version is indeterminate rather than a
  version mismatch. A component with any unversioned image (digest-only,
  `latest`, a pre-release or off-scheme tag) is unknown as a whole and never
  takes an exact version from a sibling image. A project that only the image
  registry identifies is never reported ABSENT, because a mirrored or rebuilt
  image is invisible to it; it is indeterminate when no image is seen. The
  collection metadata records the digest and schema of the image registry
  (`imageSourcesDigest`, `imageSourcesSchema`) and a bundle without this
  binary's digest is not used for registry-identified projects. Records outside
  the catalog produce no rows. `prufyx-maintainer rule verify-citations
  --image-sources <file>` re-verifies every citation of the registry (commit,
  whole-file digest and line span), and a CI workflow runs it on changes and
  weekly.
  A digest-pinned image (`name:vX.Y.Z@sha256:...`) at a version different from
  the other images of a component also makes that component a conflict (this
  covers the adapter projects too). A version is exact only over the images the
  registry can see: mirrored or rebuilt images are invisible (see
  `cli/docs/one-command-flow.md`).
- Served-API lists (internal; the shipped knowledge carries none yet): the rule
  pack may hold a top-level `servedAPIs` member, one list per Kubernetes release
  line of the `apiVersion kind` pairs the line serves, and a pack that holds it
  uses the schema `prufyx.io/cncf-source-rule-pack/v1alpha10`. Scan reads it to
  tell an object the target line still serves from one nobody reviewed
  (`API_VERSION_NOT_REVIEWED`). The loader refuses the whole pack when a list
  for line L names an API that the removal table marks as removed at a line at
  or below L. A `SCOPE_COMPLETE_PASS` report names the list it relied on in
  `paths[].servedList` (line, basis, freshness, `validUntil` and a digest of the
  sorted pairs); the member is absent from every other report. The external
  knowledge target format, `knowledge-targets build`, `evidence repin`,
  `evidence reattest` and the support inventory refuse a pack with the member,
  and the knowledge gate never admits a change to it. See
  [scan.md](cli/docs/scan.md#served-api-lists) and
  [upgrade-paths.md](cli/docs/upgrade-paths.md#in-a-knowledge-pack).
- `prufyx-maintainer coverage report` classifies the last N release lines of
  each project into attested, bounded, spot and gap pairs and reports the
  coverage totals as JSON and Markdown, from a pack and an offline lines
  snapshot; `coverage lines-from-tags` builds that snapshot from captured tag
  lists. Reporting only; no verdict changes. See `cli/docs/coverage-report.md`.
- Batch approvals for the knowledge gate: one owner signature
  (`prufyx.io/knowledge-approval-batch/v1`, the web-approval key) admits up to
  50 reviewed rules and line attestations of one change. The gate recomputes
  everything the batch binds (every entry's base and candidate digest, both
  pack files, its own classification of the change, the entries' cited sources,
  the sample of entries the owner read in full and the review summary), verifies
  the entries' citations upstream itself (offline mode is refused), runs the
  extractor cross-check on line attestations, and refuses a batch that is
  older than 72 hours, already in the base, behind a later decision, mixed with
  any file outside the pack files and their generated outputs, or that lists a
  tightening change as approved. `approval sign --batch` shows the summary and
  signs only after the owner types the batch id; `approval verify --batch`
  checks a batch offline. A batch is never eligible for automatic merging.
  A spent batch file stays in the tree until 14 days after it expired, because
  it still refuses older per-entry approvals; forward-only holds for rules and
  records in both directions, across packs for records. The signer shows the
  signer, key id and validity before it asks for the batch id, and applies the
  gate's changed-path rule. See
  [knowledge-gate.md](cli/docs/knowledge-gate.md#batch-approvals).
- Kubernetes knowledge for the minor lines 1.33 to 1.37: five reviewed kubelet
  version-skew rules (kubelet at most three minor versions older than the
  target control plane, never newer) over the new declaration
  `declarations.minimumKubeletVersion` (and, for a mixed fleet, the optional
  `declarations.maximumKubeletVersion`) of the component-configuration
  selection. BLOCKED means unsupported by the upstream version-skew policy, not
  a broken cluster. See [kubernetes-component-config.md](cli/docs/kubernetes-component-config.md).
- Kubernetes knowledge for the control plane: 28 reviewed no-minor-skip rules
  (a direct upgrade from a 1.29 to 1.35 line to a target two or more lines
  above it, up to 1.37, skips minor versions of `kube-apiserver`). The result
  is BLOCKED with the order to follow; BLOCKED means outside the upstream
  version-skew policy, not a broken cluster. Other pairs stay UNKNOWN. See
  [kubernetes-component-config.md](cli/docs/kubernetes-component-config.md).
- `prufyx-maintainer knowledge-publish release`: one offline, deterministic step
  that builds a signed knowledge-database release (TUF targets, snapshot and
  timestamp, package and release plan) from the reviewed embedded knowledge,
  with expiry taken from the knowledge's evidence validity and signing keys
  supplied by path. A disabled draft workflow
  (`.github/workflows/knowledge-release.yml`) documents the secrets a hosted
  release needs. See [knowledge-publisher.md](cli/docs/knowledge-publisher.md).
- `check cncf` (without `--now` or `--knowledge-db`) and `scan` (without `--knowledge-db`
  or `--now`) use the verified knowledge database that `prufyx db update` installed in
  the default store location, so knowledge refreshes need no new build. With no store
  they use the embedded knowledge. A store that is present but invalid, expired or
  rooted in another trust root is refused (exit 3), never replaced silently;
  `--knowledge=embedded` forces the embedded knowledge. `--now` and `--knowledge-db`
  behave as before and replay reports are unchanged. `db update` for `cncf-projects`
  may omit `--db-root`. See [knowledge-updates.md](cli/docs/knowledge-updates.md).
- Product-pinned knowledge root: a profile can embed the SHA-256 of its initial TUF
  root, and `db update` then trusts only that root (rotation follows the signed root
  chain). The `cncf-projects` entry ships empty, so behaviour is unchanged until a pin
  is set; see [knowledge-updates.md](cli/docs/knowledge-updates.md).
- `extract run --lease-days N` (1-365, default 90) sets the validity window of the
  derived rules.
- One exit-code table for `scan` and `check` ([exit-codes.md](cli/docs/exit-codes.md)),
  and an opt-in `--strict-exit` flag on every `check` route: a scoped `PASS`
  exits `14` instead of `0`, so CI cannot read one passed rule as a complete
  pass (`scan` exit `0` means a complete scope). Without the flag, exit codes,
  output and replay reports are unchanged. A line on standard error notes the
  scoped pass when the flag is used.
- Per-repository owner baseline choice for repositories whose latest release the
  shared rule refuses to choose (`PENDING_AMBIGUOUS_LATEST`). The owner records
  the chosen tag and the exact commit it must resolve to in
  `cli/knowledge/repin-baselines.json` (strict schema). `evidence repin
  --baselines FILE` compares the repository's otherwise pending citations with
  that tag, only while the tag exists and resolves to exactly the recorded commit;
  they record `baseline: owner_choice` and the entry digest. A human statement can
  renew on it (`evidence reattest prepare|verify --baselines`; new `verify` check
  V12 and V9 comparison; automation never does). The knowledge gate admits a
  change to the file only with an owner approval per entry (approval v2,
  `subject: repinBaseline`, single-use and forward-only like records; check
  `repin-baselines`), and re-runs the evidence check with the base file.
  `approval sign|verify --subject repinBaseline` signs and checks it.
  The ambiguity rule itself is unchanged.


- Knowledge gate: a **supersede** class. A reviewed rule may be removed when the
  same change adds an active mechanical rule that re-derives from the pinned
  upstream bytes, has an equal constraint key and an otherwise identical
  predicate, and covers its region (and, for a set rule, its members). Only
  the owner's own change is admitted (`--owner-login`, default `airstand`, for
  both author and sender); it is never eligible for automatic merging, counts
  as one loosening, is not a withdrawal for the circuit breakers, and the
  report lists each `R -> M` pair under `supersedes`.
- `prufyx` builds for Windows (amd64 and arm64). File and directory input,
  the knowledge store and the `check prometheus-mode` real-observation path are
  Unix-only and refuse on Windows (the observation route exits 2 with "real
  observation is not supported on this platform"); standard input still works.
- `prufyx-maintainer extract apply --rules-only` merges only the run's rules,
  without attestations and without changing the pack schema. The new
  `prufyx-maintainer extract supersede --out RUN --pack FILE` removes the
  reviewed rules that rules of the run cover (same constraint key, a region
  containing the reviewed rule's), adds the run's rules and prints the old to
  new map as JSON; partial coverage, a run that matches no reviewed rule and
  any other change are refused with exit 3 and nothing is written.
  Documented in `cli/docs/extractors/tooling.md`.
- `prufyx-maintainer approval sign` writes an owner approval for one reviewed
  rule of a change, checked with the knowledge gate's own verifier before it is
  written; `--subject lineAttestation --record ID` does the same for one
  reviewed line attestation (mechanical attestations and path policies cannot
  be approved; the gate uses a record approval once and only forward);
  `approval verify` checks one approval file offline. The key comes
  from a file only its owner can read (mode `0600` or `0400`, no link) or from
  a pipe on standard input. `approval public-key` and `approval keys-digest`
  print the values needed to pin the key.

- Custom-resource versions: Prufyx records which custom-resource versions
  (`group/version/Kind`) your rendered manifests use for Argo CD, Istio and
  Strimzi, the projects whose CRDs the `crd.version-removal` extractor reads.
  An object is assigned to a project only through a reviewed, compiled table
  of the API groups each project's CRDs define; an unknown or shared group is
  never assigned, and keeps every set incomplete. Rules over the set block on
  a listed version and pass only when you declare the manifests complete.
  New `check cncf` mode `--custom-resources FILE`
  (`--custom-resources-complete`, `--custom-resources-digest`), which can
  block (exit 10) but never exits 0, and `scan` now checks these projects'
  custom-resource versions instead of reporting them as not evaluated (they
  are never reported as covered). No rules are shipped yet. See
  `cli/docs/custom-resources.md`.
- Knowledge compatibility: the fact registry gains the three custom-resource
  version sets, so its digest changes, and the embedded CNCF pack moves to
  revision `cncf-2026-09-13.3` (same rules; only the registry digest and the
  revision differ). External CNCF packs and knowledge databases built against
  the previous registry, including revision `cncf-2026-09-13.2`, are refused
  by this release until they are rebuilt.
- Knowledge compatibility: the fact registry gains the four Kubernetes
  removed-API facts of the 1.33 (`authentication.k8s.io/v1beta1`
  SelfSubjectReview), 1.34 (`admissionregistration.k8s.io/v1beta1`
  ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding) and 1.37
  (`networking.k8s.io/v1beta1` IPAddress and ServiceCIDR,
  `storage.k8s.io/v1beta1` VolumeAttributesClass) lines, which the
  `k8s.served-api-removal` extractor derives rules over. The embedded CNCF
  pack moves to revision `cncf-2026-09-13.4` (same rules; only the registry
  digest and the revision differ). External CNCF packs and knowledge
  databases built against the previous registry, including revision
  `cncf-2026-09-13.3`, are refused by this release until they are rebuilt.
  No rule reads the four facts yet. A `check cncf` or `check batch` input
  that declares one of them is now evaluated instead of refused (exit 2):
  `check cncf --project kubernetes` (`--native-resource` or `--input`) and
  `check batch` on a transition into 1.33, 1.34 or 1.37 report UNKNOWN
  (exit 11, no reviewed transition), and an input for another transition
  that also declares one of these facts is decided by that transition's own
  rules, as for any other fact the rules do not read. `scan` still reports a
  hop into 1.33, 1.34 or 1.37 as having no reviewed rule.
- Maintainer tooling: `review-record new` writes the review record for a rule
  that an `evidence reattest` human statement sampled for full review. It
  checks the prepared statement against the rule pack, the worklist and the
  engine, refuses a rule the statement did not sample and a line attestation
  or path-policy record, and computes every binding (prior pack, worklist,
  engine, the rule's exact version and its compared citations) from the
  checked statement. `evidence reattest prepare` and `verify` check every
  binding again and refuse a record for a rule the statement does not sample.
  `review-record new --individual` writes an individual review of a rule the
  statement renews or holds back only by the consecutive-cycle cap. A declared
  review record no longer satisfies a sampled rule. See
  `cli/docs/evidence-reattestation.md`.
- Maintainer tooling: `prufyx-maintainer` refuses a repeated option also when
  it is spelled with one dash (`-name`).
- `prufyx scan`, `prufyx check cncf` and `prufyx check batch` print one line on
  standard error when the knowledge they used has an active rule that ends
  within 30 days of the evaluation instant, or has already ended, and point to
  `prufyx db update` and `--knowledge-db`. Standard output, the JSON, SARIF and
  Markdown formats and the exit status are unchanged. See the scan and
  community-checks guides.
- A composite GitHub Action (`action.yml`) that runs `prufyx scan`: it installs
  a checksum-verified release binary or builds from source, writes the
  Markdown report to the job summary, and exposes the report file for SARIF
  upload. See `cli/docs/github-action.md`.
- Maintainer tooling: `prufyx-maintainer consensus normalise` and
  `consensus verify` check a removal claim read from upstream release notes
  against pinned bytes, offline and without a model. Only the release's
  "Urgent Upgrade Notes" and "Changes by Kind" subsections are read, and every
  line must fit a strict line grammar (plain text, headings, `-`/`*` list
  items nested exactly, code spans matched on their line, and links without
  a title to the project's GitHub organisations, contributors and
  documentation hosts); a heading section with anything else (raw HTML,
  comments, images, code blocks, tables, link definitions and more) is never
  cited, a claim whose name appears in one stays a lead, and raw HTML anywhere
  in the release section before a cited item makes it a lead. The release
  notes must be read at the release's tag commit or later on its release
  branch. A name must be cited by exactly one visible list item with a
  removal cue that is not negated, future or undone, and named nowhere else
  in the read subsections; it must exist in the earlier release's mechanical
  inventory and be absent from the later one's; and the item's pull request
  links must appear in the release range's commit subjects. Exit codes 0, 2,
  3 and 4. The knowledge gate re-runs the verifier on a consensus rule's
  claims bundle (at most 20 bundles and ten minutes per run) and reports the
  verdict; consensus rules are still not admitted. See
  `cli/docs/consensus-verify.md`.

- Knowledge format: CNCF rule packs can carry an optional `distributions`
  section (pack schema `prufyx.io/cncf-source-rule-pack/v1alpha9`) with
  reviewed Kubernetes distribution records (control-plane model, and for
  OpenShift a minor-line mapping to Kubernetes) and per-distribution
  statements of which rule families apply. A distribution or family without a
  current statement is a gap, and `not_applicable` never contributes to a
  PASS. No records are shipped. The external target format, the per-project
  split, `evidence reattest`, `evidence repin` and the support inventory
  refuse a pack with the section for now. See
  `cli/docs/kubernetes-distribution-versions.md`.

- `prufyx scan --knowledge-db DIR` reads the rules from a verified local CNCF
  knowledge database (`cncf` or `cncf-projects` layout, filled by `db update`
  or `db import`) instead of the knowledge built into the binary, so renewed
  or withdrawn rules reach `scan` without a new binary. The database is
  verified exactly as for `check cncf --knowledge-db` and the scan is evaluated
  at that verification time (`--now` is refused with it). Any verification
  failure exits 3 and never falls back to the built-in knowledge. A targeted
  project the per-project index does not list is reported with the new gap
  `PROJECT_NOT_IN_KNOWLEDGE`. The report's provenance names the database
  (`knowledgeStore`: path, layout, target, trust receipt and each project
  target) in every output format; `--redact` replaces the path with its
  digest. `scan` never writes to the directory: a path that is not an existing
  private (0700) knowledge database is refused before it is opened. Without
  the flag the output is unchanged.

- Maintainer tooling for automated runs of the extractors: `extract apply`
  merges a run's rules and line attestations into a rule pack (sorted, refusing
  an id that exists with different content and any change to a rule the run did
  not produce, and admitted by the rule checks and the engine loader), or with
  `--withdraw` marks the rules the extractor no longer produces as withdrawn;
  `extract inventory` prints the complete feature-gate, served-kind or
  custom-resource inventory parsed at one commit, or exits 3 without a list;
  `extract run --wants-out` lists the files the offline mirror lacks (exit 3)
  instead of withholding silently; and `factory mirror --test-releases-api-base`
  (tests only, refused without `--test-allow-file-remote`) reads release
  metadata from a local server. See `cli/docs/extractors/tooling.md`.
- Maintainer tooling: the `crd.version-removal` extractor (registered as
  `crd.version-removal.<project>` for Argo CD, Istio and Strimzi) derives
  rules for custom-resource versions a release no longer serves, from the
  CustomResourceDefinition manifests in the project's repository at two
  release tags, and records every CRD's served and storage versions in the
  run manifest. No rules are shipped. See
  `cli/docs/extractors/crd.version-removal.md`.
- `prufyx scan`: one command that reads rendered manifests (files,
  directories or standard input) and an upgrade target, and answers with one
  headline: `BLOCKED` (exit 10) with the file, object and fix for every
  blocker, `NO BLOCKERS FOUND IN COVERED CHECKS` (exit 11) with every area that
  was not checked and what to do about it, or `PASS FOR THE DECLARED SCOPE`
  (exit 0) only when nothing is missing. It evaluates Kubernetes API versions
  that a release on the way stops serving, plans the upgrade one release line
  at a time when a reviewed upgrade-path policy exists, reads `prufyx.yaml`,
  accepts files other users can read with a note (`--input-permissions
  strict` refuses them), prints digests instead of paths and names with
  `--redact`, lists one-way changes and unverified leads separately without letting them
  change the answer, lists combinations outside a documented support range
  (never a pass, never a blocker), accepts `--require-basis` like `check cncf`, and writes JSON with schema `prufyx.io/scan-report/v1alpha1`
  (`cli/docs/generated/schemas/scan-report-v1alpha1.json`). See
  `cli/docs/scan.md`.
- `prufyx scan --format sarif` (SARIF 2.1.0 for GitHub code scanning: one error
  result per finding and location, not-checked areas, one-way changes and leads
  as tool notifications, verdict and provenance as run properties) and
  `--format markdown` (tables for pull request comments and change tickets).
  The exit code does not depend on the format; `--redact` applies to both.
- Maintainer tooling: the knowledge gate compares the CNCF pack's line
  attestations and upgrade-path policies record by record instead of refusing
  every change to them. Removing a line attestation, withdrawing a path policy
  or moving a record's `validUntil` earlier is tightening. A reviewed record
  renews only through one verified automated reattestation statement that
  renews it and changes nothing but its `reviewedAt` and `validUntil`, exactly
  as the statement gives them; a mechanical line attestation only when the
  extractor in the gate re-derives it byte for byte; a reviewed line
  attestation otherwise only with an owner approval for exactly that record
  plus a cross-check against the extractor's own derivation of the line.
  Record changes count toward the loosening limits and the kill switch, a new
  breaker limits how many records one change may switch off, and review
  records for records are refused. A CNCF pack holding records still fails
  the per-project target check until that split supports them. See
  `cli/docs/knowledge-gate.md`.
- Maintainer tooling: the knowledge gate gains circuit breakers (a change that
  withdraws more than 5 percent of a pack's active rules, or more than 20 rules
  of one project, fails with an alarm), a per-day limit on loosening changes
  counted from the history of `main` (`gate daily-count`, fails closed), a shadow
  mode in which no change is ever eligible for automatic merging, and per-run
  `gate-metrics.json` and `gate-alarms.json` files with an optional alarm issue
  in a separate repository. See `cli/docs/knowledge-gate.md`.
- `prufyx-maintainer evidence reattest` renews reviewed line attestations and
  reviewed upgrade-path policies in automated mode, so a pack carrying them
  is no longer refused; human batches leave them out, and a review record for
  one is refused. Only each renewed record's `evidence.reviewedAt` and
  `evidence.validUntil` change; a new check (V10) refuses any other change to
  either section, and every attestation must still list exactly the pack's
  rules for its scope. Mechanical records are never renewed by it. `evidence
  repin` now also classifies the citations of attestations and path policies,
  and the support inventory reads every CNCF pack schema level: it accepts
  packs with set rules, attestations or path policies, and refuses notice,
  consensus, lead and support-range rules until each has its own section.
  See `cli/docs/evidence-reattestation.md`.
- The CNCF knowledge database can be published as one signed TUF target per
  project (`knowledge/cncf/projects/<project>.v1.json`) plus an index target
  (`knowledge/cncf/index.v1.json`), each capped at 1 MiB, through the new
  `cncf-projects` profile of `db verify`, `db import`, `db update` and
  `db status`. The index and every project target are verified against the
  signed targets role; missing, extra, mismatched and oversize targets are
  rejected, and the index and each project keep their own rollback floor.
  `check cncf` and `check batch` detect the layout from the store and read
  only the projects being checked. Per-project packages may be up to 8 MiB.
  See `cli/docs/cncf-knowledge-per-project.md`.
- `prufyx-maintainer knowledge-targets build` writes the per-project targets
  from the embedded pack deterministically, and `knowledge-targets
  check-size` fails when any target reaches 80% of the 1 MiB per-target cap,
  naming the target and its size. CI runs the size check.


- Rule data can now carry one-way upgrade notices: a reviewed rule that says a
  transition cannot be rolled back, with the reviewed steps to take before
  upgrading. A notice shows up as its own `NOTICE` claim and its own lines in
  human output (`cannot be rolled back: ...`, `before you upgrade: ...`); it
  never changes a verdict, an aggregate or the exit status. No notice rules
  are shipped yet.
- Evidence bases `empirical`, `consensus` and `lead` for rules, and
  `check cncf --require-basis LIST` on every route, embedded and external
  knowledge. A consensus rule (two independent model readings, citations
  verified) may block but never passes: where it finds nothing its claim is
  `NO_KNOWN_ISSUE` (exit 11) and a scope assessment stays UNKNOWN
  (`CONSENSUS_ONLY_SCOPE`). A lead (one unverified model reading) never blocks
  or passes and is evaluated only when `lead` is listed. The default admits
  `reviewed,mechanical,empirical,consensus`; a check that left out rules says
  how many (`trustPolicy` in JSON, a `trust policy:` line in human output),
  and one that left out a verdict rule (any basis other than lead) never exits
  0. `check batch` has no `--require-basis` and always uses the default. Every finding prints its evidence basis, and human output
  states how many findings rely on model consensus. Documents with a consensus
  or lead rule use rules schema
  `prufyx.io/deterministic-constraint-rules/v1alpha5` and pack schema
  `prufyx.io/cncf-source-rule-pack/v1alpha7`. No such rules are shipped yet.
- Support-range rules: a `require_component_version` rule may carry
  `"severity": "unsupported"`. When the declared combination is outside the
  documented support range the claim is `UNSUPPORTED` (the rule's own reason
  code and next action), not `BLOCKED`: it is never a pass, the exit status is
  11 unless another claim blocks, and a scope assessment stays UNKNOWN
  (`UNSUPPORTED_COMBINATION`). Human output adds a headline line naming how
  many component combinations are outside their documented support range.
  Documents with such a rule use rules schema
  `prufyx.io/deterministic-constraint-rules/v1alpha6` and pack schema
  `prufyx.io/cncf-source-rule-pack/v1alpha8`. No such rules are shipped yet.
- A scope-completeness report is now refused unless every PASS, BLOCKED or
  `NO_KNOWN_ISSUE` claim is listed under its component. Before, a hand-edited
  report could move a blocking claim into `outOfScopeRules` and still pass the
  report's self-consistency check as a scope-complete pass (replay already
  caught it). Reports produced by Prufyx are unchanged.
- Upgrade-path policies: a knowledge pack may carry an optional
  `pathPolicies` section saying how a component's upgrades are split into
  hops (`sequential_minor`, `direct` or `sequential_major`), each record with
  the same cited, time-limited evidence as a rule. A pack with the section
  uses schema `prufyx.io/cncf-source-rule-pack/v1alpha5`, which earlier
  binaries reject, and is rejected as a whole if any record is malformed or
  names a component that is not a catalog project's. A component without a
  current policy is never assumed to allow skipping lines. A pack now always
  carries the schema of the newest feature it uses. No verdict or exit code
  changes, and the published pack carries no policies. See
  `cli/docs/upgrade-paths.md`.
- Line attestations: a knowledge pack may carry an optional
  `lineAttestations` section stating that, for one component, minor line and
  fact family, the listed rules are all the rules (none for a quiet line). A
  pack with the section uses schema
  `prufyx.io/cncf-source-rule-pack/v1alpha4`, which earlier binaries reject,
  and is rejected unless every attestation lists exactly the pack's rules for
  its line and family and each listed rule matches every upgrade into the
  line. The pack's top-level member names must be spelled exactly. The
  `k8s.served-api-removal` extractor (1.1.0) writes mechanical attestations to
  `attestations.json` when a run attests at least one line. Attestations do not change
  any verdict or exit code, and the published pack carries none. See
  `cli/docs/line-attestations.md`.
- `prufyx-maintainer gate export|classify|limits|verify` and the `Knowledge
  gate` workflow check every change to the shipped knowledge. Each changed
  rule is classified from the pack diff, as the engine reads it, as tightening
  (withdraw, earlier `validUntil`) or loosening (anything else, including any
  change to a top-level pack member); a loosening change is admitted only when
  the gate re-derives a mechanical rule byte for byte from upstream bytes it
  fetches itself, verifies a signed reattestation statement against its own
  evidence check, or verifies a pinned owner approval bound to the base and
  proposed entry. Trust material can change only through a person's change
  matching a pinned digest. The gate checks the exact git blobs of both
  commits, checks every pack, caps loosening changes per change, honours a
  `factory/PAUSE` kill switch and reports, without acting on it, whether a
  change is eligible for automatic merging and for which head commit. See
  `cli/docs/knowledge-gate.md`.
- Rules may declare how their evidence was produced: `evidence.basis`
  (`reviewed` or `mechanical`; absent means reviewed), `evidence.extractor`
  and `evidence.derivedAt`. The fields are parsed strictly, never affect a
  verdict, and are shown with every finding in human output (`evidence basis:
  ...`) and, for mechanical rules, in JSON (`evidenceBasis`,
  `evidenceExtractor`, `evidenceDerivedAt`). Existing rule packs and reports
  are unchanged. `evidence reattest` refuses to renew a mechanical rule.
- A local, machine-verifiable declared-review consistency record that binds one
  selected rule to exact packet, source-corpus, target, and executed-vector
  evidence. It does not authenticate the declared reviewer, admit a full target,
  sign metadata, or select a client store.
- An additive unsigned knowledge release plan for binding publisher assertions
  to client import, including compatible v1 receipt reuse and v2 assertion
  verification. The workflow has no official signing root, feed, or publication.
- Bounded 4 MiB release-list intake, preserving the existing closed schema and
  rejecting oversized, malformed, or inconsistent input before use.
- Native CoreDNS Corefile and Envoy JSON-bootstrap routes, a Prometheus
  `remote_write` HTTP/2-default route, and a MariaDB Operator Galera
  `autoUpdateDataPlane` prerequisite check. Each remains limited to its exact
  reviewed versions, input authority, and documented `UNKNOWN` boundary.
- An OpenTelemetry Collector native internal-metrics check for the exact
  0.110.0 to 0.111.0 localhost-default change, requiring complete resolved
  configuration and explicit feature-gate and non-loopback scrape declarations.
- Release-audit corrections for bounded support-inventory source reads,
  canonical JSON error propagation, Go 1.26.8 enforcement, DCO range checking,
  shipping allowlists, complete entrypoint verification, staged receipt bounds,
  and release-workflow state checks.
- Local batch checks for up to 64 prepared canonical inputs, with descriptor-relative
  file admission, deterministic scoped reports, embedded or explicitly selected
  signed local CNCF knowledge, and no cluster, network, subprocess, or database
  update operation.
- Exact native CNCF predicates for Kubernetes `1.31.0` to `1.32.0` flow-control
  v1beta3 resources, Cilium `1.16.19` to `1.17.18` effective ConfigMap cluster
  names, and containerd `1.7.28` to `2.0.0` selected official runtime shims.
- A scoped MariaDB `10.11.8` to `11.4.2` native option-file predicate for an
  explicitly required removed InnoDB defragmentation behavior.

- An explicit adopter-managed CNCF metadata refresh workflow. The existing
  Community CLI import, update, and check path can consume a compatible signed
  rule revision without changing that binary. A Community CLI built from this
  source reports TUF and source-evidence freshness separately and exposes the
  fixed target contract. The maintainer binary exports a complete compatible
  replacement target, prepares deterministic sequential TUF role payloads,
  signs public role metadata with encrypted local role keys, and verifies the
  final package through the existing consumer path. These source tools do not
  configure an official root or feed, publish bytes, or enable automatic
  startup refresh.
- A development-preview latest-target matrix, checked on 2026-09-12, covering
  115 selected exact project/version pairs across 23 projects. Each project
  contributes five selected earlier stable releases to one exact target. The
  matrix distinguishes native input from operator declarations, names each
  scoped predicate and `UNKNOWN` boundary, preserves an additional historical
  Jaeger route, and records Notation as a qualification gap. It does not claim
  universal minor-line coverage, runtime proof, or whole-upgrade safety.
- Two additional canonical Prometheus `2.55.1` to `3.14.0` constraints over
  existing operator-declared facts. They cover the selected Alertmanager
  `api_version` and classic-histogram key only, remain outside the
  23-project/115-selected-pair matrix, and preserve `UNKNOWN` for missing,
  custom, unresolved, runtime, and whole-upgrade state.
- A bounded offline collection verifier for multiple private source-corpus shards.
  It verifies retained bytes, rejects conflicting metadata and duplicate records,
  counts shared objects once, and binds per-shard receipts. Source interpretation,
  rule acceptance and publication remain separate.
- A contributor review record template binding exact endpoints, source spans,
  scoped claims, distinct test cases and independent review decisions.
- An explicit maintainer-only capture tool for bounded immutable public GitHub
  source requests. It checks declared file and line-span hashes, writes private
  candidate evidence, and requires separate offline verification and source
  review. The product CLI does not invoke it or send customer configuration.
- An offline public-source corpus verifier with bounded manifests, retained
  file and exact line-span hashes, repeatable receipts, and a synthetic example.
  This maintainer tool verifies local bytes and declared metadata only; it does
  not download sources, establish release provenance, or publish rules.
- An offline upstream evidence contribution validator, versioned candidate packet,
  examples, and an issue template. Validation checks local consistency only;
  it cannot authenticate a maintainer, verify upstream bytes, publish a rule,
  or authorize model training. Public submissions remain closed during private review.
- An embedded CNCF catalogue with 255 pinned identities and an initial
  maintainer-selected portfolio of 30 projects, separate from rule coverage.
- An optional local source-constraint preview: 35 exact rules across 31
  projects and 65 registered facts, with 290 rule-scoped cases, bounded
  UNKNOWN remediation, source hashes and review expiry. Existing named checks
  remain separate.
  Added exact Fluentd minimum-Ruby and Crossplane Composition-mode constraints;
  these require declared proposed facts and do not test application startup.
- Added separate exact Falco 0.40.0 to 0.41.0 and 0.40.0 to 0.42.0
  constraints, plus Kuma 2.8.0 to 2.9.0 source
  constraints. Their proposed command-surface facts are operator declarations;
  missing, custom, ambiguous, and other-surface inputs remain UNKNOWN, with no
  argv-parser or runtime claim.
- Added an exact Linkerd 2.13.7 to 2.14.0 MeshTLSAuthentication target-schema
  constraint. Its selector and validation-scope facts are operator declarations;
  CRD parsing, API admission, stored-object migration, and runtime behavior remain
  outside the preview.
- Added an exact SPIRE 1.10.4 to 1.11.0 source constraint for legacy `-ttl`
  and `--ttl` options in the declared proposed direct `spire-server entry create`
  surface. Official-distribution and command-surface guards are required;
  argv parsing, replacement validation and server runtime remain unverified.
- Added two exact Dragonfly 2.2.3 to 2.2.4 constraints for declared debug-log
  retention intent in the manager and scheduler configuration surfaces. Each
  requires the matching surface, official distribution and explicit current
  and proposed intent; configuration parsing, default inference and runtime
  behavior remain unverified.
- Added an exact Cortex 1.17.2 to 1.21.1 constraint for the declared removed
  `querier.at-modifier-enabled` command option, with official-distribution and
  command-surface guards. This establishes no query or runtime behavior.
- Added an exact Strimzi 0.51.0 to 1.0.0 Kafka custom-resource API constraint.
  Declared `v1beta2` presence is scoped BLOCKED only with explicit official
  target-CRD admission intent and the matching resource surface. Installed CRDs,
  API admission execution and stored-resource migration remain unverified.
- An exact Karmada 1.18.3 to 1.19.0 application-failover `purgeMode` constraint
  for declared PropagationPolicy or ClusterPropagationPolicy input. Removed
  `Immediately` or `Graciously` values are scoped BLOCKED only with official
  target-CRD admission intent and the matching surface. The check does not parse
  policy resources; its optional one-resource preparer can only witness a legacy
  value. CRD/API admission execution, migration, complete-set absence and
  failover runtime remain unverified.
- Optional local Karmada preparation for the exact 1.18.3 to 1.19.0 transition
  reads one private policy and witnesses only a legacy value. Missing or replacement
  values remain UNKNOWN; it never proves aggregate absence or PASS.
- A fixed compiled registry capacity of 256 fact definitions for reviewed CLI
  capabilities. Generic registry construction and per-component input and enum
  limits remain 64; downloaded metadata cannot add fact definitions.
- Optional local Linkerd preparation from one private MeshTLSAuthentication
  JSON resource. It derives selector emptiness and records explicit distribution
  and schema-validation intent, while disclosing that it does not validate a CRD.
- Private-file CLI admission, exact report replay and a synthetic Helm example
  for the preview. No generic transition has runtime reproduction evidence.
- Optional `prepare cncf` for the Kyverno 1.12.5 to 1.13.0 constraint. It derives
  minimized facts from a private proposed Pod or Deployment JSON, with explicit
  distribution and the bare `reports-controller` scope. Wrappers and unresolved
  invocations remain UNKNOWN. Preparation performs no
  upgrade check or live observation and retains no raw workload data.
- An explicit offline cert-manager knowledge database using operator-provisioned
  TUF roots and signed local packages, with current status, exact selection
  assertions and separately labeled historical replay.
- A public synthetic empty-to-active knowledge example whose ephemeral signing
  keys are never persisted.
- A separate signed CNCF knowledge profile for data-only rule updates over the
  compiled registry and operators. Local import, current checks and exact
  historical replay work with the same binary; a synthetic Kyverno example
  demonstrates empty-to-active coverage. No public feed is configured.
- Explicit `db update` downloads a bounded complete package from a chosen HTTPS
  URL, retains it privately for recovery, and reuses local TUF verification.
  Download requests receive no evaluation inputs. An offline maintainer helper
  assembles already signed metadata without changing signed bytes or review dates.

### Changed

- The GitHub Action input `fail-on` now defaults to `blocked,unknown` (was `blocked`): a scan that is UNKNOWN (exit 11, not every area checked) now fails the step, so a green step means the scan passed. To keep the old behaviour (UNKNOWN stays green with a warning, which is not a pass), set `fail-on: blocked`.
- The `crd.version-removal` extractor now attests release lines for `dex`, `k8up`, `openyurt`, `submariner` and `volcano`. A dry run against the factory mirror derives the line attestations of the 2.42 to 2.46 lines of `dex`, the 2.12 to 2.16 lines of `k8up`, the 1.11 to 1.15 lines of `volcano`, the 1.4 to 1.6 lines of `openyurt` and the 0.23 and 0.24 lines of `submariner`; no derived rule shares an id with a published rule.
- The `crd.version-removal` extractor now attests release lines for `percona-server-mysql-operator`. The target excludes the `e2e-tests/` kuttl suite, which holds assertion files that name CustomResourceDefinition objects but no installed definition. A dry run against the factory mirror derives the line attestations of 0.12, 1.1, 1.2 and 1.3 (the 0.12 to 1.0 hop is a major hop and stays unattested) and three new rules for the v1alpha1 versions removed in 0.12; no derived rule shares an id with a published rule.
- The `crd.version-removal` extractor now attests release lines for `kyverno` and has attestation enabled for `mariadb-operator` (its calendar lines are not consecutive minors yet, so no pair is attestable until the calendar-line handling lands), and reads the CRDs of `kubeswift` from its first release line with CRDs (0.1) instead of 0.15. `mariadb-operator` reads the `vX.Y.Z` release tags; the bare `X.Y.Z` tags are separate chart tags at other commits. The line 25.8 of `mariadb-operator` stays withheld: its tags `v25.08.0` and `v25.8.0` spell the minor both padded and canonical.
- The v0.1.0-beta.0 release notes state the known limitations (single maintainer, embedded knowledge expiry on 2026-12-07, mariadb-operator and Windows planned for beta.1, upgrade pairs that stay `UNKNOWN`, exit `15` for a package this build cannot read) and carry the generated figures and tables, produced by `prufyx-maintainer release-notes`.
- `prufyx check cncf` human output: an UNKNOWN or BLOCKED result no longer shows "N passed" in the headline, where it read like a pass. The headline states the verdict and the must-fix and undecided counts; the number of rules that passed follows on a separate "checked:" line that says it is not a pass. The PASS headline is unchanged.
- The `crd.version-removal` extractor now attests release lines for `contour`. A reviewed exclusion covers `examples/optional-features/kustomization.yaml`, a user-run example that only deletes definitions from the rendered gateway manifest. The line 1.33 stays undecided: its rendered gateway manifests carry Contour's own definitions beside the experimental Gateway API ones.
- The README coverage block is now evaluated against a lines snapshot captured on 2026-10-30 (the same 88 projects), so line attestations derived since 2026-10-23 count in the published numbers.
- The README coverage block is now evaluated against a lines snapshot captured on 2026-10-31 (the same 88 projects), so line attestations and renewals derived since 2026-10-30 count in the published numbers. Seven projects keep their 2026-10-30 entries: six with special tag spellings (buildpacks, cluster-autoscaler, ingress-nginx, kubeflow, linkerd, opentelemetry) and dapr, whose release-scoped attestations were derived before its three newest releases.
- Knowledge publishing: a removal-crossing rule of the embedded rule pack is carried by the embedded pack only. The per-project feed targets and the single-target export leave it out (an external pack that holds one is still refused), a store scan names the embedded crossing rules of an opened project as rules that need other evidence, and the choice between a store and the embedded pack counts the embedded crossing rules' review date. No rule is added by this change.
- A per-project knowledge index may now list up to 1024 project targets (was 256), so onboarding is not blocked at the old limit. The package byte bounds (8 MiB package, 7 MiB of members, 1 MiB per target) are unchanged.
- `scan` and `check cncf` now compare the verified local knowledge database with the embedded knowledge by the latest evidence review date and use the newer one; on a tie the embedded knowledge is used unless the database content differs (a correction). Standard error names both dates and the source used, and the `scan` JSON report carries `knowledgeSelection`. A local database whose signed metadata has expired no longer stops the command with exit 3: the embedded knowledge is used with a warning (`store-expired`); every other store failure still exits 3. `--knowledge-db` and `--now` are unchanged.
- `prufyx db update` and `prufyx db import` no longer record trust state for a validly signed knowledge package this build cannot read (unknown index format or a `minClientVersion` above the build). They exit `15` with reason `KNOWLEDGE_TOO_NEW_FOR_THIS_CLIENT`, keep the current store and the embedded knowledge usable, and a later readable package imports normally.
- The knowledge index accepts an optional `minClientVersion`, read before the rest of the index is parsed.
- The `crd.version-removal` extractor now attests release lines for `openkruise` (lines 1.8 and 1.9 are decidable) and carries one reviewed exclusion, the end-to-end test helper `tools/hack/csi-driver-host-path/` (VolumeSnapshot CRDs of the external-snapshotter for a test cluster). The lines 1.5 to 1.7 stay undecided: their vendor directory still holds Kubernetes test manifests that the Go install-surface guard cannot rule out.
- The compiled fact registry capacity is now 2048 (was 256): one fact per supported project, so onboarding is not blocked at the old limit. It stays a reviewed code constant; rule data cannot select it.
- `prufyx-maintainer release-notes` lists the projects of the custom-resource version table (added and removed against the from-release, or every project when the from-release has no table file), generated from `table.json` (an invalid table file fails the command; a changed group count of an existing project is not listed).
- Removed the superseded and disabled `knowledge-release.yml` workflow; `knowledge-publish.yml` is the only knowledge publishing workflow.
- The next action of a rule whose review has expired now says to run `prufyx db update` to fetch newer knowledge (a run with --knowledge=embedded or --knowledge-db ignores it), or build from newer source, instead of pointing to a signed package. Exit codes and JSON field names are unchanged.
- `scan` and `check cncf` no longer exit 3 on a local knowledge database that this prufyx cannot read: a database signed by the pinned root but too new for this build (`store-too-new`, with a warning naming the minimum prufyx version when known), or one an older prufyx left with a trust state this build cannot advance (`store-trust-advanced`, with a warning to upgrade prufyx or remove the named directory and run `prufyx db update`), falls back to the embedded knowledge. The pin is still checked first, and integrity, rollback, wrong-root, layout, permission, no-selection and recovery failures still exit 3. prufyx never removes the database itself.
- `prufyx db verify` is documented with `db update` and `db import` as exiting 15 for knowledge that is too new, and the "upgrade prufyx to >= X" hint appears only when this build is below X.


- `prufyx scan` and `prufyx plan` no longer hide a removed API behind a
  neighbour. A manifest set with an object at a removed version (for example
  `rbac.authorization.k8s.io/v1beta1` ClusterRole, 1.21 to 1.22, or
  `flowcontrol.apiserver.k8s.io/v1beta2` FlowSchema, 1.28 to 1.29) and another
  object of the same group and kind at an alpha or an already unserved version
  was UNKNOWN with no finding. It is now BLOCKED with the finding, and the
  other object still reports its own gap.
- `prufyx-maintainer knowledge-sign init` now asks for two separate passphrases
  at the terminal, each entered twice: one encrypts the root key, the other the
  targets, snapshot and timestamp keys. Equal passphrases are refused. Key file
  names, modes, `root.json` and the expiry rules are unchanged. See
  `cli/docs/knowledge-signer.md`.


- CLI help: `prufyx check -h`, `prepare -h`, `check cncf -h`, `prepare cncf -h` and the
  `project` routes are now a purpose, three examples and a flags table (under 40
  lines). `--project SLUG --help` on a route prints that project's usage. The former
  long usage moved to generated pages in `cli/docs/projects/`. `prufyx help --all`
  lists hidden commands and flags; `community-preview` no longer shows in the overview.

- The 25 reviewed Kubernetes served-API removal rules of the embedded pack are
  replaced by the rules the `k8s.served-api-removal` extractor derives from the
  pinned upstream source (rule ids `kubernetes.served-api-removal.*`, evidence
  basis `mechanical`), plus four new ones (Kubernetes 1.33
  `authentication.k8s.io/v1beta1`, 1.34 `admissionregistration.k8s.io/v1beta1`
  and two for 1.37). The conditions are unchanged and the version ranges equal
  or wider, so the same manifests are `BLOCKED`; the reason code is now
  `KUBERNETES_SERVED_API_REMOVED`, and the rule ids, next-action text and cited
  sources differ. A mechanical rule is current only from its derivation
  instant: an evaluation time (`--now`) before `2026-10-17T06:54:28Z` answers
  `UNKNOWN`.
- Maintainer extractor `helm.values` 1.1.0: a values key holding a `.` or any
  other character outside `[A-Za-z0-9_/-]` (an annotation name such as
  `nginx.ingress.kubernetes.io/proxy-body-size`), or a first key that does not
  start with a letter or digit, is now listed in a rule instead of being
  recorded only. Such a path is written as an escaped member,
  `k..<key>..<key>`, where every byte of a key other than a letter, digit, `/`
  or `-` becomes `_` and two upper-case hex digits; every other path keeps the
  plain dotted member it had in 1.0.0. The class `unexpressible` now means only
  a member longer than 128 bytes or a schema key holding a NUL byte. The values-path set fact description states
  the encoding, and `rulecheck` refuses a member of a values-path set fact that
  is not the canonical member of its path. A values file whose key holds a NUL
  byte is outside the strict YAML subset. No engine contract, schema or
  registry digest changes. See `cli/docs/extractors/helm.values.md`.
- Maintainer extractor `helm.values` 1.2.0 derives two set notices, which
  never pass, block or change completeness. `HELM_VALUES_KEY_NOT_REFERENCED`
  (`notice_set_member_present`, rule id `...unread-values`) lists values keys
  the earlier chart's templates name and the later chart's templates provably
  no longer read: the later chart has a `templates/` directory, every template
  parses, no entry there is a symbolic link, submodule or other non-file, no
  template uses `index`, `tpl`, the whole values, the root context outside
  `include`, `template`, `if` or `with`, or any other route the scan does not
  resolve, the chart has no dependency and no `charts/` directory, no later
  template names the key, a key above it or a key below it, and the later
  values schema does not require or declare it.
  `HELM_VALUES_DEFAULT_CHANGED` (`notice_set_member_absent`, rule id
  `...changed-defaults`) lists keys whose scalar default changed as Helm reads
  it, holds only over a complete values set, and compares only booleans,
  plain decimals and strings that every YAML reader reads the same way, under
  no subchart or global key, where neither values schema refuses the key or
  leaves it unread. The template scan now counts every unresolved route, and
  the proof classifies each key either notice considered (`unread`,
  `changed`). Chart extractor runner (`internal/extract/chartrun`): set notices
  have their own test vectors (`notice`, `no-notice-complete`,
  `unknown-incomplete`), and a vector kind of the other family is refused.
  Only the `helm.values.*` code digests move; the extractor framework files
  are unchanged, so the digests of `k8s.feature-gate-removal`,
  `k8s.served-api-removal` and `crd.version-removal.*` do not move. See
  `cli/docs/extractors/helm.values.md`.
- Chart extractor runner (`internal/extract/chartrun`): a chart extractor may
  name shared packages whose source is part of its code, and `helm.values`
  names the values reader and member encoding it shares
  (`internal/helmvaluespath`), so a change there changes its code digest. Only
  the `helm.values.*` code digests move; the extractor framework files are
  unchanged, so the digests of `k8s.feature-gate-removal`,
  `k8s.served-api-removal` and `crd.version-removal.*` do not move.
- Maintainer extractor `crd.version-removal` 2.5.0: a reviewed exclusion can
  name the kustomization that renders its files into a listed bundle
  (`prePatch`), and the scan checks that rendering at every release. It is
  accepted only in one exact shape: a kustomization with nothing but its one
  resource (the excluded directory) and patches of literally named
  definitions, whose operations either only touch version schemas, conversion
  settings and metadata labels and annotations or add a version that is
  neither served nor stored; the patched definitions must be the listed ones.
  Then the files are class `pre-patch-copy` and the kustomization class
  `pre-patch`, neither blocking attestation; any other shape leaves every file
  as it was. Elastic Cloud on Kubernetes' `config/crds/v1/resources/` is
  reviewed this way, so its pairs, withheld by conflicting copies until now,
  are derived (none attestable yet). A kustomization patch given inline as a
  string is read like a patch file. A definition the later line no longer
  defines records the one definition of the same kind and plural under
  another API group as its `successor` (recorded only, never a rule); the
  Percona Operator for PostgreSQL 2.9 to 3.0 pair stays withheld, by a patch
  that writes a scratch path. The release tag prefix `knative-v` is accepted.
  Other output changes only in the extractor version and code digest.
- Maintainer extractor `crd.version-removal` 2.4.0 reads templated YAML files
  (Helm chart templates of the listed definitions) in every location, where
  earlier versions read them only under a reviewed exclusion that declares copies. A
  template is read only when its literal lines fix the versions it renders:
  directives only as a condition around the whole file or inside `metadata`,
  expressions only in `metadata` and `spec.conversion`, each rendering a
  release or chart name, a quoted value or an indented block, so none can add
  a line at column 0. Such a template that is a copy of the listed definitions
  is class `templated-copy` and does not block attestation; one that is not a
  copy is `unread`, never a `conflict` or `extra`. Any other templated form is
  `unread`, including declared copies the earlier reader accepted (an inline
  `include` or `.Values` reference among them) and a template whose top-level
  `apiVersion` or `kind` is an expression, which was not a finding before.
  Go code that builds a definition is now class `go-defined`, with the
  effects `unsupported` had.
  Rules and vectors of a scan without such files are unchanged.
- Maintainer extractor `crd.version-removal`: each
  `crd.version-removal.<project>` id has its own code digest. The target table
  is one file per target (`target-<project>.json`, schema
  `prufyx.io/crd-version-target/v1`), and an id's digest covers the
  extractor's code and its own target file only, so adding or changing one
  target no longer moves the digest of every other id. The version does not change
  and outputs are unchanged apart from the code digest, which differs once for
  every id; the Kubernetes extractors' digests do not move. A rule or line
  attestation of a `crd.version-removal` id that is added or changed from now
  on must be derived with this build (the gate refuses one that names the old
  shared digest); published records are unaffected until they change.
- Maintainer extractor `crd.version-removal` 2.2.0 reads the kubebuilder
  scaffolding beside a project's generated definitions and its legacy copies,
  which kept every pair of such a project from being attestable: strategic
  merge patch fragments (conversion webhook, CA injection) and kustomize
  transformer configurations below a directory whose kustomization lists the
  definitions (classes `crd-patch`, `kustomize-config`), and
  `apiextensions.k8s.io/v1beta1` copies that agree with the listed definitions
  (`legacy-copy`). Each shape is checked strictly: a fragment that touches
  versions, the group or anything but conversion settings and metadata, a
  configuration whose field specs reach other paths, a v1beta1 copy that serves
  other versions, or any file that does not match exactly still blocks
  attestation (or withholds the pair). Rules and vectors are unchanged.
  A kustomize field spec with an empty `kind`, `group` or `version` (a wildcard
  in kustomize) and a `patches`, `patchesJson6902` or `replacements` entry
  whose target does not literally name a kind other than
  `CustomResourceDefinition` (selected by name, group, a kind pattern, a label
  selector, or no kind) now block attestation, as such an entry could change a
  definition without naming the kind.
  Every transformer configuration that a kustomization below a declared
  definition directory names (`configurations`) is read even when it never
  contains the kind name, as a field spec without a kind applies to every
  kind; one that is unparseable or reaches other paths than conversion settings
  and metadata blocks attestation.
- Maintainer extractor `crd.version-removal`, CRD-GEN wave 2: eleven more
  projects are read (Antrea, CloudNativePG, Contour, Dapr, External Secrets
  Operator, Karmada, Koordinator, MetalLB, OpenKruise, Tekton Pipelines and
  Volcano; 23 in total), each over its latest six release lines (four for MetalLB, whose window starts
  at 0.13). Their custom-resource version sets are registered in the fact registry and their
  API groups listed in the reviewed table, like the twelve of the first wave.
  The line attestation (`attest`) stays off for all eleven. API groups that
  end in `.k8s.io` or that several projects ship (`multicluster.x-k8s.io`)
  are not listed for any project. The embedded CNCF pack moves to revision
  `cncf-2026-09-13.7` (same rules; only the registry digest and the revision
  differ); external CNCF packs and knowledge databases built against the
  previous registry are refused by this release until they are rebuilt. No
  rule over the new sets ships yet.
- Knowledge compatibility: the fact registry gains the custom-resource
  version set (`component.<project>.custom_resource_versions_set`) of nine more
  projects, and the reviewed custom-resource table lists their API groups:
  cert-manager, Cilium, Crossplane, KEDA, Kuma, Kyverno, Longhorn, Rook and
  Velero join Argo CD, Istio and Strimzi (the 12 targets of the
  `crd.version-removal` extractor). The knowledge gate now admits rules
  re-derived for these projects; objects of the new groups are attributed to
  their project in `check cncf --custom-resources` and `scan`, and a group of
  a project that is not in the table is still never attributed. The embedded
  CNCF pack moves to revision `cncf-2026-09-13.5` (same rules; only the
  registry digest and the revision differ). External CNCF packs and knowledge
  databases built against the previous registry, including revision
  `cncf-2026-09-13.4`, are refused by this release until they are rebuilt. No
  rule over the new sets ships yet.
- Maintainer extractor `crd.version-removal` 2.0.0: pairs are consecutive
  release lines and every final release of both lines is read; a removal that
  holds for both whole lines gives a rule with a cited range over them,
  otherwise the rule holds for the pair of first releases only (as in 1.0.0).
  The whole repository tree is scanned at each release for definitions outside
  the listed paths, including test, example and vendored directories (a file
  there blocks attestation; Rook installs from `deploy/examples`), Helm chart
  dependencies and remote kustomize resources from other repositories,
  template, jsonnet and cue sources and Go code that builds a definition; a
  conflicting copy withholds the pair, an unread CRD source at a later-line
  release withholds or narrows its rules, chart templates declared as copies
  are checked, and a definition that left the listed paths (at the later
  line's first release or a later one) is recorded as removed (never a rule)
  instead of withholding the pair. The proof records the hop shape (only the
  previous minor line is attestable), the storage-version history (a removed
  former storage version gets a next action that migrates stored objects
  first) and versions served outside the listed paths that the later line no
  longer serves. The reviewed project table is now a
  data file covered by the code digest (the code digest of every extractor
  now also covers embedded JSON data files, so every extractor's digest
  changes), with nine more projects (cert-manager, Cilium, Crossplane, KEDA,
  Kuma, Kyverno, Longhorn, Rook, Velero) whose custom-resource sets are not
  registered yet, so the knowledge gate refuses their rules. CRD manifests are
  read with bounds sized for generated schemas (Argo CD's pairs are no longer
  withheld). Reviewed exclusions of the scan now carry evidence, may not lie
  under install locations (a wildcard only in the last path element), and are
  void at a release where a kustomization, Helm chart, Makefile install
  target, document or shell-script install command, container build (Dockerfile,
  Containerfile, Earthfile), nix file, ko `kodata` directory or embedding Go
  package (in a directory above or inside the excluded path) refers to a path
  under it.
  Gzip-compressed definitions in Go sources (Velero's install CRDs) are read
  and compared like YAML files. No rule is shipped. See
  `cli/docs/extractors/crd.version-removal.md`.


- `prufyx` and `prufyx help` now print a short overview (about 20 lines) with
  the commands grouped by purpose, instead of every usage line. Exit status
  is unchanged (0). The full usage moved to per-command help:
  `prufyx <command> help`, `--help`, `-h` and `prufyx help <command>`.
- Help text no longer uses MariaDB or MariaDB Operator in examples; the
  MariaDB rules and knowledge are unchanged.
- Knowledge compatibility: the fact registry gains the five Kubernetes
  component feature-gate set facts
  `component.kubernetes.<component>_feature_gates_set` (`kube_apiserver`,
  `kube_controller_manager`, `kube_scheduler`, `kubelet`, `kube_proxy`), the
  facts the `k8s.feature-gate-removal` extractor derives `forbid_set_member`
  rules over. The embedded CNCF pack moves to revision `cncf-2026-09-13.6`
  (same rules; only the registry digest and the revision differ). External
  CNCF packs and knowledge databases built against the previous registry,
  including revisions `cncf-2026-09-13.4` and `cncf-2026-09-13.5`, are
  refused by this release until they are rebuilt. No published rule reads the facts yet, and only
  `check cncf --kubernetes-component-config` supplies them, from the
  configuration the caller selects and the scopes the caller declares
  complete. `scan` and `check cncf --native-resource` do not supply them, so
  a feature-gate rule is never evaluated there and can never produce a PASS.
  A `--kubernetes-component-config` check on a one-minor-line transition now
  prepares the five sets (incomplete unless the scope is declared complete).
  On a transition without a published predicate (lines before 1.23 and after
  1.30) the sets decide the preparation reason, which can read
  `KUBERNETES_COMPONENT_EVIDENCE_INCOMPLETE` instead of
  `KUBERNETES_COMPONENT_NO_REVIEWED_PREDICATE_FOR_TRANSITION` (the check still
  reports UNKNOWN, no reviewed rule). On lines 1.23 to 1.30 the preparation
  state and reason come from the predicate facts only, as before; an
  incomplete set does not change them.
- `knowledge-targets check-size` prints first what it checked (the embedded pack,
  a `--dir` directory or a `--tree` checkout) and the single-target line names its
  target.
- `corpus-attestation` reads and writes the attestation asset and the rule pack
  without following a symbolic link below the directory it works in: it writes a
  temporary file, flushes it and renames it into place, and refuses a symbolic
  link, FIFO or other non-regular file at the asset or any link among its parent
  directories (previously a link was followed and its target overwritten).
- `scan` treats the reason code `KUBERNETES_SERVED_API_REMOVED` (carried by the mechanical
  Kubernetes API-removal rules) as a decided claim, like `REVIEWED_SOURCE_CONSTRAINT`, and the
  check-route catalog describes the native routes of both generations of the Kubernetes
  API-removal rules (the reviewed ones now shipped and the mechanical ones that will replace
  them), so the catalog stays exact on either side of that replacement. No shipped rule
  changes.
- Extractor code digest: the digest now also covers the reviewed `*.json` data
  files a source set embeds next to its Go code (a table an extractor reads is
  part of its code). The framework file changed, so the code digest of every
  extractor changes once (`k8s.feature-gate-removal`, `k8s.served-api-removal`,
  `crd.version-removal.*`, the chart-versions derivation). No published rule
  carries a code digest yet, so nothing shipped needs re-deriving; rules
  derived with an earlier binary no longer re-derive and must be derived again.
- Extractor framework: a line attestation candidate may carry the releases of
  both lines its derivation read, an extractor may name the one component it
  attests, and the line attestation type has an optional `releases` member. No
  extractor uses any of it yet, so extractor output does not change, but the
  framework files changed, so the code digest of every extractor changes once
  more (same consequence as the entry above).
- User-facing messages now say what is true. An undecided `scan` headline
  starts with `UNKNOWN:` (it no longer opens with "NO BLOCKERS FOUND"), a
  blocked one says how many areas were not checked, and the summary line reads
  "Read N documents over N hops; X of Y components have rules (partially
  evaluated)". The JSON summary gains `componentsWithRules`; `componentsCovered`
  is kept for one release as its old name.
- `scan --format sarif` reports every not-checked area as a `warning` result
  (`prufyx/gap/<REASON>`), so code scanning no longer shows "no alerts" for an
  undecided scan. The GitHub Action prints `UNKNOWN` for exit 11 and its
  documentation no longer calls a green UNKNOWN a sensible default; use
  `fail-on: unknown` to stop on it. A scan with the gap `API_VERSION_NOT_SERVED`
  (a manifest on an API version the target does not serve) fails the Action
  step under every `fail-on` except `none`.
- UNKNOWN next actions are plain words. The Kubernetes apply-set check names
  the missing declaration and its flag (`--resource-scope-complete`,
  `--target-api-apply-required`, `--distribution official_upstream`); other
  routes say which fact is missing from the input and exactly where to declare
  it (the `facts` list of the `current` or `proposed` component, with
  `"state": "declared"` and a `boolValue`, `enumValue` or `setValue`); a rule
  whose declared fact does not match says it does not apply. The Kubernetes
  route names every missing declaration in one line.
- Replay: the wording of the next actions in a `check` report changed, and
  replay compares exact bytes. A report saved by an earlier build that holds an
  UNKNOWN claim no longer replays; `--replay-report` now says "the report is
  from an older engine contract" and exits 2 (it used to exit 3 with a generic
  failure), because only the wording differs and no decision does. Generate a
  new report with this build. A report whose decisions differ is still an
  integrity failure (exit 3).
- The GitHub Action fails closed when it cannot confirm the gaps: with
  `format: json` it reads the report it already has; with another format the
  confirming JSON scan must exit 11 with output, else the step fails. The
  gap is read with `jq` (or a whitespace tolerant check where `jq` is absent).
  SARIF gap results keep their identity when only the counts in the message
  change, sit at the `--config` file when only standard input was read, and
  the help of `prufyx/gap/API_VERSION_NOT_SERVED` says to migrate. An
  unknown component name only gets "closest" suggestions that are near it. A
  scan that evaluated nothing says "UNKNOWN: nothing could be evaluated".
  `--strict-exit` followed by `--strict-exit=false` prints the exit 0 note, as
  the last form decides.
- The knowledge age note no longer recommends `prufyx db update`, which needs a
  source and a trust root that no official feed provides yet. It names a newer
  source build or a signed package imported with `prufyx db import`, and says
  that expired rules answer UNKNOWN. Stale and withdrawn rules say the same.
- A `check` that exits 0 prints one note on standard error that the whole
  upgrade is still UNKNOWN and that CI should use `--strict-exit`. Exit codes
  and standard output are unchanged. The documentation uses `--strict-exit` in
  every CI example and describes exit 0 as "the checked rules passed".
- `catalog cncf` and `catalog checks` count only active rules: a withdrawn rule
  is listed apart (`0 active generic source rules (1 withdrawn)`, rule coverage
  `WITHDRAWN_ONLY`), so the generic preview is 53 projects, not 54. An unknown
  project is an error (exit 2) with the closest slugs; a catalogued project
  without rules says so and links the request form.
- `check cncf` on a generic route prints `scoped result:` like the native
  route; a PASS shows its remediation as "if this changes:"; `1 rule PASS`
  and `1 rule for another transition` use the singular; an unknown `--project`
  names the slug and the closest ones; the multi-minor hint says each minor
  step must be checked.
- `prufyx version --format human`; `--help` lists `version`, the `scan` output
  formats, the `assess` flags, the exit status of `scan`, `check cncf` and
  `check project`, and splits the Harbor usage lines. The cert-manager human
  report prints every cited source with its lines and digest.
- Documentation: the draft release notes say they are a draft, the Windows
  statement matches the build, the CHANGELOG no longer links release tags that
  do not exist, the inventory refresh example uses the committed index digest,
  and the quickstart counts the reviewed Kubernetes pairs correctly.

- `k8s.served-api-removal` 1.3.0: every reviewed migration hint now cites the
  passage of the upstream deprecation guide (kubernetes/website at a pinned
  revision, with start and end line) that supports it, and a test checks each
  citation against a pinned copy of the guide. The six kinds removed after that
  guide keep the generic text and carry no citation. Rule ids, constraints and
  ranges do not change; the guide's v1beta3 alternative for flow control v1beta1
  is cited as a second passage. See
  [the extractor](cli/docs/extractors/k8s.served-api-removal.md).
- Post-merge review fixes for the renewal path. `evidence reattest prepare` (automated) now names the pending
  repositories of a rule excluded as `REVIEWED_OUTSIDE_STATEMENT_CHAIN`, so its own statement verifies (V11).
  `verify` against the independent worklist (V11) now checks only that no renewed rule cites a citation pending
  there, instead of requiring the whole pack's pending set to match. A rule with a pending citation and a drifted
  one is reported with the drift reason plus its pending repositories (it was `CITATION_PENDING`), and V11 names a
  pending rule missing from the statement. Automated statements now list a mechanical rule dated after the chain
  head as `MECHANICAL_RULE_EXCLUDED` (it was `REVIEWED_OUTSIDE_STATEMENT_CHAIN`); re-prepare any in-flight automated
  statement, which otherwise fails V3.
- `extract supersede` now uses the knowledge gate's pairing function (new `internal/supersedepred`): it refuses
  (exit 3) a reviewed rule whose replacement has another predicate or project, a rule that is not `reviewed`, a run
  rule that would replace several reviewed rules, and a replacement that is not new, active and mechanical.
- Windows: `prufyx-community` refuses file input with "not supported on Windows" and the Unix-only tests of
  `currentbundle` and `knowledgeauto` carry `!windows` build constraints, so `GOOS=windows go vet` passes.
- `constraintengine.ConstraintKey` is now the one exported constraint-key function; `extract supersede` and the gate call it instead of keeping their own copies.
- `k8s.served-api-removal` 1.2.0: the next action of each derived API-removal rule
  names the removed kinds and the exact version to migrate to (for example
  CronJob to `batch/v1`, Ingress to `networking.k8s.io/v1`), says to validate
  admission, CRDs, stored objects, runtime clients and API-server configuration
  separately, and for PodSecurityPolicy says to remove it and migrate to Pod
  Security Admission or an admission webhook. The text comes from a reviewed
  table; it is offline and deterministic. Rule ids, constraints and ranges do
  not change. See [the extractor](cli/docs/extractors/k8s.served-api-removal.md).
- `extract apply --withdraw` now requires the rule to cite both commits of the run's pair (from and to), not just a subset of them; otherwise it refuses with exit 3.
- `evidence reattest`: a pending citation now excludes only the rules that cite
  it (`CITATION_PENDING`) instead of every rule of the pack. The statement
  records the pending citations and `verify` re-derives them. `prepare` and
  `evidence repin` name the pending repositories with the number of rules they
  affect. `prepare --now` overrides the clock for rehearsals only; such a
  statement is marked and is refused by `sign` and `verify`.
- `factory mirror` reads release metadata in pages of 20 (it was 100), so
  repositories with long release notes no longer exceed the 8 MiB page bound
  and are no longer left with unknown releases; `--release-pages` now counts
  pages of 20 (default 100). `evidence repin` chooses the latest release or
  tag with one rule shared by the HTTP and mirror sources (highest strict
  version among non-draft, non-pre-release releases; strict-version tags only
  for the tags fallback; other or mixed tag prefixes, or a non-strict newest
  release, leave the repository pending instead of choosing), documented in `cli/docs/evidence-repin.md`.
- `check cncf --native-resource` and `check cncf --custom-resources` print
  `scoped result: BLOCKED`, `UNKNOWN` or `PASS` before the `aggregate:` line.
  It is the result of the checked rules and matches the exit code; the
  aggregate line stays the whole-upgrade compatibility, which these modes
  never decide.
- `prufyx-maintainer evidence repin` compares citations in repositories
  without GitHub Releases (for example `golang/go`) with the newest release
  tag on their pinned tag's own line (`baseline: tag_line`), derived from the
  repository's git tags, instead of one repository-wide tag. Anything it
  cannot order keeps the previous baseline with the reason. Releases named
  as pre-releases (`-rc1`, `-RC.1`, `-beta.0`) no longer make a release line
  ambiguous when GitHub does not flag them. `evidence reattest` accepts
  tag-line citations in human statements only.
- The knowledge gate's default daily loosening limit is 50 (was 400). The
  repository variable `KNOWLEDGE_MAX_DAILY_LOOSENING` still raises it.
- The CLA workflow no longer prints commit author e-mail addresses in its
  comment; it names the commits instead.


- A rule pack (embedded or external) in which any object holds a repeated
  member, or two members whose names differ only in letter case, is now
  refused, because different JSON readers would read it differently. The
  shipped packs are unchanged.
- Input files that must be private are now accepted with any owner-only mode
  (`0600`, `0400`, `0700`, ...); only a group or other permission bit is refused.
  This applies to every `check cncf` route that reads a private input file.
- With the single-target `cncf` profile, a per-project package or store is
  now rejected before the store changes with exit code `2`, a message that
  names the `cncf-projects` profile, and `db update` reason
  `KNOWLEDGE_LAYOUT_MISMATCH`. Existing single-target stores keep working.
- Human output of `check cncf` on the Kubernetes native-resource route and
  the other native-resource routes, and of the generic `--input` preview, is
  shorter and answers first. `PASS` claims are counted instead of listed
  (`--show-passes` lists them), the aggregate follows the claims, each
  distinct pinned source is printed once at the end, and a transition no rule
  reviews prints one `UNKNOWN` line naming the reviewed pairs instead of one
  block per rule. JSON output, verdicts and exit codes are unchanged.
- The Kubernetes native-resource route (`check cncf --project kubernetes
  --native-resource`) now reads single and multi-document YAML as well as JSON,
  flattens `v1` `List` and typed `*List` documents, and treats template syntax
  per document instead of anywhere in the file. JSON input produces the same
  prepared input digest and verdicts as before; JSON `null` values (as printed
  by `kubectl get -o json`) are now accepted. Input size and file-permission
  rules are unchanged.
- Prufyx is now published at `github.com/prufyx/prufyx`. The Go module path is
  `github.com/prufyx/prufyx/cli`.
- Source code is licensed under the GNU Affero General Public License v3.0 only
  (`AGPL-3.0-only`), replacing Apache-2.0. Reviewed knowledge data is licensed
  under CC BY-SA 4.0; see `DATA-LICENSE.md`.
- Contributions require a signed Contributor License Agreement (`CLA.md`)
  instead of a DCO sign-off.

### Fixed

- `prufyx assess --scope-input` now exits with the aggregate: `0` for `SCOPE_COMPLETE_PASS`, `10` for `BLOCKED`, `11` for `UNKNOWN`. It previously exited `0` for every aggregate, so a BLOCKED or UNKNOWN assessment looked like a pass. This is a behaviour change for CI that keyed on exit `0`. Without `--scope-input` the exit stays `0`; collection failures keep their codes (partial collection exits `6`). Without `--scope-input` it prints a standard-error note that exit `0` is not a pass.
- `buildpacks.lifecycle-platform-api-support` no longer passes on lifecycle labels that contradict the reviewed Platform API sets of 0.16.5 and 0.17.7 (for example a 0.17.7 config claiming Platform API 0.13): the lifecycle config is now treated as unsupported metadata and the verdict is UNKNOWN instead of PASS.
- `prufyx scan` on a chart-declared route (`--chart` with `--to <chart>=X`) now turns entries it did not read (symlinks, hidden directories, templated or non-manifest files) into `DOCUMENTS_NOT_EVALUATED` gaps, like the Kubernetes and custom-resource routes, instead of listing them only as omitted.
- `prufyx db status --profile cncf-projects` without `--db-root` now inspects the default store that `prufyx db update` installs into, instead of exiting 2 with "invalid database status arguments".
- `prufyx db update` no longer prints "knowledge update: IMPORTED" when nothing new was imported; the header now says the local database is already up to date. Exit code, reason code and JSON are unchanged.
- `prufyx check cncf --project kubernetes --native-resource` no longer reports a scoped PASS for a resource at an API version the target release does not serve (a removed version such as `extensions/v1beta1` Ingress, an alpha version, or a version missing from the reviewed served-API list). It now exits 11 (UNKNOWN) with the reason, as `prufyx scan` does; `--format json` adds an `apiVersionGaps` list.
- The onboarding dry run no longer counts directory listings against a project's 3000-read budget. A project with a large vendored tree (a thousand or more directories per tag) used it up on listings answered from one cached subtree fetch. Listings now have their own bound of 10000 per project; the REST request budget and the read budget are unchanged, and every file is still listed and read.
- A pinned `--now` no longer hides knowledge that has expired in real time: `scan`, `plan`, `check cncf`, `check project` and `check batch` (CNCF and community-project items) print a warning (pinned time, today, expired rule count), and a result that would PASS at the pinned time but is not a PASS at the real time is reported as that real-time result (UNKNOWN, exit 11), not as PASS. Replays and runs without `--now` are unchanged.
- The knowledge publish workflow can publish across an engine capability change (a project added to the supported table, a fact registered, an engine change): the previous package is verified by the client of the commit that produced it, and the release continues the revision and TUF version with the first-release layout. Before, no publish could succeed after such a change.
- A feed built for another engine capability than the client is reported as `KNOWLEDGE_CAPABILITY_MISMATCH` (exit `15`) instead of "a newer prufyx is needed". `db update` follows the feed only while its capability equals the client's; the embedded knowledge keeps working.
- The README no longer says every shipped rule was reviewed by a person. The sentence on how rules were established and the sentence on when they stop being valid are now generated from the rule packs (counts per evidence basis, earliest and latest `validUntil`), and `scripts/readme-coverage.sh --check` fails when they drift.
- `SOURCE-PREVIEW.json` no longer repeats the executable-project and source counts or the inventory digest of the generated support inventory; a test keeps those figures out of it.
- The release-note rules read flag and config-key sets by exact, lower-case name: a set with another upper-case member is refused (falco's single-letter flags stay exact) instead of being compared. A complete set that holds a flag the same release removed without a reviewed rule (cortex 1.9.0: `limits.per-user-override-config`, `limits.per-user-override-period`, `cluster.listen-address`, `cluster.advertise-address`, `cluster.peer`, `cluster.peer-timeout`, `blocks-storage.bucket-store.index-cache.postings-compression-enabled`; falco 0.37.0: `metadata_download.*`) is UNKNOWN for these rules, never PASS. Not checked: value-bearing forms such as `-p mesos`, YAML keys of a flag, environment variables, `@argfile`, Helm values.
- `check project` for opensearch no longer gives a scoped PASS when the file sets any `opensearch.experimental.*` setting: the 3.0.0 release removed experimental feature flags no rule names, so the answer is UNKNOWN with an omission naming the key.
- `check project` for airflow and opensearch now prints the preparation omissions (human preamble) and `preparationOmissions` (JSON).
- A continuation line led by `\v`, `\f` or another whitespace is no longer read as an airflow option; an empty or comments-only config is rejected for both projects (exit 2).
- Release `.rpm` packages are now byte-reproducible across build hosts: the RPM build host header field is fixed to `prufyx-release` instead of the builder's hostname.
- The release packages step installs `cpio` next to `rpm2cpio` when either is missing, so the package check also runs on a runner without the `rpm` tools or with `rpm2cpio` but no `cpio`.
- `prufyx scan DIR` no longer passes silently over hidden directories (for example `.deploy/`, `.git/`) and regular files without a `.yaml`, `.yml` or `.json` name (for example `manifest`, `*.tpl`). Each is now reported as not read (`DOCUMENTS_NOT_EVALUATED`, omitted reasons `HIDDEN_DIRECTORY_SKIPPED` and `NOT_MANIFEST_NAME`), so a declared-complete scope gives UNKNOWN (exit 11) instead of a false `PASS FOR THE DECLARED SCOPE`. A hidden symlink is now reported like any other symlink. Name the file or directory on the command line to read it.
- Directory scans skip `.git`, documentation and image files, licence-style files and ignore files without a gap and count them in the new report field `summary.documentsAllowlistSkipped` (human output: "N non-manifest files skipped (allowlisted)"). The `scan-report-v1alpha1` schema gains the omitted reasons `HIDDEN_DIRECTORY_SKIPPED` and `NOT_MANIFEST_NAME` and the optional summary field.
- A local knowledge store that is signed by the pinned root but needs a newer prufyx (its `minClientVersion` is above this build) now falls back to the embedded knowledge with the "newer prufyx needed" warning on release builds too, instead of failing `scan` and `check cncf` with exit 3 (integrity failure). A store that fails verification is still an integrity failure with no fallback.
- `scan` and `check cncf` with an explicit `--knowledge-db` that holds a database this prufyx build cannot read (signed by the pinned root, but too new) now exit `15` with a "too new for this prufyx" message (upgrade prufyx or drop `--knowledge-db`) instead of reporting an integrity failure with exit `3`. Tampered databases still exit `3`.


- `prufyx check cncf --project kubernetes` component-configuration preparation
  reports the new reason `KUBERNETES_COMPONENT_SKEW_ONLY` when only the kubelet
  version-skew rule was evaluated, instead of
  `KUBERNETES_COMPONENT_SETTING_SETS_COMPLETE` (which now only means that setting
  sets were declared).
- etcd native-argv routes no longer give a scoped `PASS` for values the target
  rejects or ignores: `--discovery-fallback` other than `exit`, `--logger` other
  than `zap`, and any explicit `--v2-deprecation` now make the fact `UNKNOWN`.
  PASS covers the reviewed removed flag names only; other flag values are not
  validated.


- `prufyx check cncf --project kubernetes` for component configuration no longer
  prints `KUBERNETES_COMPONENT_REMOVED_SETTING_ABSENT` when no removed-setting
  predicate was evaluated (only the kubelet skew rule is active), and the scope
  line says that removed-flag, plugin and feature-gate checks are not enabled
  for kubernetes components.
- `prufyx check cncf --project harbor` no longer PASSes an installer argv with
  `--with-clair` for 2.7.0 -> 2.8.0; the 2.8.0 installer rejects it, so the
  result is UNKNOWN.
- `prufyx check cncf --project kubevirt` no longer reports PASS for an interface
  that sets `slirp`, `passt` or `macvtap` (rejected by KubeVirt 1.9) or any key
  outside the known KubeVirt 1.8/1.9 Interface fields: the binding-cardinality
  fact is now UNKNOWN for those inputs.
- `prufyx scan` and the native-input `check cncf` routes now evaluate a rule that
  reads no fact and requires an intermediate version (`require_intermediate_version`),
  when the upgrade matches it. Before, the fact-family selection left such a rule out,
  so a direct skip over the mandatory intermediate line stayed UNKNOWN in scan while
  `check cncf` already blocked it. No other fact-less rule is evaluated by this
  selection, and no published report changes.
- The whole-upgrade check of a multi-hop Kubernetes plan no longer blocks on a `require_intermediate_version` rule whose intermediate minor line the plan visits; a plan that skips that line (a direct hop) still gives BLOCKED.
- A `require_component_version` rule whose declared dependency version the
  engine cannot compare now gives UNKNOWN
  (`RULE_DEPENDENCY_VERSION_NOT_COMPARABLE`) instead of BLOCKED, or
  UNSUPPORTED for a support-range rule: such a version proves neither side of
  the bound. The input parser already refuses these versions, so no current
  report changes; the evaluator no longer relies on it.


- `prufyx-maintainer approval sign --subject lineAttestation` refuses what the
  gate refuses: a record that is mechanical in the base and a change that only
  shortens `validUntil`. `approval verify` for a line attestation or a repin
  baseline now needs `--base-root DIR` (the base checkout) and refuses an
  approval the base already holds or has superseded, before it prints OK.
  `approval` refuses the baseline flags (`--repository`, `--base-baselines`,
  `--head-baselines`) for the `rule` and `lineAttestation` subjects.
  `approval verify --base-root` must be a base checkout: it needs the layout's
  pack file and refuses a pack that differs from `--base-pack` or
  `--base-baselines`. The pack loader also refuses a served list that names a
  1.16 removal (`apps/v1beta1`, `apps/v1beta2`, `extensions/v1beta1`).
- A ranged rule whose range pins a REMOVED_IN_RELEASE or CHANGED_IN_RELEASE
  boundary is no longer excluded for a hop that crosses that boundary outside
  the range. The engine reports it UNDETERMINED
  (`RULE_RELEASE_BOUNDARY_NOT_REVIEWED`), so such a hop can no longer reach
  SCOPE_COMPLETE_PASS; `assess` reports an origin below the range as
  `APPLICABLE_NEEDS_DECLARATION` (no `--to`) or
  `INDETERMINATE_HOP_OUTSIDE_REVIEWED_RANGE` (target at or above the boundary)
  instead of not applicable; route discovery lists these rules with
  `matchMode: boundary-unreviewed`. The ranged, set, notice, basis, severity and
  crossing contract digests change; exact-only documents are unaffected.
  A downgrade across the boundary of a CHANGED_IN_RELEASE range is unreviewed
  too (reverting a change is not proven harmless); a downgrade across a
  REMOVED_IN_RELEASE boundary keeps its exclusion, because the removed API
  exists again on the lower line. The CNCF rule selection no longer drops such
  a rule before evaluation (a wide anchor rule could otherwise exit 0),
  `catalog checks` prints the `boundary-unreviewed` and `crossing` match modes
  and no anchor route for them, and quiet output names the crossed boundaries.
- `prufyx scan`: an upgrade that skips release lines (for example
  `1.24.17 -> 1.30.4` without a reviewed path policy) no longer answers
  `NO BLOCKERS FOUND IN COVERED CHECKS` (exit 11) for a manifest at an API
  version a line it enters removed. For each line with known removals, the step
  of the hop that enters it is evaluated; a reviewed rule that covers the whole
  step and blocks it makes the answer `BLOCKED` (exit 10), and the finding names
  the step (`crossedLine` in JSON and SARIF). The gap text "removed before the
  evaluated hops" was false and is gone.
- `prufyx scan`: a manifest at an API version the target does not serve that no
  reviewed rule decided is always named (gap `API_VERSION_NOT_SERVED`), also on
  a line a hop enters when the rule could not decide, and the headline then
  reads `UNKNOWN: manifests use API versions the target does not serve; migrate
  them before upgrading (...)` instead of "no blockers". This covers every
  removal Prufyx has reviewed, also those before 1.22 (for example an
  `extensions/v1beta1` Deployment, removed in 1.16), not only the scan rule
  table. When the step that enters a line decided nothing, `RULE_NOT_DECIDED`
  gaps say why (no rule, a rule left out by `--require-basis`, a rule that
  covers only part of the step).
- The `scan-report-v1alpha1` JSON schema gained the optional member
  `finding.crossedLine` (with `line`, `from`, `to`, `inputDigest`,
  `engineContractDigest`); integrators who vendor the schema must refresh it,
  because a validator pinned to the previous schema rejects reports that carry
  it. On such a finding `match` describes the step, not the hop.
- `prufyx scan`: the `LINE_NOT_ATTESTED` gap no longer says a line "has not been
  reviewed for removed APIs" next to a blocker from a reviewed rule of that line;
  it says no review confirms the line's rules name every API it removes. The
  `DOWNGRADE_NOT_REVIEWED` gap names a next action instead of "none", and no
  longer points at nonexistent rollback notes: it says to check the component's
  documentation on downgrades (the Kubernetes control plane has none).
- Knowledge: evidence corrections from the model-assisted review of the
  embedded CNCF pack (pack revision unchanged; the rules keep their ids,
  ranges and verdict logic). Three vendored-file `contentDigest` values of
  `cri-o.artifact-short-name-rejected.1-35` (still withdrawn) now equal the
  whole-file sha256 at the cited commit; `emissary-ingress.metrics-endpoint-removed.3-10-to-4-0`
  cites the v3.10.0 commit instead of the annotated tag object;
  `cilium.cluster-name-invalid.1-16-19-to-1-17-18` also cites the 32-byte limit
  (`types.go` lines 30-31); `prometheus.remote-write-http2-default.2-55-1-to-3-14-0`
  cites the remote-write defaults (lines 221-233) instead of the scrape
  defaults; the descriptions of `falco.deprecated-cli-flags-removed.0-40-to-0-42`
  (the 0.42.0 tag commit has no 0.42 changelog section; removal landed in 0.41.0),
  `metallb.legacy-configmap-removed.0-12-1-to-0-13-2` (removed in 0.13.0, still
  unsupported in 0.13.2) and `cloudnativepg.cluster-reference-immutable.1-29-to-1-30`
  (also backported, shipping from 1.29.2, which two added sources cite) now
  state only what the cited sources show; two Rook `nextAction` typos
  (`1.15x`, `1.16x`) are fixed. The corpus attestation digests follow.
  `prufyx-maintainer rule verify-citations` reports no findings over both packs.
- `prufyx assess --format json`: the collector progress lines ("Context …", "Created local API observation directory …", "Verify context files with …") now go to stderr, so stdout carries only the JSON report and parses as JSON.
- `extract` file writes are never made through a symlink and no longer depend on
  the umask. `extract run` builds the output in a staging directory beside `--out`
  and renames it into place after an fsync, without replacing anything that
  appears at `--out` meanwhile (no partial output on failure; a symlink or
  non-empty `--out` present at the check is refused; directories 0755, files
  0644). An existing empty `--out` is replaced by the staged directory, which
  keeps its permission bits (never looser than 0755) but not its owner, ACLs or
  xattrs; `--out .` fills the current directory in place. `--wants` files and
  pack writes (`extract apply`, supersede) refuse a symlink or non-regular target
  present at the check, never write through one that appears later, and fsync
  before the rename. Directory fsync errors other than EINVAL/ENOTSUP are now
  reported. Extractor outputs and code digests are unchanged.
- `scan` human and Markdown output, and its usage and input error messages, no
  longer print text taken from the scanned input or from knowledge as itself when
  it holds terminal escape sequences, carriage returns, line breaks, other control
  or format characters, or bidirectional controls. Each is shown as a visible
  `\xNN` or `\uXXXX` escape (bytes that are not UTF-8 as `\xNN`), so a name or
  path cannot clear the screen, retitle the terminal or forge a report line.
  JSON and SARIF now write the same characters as `\u` escapes; the decoded
  values are unchanged. Ordinary printable text is byte for byte as before.
- Maintainer rule check and knowledge gate HTTP clients now apply a total request
  timeout, ignore proxy environment variables, fetch only over https (plain http
  only to a loopback address), and follow redirects only within the original host
  and scheme (at most three), so a redirect can no longer reach another host or
  downgrade to http. Oversized or stalled responses fail the run with an error.

- `prufyx scan` no longer reports a removed API from a Helm subchart that may not be
  rendered: a subchart listed twice in `Chart.yaml` with a condition on any entry,
  a subchart matched by its own `Chart.yaml` name rather than its directory, a
  `file://` sibling chart that another chart lists with a condition, tags or an
  alias, and a `helm.sh/hook` annotation given as a list that includes `test`
  now leave the answer UNKNOWN instead of BLOCKED.
- `evidence reattest verify --rerun-worklist` (V9) now also compares the signing
  job's worklist with the independent one on `resolution` and every other
  baseline-selecting field (stale flag, baseline mode, baseline, line, pinned and
  compared tag, owner entry digest), in both directions. A forged worklist that
  drops `resolution: tag_fallback` from a latest-baseline citation is refused.
- `evidence reattest prepare|verify` (V5) no longer rejects a pack whose
  mechanical rules were re-derived after the chain head's `attestedAt`; like
  mechanical records they are renewed by re-derivation, not the human chain.
  Reviewed rules still need chain coverage.


- Rules over a custom-resource version set can no longer make a check exit 0
  outside the `--custom-resources` mode. The generic
  `check cncf --project P --input FILE` route (embedded or `--knowledge-db`
  knowledge, and its replay) exits 11 at best whenever an evaluated rule reads
  `component.<project>.custom_resource_versions_set`, and its human output
  says why; a `check batch` CNCF item with such a rule is never `PASS`. This
  holds until a per-release-pair record shows that the published rules name
  every version a release stops serving. `assess --scope-input` cannot
  evaluate such rules. No such rule is shipped yet.
- An object of a kind other than `List` with a top-level `items` array is no
  longer read as a resolved part of the apply set (`check cncf --project
  kubernetes --native-resource`, `check cncf --custom-resources` and `scan`):
  only `List` kinds are flattened, so the objects in its `items` were never
  read, and a removed API version inside them could pass. Such an object is
  now left out like any document that cannot be placed: the set is
  unresolved, `scan` names the gap `DOCUMENTS_NOT_EVALUATED` (also on lines
  without removed APIs), and the object is never a witness. A removed version
  in the other documents still blocks (exit 10).
- A blocker is no longer hidden by unrelated input that cannot be read. Before,
  one templated, unparseable or non-Kubernetes document next to a
  `batch/v1beta1` CronJob turned `scan` from `BLOCKED` with one finding into
  exit 11 with no finding. A removed API version used by a document that was
  read is now reported as `BLOCKED` (exit 10) when that document is applied
  as written whatever the unread documents hold. A document that may not be
  rendered at all is not used: one in a file where an unread document opens
  or closes a template action (`if`, `range`, `with`, `define`, `block`,
  `else`, `end`) that it does not close within one value, a test template or
  a document of a conditional or unlisted subchart of a raw Helm chart, and a
  Helm test hook. The unreadable documents are still listed as omitted and named as a
  gap, so the answer is never a pass, and absence is never concluded from
  them: every other removed-API fact, and any rule that depends on what they
  contain, stays undecided. The same applies to
  `check cncf --project kubernetes --native-resource` and to custom-resource
  versions (`scan` and `check cncf --custom-resources`), where the versions
  read are recorded as an incomplete set.
- `scan` could answer `PASS FOR THE DECLARED SCOPE` with a document that was
  read but could not be placed as a Kubernetes object (an `apiVersion` or
  `kind` that is not valid, or a list with invalid metadata) when every hop
  entered a release line without removed APIs. Such a document is now always
  the gap `DOCUMENTS_NOT_EVALUATED`, whatever the declarations, and also
  for projects checked for custom-resource versions when a rule blocks.
- The rule parser rejects a `forbid_predicate_value` rule whose `appliesWhen`
  requires its own condition fact to hold a different value. Such a rule could
  never block, yet it passed and could make a component scope-complete.
  `prufyx-maintainer rule validate` reports it as `vacuous-condition`. No
  published rule is affected.
- `--redact` output now orders finding locations and omitted documents by
  their redacted values, so the order no longer reveals how the hidden paths
  sort.
- The knowledge gate's full re-derivation no longer re-derives a changed
  mechanical rule that the change itself already re-derived: each failure is
  reported once, and the count excludes changed rules that were already
  re-derived. A tightening edit to a mechanical rule (an earlier expiry) is
  still re-derived and counted.
- Immutable upstream file paths may start a segment with an underscore, allowing
  paths such as Karmada's `_crds`. Owner, repository, revision, network and path
  traversal restrictions remain enforced.
- Bound the etcd and containerd constraints to direct final-release source
  registrations and removal statements. This replaces the etcd release-candidate
  changelog reference and strengthens containerd provenance while preserving the
  existing predicates and review-expiry dates.
- Corrected the Kyverno constraint and preparer to require the reports-controller
  execution surface and an explicit upstream-distribution declaration. The
  previous generic Kyverno command scope was unsupported by the retained source.
  Old boolean-only declarations now remain UNKNOWN. The preparer recognizes only
  literal `reportsChunkSize` integer options within deterministic signed 32-bit
  bounds; unrelated or ambiguous arguments remain UNKNOWN.
- Release-gate fixtures now restore the caller's file-creation mask, retain
  private evidence outside their synthetic public source tree, and use bounded
  subprocess waits for FIFO admission checks.

### Security

- Removal-crossing rules are embedded-only (a feed or store never carries them), but `check cncf`, `check batch`, auto knowledge selection and `scan` evaluated a selected local store without them, so a hop the embedded rules block (exit 10) could pass (exit 0) or turn UNKNOWN. Every store evaluation now includes the project's embedded crossing rules; a block stays a block. A store rule with the id of an embedded crossing rule is refused as an integrity failure on every path, as `scan` already did.
- The release workflow now attests `SHA256SUMS` as a build provenance subject, so the manual-install checksum file can be verified with `gh attestation verify`.
- Release builds now require Go 1.26.10 (was 1.26.8): the release workflow, the toolchain check, the shipping policy toolchain digests, the factory image and the build documentation move together. CI also runs `govulncheck` on the CLI module and fails on findings.


- Build identity: a release identity now accepts only `trustRootDigest:
  UNPINNED`. A linker flag could set any `sha256:` digest (or a lowercase
  `unpinned`) and `prufyx version` and every report repeated it as a trust root
  claim that nothing in the binary checks. A development identity is now
  reported only when the embedded identity marker is also at its development
  default.
- Release workflow: the tag build no longer restores the `actions/setup-go`
  cache (a cache written by another run on the default branch could reach an
  attested binary), checkout does not keep the job token, a tag that is not a
  v-prefixed semantic version stops the run before any build, each binary must
  carry the build identity the workflow computed (the native target also runs
  `prufyx version`), and the archives are byte-reproducible (sorted members,
  the tagged commit's time, numeric root owner, normalized modes, `gzip -n`).
- `prufyx-maintainer evidence reattest prepare` writes its three files into a
  new `--output-dir` only: an existing path or symbolic link there is refused,
  and a failed write leaves no directory. `evidence reattest sign` creates
  `--output` as a new file and never replaces or writes through an existing
  file or symbolic link.
- The knowledge gate now checks the cited sources of every added or changed
  rule, path policy and line attestation against upstream: the revision must be
  a commit object (not an annotated tag object) that is the commit of a tag of
  the cited repository or in its default branch history (a commit that exists
  only in a fork is refused), the whole-file sha256 at it must equal `contentDigest`, and the
  cited lines must be inside the file. A citation that cannot be checked fails
  the gate, within an overall deadline (`--citations-timeout`). In the offline
  `--source fixture:` mode a change that cites a source fails this check (it
  is never verified, so it is never eligible for automatic merge); a change
  that cites nothing has nothing to verify. `rule verify-citations` covers path policies, line
  attestations and distribution records too, and a new nightly workflow runs
  it over every pack. The code the gate's checks rest on (`rulecheck`,
  `constraintengine`, `upgradepath`, `distribution`, `evidencerepin`,
  `repinbaselines`) is now CODEOWNED.
- Offline-boundary probes now write each strace capture into a fresh private
  directory and read only regular files from it, so stale, planted or
  prefix-colliding files in the work directory can no longer be mistaken for
  trace evidence; a symlinked work directory is rejected. The local collector
  opens its output root without following a symlink and changes its mode through
  that descriptor, and the collector output root and the offline-boundary work
  directory must be owned by the current user (checked on Unix).
- GitHub Action: `verify-attestation: false` is now accepted only together with
  `archive-sha256` (a release's own checksum does not show who built the
  archive); without the pin the install stops before any download. Existing
  workflows that turned the attestation off without a pin must add the pin.
- GitHub Action: `GH_TOKEN` is passed only to `gh attestation verify` (not to
  curl, tar or the source build); the action's work directory under
  `RUNNER_TEMP` is refused if it is a symbolic link or not owned by the runner
  user, a `RUNNER_TEMP` with a newline is refused, and report files are created
  private (mode 600 in a 700 directory) whatever the runner's umask.
- Synthetic scenario corpus validator: refuses symbolic links in the corpus
  tree and index paths that are absolute, contain `..` or pass through a link;
  `tests/run-conformance.sh` now runs the v4 corpus it lives in (it pointed at
  v3).


- Candidate artifact metadata now accurately describes separate attestations
  as requiring independent verification; local or ordinary CI metadata does
  not itself prove that an OIDC attestation exists.
- Generic rules cannot add collection fields, fetch references, execute code or
  upload inputs. The preview accepts compiled boolean/enum facts only and keeps
  whole-upgrade assessment UNKNOWN. CNCF and cert-manager signed knowledge use
  separate stores and fixed target profiles. CNCF review validity is bounded
  to 90 days, independently of TUF metadata freshness.
- External selection is complete and fail closed: missing, stale, withdrawn or
  invalid data never falls back to embedded knowledge or mixes
  rules across revisions.
- Release source builds use an exact vendored module profile with module sums,
  a canonical whole-tree digest, binary-resource pins and byte-bound notices.

### Documentation

- Added `AGENTS.md` with the rules coding agents follow in this repository.
- The README, the beta tester guide and the v0.1.0-beta.0 release notes now state the catalogued project count (87 with a reviewed custom-resource target) separately from decided (A or B) coverage, and say that community-catalog projects without embedded data (34 of 41) are refused by `scan`, `plan` and `check cncf --custom-resources` with exit `2` in beta.0.
- The beta.0 release notes list under Known limitations that beta.0 clients stop accepting knowledge updates once beta.1 data is published, that existing evidence stays valid until its window expires and that checks then report `UNKNOWN`.
- Known limitation for `prufyx db status`: a database that this build cannot read (too new, or built for another engine capability) is reported as `INTEGRITY_FAILURE` (exit `3`), the same as a tampered one. `scan` and `check cncf --knowledge-db` tell them apart (exit `15` too new, exit `3` integrity failure). A distinct `db status` state is planned for beta.1.
- Docs now say the official knowledge feed is published and its trust root is pinned in the build: `prufyx db update` with no flags fetches the signed feed; embedded knowledge still works offline. The build identity trust root stays `UNPINNED`.
- The knowledge age note and the `NO_SELECTION` next action no longer say that no official update or feed exists. They point to `prufyx db update`.
- README explains the two ways to work: offline with the embedded knowledge, and online with `prufyx db update` from the signed feed (root pinned in the binary), including how to go back to embedded and how to use an air-gapped mirror.
- Added the third-party row and the Apache-2.0 licence text for the CNCF landscape project list (`LICENSES/Source-CNCF-landscape-Apache-2.0.txt`).
- The README coverage block now splits the decided upgrades by whether they can answer `BLOCKED` (a rule, or an attestation that lists rules) or only a family-scoped `PASS` (an attestation that lists no rule), and states how many projects have a rule or attestation in their last five minors and how many rules expire in the first six days of their validity span. The catalogue sentence in the README is generated from the same report.
- The beta tester guide, the release notes prose, and `custom-resources.md` no longer type coverage figures by hand; the `scan` description no longer says custom resources are not looked at; the README `scan` output shows the served-list wording the binary prints; the native-route count in the quickstart and the one-command-flow page is pinned to the registry by a test.
- `prufyx-maintainer release-notes --into FILE --check` compares the generated block of a file with its regeneration without writing.
- The sponsorship section now lists hello@prufyx.com as the contact address.


- README: a Coverage section whose numbers are generated by `scripts/readme-coverage.sh` (from `coverage report` and the support inventory; `--check` detects a stale block), the Kubernetes and CNCF rule scope stated precisely with implemented, internal and planned work separated, the `assess` cluster read disclosed, and CI advised to use `check --strict-exit`.
- README and the `scan` and quickstart guides now state how rules are
  established, which input permissions `check` and `scan` accept, what `scan`
  covers today and why it cannot yet answer PASS, and the date the rule counts
  were taken.
- THIRD-PARTY.md lists the Kubernetes-derived test fixtures with their
  upstream commits, and `LICENSES/` includes the Kubernetes Apache-2.0 text.

### Added (workflows)

- The knowledge publish workflow now verifies every new package with the oldest supported client before it uploads it (`cli/knowledge/oldest-supported-client.txt`). If that client cannot be built or refuses the package, the run fails and the feed keeps serving the last package. See `cli/docs/knowledge-publisher.md`.
- A daily `Knowledge publish self-check` workflow fetches the live knowledge feed, verifies it with the pinned root and opens one tracking issue when the feed is older than 8 days, its timestamp expires in under 5 days, the last successful `Knowledge publish` run is older than 8 days, or the feed is older than the newest knowledge merge. The weekly `Knowledge publish` run now always re-signs, so the timestamp expiry moves every week. See `cli/docs/knowledge-publisher.md`.
- The release workflow publishes `.deb` and `.rpm` packages of the `prufyx` CLI for linux amd64 and arm64, built with a pinned nfpm from the binary of the attested archive (checked byte for byte), listed in `SHA256SUMS` and covered by build provenance attestations.
- A release dry run now runs in CI on pull requests that touch the release workflow, its documentation or the files the packages carry: it executes the release build, package and checksum steps with a dry-run tag, with no secret, tag or upload, and checks the archives, a byte-identical rebuild, `.deb`/`.rpm` identical across two host names, the package binary against the archive binary, `SHA256SUMS` and the freshness gate.

- `prufyx plan`: plans a multi-hop upgrade as ordered stages (one per hop) with every blocker, gap and the reason a stage is not PASS. Evaluation is the same as `scan`; no stage is PASS yet (hop actions and node rolls are not checked), and `--to C=latest` is reported as not planned; `--to kubernetes=newest-covered` targets the newest release line the knowledge can evaluate (not the newest release). See `cli/docs/plan.md`.


- `.github/workflows/knowledge-publish.yml` signs the knowledge database on
  every knowledge change on `main` and weekly, and deploys it to GitHub Pages
  in a separate keyless job. It stays off until the repository variable
  `KNOWLEDGE_RELEASE_ENABLED` is `true`. Tag builds now check
  `KNOWLEDGE_ROOT_DIGEST`, when set, against the embedded root and pin.
  `knowledge-release.yml` is superseded and disabled. See
  `cli/docs/knowledge-publisher.md`.
- `prufyx scan`: a custom-resource project or a declared Helm chart is now planned over several hops when the knowledge holds a current reviewed upgrade-path policy for it (one hop per minor line with `sequential_minor`, as for Kubernetes). A rule for the whole `from -> to` pair is judged once, at the whole upgrade. An intermediate line is never passed unless a rule covers it. Without a policy the upgrade is still one direct hop, and a policy that is not current is a gap (`PATH_POLICY_NOT_CURRENT`).
- `prufyx scan`: when a hop family decided something (a PASS within the custom-resource version check, or a finding) on a component that has no rules, the headline and the "Read N documents" line no longer say "nothing could be evaluated" / "(nothing evaluated)". The headline now reads "UNKNOWN: no blocker in the checks that ran; ..." and the line says "(partially evaluated)". Verdicts, exit codes and JSON are unchanged. A scan where nothing ran keeps the old wording.

- `prufyx plan`: plans a multi-hop upgrade as ordered stages (one per hop) with every blocker, gap and the reason a stage is not PASS. Evaluation is the same as `scan`; no stage is PASS yet (hop actions and node rolls are not checked), and `--to C=latest` is reported as not planned. See `cli/docs/plan.md`.
- Tag builds now fail when the earliest `validUntil` over the embedded
  evidence (rules, project rules, line attestations, served-API lists, path
  policies, image and chart identity) is less than 30 days after the tagged
  commit's date, so a release never ships evidence that expires soon after it.
  `prufyx-maintainer release-freshness` prints that date; see
  `cli/docs/releasing.md`.

## 0.1.0-alpha.4 - 2026-09-07 (not published as a release)

### Added

- A focused `check cert-manager-values` command for three removed monitoring
  settings in the reviewed 1.20.3 → 1.21.1 transition. Reports include source
  identity, remediation, explicit schema-validation assumptions and local replay.
- Named `check prometheus-mode` output with human and JSON formats. Its scoped
  PASS exits 0; the legacy command retains aggregate exit 11.
- A single content-addressed source policy with complete selected tests,
  native Linux package gates and required vulnerability and secret scanning.

### Security

- Optional collection retains typed public component facts instead of private
  image references, and uses context pseudonyms that change between runs.
- Credential helper environment forwarding is explicit and bounded; ambient
  proxy settings require an explicit operator choice.
- Local values checks reject unsafe file types, permissive modes, oversized
  inputs, duplicate JSON keys and digest/replay mismatches.

### Scope

- The focused public entrypoint includes the two documented checks. Broad
  research commands are excluded from the selected source package.
- Both checks keep whole-upgrade aggregate UNKNOWN. Runtime upgrade testing,
  independently downloaded knowledge and broader transition coverage are planned.

## 0.1.0-alpha.3 - 2026-09-07 (not published as a release)

### Added

- A deterministic local assessment for one source-reviewed question: whether
  a declared Prometheus Agent/Server mode is preserved from `2.55.1` to
  `3.1.0` on the reviewed Linux `arm64/v8` image manifests.
- Scoped `PASS`, `ATTENTION`, and `UNKNOWN` results with source receipts,
  minimized input bindings, explicit omissions, and bounded next actions.
- A no-cluster synthetic example covering each scoped outcome while keeping
  synthetic evidence visibly non-authoritative.
- An opt-in, read-only kubeconfig collection path for a real current
  observation, with producer-bound mode and platform-image predicates.
- Community contribution, DCO 1.1, and private vulnerability-reporting
  guidance.

### Security

- Proposed workload files require an exact SHA-256 pin and private file mode.
- Synthetic current evidence is rejected by the real-observation authority
  path.
- Completed mode assessments always retain aggregate `UNKNOWN` and exit `11`.

### Known limitations

- Only Prometheus `2.55.1` to `3.1.0` and the exact reviewed Linux `arm64/v8`
  platform-manifest digests are supported.
- The result covers declared mode preservation only. Process startup, applied
  runtime state, data safety, remote write, rollback, and whole-upgrade
  compatibility are not evaluated.
- Release assets and artifact signatures are not claimed until the maintainer
  publishes them.

[Unreleased]: https://github.com/prufyx/prufyx/compare/v0.1.0-beta.4...main
[0.1.0-beta.4]: https://github.com/prufyx/prufyx/releases/tag/v0.1.0-beta.4
[0.1.0-beta.3]: https://github.com/prufyx/prufyx/releases/tag/v0.1.0-beta.3
[0.1.0-beta.2]: https://github.com/prufyx/prufyx/releases/tag/v0.1.0-beta.2
[0.1.0-beta.1]: https://github.com/prufyx/prufyx/releases/tag/v0.1.0-beta.1
[0.1.0-beta.0]: https://github.com/prufyx/prufyx/releases/tag/v0.1.0-beta.0

The two alpha version headings above name development milestones, not release
tags.
