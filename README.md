# Prufyx

**Deterministic upgrade checks for Kubernetes and CNCF projects.**

Prufyx checks a planned upgrade against upstream evidence and returns
`PASS`, `BLOCKED`, or `UNKNOWN`. Every rule cites the exact upstream commit,
file, and line range it relies on.

The code, the rules and their sources are open. Every rule names the exact
source lines it rests on, and programs check that those lines are there: before
a change is accepted and again every night. One person, the maintainer, answers
for the project. See [How rules are checked](#how-rules-are-checked).

<!-- basis-counts:begin -->
Of the 308 active rules shipped today, 262 with basis `reviewed`, 46 with basis `mechanical`. A `reviewed` rule was established by a person who read the cited upstream evidence. A `mechanical` rule was derived from upstream source by an extractor program that is re-run and checked before the rule is accepted; no person reviewed it rule by rule. The 409 release-line attestations and served-API lists are separate records: 409 with basis `mechanical`.
<!-- basis-counts:end -->

For rules marked `reviewed`, the cited source was checked in our own process, mostly by automated programs. We cannot show for each rule that a person read it. Where the paragraph above says otherwise, this sentence is right.

Only `mechanical` rules record how they were established; a rule that records
nothing counts as `reviewed`. You can limit a `scan` to one basis (by default `scan` uses every
basis except `lead`; `--require-basis reviewed` keeps only rules with the mark
reviewed). Prufyx evaluates locally and offline, uploads nothing, and a
deterministic engine computes every verdict: no model runs on your machine. The
form `compare --before DIR --after DIR` is not offline: it runs `helm` and
`kustomize` (or `kubectl kustomize`) from your PATH, and `helm` downloads the
chart. When the evidence does not decide the question, the answer is `UNKNOWN`,
not a guess.

> **Status: public beta (pre-release), `v0.1.0-beta.4`.** Published builds are
> on the [releases page](https://github.com/prufyx/prufyx/releases). The binary
> carries embedded, time-limited knowledge, and `prufyx db update` fetches the
> official signed feed. A build that cannot read the feed says so and keeps its
> embedded knowledge. Results are scoped findings, not a guarantee that a whole
> upgrade is safe.

## See it in a minute

Install the `v0.1.0-beta.4` release for Linux amd64 (the tag is pinned; the
checksum is verified before anything is unpacked), then scan the example:

```sh
v=v0.1.0-beta.4; f=prufyx_${v}_linux_amd64.tar.gz; u=https://github.com/prufyx/prufyx/releases/download/$v; curl -fsSLO $u/$f && curl -fsSL $u/SHA256SUMS | grep " $f\$" | sha256sum -c - && tar xzf $f && mkdir -p ~/.local/bin && install prufyx_${v}_linux_amd64/prufyx ~/.local/bin/
export PATH="$HOME/.local/bin:$PATH"
git clone --depth 1 https://github.com/prufyx/prufyx.git
cd prufyx/examples/cronjob && chmod 600 prufyx.yaml rendered.yaml
prufyx scan
```

`prufyx scan` refuses input files that other users can write, hence the
`chmod`. On a clean container the install took 5 seconds. Real output (exit
`10`; two lines are left out: the `evaluated at` line, with a timestamp and
digests, and the last line on standard error, which names the knowledge source):

```
BLOCKED: 1 problem must be fixed; 2 areas were not checked

kubernetes 1.24.0 -> 1.25.0: 1 hop (path policy sequential_minor)
  1.24.0 -> 1.25.0   Kubernetes 1.25 stops serving CronJob through batch/v1beta1
                     rendered.yaml:1  CronJob nightly-report
                     fix: Migrate the named CronJob manifests to batch/v1. Reassess the complete target apply set. Validate admission, CRDs, stored objects, runtime clients, and API-server configuration separately.

NOT CHECKED (2)
  kubernetes   1 manifest(s) use API versions not in the Kubernetes 1.25 served list, stable (GA) versions only - check those API versions against the Kubernetes 1.25 API reference by hand
  kubernetes 1.24.0 -> 1.25.0   the kubelet version skew of this step is not checked: the lowest kubelet version is not declared - add --kubelet-version-min X.Y.Z (and --kubelet-version-max for a mixed fleet) or minimumKubeletVersion in prufyx.yaml; declare only what is true

Read 1 document over 1 hop; 1 of 1 component has rules (partially evaluated). 6 checks passed (--show-passes).
Scope limits: node and kubelet version skew not evaluated; Kubernetes: only API versions in the supplied manifests are evaluated; live cluster objects, CRDs, stored versions, admission and component configuration are not.
Evidence: every finding cites pinned upstream source (--verbose). No network used.
```

`prufyx.yaml` is your own scan file (the versions and declarations you state, never filled in by Prufyx), not a file for project maintainers.

Coverage is partial: only some catalogued projects have rules, and a project without rules answers `UNKNOWN` (`prufyx catalog cncf` lists which).

## Try it and tell us

Tried Prufyx on a real upgrade plan, or want to? Open a
[try-out issue](https://github.com/prufyx/prufyx/issues/new?template=try-out.yml)
with the versions involved, what you ran, what you expected and what happened.
Use versions only: no cluster data, no Secrets, no credentials. Coverage is
partial and growing, and an `UNKNOWN` answer is useful feedback.

- Wrong verdict: [beta wrong answer](https://github.com/prufyx/prufyx/issues/new?template=beta-wrong-answer.yml).
- Project missing: [project source issue form](https://github.com/prufyx/prufyx/issues/new?template=project-knowledge.yml).
- Maintain a project: see [For project maintainers](docs/maintainers.md).
- Security reports and private questions: see [SECURITY.md](SECURITY.md); do not open a public issue for vulnerabilities.

## Quickstart

Requires Go 1.26 (release builds use 1.26.10; see CONTRIBUTING.md).

**1. Build.**

```sh
git clone https://github.com/prufyx/prufyx.git
cd prufyx/cli
mkdir -p "$HOME/.local/bin"
go build -buildvcs=false -o "$HOME/.local/bin/prufyx" ./cmd/prufyx-community
export PATH="$HOME/.local/bin:$PATH"
```

**2. Scan your rendered manifests.** `scan` is the command to start with: it
reads manifests, says first whether the upgrade is blocked, and for every
problem names the file, line, object and fix. This example creates a small
manifest file with a CronJob that Kubernetes 1.25 no longer serves. With your
own chart, render it first (`helm template my-release ./chart > rendered.yaml`;
`kustomize build` works too) and keep the file owner-only.

```sh
mkdir -p /tmp/prufyx-demo && cd /tmp/prufyx-demo
cat > rendered.yaml <<'YAML'
apiVersion: batch/v1beta1
kind: CronJob
metadata:
  name: nightly-report
  namespace: default
spec:
  schedule: "0 2 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: report
              image: example/report:1.0
          restartPolicy: OnFailure
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: report-settings
  namespace: default
data:
  mode: nightly
YAML
chmod 600 rendered.yaml
prufyx scan rendered.yaml --from kubernetes=1.24.0 --to kubernetes=1.25.0
```

Real output (exit `11`; the last line of the report, which carries a
timestamp and digests, is left out here):

```
UNKNOWN: manifests use API versions the target does not serve; migrate them before upgrading (5 other areas were not checked)

kubernetes 1.24.0 -> 1.25.0: 1 hop (path policy sequential_minor)

NOT CHECKED (6)
  kubernetes   1 manifest(s) use API versions not in the Kubernetes 1.25 served list, stable (GA) versions only - check those API versions against the Kubernetes 1.25 API reference by hand
  kubernetes   1 manifest(s) use API versions Kubernetes 1.25 does not serve, removed on a line this upgrade enters - no reviewed rule decided them; migrate them to a served API version before upgrading, and the gaps for the step that enters the line say why
  kubernetes   it is not declared that these manifests are applied to the target kubernetes API - if they are, add targetApplyRequired: true to prufyx.yaml or pass --target-api-apply-required
  kubernetes   the kubernetes distribution is not declared - for upstream builds, add distribution: official_upstream to prufyx.yaml or pass --distribution official_upstream
  kubernetes   the kubernetes manifests are not declared to be the complete set you apply - if they are, add resourceScopeComplete: true to prufyx.yaml or pass --resource-scope-complete
  kubernetes 1.24.0 -> 1.25.0   the kubelet version skew of this step is not checked: the lowest kubelet version is not declared - add --kubelet-version-min X.Y.Z (and --kubelet-version-max for a mixed fleet) or minimumKubeletVersion in prufyx.yaml; declare only what is true

Read 2 documents over 1 hop; 1 of 1 component has rules (partially evaluated).
Scope limits: node and kubelet version skew not evaluated; Kubernetes: only API versions in the supplied manifests are evaluated; live cluster objects, CRDs, stored versions, admission and component configuration are not.
Evidence: every finding cites pinned upstream source (--verbose). No network used.
```

The first line is the answer: `UNKNOWN` is not a pass. The six entries under
`NOT CHECKED` say what is missing. Four of them are facts only you can state
(see [declarations](cli/docs/declarations.md)).

**3. Declare what is true, run again.** If `rendered.yaml` is every manifest you
apply, it is applied to the target API, and the cluster runs upstream
Kubernetes, say so:

```sh
prufyx scan rendered.yaml --from kubernetes=1.24.0 --to kubernetes=1.25.0 \
  --distribution official_upstream \
  --resource-scope-complete \
  --target-api-apply-required
```

Real output (exit `10`):

```
BLOCKED: 1 problem must be fixed; 2 areas were not checked

kubernetes 1.24.0 -> 1.25.0: 1 hop (path policy sequential_minor)
  1.24.0 -> 1.25.0   Kubernetes 1.25 stops serving CronJob through batch/v1beta1
                     rendered.yaml:1  CronJob default/nightly-report
                     fix: Migrate the named CronJob manifests to batch/v1. Reassess the complete target apply set. Validate admission, CRDs, stored objects, runtime clients, and API-server configuration separately.

NOT CHECKED (2)
  kubernetes   1 manifest(s) use API versions not in the Kubernetes 1.25 served list, stable (GA) versions only - check those API versions against the Kubernetes 1.25 API reference by hand
  kubernetes 1.24.0 -> 1.25.0   the kubelet version skew of this step is not checked: the lowest kubelet version is not declared - add --kubelet-version-min X.Y.Z (and --kubelet-version-max for a mixed fleet) or minimumKubeletVersion in prufyx.yaml; declare only what is true

Read 2 documents over 1 hop; 1 of 1 component has rules (partially evaluated). 6 checks passed (--show-passes).
Scope limits: node and kubelet version skew not evaluated; Kubernetes: only API versions in the supplied manifests are evaluated; live cluster objects, CRDs, stored versions, admission and component configuration are not.
Evidence: every finding cites pinned upstream source (--verbose). No network used.
```

`BLOCKED` names the problem, where it is, and the fix. Fix it, run the same
command again. The `NOT CHECKED` entries that remain are not a failure of the
command: the reviewed list of the API versions Kubernetes 1.25 serves holds
stable (GA) versions only, so a manifest that uses an API version outside it is
listed as not checked rather than passed, and no kubelet version was declared
(add `--kubelet-version-min` with the version your nodes run). Put the
declarations in a `prufyx.yaml` to stop typing them (see
[scan-config.md](cli/docs/scan-config.md)).

**Several hops or several components?** `prufyx plan` takes the inputs of `scan` and its flags, except that it refuses `--fail-on` and takes `--format human`, `json` or `markdown` only, and prints the whole route as ordered stages, one per hop, with each stage's blockers, gaps and the reason it is not `PASS`. Today no stage is `PASS`: hop actions and node rolls are not checked yet. See [plan.md](cli/docs/plan.md).

From the repository root, try a synthetic multi-component example. The [sample manifests](examples/multi-hop/rendered.yaml) are scan fixtures, not deployable resources. Copy them to an owner-only file and run:

```sh
demo_dir=$(mktemp -d)
cp examples/multi-hop/rendered.yaml "$demo_dir/rendered.yaml"
chmod 600 "$demo_dir/rendered.yaml"
prufyx plan "$demo_dir/rendered.yaml" \
  --from kubernetes=1.24.17 --to kubernetes=1.26.0 \
  --from cilium=1.19.0 --to cilium=1.20.0 \
  --from crossplane=1.20.0 --to crossplane=2.0.0 \
  --distribution official_upstream --resource-scope-complete \
  --target-api-apply-required --format json
```

The declarations describe this synthetic apply set, not your environment. In a
local development run evaluated at `2026-11-03T00:00:00Z` with embedded
knowledge revision `cncf-2026-09-13.8`, the plan returned `BLOCKED` (exit `10`): three stages were `BLOCKED` and one
was `UNKNOWN`. It showed two required Kubernetes hops and inferred the Cilium
and Crossplane order; verify that order before upgrading. The three findings
cite upstream sources, and each of the four stages includes hop input and
engine contract digests. Those evidence fields require a build containing the
staged evidence changes. This example does not check a live environment, hop
actions or node rolls. Results can change with the binary and knowledge used.

**From an old release to a much newer one.** The [old-to-latest example](examples/old-to-latest/rendered.yaml) is a synthetic apply set that uses only API versions Kubernetes 1.37 still serves. It shows what `plan` prints for a long route. Copy it to an owner-only file first, as above:

```sh
prufyx plan "$demo_dir/rendered.yaml" \
  --from kubernetes=1.29.15 --to kubernetes=1.36.0 \
  --distribution official_upstream --resource-scope-complete --target-api-apply-required
```

With embedded knowledge revision `cncf-2026-09-13.8`, the plan prints seven stages, 1.29.15 to 1.30 through 1.35 to 1.36.0. Every stage is `PARTIAL` with a `DECLARATION_MISSING` gap, as no kubelet version is declared. Every stage has verdict `UNKNOWN`, and the plan verdict is `UNKNOWN` (exit `11`). It is not a whole-upgrade `PASS`: CRD stored-version migrations and similar hop actions are not checked, and node rolls are not planned. `--resource-scope-complete` and `--target-api-apply-required` declare that the manifests are the complete apply set.

`--kubelet-version-min` declares, it does not observe, the lowest kubelet version that runs now; declare only what is true. A kubelet is never newer than the API server and at most three minor lines older, so a version on a newer minor than `--from` never passes, and no one version fits every hop from 1.29 to 1.37. With `--to kubernetes=newest-covered` and `--kubelet-version-min 1.29.15` the plan resolves 1.37.0 and is `BLOCKED` (exit `10`). Plan the route in legs and roll the nodes between them yourself: `--from kubernetes=1.32.0 --to kubernetes=1.34.0 --kubelet-version-min 1.32.0` prints two stages, `--from kubernetes=1.34.0 --to kubernetes=1.36.0 --kubelet-version-min 1.34.0` two more, and `--from kubernetes=1.36.0 --to kubernetes=newest-covered --kubelet-version-min 1.36.0` the last one to 1.37.0, all `COVERED`, still `UNKNOWN`. A leg of three minor versions leaves the kubelet three behind its last step, which is `UNKNOWN`: the version-skew policy allows that as a skew but asks for two before the API server is upgraded.

**Never add a declaration flag that is not true.** Prufyx does not default any
of them, because a false one turns `UNKNOWN` into an answer the evidence does
not support.

### What the exit code means

| Exit | Meaning |
| --- | --- |
| `0` | `scan`: `PASS FOR THE DECLARED SCOPE`. `check`: the checked rules passed, nothing more. |
| `10` | `BLOCKED`: a rule matched your input. |
| `11` | `UNKNOWN`: the evidence did not decide. Not a pass. |
| `2` / `3` | Input not accepted / integrity failure. |

`check` exit `0` is a scoped pass: add `--strict-exit` in CI, so it exits `14`.
Full meanings: [verdicts](cli/docs/verdicts.md) and [exit codes](cli/docs/exit-codes.md).
In CI, `scan` gates on its exit code. `--fail-on blocked` makes an `UNKNOWN`
scan exit `0`, except when the report has a gap `API_VERSION_NOT_SERVED` or
`REMOVED_IN_TARGET`, when a template document or file is not read, or when
nothing of the input was read or checked; that `0` is not a pass, so use it
knowingly.

### More examples

All of these run as written after step 2 (same directory).

Scan from standard input, for example straight from a render step (replace
`cat rendered.yaml` with `helm template my-release ./chart`):

```sh
cat rendered.yaml | prufyx scan - \
  --from kubernetes=1.24.0 --to kubernetes=1.25.0 \
  --distribution official_upstream --resource-scope-complete --target-api-apply-required
```

A markdown report for a pull request comment or ticket (`--format` also takes
`json`, `sarif` and `csv`). It carries the file paths and the object names
unless `--redact` is passed, and the GitHub Action writes it to the job summary
with `redact` false by default; the job summary is visible to whoever can read
the workflow run:

```sh
prufyx scan rendered.yaml --from kubernetes=1.24.0 --to kubernetes=1.25.0 \
  --distribution official_upstream --resource-scope-complete --target-api-apply-required \
  --format markdown > report.md
```

A project config with `check`. `scan` reads Kubernetes manifests; for another
project's configuration use `check`. Example: cert-manager Helm values (a
config file, owner-only):

```sh
echo '{"prometheus":{"servicemonitor":{"path":"/custom"}}}' > values.json
chmod 600 values.json
prufyx check cert-manager-values --from 1.20.3 --to 1.21.1 --values values.json
```

The first lines of the real output (exit `10`; the rest lists the pinned
sources):

```
cert-manager removed monitor values: BLOCKED
claim: CERT_MANAGER_REMOVED_MONITOR_VALUE_PRESENT
reason: the exact proposed values contain a curated key rejected by the target chart schema
matched curated paths: prometheus.servicemonitor.path
values digest: sha256:6fbf9de30d9b79c9e77974bf5c4dd0cb46355ff556e4226a0957cfb4664c683f
```

`prufyx catalog checks --project NAME` lists the checks and the exact command
and input each one reads; the [community checks reference](cli/docs/community-checks.md)
documents every input.

Triage a live cluster with `assess`. This one reads a cluster (read-only,
through kubectl), so it is not part of the copy-paste sequence above. The
kubeconfig must be a regular file owned by you, readable by you alone and with
a single link, and neither it nor a directory of its path may be a symbolic
link; a file of mode `0644` is refused. **Put all flags before the context
name**: anything after it is taken as another context.

```sh
prufyx assess --kubeconfig "$HOME/.kube/config" --acknowledge-kubeconfig-exec-risk \
  --format json my-context
```

Without `--scope-input`, `assess` does not give a verdict (exit `0` is not a pass). It lists which checks apply to what it found
and what each still needs from you. See [one-command flow](cli/docs/one-command-flow.md).

The longer [quickstart guide](cli/docs/quickstart.md) walks through `check`
on the same manifest, with the upstream source citation of each finding.

Run `prufyx` for a short command overview and `prufyx <command> help` for one
command's details. Help text is coloured only on a terminal; `NO_COLOR` or
`PRUFYX_COLOR=never` turns it off and `PRUFYX_COLOR=always` forces it on (see
the quickstart guide). Reports are never coloured.

## What the verdicts mean

- `BLOCKED`: your input matches a rule condition the target release
  enforces. The output names the fix. Exit `10`.
- `UNKNOWN`: the evidence does not decide. Never read it as a pass. Exit `11`.
- `PASS`: the checked rules passed for that scope. It is not a whole-upgrade
  certificate. `scan` exit `0` means the declared scope is complete; `check`
  exit `0` means only the checked rules passed (use `--strict-exit` in CI, exit
  `14`).

The page [what the verdicts mean](cli/docs/verdicts.md) gives, for each answer,
what it means, what it does not mean and what to do. The single exit-code table
is [exit codes](cli/docs/exit-codes.md). What each declaration flag asserts is in
[declarations](cli/docs/declarations.md).

A rule applies to the exact cited version pair, or to a version range only
where the cited evidence states that range. Outside it, the result is
`UNKNOWN`.

## Beta

This tree is prepared as the beta pre-release `v0.1.0-beta.4`; published builds
are on the [releases page](https://github.com/prufyx/prufyx/releases). Read the
[beta tester guide](cli/docs/beta-tester-guide.md) for install and
verification, the main commands and how to report a wrong answer, and the
[release notes](cli/docs/release-notes-v0.1.0-beta.4.md) for what a build
contains and its known limits. The coverage figures live in the generated block
below, not in the guide. A beta result is a scoped finding, never a whole-upgrade
certificate.

## What is covered

The [generated support inventory](cli/docs/community-support-inventory.md)
is the authoritative list of checks. A check covers exact cited versions;
the numbers below separate how many rules exist from how much of the recent
upgrade surface they decide.

Catalogued is not the same as decided.

<!-- crd-catalogue:begin -->
A project is catalogued when it has a reviewed custom-resource target (118 projects: 50 of the CNCF landscape catalog, 68 of the community catalog). It is decided only for the upgrades that a rule or line attestation covers for the whole release-line pair (A or B in the table below). Of the 68 community-catalog projects, 21 hold a published rule or current line attestation for the CRD version family and 47 hold none.
<!-- crd-catalogue:end -->

For a community-catalog project without data in the embedded knowledge, `scan`
and `plan` answer `UNKNOWN` (exit `11`): nothing about it was checked. The
generated sentence above counts the community projects that hold CRD knowledge.

## How rules are checked

Each rule cites its source. For rules marked reviewed, the cited source was
checked in our own process, mostly by automated programs; we cannot show for
each rule that a person read it. For rules marked mechanical, a program derived
the rule from the cited source, and the gate derives it again before the rule is
accepted.

The maintainer signs reviewed and onboarded changes; the signature approves the
exact content and does not say that every source was read by the signer.
Changes derived by a program, such as renewals of mechanical data, enter
without a signature.

Correction of 2026-12-23: until then this README and our first page said that a
person read the evidence of every rule marked reviewed. Our records do not show
that, so the words were changed. One sentence above is written by our own
generator and still says the old thing; it will be corrected in a later release.

## How we verify

Two sorts of evidence stand behind a rule. Only the first is part of any
verdict today.

**Rules derived from upstream source.** Every rule cites the exact upstream
commit, file and line range it comes from. A rule can record its basis, how it
was established. Today only the mechanical rules do; a rule without a recorded
basis counts as `reviewed`. Basis `reviewed` means the cited source was checked in our
own process, mostly by automated programs; we cannot show for each rule that a
person read it.
Basis `mechanical` means an extractor program derived the rule from the
upstream source, and the extraction is re-run and checked. The counts at the
top of this page say how many shipped rules carry each basis. A model never
publishes a fact and never authorizes a `PASS`. `UNKNOWN` is a valid result:
where no cited evidence decides, the answer says so.

**Upgrade tests on test clusters: in progress, first projects: argo-cd,
external-dns, velero, keda.** The plan is to install the exact starting version
on a disposable test cluster, upgrade it version by version, and record and
sign every result. No test records are published yet, and no
reproduced-test result is part of any verdict today. These are test clusters,
not production fidelity: a passing test record will show what happened on a
test cluster and will not certify an upgrade of yours.

## Coverage

<!-- coverage:begin -->
Generated on 2026-12-24 by `scripts/readme-coverage.sh` (do not edit this block by hand). 9 projects were appended to the snapshot with their own capture dates; the date clock of the block is 2026-12-23 (the later of the snapshot's evaluation date and every capture date). The block is evaluated at 2026-12-24T03:44:00Z, the time of the newest line attestation or rule review, which is later than the date clock above.

| Executable rules | Count |
| --- | --- |
| CNCF source rules, active | 257 across 53 projects (15 withdrawn, not used) |
| Rules for further, non-CNCF projects | 51 across 10 projects |
| Projects with at least one executable check (a rule, a named check or a profile; says nothing about which upgrades it decides) | 67 |
| Projects with a rule or attestation that decides at least one of their last five minor upgrades (A, B or S below) | 54 of 258 |
| Projects catalogued with retained public sources | 58 (12 of them source-only, no check) |
| Projects with reviewed CRD targets (a reviewed `crd.custom_resource_versions` target) | 118 |
| Projects with a published CRD rule or line attestation | 48 |

Version-coverage by form, over the last five minor upgrades of each of the 258 CNCF-catalog projects of the snapshot (1216 upgrades between consecutive release lines). Each upgrade is counted once, under its strongest form, in this order: A/B decided, then k8s served-API, then S, then L, then G. Only A/B is called decided: a valid rule or attestation covers every version of both release lines. k8s served-API is an answer from the Kubernetes served-API family alone. S is a rule for one exact version pair only. L is listed, not judged: the change is listed, the answer is ATTENTION, never PASS. G is a gap, with its reason. There is no total over the forms.

Decided (A or B): 114 of 1216 upgrades. Of all upgrades, 1061 belong to 221 projects whose release list is known but that have no A/B decided upgrade. 5 of the 1216 upgrades are Kubernetes served-API checks, counted separately.

Projects with an answer of any form (A/B, k8s served-API, S or L): 56 of 258 in the fleet; 10 of 18 in the community group, which is marked in the table and outside the release-line fleet.

<details>
<summary>Per project: A/B decided, k8s served-API, S, L listed not judged, G gap with reason</summary>

| Project | Group | Upgrades | A/B decided | k8s served-API | S exact-pair rule | L listed, not judged | G gap | G reason |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| aeraki-mesh | release-line fleet | 4 | 0 | 0 | 0 | 0 | 4 | NO_RULE_OR_ATTESTATION |
| agones | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| akri | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| antrea | release-line fleet | 5 | 3 | 0 | 0 | 0 | 2 | NOT_DECIDED_FOR_THIS_PAIR |
| apicurio-registry | release-line fleet | 4 | 0 | 0 | 0 | 0 | 4 | NO_RULE_OR_ATTESTATION |
| argo-cd | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| argo-workflows | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| armada | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| artifact-hub | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| athenz | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| atlantis | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| backstage | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| bank-vaults | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| bfe | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| bootc | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| bpfman | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| brigade | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| buildpacks | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NOT_DECIDED_FOR_THIS_PAIR |
| cadence-workflow | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| calico | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| capsule | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| carina | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| cartography | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| carvel | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| cdk-for-kubernetes-cdk8s | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| cedar | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| cert-manager | release-line fleet | 5 | 4 | 0 | 0 | 0 | 1 | NOT_DECIDED_FOR_THIS_PAIR |
| chaos-mesh | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| chaosblade | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| cilium | release-line fleet | 5 | 2 | 0 | 0 | 0 | 3 | NOT_DECIDED_FOR_THIS_PAIR |
| cloud-custodian | release-line fleet | 5 | 0 | 0 | 2 | 0 | 3 | NOT_DECIDED_FOR_THIS_PAIR |
| cloudevents | release-line fleet | 0 | 0 | 0 | 0 | 0 | 0 | - |
| cloudnativepg | release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| cluster-autoscaler | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| clusternet | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| clusterpedia | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| composefs | release-line fleet | 1 | 0 | 0 | 0 | 0 | 1 | NO_RULE_OR_ATTESTATION |
| confidential-containers | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| connect-rpc | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| container-network-interface-cni | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NOT_DECIDED_FOR_THIS_PAIR |
| container2wasm | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| containerd | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| containerssh | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| contour | release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| copa | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| coredns | release-line fleet | 5 | 0 | 0 | 1 | 4 | 0 | - |
| cortex | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| cozystack | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| cri-o | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| crossplane | release-line fleet | 5 | 2 | 0 | 0 | 0 | 3 | NOT_DECIDED_FOR_THIS_PAIR |
| cubefs | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| curve | release-line fleet | 2 | 0 | 0 | 0 | 0 | 2 | NO_RULE_OR_ATTESTATION |
| curvine | release-line fleet | 1 | 0 | 0 | 0 | 0 | 1 | NO_RULE_OR_ATTESTATION |
| dalec | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| dapr | release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| devfile | release-line fleet | 3 | 0 | 0 | 0 | 0 | 3 | NO_RULE_OR_ATTESTATION |
| devspace | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| devstream | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| dex | release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| distribution | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| dragonfly | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NOT_DECIDED_FOR_THIS_PAIR |
| drasi | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| easegress | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| elasticsearch | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| emissary-ingress | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| envoy | release-line fleet | 5 | 4 | 0 | 1 | 0 | 0 | - |
| eraser | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| etcd | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| external-dns | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| external-secrets | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| fabedge | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| falco | release-line fleet | 5 | 4 | 0 | 1 | 0 | 0 | - |
| fluent-bit | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| fluentd | release-line fleet | 5 | 0 | 0 | 3 | 1 | 1 | NOT_DECIDED_FOR_THIS_PAIR |
| fluid | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| flux | release-line fleet | 5 | 0 | 0 | 2 | 0 | 3 | NOT_DECIDED_FOR_THIS_PAIR |
| fonio | release-line fleet | 0 | 0 | 0 | 0 | 0 | 0 | - |
| grafana | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| grpc | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| hami | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| harbor | release-line fleet | 5 | 3 | 0 | 1 | 0 | 1 | NOT_DECIDED_FOR_THIS_PAIR |
| headlamp | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| helm | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NOT_DECIDED_FOR_THIS_PAIR |
| hexa | release-line fleet | 3 | 0 | 0 | 0 | 0 | 3 | NO_RULE_OR_ATTESTATION |
| higress | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| holmesgpt | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| hwameistor | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| hyperlight | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| in-toto | release-line fleet | 5 | 0 | 0 | 0 | 4 | 1 | NOT_DECIDED_FOR_THIS_PAIR |
| inclavare-containers | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| ingress-nginx | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| inspektor-gadget | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| interlink | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| istio | release-line fleet | 5 | 3 | 0 | 0 | 0 | 2 | NOT_DECIDED_FOR_THIS_PAIR |
| jaeger | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| k0s | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| k3s | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| k8gb | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| k8sgpt | release-line fleet | 4 | 0 | 0 | 0 | 0 | 4 | NO_RULE_OR_ATTESTATION |
| k8up | release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| kagent | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kai-scheduler | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kairos | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kaito | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kanister | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| karmada | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| kbind | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kcl | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kcp | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| keda | release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| kepler | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| keptn | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| keycloak | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NOT_DECIDED_FOR_THIS_PAIR |
| keylime | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kgateway | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kibana | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kitops | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kmesh | release-line fleet | 5 | 2 | 0 | 0 | 0 | 3 | NOT_DECIDED_FOR_THIS_PAIR |
| knative | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NOT_DECIDED_FOR_THIS_PAIR |
| ko | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| konveyor | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| koordinator | release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| kpt | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| krator | release-line fleet | 3 | 0 | 0 | 0 | 0 | 3 | NO_RULE_OR_ATTESTATION |
| krkn | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| krustlet | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kserve | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kuadrant | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kuasar | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kube-burner | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kube-ovn | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kube-rs | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kube-state-metrics | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kube-vip | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kubean | release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| kubearmor | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kubeclipper | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kubedl | release-line fleet | 4 | 0 | 0 | 0 | 0 | 4 | NO_RULE_OR_ATTESTATION |
| kubeedge | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| kubeelasti | release-line fleet | 0 | 0 | 0 | 0 | 0 | 0 | - |
| kubefleet | release-line fleet | 3 | 0 | 0 | 0 | 0 | 3 | NO_RULE_OR_ATTESTATION |
| kubeflow | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NOT_DECIDED_FOR_THIS_PAIR |
| kuberhealthy | release-line fleet | 5 | 3 | 0 | 0 | 0 | 2 | NOT_DECIDED_FOR_THIS_PAIR |
| kubernetes | release-line fleet | 5 | 0 | 5 | 0 | 0 | 0 | - |
| kubescape | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kubestellar | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kubevela | release-line fleet | 5 | 1 | 0 | 0 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| kubevirt | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| kubewarden | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kudo | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kuma | release-line fleet | 5 | 4 | 0 | 0 | 0 | 1 | NOT_DECIDED_FOR_THIS_PAIR |
| kured | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kusionstack | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kyverno | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| lima | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| linkerd | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NOT_DECIDED_FOR_THIS_PAIR |
| litmus | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| llm-d | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| logging-operator-kube-logging | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| loki | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| longhorn | release-line fleet | 5 | 3 | 0 | 0 | 0 | 2 | NOT_DECIDED_FOR_THIS_PAIR |
| loxilb | release-line fleet | 1 | 0 | 0 | 0 | 0 | 1 | NO_RULE_OR_ATTESTATION |
| merbridge | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| meshery | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| metal3-io | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| metallb | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| metrics-server | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| microcks | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| modelpack | release-line fleet | 0 | 0 | 0 | 0 | 0 | 0 | - |
| nats | release-line fleet | 5 | 2 | 0 | 2 | 0 | 1 | NOT_DECIDED_FOR_THIS_PAIR |
| network-service-mesh | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| nmstate | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| nocalhost | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| notary-project | release-line fleet | 3 | 0 | 0 | 0 | 0 | 3 | NO_RULE_OR_ATTESTATION |
| oauth2-proxy | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| opa | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| open-cluster-management | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| open-policy-containers | release-line fleet | 4 | 0 | 0 | 0 | 0 | 4 | NO_RULE_OR_ATTESTATION |
| open-service-mesh | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| open-workflow-specification | release-line fleet | 2 | 0 | 0 | 0 | 0 | 2 | NO_RULE_OR_ATTESTATION |
| openchoreo | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| opencost | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NOT_DECIDED_FOR_THIS_PAIR |
| openebs | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| openelb | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| openeverest | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| openfeature | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| openfga | release-line fleet | 5 | 0 | 0 | 0 | 4 | 1 | NOT_DECIDED_FOR_THIS_PAIR |
| openfunction | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| opengemini | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| openkruise | release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| openmetrics | release-line fleet | 0 | 0 | 0 | 0 | 0 | 0 | - |
| opentelemetry | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NOT_DECIDED_FOR_THIS_PAIR |
| opentofu | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| opentracing | release-line fleet | 4 | 0 | 0 | 0 | 0 | 4 | NO_RULE_OR_ATTESTATION |
| openyurt | release-line fleet | 5 | 3 | 0 | 0 | 0 | 2 | NOT_DECIDED_FOR_THIS_PAIR |
| operator-framework | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| oras | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| oscal-compass | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| ovn-kubernetes | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| oxia | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| paralus | release-line fleet | 2 | 0 | 0 | 0 | 0 | 2 | NO_RULE_OR_ATTESTATION |
| parsec | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| perses | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| pipecd | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| piraeus-datastore | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| podman-container-tools | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| podman-desktop | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| porter | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| pravega | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| prometheus | release-line fleet | 5 | 0 | 0 | 1 | 2 | 2 | NOT_DECIDED_FOR_THIS_PAIR |
| radius | release-line fleet | 5 | 4 | 0 | 0 | 0 | 1 | NOT_DECIDED_FOR_THIS_PAIR |
| ratify | release-line fleet | 4 | 0 | 0 | 0 | 0 | 4 | NO_RULE_OR_ATTESTATION |
| rkt | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| rook | release-line fleet | 5 | 1 | 0 | 1 | 0 | 3 | NOT_DECIDED_FOR_THIS_PAIR |
| runme-notebooks | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| schemahero | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| score | release-line fleet | 3 | 0 | 0 | 0 | 0 | 3 | NO_RULE_OR_ATTESTATION |
| sealer | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| sermant | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| serverless-devs | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| service-mesh-interface-smi | release-line fleet | 2 | 0 | 0 | 0 | 0 | 2 | NO_RULE_OR_ATTESTATION |
| service-mesh-performance | release-line fleet | 4 | 0 | 0 | 0 | 0 | 4 | NO_RULE_OR_ATTESTATION |
| shipwright | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| slimfaas | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| slimtoolkit | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| sops | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| spiderpool | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| spin | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| spinkube | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| spire | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| stacker | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| strimzi | release-line fleet | 5 | 4 | 0 | 0 | 0 | 1 | NOT_DECIDED_FOR_THIS_PAIR |
| submariner | release-line fleet | 5 | 3 | 0 | 0 | 0 | 2 | NOT_DECIDED_FOR_THIS_PAIR |
| superedge | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| tekton | release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| telepresence | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| teller | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| thanos | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| the-update-framework-tuf | release-line fleet | 5 | 0 | 0 | 1 | 1 | 3 | NOT_DECIDED_FOR_THIS_PAIR |
| tikv | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| tinkerbell | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| tokenetes | release-line fleet | 0 | 0 | 0 | 0 | 0 | 0 | - |
| traefik | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| tremor | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| trickster | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| urunc | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| velero | release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| vineyard | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| virtual-kubelet | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| visual-studio-code-kubernetes-tools | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| vitess | release-line fleet | 5 | 0 | 0 | 1 | 0 | 4 | NOT_DECIDED_FOR_THIS_PAIR |
| volcano | release-line fleet | 5 | 4 | 0 | 0 | 0 | 1 | NOT_DECIDED_FOR_THIS_PAIR |
| wasmcloud | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| wasmedge-runtime | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| werf | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| xline | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| youki | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| zot | release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| burrito (community) | community, outside the release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| chaosblade-operator (community) | community, outside the release-line fleet | 5 | 4 | 0 | 0 | 0 | 1 | NOT_DECIDED_FOR_THIS_PAIR |
| cluster-api (community) | community, outside the release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| eck-operator (community) | community, outside the release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| furiko (community) | community, outside the release-line fleet | 3 | 3 | 0 | 0 | 0 | 0 | - |
| gateway-api (community) | community, outside the release-line fleet | 5 | 2 | 0 | 0 | 0 | 3 | NOT_DECIDED_FOR_THIS_PAIR |
| github-actions-runner-operator (community) | community, outside the release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| k8s-cleaner (community) | community, outside the release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| kong-ingress-controller (community) | community, outside the release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| kubemod (community) | community, outside the release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| kueue (community) | community, outside the release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| mongodb-kubernetes (community) | community, outside the release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| movetokube-postgres-operator (community) | community, outside the release-line fleet | 5 | 4 | 0 | 0 | 0 | 1 | NOT_DECIDED_FOR_THIS_PAIR |
| node-feature-discovery (community) | community, outside the release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| ollama-operator (community) | community, outside the release-line fleet | 5 | 5 | 0 | 0 | 0 | 0 | - |
| percona-postgresql-operator (community) | community, outside the release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| prometheus-operator (community) | community, outside the release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |
| rancher (community) | community, outside the release-line fleet | 5 | 0 | 0 | 0 | 0 | 5 | NO_RULE_OR_ATTESTATION |

</details>

Kubernetes: 63 valid rules, but 19 fall in its window 1.32 to 1.37; 0 of 5 upgrades in that window are gaps.

Changelog-listed (`changelog.listed_entries`): 15 upgrades where every final release of the line has a listed entry at its own release commit; listed, not judged; never a pass; not counted as decided; no scan reads it yet, 15 gap over 35 upgrades of its member projects (0 more decided by a source family or a rule, 5 by a rule for one exact version pair only). 13 projects have a changelog target; that is catalogue coverage, not the number of upgrades decided. Gap reasons: MIXED_MEMBER 5, NO_ATTESTATION 8, STALE_RELEASES 2.

Decided means a valid rule or attestation covers every version of both release lines. It never means a whole-upgrade PASS. Some decided upgrades are decided only by line attestations that list no rule (`crd.custom_resource_versions`): for them an attestation can only give a family-scoped PASS (`scan` prints "PASS within <family> only"), never BLOCKED. An exact-pair rule decides only the versions it names. The metric is defined in the [coverage report guide](cli/docs/coverage-report.md); it is not a statement that any upgrade is safe.
<!-- coverage:end -->

Update the block with `scripts/readme-coverage.sh` (`--check` fails when it is
stale). The method and the full per-project table are in the
[coverage report guide](cli/docs/coverage-report.md).

We added these projects because they are part of CNCF and people use them.
Projects listed here were added by the Prufyx team; a listing does not mean the
project's maintainers reviewed or endorsed it. If your project is not
in Prufyx yet, a maintainer can bring it in faster with the
[onboarding request issue](docs/maintainers.md#intake-is-for-project-maintainers).

In plain terms: the rules are exact transitions, mostly for older
releases. Only a minority of upgrades between two release lines are decided as a
whole (see the table above). The table row on projects with a rule or
attestation that decides an upgrade also counts Kubernetes itself, although its
upgrades there are answered by the served-API checks and not under A, B or S.
Kubernetes API removals exist for upgrades to 1.22, 1.25-1.27, 1.29,
1.32-1.34 and 1.37, plus the in-tree dockershim removal in 1.24. Other removed
things in the manifests (volume types, component options, admission plugins and
more) are [named and never passed](cli/docs/scan.md#removed-things-other-than-api-versions),
not decided by a rule.
Each served-API removal rule covers every patch release of the previous line
going to every patch release of the line that stops serving the API, so a
manifest at the removed version answers `BLOCKED` for any such pair (for
example 1.31.14 to 1.32.11), not only at the `.0` releases.

Further projects with executable checks: Apache Airflow, Argo Workflows, Ceph,
Fluent Bit, Grafana, Grafana Loki, Kibana, MariaDB, MariaDB Operator and
OpenSearch (community projects), and named checks and profiles for cert-manager, Prometheus, SPIFFE
X.509-SVID, CloudEvents and TiKV.

CNCF projects with rules include Argo CD, Cilium, containerd, Contour (its one rule is withdrawn), CoreDNS,
Cortex, CRI-O (its one rule is withdrawn), Crossplane, Envoy, etcd, Falco, Flux, Harbor, Helm, Istio,
Jaeger, Karmada, KEDA, Knative, KubeEdge, KubeVirt, Kyverno (its rules are withdrawn), Linkerd, Longhorn,
MetalLB, OPA, OpenTelemetry, Prometheus, Rook, SPIRE, Strimzi, Tekton, Thanos,
Velero and others.

Every rule in the CNCF and community-project packs is time-limited.

<!-- validity-window:begin -->
The 308 active rules shipped today stop being valid, rule by rule, between 2027-01-26 and 2027-03-16 unless their review is renewed; after its date a build without newer knowledge answers `UNKNOWN` for that rule. 34 of the 308 stop being valid on or before 2027-01-31, in the 6 days starting on the earliest.
<!-- validity-window:end -->

The named cert-manager and Prometheus checks are pinned to
fixed versions and do not expire.

Run `prufyx catalog checks --project PROJECT` (for example `kubernetes`) to
list a project's embedded rules and the exact command and input each one reads. The [community checks reference](cli/docs/community-checks.md)
documents every input contract.

## Comparing two renders with `compare`

`prufyx compare --old old.yaml --new new.yaml --to kubernetes=X.Y.Z` reads the
manifests of the installed and of the proposed version and names what its checks
find the step would break. The answer is `BLOCKED` or `UNKNOWN`; a finding
covers only what its check read. What to declare and what is not checked:
[render-compare.md](cli/docs/render-compare.md).

This form runs no program. The other form, `prufyx compare --before DIR --after
DIR`, compares a repository before and after a change and runs `helm` and
`kustomize` (or `kubectl kustomize`) from your PATH; `helm` downloads the chart.
See [compare-repository.md](cli/docs/compare-repository.md).

## What `scan` covers today

`prufyx scan` reads your rendered Kubernetes manifests and a target version and
reports which API versions in them a Kubernetes release on the way to the
target stops serving. It covers Kubernetes, and besides it the custom resources
of the projects whose reviewed custom-resource version knowledge covers the
upgrade, the removed flags of Cortex and Thanos, and the chart hops (`--chart`,
`--helm-values`) and project images (`--project-image`) you declare; other
projects are reported as not covered, with the `prufyx check cncf` command
that does cover them (for Cortex and Thanos it also reads the
[removed flags in container args](cli/docs/scan.md#removed-flags-in-container-args-cortex-thanos)). It also
names other things a release removed that it finds in the manifests, such as
volume types or component options; it never decides them (see
[removed things](cli/docs/scan.md#removed-things-other-than-api-versions)). It
does not look at a live cluster, stored versions or admission behaviour. Of
component configuration it reads only the places that guide lists, those flags
and the reviewed Prometheus configuration keys in a mounted `prometheus.yml`
([what is not checked](cli/docs/scan.md#what-is-not-checked)). Node
version skew is not observed: `scan` applies the kubelet version-skew policy
only to the kubelet versions you declare with `--kubelet-version-min` (see
[declared kubelet versions](cli/docs/scan.md#declared-kubelet-versions)), and
without them no Kubernetes step can pass. Custom resources are evaluated only for
the projects whose reviewed custom-resource version knowledge covers the
upgrade (see [custom resources](cli/docs/custom-resources.md)); a custom
resource of any other group is not evaluated.

`scan` answers `PASS FOR THE DECLARED SCOPE` (exit `0`) only when every hop of
the upgrade is decided by reviewed records: reviews that a release line has no
other removed APIs, the reviewed Kubernetes upgrade-path policy that plans a
jump across minor lines hop by hop, and a reviewed list of the API versions
each target release serves. A Kubernetes upgrade also needs at least one object
of a Kubernetes API group in the input: custom resources alone are
"not every area checked". Anything the knowledge does not cover ends in
`BLOCKED` (exit `10`) or "not every area checked" (exit `11`). See the
[`scan` guide](cli/docs/scan.md). To run it in a workflow, see the
[GitHub Action](cli/docs/github-action.md).

## Kubernetes distributions

Prufyx recognises the version strings of several Kubernetes distributions and
maps them to an upstream Kubernetes version (see
[distribution versions](cli/docs/kubernetes-distribution-versions.md)). A
distribution can also carry a reviewed record with provider lifecycle facts
(support end dates, extended support, forced upgrades); `scan` and `plan` read
those lifecycle facts as advisory findings that can add a warning and never
remove a finding or authorize a pass (see
[provider facts](cli/docs/scan.md#provider-facts-advisory)). The checking
machinery is merged, but no provider fact extractor is compiled in and no
provider fact has been published to the knowledge feed. Today no distribution
below has a published lifecycle fact.

<!-- distribution-lifecycle:begin -->
| Distribution | Version string recognised | Lifecycle facts | State |
| --- | --- | --- | --- |
| EKS | yes (`v1.N.P-eks-<hex>`) | none published | reference/planned: no published facts yet |
| GKE | yes (`1.N.P-gke.<build>`) | none published | reference/planned: no published facts yet |
| AKS | yes, with a declared distribution | none published | reference/planned: no published facts yet |
| k3s | yes (`v1.N.P+k3s<n>`) | none published | reference/planned: no published facts yet |
| kind | no distribution record | none published | reference/planned: no published facts yet |
| Upstream | yes (`official_upstream`, takes no record) | not a provider | reference/planned: no published facts yet |
<!-- distribution-lifecycle:end -->

Reading the table: "recognised" means the version string is parsed; it does not
mean the distribution behaves like upstream Kubernetes. A distribution without
a current reviewed record is a gap, never a pass. kind is a local test
environment, not a lifecycle-tracked distribution; a result from kind or any
other local cluster says nothing about the fidelity of a managed or production
cluster. These rows are catalogue entries, not tested coverage: no row is
listed as supported for production use.

## Recent changes

The [changelog](CHANGELOG.md) is the full list. Merged and user-visible, by
status:

**Implemented in the source tree**

- **Coverage report** (maintainer command): measures how much of each
  project's last five minor upgrades the rules decide. See
  [coverage report](cli/docs/coverage-report.md).
- **Release-boundary rules:** a rule whose range pins a removal or change
  boundary no longer lets a hop that crosses that boundary pass; the result is
  `UNKNOWN` (`RULE_RELEASE_BOUNDARY_NOT_REVIEWED`), and `catalog checks` lists
  the `boundary-unreviewed` and `crossing` match modes.
- **Image-based detection for `assess`** (reads a cluster, opt-in): a reviewed
  registry maps container images to projects and reads a version only from a
  tag that follows the declared scheme. Unlisted, digest-only, `latest` and
  mirrored images give no version, so the component is indeterminate rather
  than a mismatch.
- **Knowledge store:** `check cncf` and `scan` use a verified database that
  `prufyx db update` installed when its evidence is newer than the built-in
  knowledge. With an expired one they use the built-in knowledge and warn; with
  an invalid one, or one with a stopped update, they refuse (exit `3`);
  `--knowledge=embedded` forces the built-in knowledge.
- **`check --strict-exit`:** a scoped `PASS` exits `14` instead of `0`. See
  [exit codes](cli/docs/exit-codes.md).
- **`scan` output is escaped:** terminal escape sequences, line breaks and
  bidirectional controls from the input or knowledge are shown as visible
  escapes, so a name or path cannot forge a report line.
- **Per-kind migration hints** with cited upstream passages for derived
  Kubernetes API-removal rules.
- **Helm subcharts:** `scan` answers `UNKNOWN` instead of `BLOCKED` for a
  removed API in a subchart that may not be rendered.
- **Hardening:** filesystem writes by maintainer tools and the collector do
  not follow symlinks; the GitHub Action passes its token only to the
  attestation check and requires an archive checksum to skip attestation;
  tagged release builds are reproducible and carry their build identity. See
  [releasing](cli/docs/releasing.md).

**Planned:** automated GitOps release gates. They do not exist today.
Pre-releases with prebuilt binaries are on the
[releases page](https://github.com/prufyx/prufyx/releases). The official signed
knowledge feed is published; `prufyx db update` fetches it.

## Privacy and offline operation

- `check` and `scan` read local files you select. They do not contact a
  cluster, registry, or upstream project, and they do not execute supplied
  content. Of the `prufyx` commands only `assess` reads a cluster (the separate
  program `prufyx-collector` does too): read-only, through kubectl, and only with
  an explicit kubeconfig, context and `--acknowledge-kubeconfig-exec-risk`. The
  collected bundle, what was collected from the cluster, is written to a new
  directory `prufyx-assess-*` of the temporary directory (or under `--output
  DIR`, in which case no `prufyx-assess-*` directory is made) and stays
  there: `assess` does not remove it, and its path is printed on standard
  error; delete the directory when you no longer need it.
- Most `check` inputs are accepted only as private files (owner-only, for
  example mode `0600`), and anything group- or world-accessible is refused.
  Two inputs are read with no test of the mode: `check prometheus-mode
  --observation-root DIR` and `check cert-manager-values --replay-receipt
  FILE`. `scan` refuses files other users can write; by default it accepts
  files other users can read and prints a note, and `--input-permissions
  strict` applies the owner-only rule to `scan` as well.
- Reports omit raw values, credentials, and configuration content. A report
  prints the path, the line, the namespace and the name of each object it lists,
  unless `--redact` is passed, which prints digests instead. In the reports of
  `compare` a text that a Secret holds is withheld when it has four bytes or
  more; a shorter one is not.
- Knowledge can be refreshed explicitly with `prufyx db update` from a signed
  package you choose; nothing updates automatically. With no arguments it targets the
  official feed, verified against the root pinned in the build.

### Two ways to get knowledge

- **Offline (default).** The binary carries its knowledge, versioned with the
  release. `check`, `scan` and `plan` need no network and no setup. Embedded
  rules are time-limited; an expired rule answers `UNKNOWN`.
- **Online, only when you run it.** `prufyx db update` fetches the signed
  knowledge database from the official feed and installs it in
  `~/.local/share/prufyx/knowledge/cncf-projects` (`$XDG_DATA_HOME` if
  absolute); downloaded packages are kept in `.../knowledge/packages/`. It
  verifies a TUF chain that starts at the root pinned in the binary
  (`sha256:11eff27032c4a3db126d030ae860e881e8e0dd1e7c37fcc4f10ef5fde70a326a`),
  changes nothing for a package older than the installed one (exit `12`) or
  too new for this build (exit `15`),
  refuses a package with the same revision and a different digest, and sends no
  configuration, path or report. Nothing runs at startup.
- **Back to embedded.** `--knowledge=embedded` on `check cncf` or `scan`, which
  changes nothing in the store. Removing the store directory above also goes
  back, but it deletes the database and the protection against older
  knowledge, so an older signed package is accepted again: do it only for a
  database you made yourself with `prufyx db update`.
- **Air-gapped.** Carry a package over and check it with
  `prufyx db verify FILE --profile cncf-projects --bootstrap-root root.json
  --bootstrap-root-digest sha256:<digest you verified yourself>`, then
  `prufyx db import FILE --db-root <store> --profile cncf-projects` (same root
  flags on a first import). Or use an HTTPS mirror you operate:
  `prufyx db update --profile cncf-projects --source https://<mirror>/cncf-projects.tar`,
  still verified against the pinned root.
- An invalid store, or one with a stopped update, makes `check` and `scan` stop
  with exit `3`; they do not fall back to embedded silently. Run `prufyx db
  update` to repair it, or use `--knowledge=embedded`. An expired store is not
  used: they answer from the embedded knowledge and warn. The
  [state table](cli/docs/knowledge-updates.md#automatic-use-of-the-local-database)
  lists every case.

Maintainer exports and releases use per-project targets; new single-target
CNCF bundles and release plans are retired. Existing single-target stores and
packages remain readable under their original trust, expiry and size rules.

Details: [knowledge updates](cli/docs/knowledge-updates.md).

## Support Prufyx

Prufyx is built in the open by an independent maintainer. Every check is tied to a
cited upstream source, and the tool runs locally with no account and no model in
the verdict path. Keeping that knowledge current across the projects listed in the coverage table
above takes real compute.

**What we need now: one build-and-research workstation.**

| Component | Target | What it unlocks |
|---|---|---|
| GPU | 24 GB+ VRAM | Evaluate open-weight models locally for candidate discovery, so no upstream source has to leave the machine. |
| CPU | 32+ cores | Run the full test suite and knowledge re-verification in parallel instead of in one queue |
| Memory | 128 GB+ | Mirror and re-check upstream sources for many projects at once |
| Storage | 2 TB NVMe | Pinned upstream source mirrors and reproducible builds |

If you or your company would like to fund or provide hardware, please get in touch
by email at [hello@prufyx.com](mailto:hello@prufyx.com) or on
[LinkedIn](https://www.linkedin.com/in/spasatanasov/). Hardware sponsors are
acknowledged here and on [prufyx.com](https://prufyx.com) with their permission.
We will publish what any support paid for. Sponsorship does not buy influence over
verdicts: every rule still needs cited upstream evidence and has to pass our
review process and the gate.

## Contributing

The most useful contribution is a reviewed upgrade fact: a public project, an
exact version pair, the setting or API that changed, and the upstream source
that proves it.

- Suggest a project with the
  [project source issue form](https://github.com/prufyx/prufyx/issues/new?template=project-knowledge.yml).
  The repository URL is enough to begin.
- Maintain a project? See [For project maintainers](docs/maintainers.md).
- Prepare evidence locally with the
  [project onboarding guide](cli/docs/project-onboarding.md) and the
  [upstream contribution guide](cli/docs/upstream-contributions.md).
- Propose a rule with the [rule contribution guide](cli/docs/contributing-rules.md).

Every contribution is checked in our own process, mostly by automated programs, and a maintainer decides whether it becomes a rule. Never include customer
configuration, cluster snapshots, or credentials. See
[CONTRIBUTING.md](CONTRIBUTING.md) for build and test requirements.
Contributors sign the [Contributor License Agreement](CLA.md) once; the CLA
check guides you on your first pull request.

## License

- **Source code:** [GNU Affero General Public License v3.0 only](LICENSE)
  (`AGPL-3.0-only`).
- **Reviewed knowledge data** (rules, evidence, attestations):
  [CC BY-SA 4.0](DATA-LICENSE.md).
- **Third-party material** keeps its own license; see
  [THIRD-PARTY.md](THIRD-PARTY.md).

Prufyx is maintained by [Spas Atanasov](https://github.com/airstand).
Report security issues privately as described in [SECURITY.md](SECURITY.md).

## Limits

A finding covers only the named rule, version pair, and input it was given. It
does not prove migration completion, runtime compatibility, availability, data
safety, or security. Review the upstream documentation and test the complete
deployment before upgrading.
