# GitHub Action

The repository root holds a composite GitHub Action (`action.yml`) that runs
[`prufyx scan`](scan.md) in a workflow. Like the command, it works offline once
the binary is installed: it reads the manifests you name and sends nothing
anywhere.

> **Releases are pre-releases.** The action installs a release binary by its
> full tag, and accepts a pre-release tag such as `v0.1.0-beta.3`. A tag that
> does not exist, or a release without the files the action needs, stops the
> job with a clear message. Use `version: source` to build the binary from
> the ref the action was loaded from.

## Example

This workflow scans on pull requests, writes the report to the job summary and
uploads SARIF to code scanning. Replace `<full commit SHA>` with the full
commit SHA of the Prufyx ref you have reviewed, and pin the other actions the
same way.

```yaml
name: Upgrade check
on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  prufyx:
    runs-on: ubuntu-24.04
    permissions:
      contents: read
      security-events: write # only to upload SARIF
      # actions: read        # also needed to upload SARIF in a private repository
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false

      - name: Scan
        id: prufyx
        uses: prufyx/prufyx@<full commit SHA>
        with:
          version: source
          paths: |
            manifests/
          from: kubernetes=1.24.17
          to: kubernetes=1.25.3
          distribution: official_upstream
          resource-scope-complete: "true"
          target-api-apply-required: "true"
          # kubelet-version-min: x.y.z # only the oldest version your nodes really run
          format: sarif

      - name: Upload SARIF
        if: ${{ !cancelled() && steps.prufyx.outputs.report-file != '' && github.event.pull_request.head.repo.full_name == github.repository }}
        uses: github/codeql-action/upload-sarif@1190a975f95ce23525efb6a3fc21ea29567c1b52 # v3.38.2
        with:
          sarif_file: ${{ steps.prufyx.outputs.report-file }}
```

With `format: sarif`, a blocker is an error alert and each area that was not
checked is a warning alert (`prufyx/gap/<REASON>`). A not-checked area is
therefore a result in the Security tab, not only a notification. Where GitHub
shows a warning on line 1 of a file a pull request did not change is a GitHub
behaviour this project has not verified.

The upload step is not part of the action, so you choose whether to use it. It
needs `security-events: write`. A pull request from a fork gets a read-only
token, so the upload would fail there; the `if:` condition above skips it for
forks. Run the workflow on `pull_request`. The action is
written for code that has been checked out with read-only permissions and is
not documented for `pull_request_target`.

### Before the first run

- **Helm charts and Kustomize folders: render them first.** The scan reads
  manifests; it does not run Helm or Kustomize. Render in an earlier step of the
  job, for example with `helm template` or `kustomize build`, write the result
  into a file, and name that file in `paths`. A document that still holds
  template text is not checked in full, and the report says so. The rendered file
  can hold Secrets: do not keep it as a job artifact.
- **Expect a red job at first.** An answer of `UNKNOWN` fails the step by
  default, and most scans answer `UNKNOWN` today. The report names each area that
  was not checked and what would settle it. For a Kubernetes upgrade, start with
  `kubelet-version-min`.
- **Names for `from` and `to`** are explained under
  [component names](scan.md#component-names).

## Inputs

| Input | Required | Meaning |
| --- | --- | --- |
| `version` | yes | A release tag such as `v0.1.0`, or `source`. `latest` is refused. |
| `verify-attestation` | no | `auto` (default), `true` or `false`. When on, `gh attestation verify` checks that the archive was built by the release workflow for that tag. The install fails if the check fails or `gh` is not on the runner. `auto` is on for a release and off for `source`; `true` with `source` is refused. |
| `archive-sha256` | no | The SHA-256 of the release archive for the runner's platform. When given, the archive must match it in addition to the release's `SHA256SUMS`. Not valid with `source`. |
| `paths` | yes, for the scan | Manifest files or directories, one per line. A line must not start with `-`. With `compare: "true"`, no `paths` and none of the scan's own inputs, no scan runs ([comparing a repository](compare-repository.md#github)). |
| `to` | yes, unless `config` sets targets | `COMPONENT=VERSION`, one per line. |
| `from` | no | `COMPONENT=VERSION` in use now, one per line. |
| `config` | no | A [`prufyx.yaml`](scan-config.md). |
| `distribution` | no | `official_upstream` or `custom_build`. |
| `resource-scope-complete` | no | `true` or `false`. Empty leaves it to `prufyx.yaml`. |
| `target-api-apply-required` | no | `true` or `false`. Empty leaves it to `prufyx.yaml`. |
| `kubelet-version-min` | no | The lowest kubelet version that runs now, `x.y.z`, as for [`--kubelet-version-min`](scan.md). It is declared, not observed: give only what is true. Without it (here or in `prufyx.yaml`) a Kubernetes upgrade step stays `UNKNOWN`, which fails the step by default. Empty leaves it to `prufyx.yaml`. |
| `kubelet-version-max` | no | The highest kubelet version that runs now, `x.y.z`, as for `--kubelet-version-max`, for a mixed fleet. It needs a minimum. Empty leaves it to `prufyx.yaml`. |
| `format` | no | The report file format: `json` (default), `sarif` or `markdown`. |
| `redact` | no | `true` replaces paths and object names with digests in the report and the summary. Default `false`. |
| `require-basis` | no | Comma separated evidence bases, as for `--require-basis`. |
| `knowledge-db` | no | A verified [knowledge database](scan.md#knowledge-database) directory. |
| `fail-on` | no | When the step fails: `none`, `blocked`, or `unknown`, which means "unknown or worse" and also fails on BLOCKED (`blocked,unknown` is the same, and is the default). |
| `update-pr` | no | `true` also answers an update pull request, see [update pull requests](#update-pull-requests). Off by default. |
| `update-render` | no | With `update-pr`, `true` also renders both sides with `helm`, see [rendering both sides](#rendering-both-sides). Off by default. |
| `update-render-cluster-matches-old` | no | With `update-render`, `true` declares that the cluster holds what the base commit renders. Default `false`. |

`blocked` is exit code `10` and `unknown` is exit code `11`, the answer
`UNKNOWN`: no blocker in the checks that ran, but not every area was checked.
By default (`blocked,unknown`) an `UNKNOWN` scan (exit `11`) fails the step, so a
green step is a pass for the declared scope. With `fail-on: blocked` it passes the
step and adds a
warning annotation that not every area was checked: a green step is not a
pass. It does not pass a scan that read or checked nothing of the input
(only unrendered templates, only files that are not manifests, only objects no
check covers, a wrong path): nothing read is never a green check, and only
`none` lets that through. The action reads `summary.nothingChecked` from the
JSON report; with an older installed release, which does not write it, only the
case where no document was read (and no chart values were) fails. An older
release that read only documents no check covers (for example only a
kustomization or only custom resources) is not caught: the step stays green. The other exception is the gap
`API_VERSION_NOT_SERVED`: a manifest uses an API
version the target Kubernetes release does not serve, which the reviewed removal
table establishes. That fails the step under `blocked`, `unknown`
and `blocked,unknown`; only `none` lets it pass. The step outputs stay `verdict=unknown` and
`exit-code=11` when the step fails for this reason, so an `if:` that tests
`verdict == 'blocked'` does not catch it; test the step outcome instead. To
confirm the gap the action reads a JSON report (the report itself when
`format: json`, else one more scan); if that report cannot be read, or the
confirming scan does not exit `11`, the step fails rather than passing. The gap
`REMOVED_IN_TARGET` (something else the target removed, see
[scan.md](scan.md#removed-things-other-than-api-versions)) fails the step in the
same way. So does a template document or file that was not read
(`summary.unrenderedDocuments` in the JSON report; an older installed release
does not write it): render the manifests and scan the output. A partly read
document (literal `apiVersion` and `kind`, removed-API check only) does not fail
the step: the verdict stays `unknown`, and a green step with `fail-on: blocked`
does not mean the document was checked. A scan whose only documents are partly
read checked nothing of the input, so it still fails the step.
The default `fail-on` already stops the job until a person has reviewed
the gaps (see [answers and exit codes](scan.md#answers-and-exit-codes)).
Invalid input (exit `2`) and a knowledge integrity failure (exit `3`) always
fail the step, whatever `fail-on` says. Because `scan` rarely answers PASS
today, the default fails most scans; that is the honest reading of an
undecided upgrade. `fail-on: blocked` trades it for a green job that
you must not read as a pass.

The action applies `fail-on` itself, after `prufyx scan` returns, so it can
keep reporting the real `exit-code` and `verdict` outputs. It does not pass the
setting to the CLI. Outside the action, `prufyx scan --fail-on blocked|unknown|none`
gives a comparable control in any CI system, and like the action it keeps a
failing exit code when manifests use an API version the target does not serve
(`API_VERSION_NOT_SERVED`); see [scan.md](scan.md#answers-and-exit-codes).
The CLI default (`unknown`) and the action default (`blocked,unknown`) are the
same: both fail on exit `10` and on exit `11`.

An input that is not valid is refused before `prufyx` runs, with a message that
names the input and not its value.

## Outputs

| Output | Meaning |
| --- | --- |
| `exit-code` | The exit code of `prufyx scan`. |
| `verdict` | `pass`, `blocked`, `unknown`, `invalid-input`, `integrity-failure` or `error`. |
| `report-file` | The report in the requested format. Empty when nothing was written. |
| `update-verdict` | With `update-pr`, `pass`, `blocked` or `unknown`. Empty when `update-pr` is off or the check did not finish. |
| `update-render-verdict` | With `update-render`, `blocked` or `unknown`. Empty when it is off or the check did not finish. |

Use `if: ${{ !cancelled() }}` on steps that read the report, so they run when
the scan step failed because of a blocker. When an input is refused, or `prufyx`
does not run, no output is set and `exit-code` is empty. Each use of the action
writes its report to its own directory, so two uses in one job keep both
reports. An empty manifest set (no documents read) is refused as invalid input
(exit 2) and fails the step whatever `fail-on` says. Container jobs are not tested.

## Job summary

When the scan completes with `0`, `10` or `11`, the action appends the Markdown
report to the job summary. The Markdown output escapes text from manifests and
rules, so a `|` or a backtick cannot break a table (see
[Markdown](scan.md#markdown)). With a `format` other than `markdown` the action
runs the scan a second time to produce it. A summary over 900 KB is replaced by
a short note. With `redact: "true"` the summary has digests, not paths.

## Update pull requests

`update-pr: "true"` adds a step after the scan. It is off by default. It reads
which version the pull request moves from the diff, and asks `prufyx` about that
step against the files of the base commit. **With the built-in knowledge the
answer is usually `UNKNOWN`.** `UNKNOWN` means no answer was reached; it is not
a pass.

- The added step reads only the diff from the base commit to the pull request
  head, and the base commit's files named by `paths` and `config` (both relative
  to the repository root). Check out with `fetch-depth: 0`.
- It never fails a step for `UNKNOWN` alone. A `blocked` answer fails it unless
  `fail-on` is `none`. A refused input or an error fails it.
- The scan step is unchanged: it still scans the checkout, still needs its own
  inputs such as `to`, and applies `fail-on` to its own result. With the default
  `fail-on`, an undecided scan still fails the job; `fail-on: blocked` changes
  that.
- It uses the built-in knowledge. Of the other inputs it takes only `paths`,
  `config` and `fail-on`; `knowledge-db` and `redact` do not apply to it.
- The answer goes to the log, the job summary and the `update-verdict` output.
  Nothing is written to the pull request.
- The step needs a `prufyx` that has the `update-pr` command; `version: source`
  builds one from the action's ref.

### Rendering both sides

`update-render: "true"` (with `update-pr: "true"`, off by default) also renders
the installed and the proposed side with the runner's own `helm` and gives them
to [`prufyx compare`](render-compare.md). **No release has been published with
`compare`**; `version: source` builds a `prufyx` that has it. A `prufyx` without
it answers one line, `UNKNOWN`, and renders nothing.

Turning it on lets chart templates run on your runner and lets `helm` download
charts.

- Three kinds of update are read. A chart version in a Flux `HelmRelease` with a
  `HelmRepository`, in an Argo CD `Application`, or in a `dependencies` entry of
  a `Chart.yaml`. An image tag in the `values.yaml` of a chart of your own
  repository that has `templates/`. Or the image tag of a container in a raw
  `apps/v1` `Deployment` or `StatefulSet` manifest.
- A raw manifest runs no `helm`. The old side is the base file and the new side
  the same bytes with only the new tag (`compare --plain-files`, so there is no
  second render). Only that file is compared. It is `UNKNOWN` when a chart or a
  kustomization lies in its folder or above, when it holds `${`, when a digest
  pins the image, or when the pull request changes it or a manifest beside it
  in any other way. Labels that name the version keep the old one.
- Chart, repository, release, namespace, values and templates come from the base
  commit, from files anywhere in it, not only under `paths`. The pull request
  head gives only the new version or tag. Nothing from the head is executed.
- Values used: Flux `spec.values`, and `valuesFrom` a ConfigMap that a
  `kustomization.yaml` beside the release makes from a file; Argo CD
  `valuesObject` or `values`, and `valueFiles` through a `$ref` source that is
  this repository; for a dependency, its section and `global` of the parent's
  `values.yaml`. A dependency is rendered as its own release named after the
  parent chart, in `default`.
- The repository address is `https`, or an OCI registry that is public: a Flux
  `OCIRepository` (`ref.tag`, used by one `HelmRelease`), a `HelmRepository` of
  type `oci` or an Argo CD `repoURL` without a scheme, under the bounds of
  [comparing a repository](compare-repository.md#helm). Private repositories give `UNKNOWN`. So
  do values from a Secret or another ConfigMap, substitutions,
  post renderers, chart parameters, more than one step, and a pull request that
  changes other lines the render reads. Kustomize patches and settings made
  elsewhere (for example a second values file for an environment) are not
  applied and not detected.
- A chart's `crds/` folder is rendered and compared even where your tool would
  not apply it on an upgrade (Flux skips it by default).
- The target Kubernetes comes from `to` (or `target` in `config`). `from` and
  `distribution` are passed to `compare`, as is `redact`.
- `update-render-cluster-matches-old: "true"` declares that your cluster holds
  what the base commit renders. Without it a changed fixed field is not
  `BLOCKED`.
- `helm` runs without a cluster, with an empty kubeconfig and an environment
  that holds `PATH` only, so no token and no proxy setting. A chart that reads
  the cluster renders differently here than in an install. Each `helm` and
  `compare` call has 120 seconds; memory is not limited. A render over 8 MiB or
  256 documents gives `UNKNOWN`.
- The renders stay in the runner's temporary directory and are deleted when the
  step ends. They are not printed or uploaded. The log and job summary get the
  `compare` report and what was rendered; `update-render-verdict` is `blocked`
  or `unknown`, never a pass. `blocked` fails the step unless `fail-on` is
  `none`; `unknown` does not fail it. A knowledge integrity failure does.

## How the binary is installed

- **Release tag.** The action downloads `prufyx_<tag>_<os>_<arch>.tar.gz` and
  `SHA256SUMS` from that release over HTTPS, requires exactly one matching line
  in `SHA256SUMS`, compares the archive digest, and only then extracts the one
  expected file. Any missing file, mismatch or unexpected archive layout stops
  the job; no binary is installed. The runner must be Linux or macOS, x64 or
  arm64.
  `SHA256SUMS` comes from the same release as the archive, so it detects a
  damaged or swapped file but not a release that was published with the wrong
  contents. The build attestation closes that gap: with `verify-attestation`
  on, `gh attestation verify` requires the archive to match the provenance of
  the release workflow run for the tag. Offline alternative: verify the archive
  once yourself with `gh attestation verify`, then set `archive-sha256` to its
  digest and `verify-attestation: "false"`. The archive may hold only the
  package directory and one regular file, `prufyx`, with no repeated names or
  links; anything else stops the job.
- **`source`.** The action sets up Go from `cli/go.mod` and builds
  `cmd/prufyx-community` from the vendored sources at the ref the action was
  loaded from, with `GOWORK=off`, `GOTOOLCHAIN=local` and `GOENV=off`. Nothing
  is downloaded except the Go toolchain.

## How inputs are handled

Inputs reach the scripts as environment variables, never inside a shell
command line. Each one is checked against a fixed pattern (the two kubelet
versions are checked by `prufyx` itself, which refuses a malformed one with
exit `2`), then added to an argument list and passed to `prufyx` without a shell, so a quote, `$(...)`, a
backtick, a semicolon or a newline in a value is treated as text. Text printed
by `prufyx` can contain file names from your repository, so it is printed inside
a `stop-commands` block with a random token and cannot create workflow
annotations. Values that
could be read as a flag (a path or database starting with `-`) are refused. The
tests in `scripts/action/test.sh` feed such values to the scripts; run them
with `bash scripts/action/test.sh`.
