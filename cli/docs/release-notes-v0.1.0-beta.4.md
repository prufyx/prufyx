# Prufyx Community v0.1.0-beta.4

This release adds `prufyx compare`, which shows what a new version changes in what you deploy. It also corrects `scan`, where it said too little or too much. Some exit codes change: see "What changes in your pipeline".

A PASS means only that the named rules and inputs passed. It never means that a whole upgrade is safe. `compare` never says PASS.

## What you can do now

- **Compare two versions of what you deploy.** Give it the manifests of today and of the new version. For manifests you write by hand:

  ```sh
  chmod -R go-w now next
  prufyx compare --old now/ --new next/ --plain-files \
    --to kubernetes=1.34.0 --cluster-matches-old
  ```

  For Helm, leave `--plain-files` out and use the command in the [guide](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.4/cli/docs/render-compare.md). It names the images that change, fields that Kubernetes does not let you change, and removed options and settings of Cortex, Prometheus and Thanos, for a few exact version pairs only. Say what you run now with `--from` and `--distribution`, and it can also block on API versions that are gone. The answer is BLOCKED or UNKNOWN.

- **Compare a repository before and after a change.** `prufyx compare --before DIR --after DIR` reads two folders. It runs your own `helm` and `kustomize` on your machine, and `helm` downloads the chart named in your repository.

- **Check a pull request.** The GitHub Action has a new input, `compare`. It writes the report into the job summary and needs no write permission. A GitLab component exists. Neither has run on a real server yet.

- **Scan files that hold `${NAME}` on purpose.** Such text in a value directly under `data` of a ConfigMap, or in `expr`, `annotations` or `labels` of a PrometheusRule, no longer makes the answer UNKNOWN by itself, with the exceptions under "Better answers from `scan`". Elsewhere it still does, and the answer names the field.

- **See when an upgrade skips a version you need.** `scan` names such a step for some versions of etcd, Harbor, Contour, Ceph, Longhorn, Crossplane and Velero.

- **Update the knowledge database after an expired package.** An expired package or a stopped `prufyx db update` no longer locks it. One rare case is left, see "The knowledge database".

## What changes in your pipeline

| Answer of `scan` | default | `--fail-on blocked` | `--fail-on none` |
|---|---|---|---|
| PASS | exit code zero | zero | zero |
| BLOCKED | ten | ten | zero |
| UNKNOWN | eleven | zero | zero |

An exit code zero in the last two columns is not a PASS. Some findings end with ten or eleven in every column, such as the gap `API_VERSION_NOT_SERVED`.

- **Nothing of your input was read or checked**, for example only unrendered Helm templates: with `--fail-on blocked` now eleven, before zero. Give `scan` the output of `helm template`.

- **A manifest that `scan` cannot read in full because of `{{` or `${`:** the report names it. If its `apiVersion` and `kind` are plain text, it is checked for removed API versions, and a finding blocks. If they are not, or if nothing else was checked, `--fail-on blocked` ends with eleven. Before, all of these could end with zero.

- **Only `${NAME}` text stood in the way:** now zero when all else passed, before eleven. It is less strict. Scan the files after the variables are filled in.

- **A skipped version:** only the text of `scan` changes, not its exit codes. In `check cncf`, a PASS for etcd into v3.6 from below v3.5.32, or into v3.7 from below v3.6.11, becomes UNKNOWN. In `check`, the same holds for Harbor into v2.16 from below v2.14.0, Contour into v1.24 from below v1.23.2, and Ceph into v18.2 or v19.2 from below v17.2.0.

- **Volcano into v1.14 or v1.15, KubeMod into v0.19, KEDA into v2.18, Strimzi into v1.0:** `scan` shows no pass for the step and, where a rule covers it, names what can stop it. In `check cncf`, Strimzi results can turn from PASS to UNKNOWN.

**What to do:** run your `scan` jobs once with the new version and look at every job that changed. If a program of yours validates the JSON report strictly, allow the new fields `stepNotAllowed` and `summary.nothingChecked`.

**On `v0.1.0-beta.1` or `v0.1.0-beta.2`? Upgrade.** `v0.1.0-beta.3` is the oldest supported release. With the next knowledge package, `prufyx db update` on an older one stops with exit code fifteen or three and keeps the old knowledge.

## The known fault of beta.3

**Fixed:** in `v0.1.0-beta.3`, `scan` and `check cncf` set your downloaded database aside when you named thanos, cortex or falco, for every project of that run, and said "run `prufyx db update`", which did not help. In our test no answer was wrong, because that database held nothing newer.

## Known limits

- `compare` does not fetch a chart when you give it two files, and has rules for the options of Cortex, Prometheus and Thanos only, each for a few exact version pairs. For every other pair a removed option is not reported: read the release notes of the program.
- For many projects `scan` checks only the versions of the custom resources, not whether you may go from one version to the other. The line then says "custom-resource versions only; the upgrade itself is not decided". Read the upgrade notes of the project.
- Volcano into v1.11, v1.12 or v1.13: `scan` can print `PASS within` for the custom-resource versions of the step. It does not see that `kubectl apply` of the new release manifests can fail, because the finished Job `volcano-admission-init` of the old version is still there and a Job cannot be changed. Delete that Job first. The verdict of the scan is UNKNOWN.
- Built-in rules end by date, the first on 2027-01-26. After that an answer can become UNKNOWN until you run `prufyx db update`.

## Install

The [install command for Linux](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.4/README.md#see-it-in-a-minute) checks the download before it installs.

---

## Compare two versions

There are two forms.

| You have | Command | What it runs on your machine |
|---|---|---|
| two rendered files, or two folders of plain files | `prufyx compare --old OLD --new NEW --to kubernetes=X.Y.Z`, with `--plain-files` for files that no tool renders | nothing |
| a repository before and after a change | `prufyx compare --before DIR --after DIR` | your own `helm` and `kustomize` (or `kubectl`) |

For plain files, with a Kubernetes version and the statement that your cluster holds what the old side shows:

```sh
chmod -R go-w now next
prufyx compare --old now/ --new next/ --plain-files \
  --to kubernetes=1.34.0 --cluster-matches-old
```

- It is BLOCKED when a field changes that Kubernetes does not let you change, for example the storage of a StatefulSet; when the new files use an API version the target no longer serves; or when a rule says that an option or a setting of Cortex, Prometheus or Thanos was removed. The first two need your word for what the files cannot show: that they were rendered for the target version (`--rendered-for X.Y`, or `--plain-files`), what the cluster runs now, and for a changed field also `--cluster-matches-old` and a second render of the installed version. Without it the check is not done, or the finding is not BLOCKED.
- A check counts as done only when it could have found the break. The report says "Checks done: manifests N of M, applications N of M" and names what was not done, with a next step.
- Neither form reads your cluster. In the folder form, `helm` downloads the chart from the address written in your repository; there is no other network access.
- The two forms and their flags cannot be mixed: a command that holds both is refused and nothing runs.
- Without `--redact` the report prints image references and, for some changed fields, the old and the new value. See "Read the report before you pass it on" below.
- Exit codes are those of `scan`, and two for refused input. One difference: with two files, `--fail-on none` also ends with zero for a removed API version that is BLOCKED; `scan` does not. By default, zero means the change holds no upgrade step; it is not a PASS.
- Findings come with a "do:" line. The program runs none of them. A step that removes and creates an object again, such as a StatefulSet, is marked as your own action and says what is down in between. No step deletes a volume, a claim or a definition.

- **Images of your own registry.** Name the repository of your build or mirror of cortex, prometheus or thanos with `--project-image COMPONENT=REPOSITORY`, as `scan` does. The declaration only adds to the answer: it never removes a finding or counts an application as checked, and another project's own repository is refused with exit code two.

- **Your own option records.** `--option-records DIR` holds the options of your containers against a record of what the program takes, per release. An option that the old version takes and the new one refuses is BLOCKED. No records come with this release.

**Read the report before you pass it on.** In both forms the report can show the image references of containers and, in fields the Kubernetes API itself defines, an old and a new number, switch, quantity or fixed word, for example a port. For any other value it says only that it changed. Names of objects, containers, ports, volumes, webhooks, keys, flags and variables are written as they are; in the folders form also the name of the chart and the address of its repository. `--redact` leaves all changed values out. It still prints the kinds and API groups of custom resources, and a group can hold the name of your company.

**Without an upgrade step.** A change with no upgrade step, such as a change to documentation that no file names, ends with exit code zero and the words "no upgrade step in this change; nothing was compared". That is not a PASS. It does so only when prufyx can tell that no changed file holds an upgrade step. A plain manifest in which you change a field that Kubernetes does not let you change, such as a selector, also ends with zero here when no version changes. The report then says `fixed fields not checked`: compare its two files with `prufyx compare --old` and `--new`. The report does not say so in two known cases: a field that your chart makes anew on each render, and a folder that holds only JSON or flow-style manifests. If it cannot tell, or if a step was there and was not compared, the command and the job fail unless you set `--fail-on none`. With a Kubernetes version, a changed manifest that uses an API version the target does not serve still fails, and so does a change of more than two hundred manifests, because prufyx cannot hold them all against the target.

## On a pull request

- The GitHub Action input `compare` needs no `paths`. Without `paths` and without any input that belongs to the scan, no scan runs; with one of them both run, and the job fails if either fails. It needs a pull request and the full history in the checkout step, as the page below shows. Give the Kubernetes version in `to`. Without it the report still says what changes, but most checks cannot run, and the job fails unless a rule for one of the programs answers.
- By default the job fails on BLOCKED, on an API version that the target does not serve, and when something changed and none of it was compared; unchanged files beside it do not count, nor does a change of labels only or a changed Secret. One compared change is enough: objects beside it that were not compared do not fail the job. The report counts them: custom resources by kind, changed Secrets as a number. In the folders form, when a chart writes a random password into a Secret on every render, a version step that changes nothing else can fail the job; compare two rendered files with `--old-again` instead. It does not fail when a finished comparison ends UNKNOWN; set `compare-fail-on: unknown` to make it fail. A green job is not a pass.
- A field that may not change is BLOCKED only when you state `compare-cluster-matches-old: "true"`; without it that field change is not BLOCKED.
- It reads one version step in a request. A private chart repository, two steps at once, or a version written where it does not read gives UNKNOWN, with the reason, and fails the job by default.
- An Argo CD application with more than one source: the chart is compared, and every other source is named as not read. The answer stays UNKNOWN; the default job does not fail for that alone. A changed file that such a source can read counts as not compared and fails the job.
- A Flux release that takes values from a ConfigMap which is not in its folder gives UNKNOWN; the report names the ConfigMap and the folder where it looked.
- It builds kustomize folders that name local files only, and takes charts from public OCI registries and public `https` chart repositories.
- The file to copy: [GitHub Actions](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.4/cli/docs/put-in-your-repository-github.md). For GitLab there is a [component](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.4/cli/docs/put-in-your-repository-gitlab.md); you build the image it needs yourself, and your own `.gitlab-ci.yml` must hold the rule that starts the job in merge requests, because GitLab does not start it from the included file alone.

## Better answers from `scan`

- `scan` reads the removed command-line flags of Cortex and Thanos in manifests rendered for the new version, and the Prometheus configuration keys in the `prometheus.yml` your Prometheus mounts. A flag that is present blocks (exit code ten, before eleven). Variables, Secrets, shell lines and unread documents leave the rule undecided, with the reason. The upgrade as a whole is never reported as checked. `--project-image COMPONENT=REPOSITORY` ties a mirror or your own build to its component.
- `check cncf` now decides two rules for Prometheus from `2.55.1` to `3.14.0`, on scrape settings and on the Alertmanager API. It answered UNKNOWN before.

- Values under `command`, `args`, `image`, `name`, `apiVersion` and `kind` are still not taken as plain text. A ConfigMap value is still left unread when it names a component configuration or kubeconfig kind or API group, has a `kind` or `apiVersion` key, or has a line that starts with a variable or a placeholder. Dashboard placeholders such as `{{pod}}` in a ConfigMap, and the alert templates of a PrometheusRule, are read too. A variable that does not start its line is taken as plain text, so a substitution that adds keys, lines or objects is not seen. Scan the output after substitution.
- `scan` no longer says that `curiefense` is not in the catalog. It says that the project is in the catalog and that `scan` reads no knowledge about it yet.

- `scan` and `check --component-config` now name the kubeadm settings `etcd.local.extraArgs`, `etcd.local.extraEnvs` and the `extraEnvs` of the control-plane components when they are set. No rule reads them. Earlier releases dropped them without a word. An input that sets one of them no longer passes: the answer is UNKNOWN, exit code eleven.

- For a project it holds no knowledge for, `scan` now also names a version you may not skip, for example for Ceph. The answer stays UNKNOWN.
- `scan` no longer says `STEPWISE_PASS` for a step that the project does not allow in one go, such as Longhorn, Crossplane or Velero across two minor versions.
- A way through is named only where a pinned upstream page supports it (Velero: into v1.17, v1.18 or v1.19). Otherwise `scan` says the step could not be confirmed.

- `check` gives no PASS any more for a step into Harbor v2.16 from below v2.14.0, Contour v1.24 from below v1.23.2, or Ceph v18.2 or v19.2 from below v17.2.0. The answer is UNKNOWN and names the limit with its source.

- **What `--fail-on blocked` still lets through.** Beside files that were read, these do not fail the job: a manifest with `{{` or `${` in it whose `apiVersion` and `kind` are plain text and in which no removed API version was found (the report names it, and the answer stays UNKNOWN; this is so only when `scan` checks a Kubernetes step, without one the manifest is not read and the job fails), a hidden folder, a symbolic link, a file such as `*.yaml.j2`, and a kustomize patch or `kustomization.yaml` that holds `${NAME}` and no `apiVersion` and `kind`. Give `scan` the rendered output of your tool.
- **A scan that read nothing no longer ends with zero.** Under `--fail-on blocked`, `scan` ended with zero also when it had read or checked nothing: only unrendered templates, only files that are not manifests, only objects no check covers, or no targeted component that is checked. It now ends with eleven, and the GitHub Action fails the step under `fail-on: blocked`. Only `none` lets it pass. An input of only chart values or only custom resources usually needs `--helm-values-complete` or `--resource-scope-complete`, or the same declaration in `prufyx.yaml`, to count as checked. The default, `--fail-on unknown`, does not change.

## The knowledge database

- An expired package is refused with exit code three and the reason `KNOWLEDGE_PACKAGE_METADATA_EXPIRED`, so the next current package imports. One that also brings a new root is still an integrity failure. When only the targets of a package have expired and your database already holds a state, the package is not used and the database waits for a newer package: `scan` and `check` without `--knowledge-db` then answer from the knowledge built into the program, with a warning. With `--knowledge-db` both stop with an error. `--knowledge=embedded` uses the built-in knowledge.
- A first import that was stopped and is retried after its package expired keeps its marker, so a newer package imports afterwards. A different package replaces a stopped, unfinished import. A damaged or tampered database is still refused with exit code three, and older knowledge is still not accepted over newer.
- One case still needs the directory removed by hand: a first import that was stopped after its first trust state was accepted and before the pointer to it was written, whose package has expired since. Removing the directory also resets the protection against older knowledge.

- After a refused or stopped `prufyx db update`, the message says what state your local database is in: it waits for a newer package, it holds a stopped update or first import that `scan` and `check` refuse until it is finished, or it is unchanged, and `scan` and `check` go on with the knowledge they had. Earlier releases could say that the database stays in use when it was refused. `prufyx db status` shows the state. The warning that `scan` and `check` print when the trust state is ahead now names an ordinary cause first: a package with expired signed metadata.

- A knowledge package now always names the oldest supported client. A client older than that release changes nothing, keeps the knowledge it has, and says "upgrade prufyx" with exit code fifteen. `v0.1.0-beta.1` and `v0.1.0-beta.2` end with exit code three instead when the package lists a community project they do not know; they keep their knowledge too.

## Projects

Antrea `v2.6` and `v2.7`: the custom-resource version answers are taken back, because the current extractor cannot derive them again from their source. `scan` answers UNKNOWN, never PASS, for custom-resource versions there, also with a local database whose review is dated no later than the start of 2026-12-06 (UTC).

Projects under BUSL, SSPL or the Elastic licence can now be added to the catalog. The licence is shown as a label, and only facts, versions, paths, links and short quotes that prove a fact are published. Proprietary or unlicensed projects are still not accepted, and the offline check of a bundle does not accept these licence names yet.

<!-- release-notes:begin -->

Changes from `v0.1.0-beta.3` (0f4066c445bc) to `v0.1.0-beta.4` (5115a240fb6b), computed by `prufyx-maintainer release-notes` from the data files of the two trees. No figure or list below is typed by hand.

### Summary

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

### Coverage since the previous release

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

### Projects added to the support inventory (0)

No project was added.

### Catalogued projects that gained their first executable check (0)

None.

### Onboarding batches (0 approved, 0 project entries)

No onboarding batch was added.

### Projects with custom-resource version checks (118)

No project was added or removed.

### Rules by project (0 added, 0 removed)

No rule was added or removed.

### Rules newly withdrawn (0)

None.

### Line attestations by project (1)

- `antrea-io/antrea`: 3 now; removed lines 2.6, 2.7

### Versions newly covered by attestations (including new lines) (0)

Versions listed in line attestations; not an upgrade verdict.

No attestation covers a version that the previous tree did not.

### Re-derived line attestations (0)

No attestation of an existing line was derived again.

### Kubernetes minors

Lines with a line attestation (18): 1.20, 1.21, 1.22, 1.23, 1.24, 1.25, 1.26, 1.27, 1.28, 1.29, 1.30, 1.31, 1.32, 1.33, 1.34, 1.35, 1.36, 1.37. New since `v0.1.0-beta.3`: none.

### How to read these figures

A catalogued project is not tested coverage: a catalogue entry says Prufyx holds retained public sources for the project, and only an executable check can block an upgrade. Decided means a valid rule or attestation covers every version of both release lines, so the answer is BLOCKED or UNKNOWN, never a whole-upgrade PASS; decided is not safe. An exact-pair rule decides only the versions it names. A line attestation says which rules were derived for a release line, not that an upgrade into it is safe. The metrics are defined in `cli/docs/coverage-report.md`.

<!-- release-notes:end -->

## Documents

- Corrected: printed examples with a fixed date, the quickstart among them, answered UNKNOWN with `v0.1.0-beta.3` instead of the printed answer. The `scan` guide now lists `--knowledge` and `--max-memory-profile`, and no longer names an option that `scan` does not have; the exit code guide lists the codes eleven of `prepare` and `db status`, twelve of `db update`, and fifteen of `db update`, `db import` and `db verify`; the GitHub Action guide gives the right default of `fail-on`; the README says that `scan` evaluates kubelet version skew from declared kubelet versions.

- A test now runs one hundred and two of the commands printed in the documents, the README and the examples, and compares their exit codes with the pages. The others are listed with the reason.

- The program's words about how rules are checked are corrected. Earlier releases printed that rules of basis `reviewed` were reviewed by a maintainer. Every rule names the exact source lines it rests on, and programs check that those lines are there, before a change is accepted and every night. For rules marked reviewed, the cited source was checked in our own process, mostly by automated programs; we cannot show for each rule that a person read it. One generated paragraph in the README of this release still says that a person read the evidence; that is not right, and the sentence directly below it says so. Some `nextAction`, reason and `limitations` texts have new wording: match on status and reason codes, not on text. Replaying a JSON report that another release saved can end with exit code two and a message that the wording changed, in both directions; the decisions are not in question. Make a new report.

## More known limits

- `check cncf --via` answers UNKNOWN when the whole way skips a needed version, also if each of your steps is allowed. Check each step on its own.
- `scan` does not read files in hidden folders, files that end in `.j2` and links to files. When it reads a rendered file and leaves out a raw template beside it, the answer is about the rendered file only. The report names what was not read.
- `scan` reads only the files you give it. For the list of removed things it does not find, see the [scan guide](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.4/cli/docs/scan.md#removed-things-other-than-api-versions).
- `compare` does not tell you when a new chart no longer reads a value you set, and it has no rules for environment variables. Where an operator makes the command line from a custom resource, the final command line is not in your files, so it is not checked.
- The rules for Cortex, Prometheus and Thanos read an image from a registry of your own only when you name it with `--project-image`, and that application is still not counted as checked.
- `compare --before --after` and the Action step have not run on GitHub itself in our tests, and the GitLab component has not run on a GitLab server.
