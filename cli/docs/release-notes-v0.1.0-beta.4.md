# Prufyx Community v0.1.0-beta.4

This release corrects `scan`, where it said too little or too much, and `prufyx db update` after an expired package. Some exit codes change: see "What changes in your pipeline".

A PASS means only that the named rules and inputs passed. It never means that a whole upgrade is safe.

## What you can do now

- **Find a removed option or feature gate before the upgrade.** With `--distribution official_upstream`, `scan` answers BLOCKED when your files start a Kubernetes component from its release image with an option or a gate that we saw the new version refuse.

- **Scan files that hold `${NAME}` on purpose.** Such text in a ConfigMap or a PrometheusRule no longer makes the answer UNKNOWN by itself. Elsewhere it still does, and the answer names the field.

- **See when an upgrade skips a version you need.** `scan` names such a step for some versions of etcd, Harbor, Contour, Ceph, Longhorn, Crossplane and Velero.

- **Update the knowledge database after an expired package.** An expired package or a stopped `prufyx db update` no longer locks it. One rare case is left, see "The knowledge database".

## What changes in your pipeline

| Answer of `scan` | default | `--fail-on blocked` | `--fail-on none` |
|---|---|---|---|
| PASS | exit code zero | zero | zero |
| BLOCKED | ten | ten | zero |
| UNKNOWN | eleven | zero | zero |

An exit code zero in the last two columns is not a PASS. Some findings end with ten or eleven in every column, such as an API version that the new Kubernetes does not serve.

- **A removed option or gate that we saw refused:** now ten in every column. Before, it was eleven, or for a gate also zero in the last two columns.

- **Only `${NAME}` text stood in the way:** now zero when all else passed, before eleven. It is less strict. Scan the files after the variables are filled in.

- **A skipped version:** only the text of `scan` changes, not its exit codes. In `check cncf`, a PASS for etcd into v3.6 from below v3.5.32, or into v3.7 from below v3.6.11, becomes UNKNOWN.

**What to do:** run your `scan` jobs once with the new version and look at every job that changed. If a program of yours validates the JSON report strictly, allow the new fields `stepNotAllowed` and `summary.nothingChecked`.

**On `v0.1.0-beta.1` or `v0.1.0-beta.2`? Upgrade.** `v0.1.0-beta.3` is the oldest supported release. With the next knowledge package, `prufyx db update` on an older one stops with exit code fifteen or three and keeps the old knowledge.

## The known fault of beta.3

**Fixed:** in `v0.1.0-beta.3`, `scan` and `check cncf` set your downloaded database aside when you named thanos, cortex or falco, for every project of that run, and said "run `prufyx db update`", which did not help. In our test no answer was wrong, because that database held nothing newer.

## Known limits

- **`scan` can leave out a whole manifest when a text in it holds `{{` or `${`.** It then finds no removed API version there, and `--fail-on blocked` can end with zero. The report says "unrendered templates". Fill in the variables first, and scan the result.
- **A pass line can stand on a step that fails.** Seen for KEDA v2.17 to v2.18 and Volcano v1.13 to v1.14: the line speaks of custom-resource versions only, not of the upgrade. The answer as a whole is UNKNOWN.
- Built-in rules end by date, the first on 2027-01-26. After that an answer can become UNKNOWN until you run `prufyx db update`.

## Install

The [install command for Linux](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.4/README.md#see-it-in-a-minute) checks the download before it installs.

---

## Better answers from `scan`

- Removed options and gates: it reads the command line of the API server, the controller manager, the scheduler, the kubelet and kube-proxy, and the `extraArgs` of a kubeadm configuration, with `--distribution official_upstream`. The container must run the release image of that component; with a mirror or your own build the answer is UNKNOWN. Kubeadm `extraArgs` can be BLOCKED only when no cluster configuration names another image registry or build. Removed gates in the `featureGates` of a kubelet or kube-proxy configuration, and removed options and gates in k3s and RKE2 configuration files, are now named and stay UNKNOWN, except the k3s settings below. For kubeadm, `container-runtime` and `pod-infra-container-image` stay UNKNOWN, because kubeadm removes them itself during the upgrade.
- With `--distribution k3s` the same holds for some options and feature gates in a k3s configuration file, when the upgrade crosses v1.24, v1.26 or v1.27. [The list](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.4/cli/docs/scan.md) names them. A component that a k3s file disables is UNKNOWN.

- Values under `command`, `args`, `image`, `name`, `apiVersion` and `kind` are still not taken as plain text. A ConfigMap value is still left unread when it names a component configuration or kubeconfig kind or API group, has a `kind` or `apiVersion` key, or has a line that starts with a variable or a placeholder. Dashboard placeholders such as `{{pod}}` in a ConfigMap, and the alert templates of a PrometheusRule, are read too. A variable that does not start its line is taken as plain text, so a substitution that adds keys, lines or objects is not seen. Scan the output after substitution.
- `scan` no longer says that `curiefense` is not in the catalog. It says that the project is in the catalog and that `scan` reads no knowledge about it yet.

- For a project it holds no knowledge for, `scan` now also names a version you may not skip, for example for Ceph. The answer stays UNKNOWN.
- `scan` no longer says `STEPWISE_PASS` for a step that the project does not allow in one go, such as Longhorn, Crossplane or Velero across two minor versions.
- A way through is named only where a pinned upstream page supports it (Velero: into v1.17, v1.18 or v1.19). Otherwise `scan` says the step could not be confirmed.

## The knowledge database

- An expired package is refused with exit code three and the reason `KNOWLEDGE_PACKAGE_METADATA_EXPIRED`, so the next current package imports. One that also brings a new root is still an integrity failure. When only the targets of a package have expired and your database already holds a state, the package is not used and the database waits for a newer package: `scan` and `check` without `--knowledge-db` then answer from the knowledge built into the program, with a warning. With `--knowledge-db` both stop with an error. `--knowledge=embedded` uses the built-in knowledge.
- A first import that was stopped and is retried after its package expired keeps its marker, so a newer package imports afterwards. A different package replaces a stopped, unfinished import. A damaged or tampered database is still refused with exit code three, and older knowledge is still not accepted over newer.
- One case still needs the directory removed by hand: a first import that was stopped after its first trust state was accepted and before the pointer to it was written, whose package has expired since. Removing the directory also resets the protection against older knowledge.

- After a refused or stopped `prufyx db update`, the message says what state your local database is in: it waits for a newer package, it holds a stopped update or first import that `scan` and `check` refuse until it is finished, or it is unchanged, and `scan` and `check` go on with the knowledge they had. Earlier releases could say that the database stays in use when it was refused. `prufyx db status` shows the state. The warning that `scan` and `check` print when the trust state is ahead now names an ordinary cause first: a package with expired signed metadata.

- A knowledge package now always names the oldest supported client. A client older than that release changes nothing, keeps the knowledge it has, and says "upgrade prufyx" with exit code fifteen. `v0.1.0-beta.1` and `v0.1.0-beta.2` end with exit code three instead when the package lists a community project they do not know; they keep their knowledge too.

## Projects

Antrea `v2.6` and `v2.7`: the custom-resource version answers are taken back, because the current extractor cannot derive them again from their source. `scan` answers UNKNOWN, never PASS, for custom-resource versions there, also with a local database whose review is dated no later than 2026-12-06.

Projects under BUSL, SSPL or the Elastic licence can now be added to the catalog. The licence is shown as a label, and only facts, versions, paths, links and short quotes that prove a fact are published. Proprietary or unlicensed projects are still not accepted, and the offline check of a bundle does not accept these licence names yet.

<!-- release-notes:begin -->
Changes from `v0.1.0-beta.3` to `v0.1.0-beta.4`, computed by seed.
<!-- release-notes:end -->

## Documents

- Corrected: printed examples with a fixed date, the quickstart among them, answered UNKNOWN with `v0.1.0-beta.3` instead of the printed answer. The `scan` guide now lists `--knowledge` and `--max-memory-profile`, and no longer names an option that `scan` does not have; the exit code guide lists the codes eleven of `prepare` and `db status`, twelve of `db update`, and fifteen of `db update`, `db import` and `db verify`; the GitHub Action guide gives the right default of `fail-on`; the README says that `scan` evaluates kubelet version skew from declared kubelet versions.

- A test now runs one hundred and two of the commands printed in the documents, the README and the examples, and compares their exit codes with the pages. The others are listed with the reason.

- The program's words about how rules are checked are corrected. Earlier releases printed that rules of basis `reviewed` were reviewed by a maintainer. Every rule names the exact source lines it rests on, and programs check that those lines are there, before a change is accepted and every night. For rules marked reviewed, the cited source was checked in our own process, mostly by automated programs; we cannot show for each rule that a person read it. Some `nextAction`, reason and `limitations` texts have new wording: match on status and reason codes, not on text. A JSON report saved by an earlier release may not replay byte for byte with this one; make a new report.

## More known limits

- `check cncf --via` answers UNKNOWN when the whole way skips a needed version, also if each of your steps is allowed. Check each step on its own.
- `scan` does not read files in hidden folders, files that end in `.j2` and links to files. When it reads a rendered file and leaves out a raw template beside it, the answer is about the rendered file only. The report names what was not read.
- `scan` reads only the files you give it. For the list of removed things it does not find, see the [scan guide](https://github.com/prufyx/prufyx/blob/v0.1.0-beta.4/cli/docs/scan.md#removed-things-other-than-api-versions).
