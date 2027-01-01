# How do I put it into my repository: GitHub Actions

You get a report on every pull request that changes a version. You add one file to
your repository. It takes about five minutes, and you change two values in it.

This page is for release `v0.1.0-beta.4`. The workflow installs it and checks the
download against the release's checksums and its build attestation. **This has not
been run on GitHub itself yet.** The project's tests run the action's scripts.

## 1. Try it on your own machine (optional)

Skip to section 2 if you only want the workflow. You need git 2.41 or newer, `helm`
for charts and `kustomize` or `kubectl` for kustomization folders. Install prufyx
`v0.1.0-beta.4` once, as the [README](../../README.md#see-it-in-a-minute) shows, and
see that `prufyx help compare` prints both forms.

Go to the top folder of your own repository, on the branch with the change, with
the change committed. These commands write the same two folders as the workflow:

```sh
git fetch --quiet origin
git worktree add --quiet --detach ../prufyx-before "$(git merge-base origin/main HEAD)"
git worktree add --quiet --detach ../prufyx-after HEAD
prufyx compare --before ../prufyx-before --after ../prufyx-after \
  --to kubernetes=1.34.0 \
  --repository-url https://github.com/OWNER/REPO --branch main
git worktree remove ../prufyx-before
git worktree remove ../prufyx-after
```

Put your base branch for `main`, your Kubernetes version for `1.34.0` and your
repository for `OWNER/REPO`. The line that names the `helm` version can differ. The
command ends with status 10 for `BLOCKED` and 11 for `UNKNOWN`.

`prufyx compare --before DIR --after DIR` RUNS `helm` and `kustomize` (or
`kubectl kustomize`) on your machine. `prufyx compare --old FILE --new FILE`, on
renders you made yourself, runs no program. See [render-compare.md](render-compare.md).
The command defaults to `--fail-on unknown`, the workflow to `blocked`.

## 2. Copy this file

Save it as `.github/workflows/prufyx.yml`.

```yaml
name: Prufyx change check
on:
  pull_request:

permissions:
  contents: read

jobs:
  compare:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          fetch-depth: 0 # the job needs the commit before and after
          persist-credentials: false # the token does not stay in the folder

      - uses: prufyx/prufyx@<full commit SHA of v0.1.0-beta.4> # v0.1.0-beta.4
        with:
          version: v0.1.0-beta.4
          to: kubernetes=1.34.0 # the Kubernetes version you run or plan
          compare: "true"
```

A runner of your own needs git 2.41 or newer and the GitHub CLI (`gh`), which the
action uses to check the build attestation. Without `gh` the install stops. After
you add the file, open a pull request that changes a chart version, and see that
the job `compare` is in its checks. If it is not there, nothing was checked.

## 3. Change two things

1. `to`: the Kubernetes version you move to. Leave the line out to check without
   it: the checks that need the version are not done, and the report says
   `Kubernetes version not stated: checks that need it were not done`. Unless a
   program rule answers for what changes, nothing is then compared and the job
   fails.
2. The commit after `prufyx/prufyx@`: the full commit of the release, with the
   version after it as a comment. A tag name can be moved; a full commit cannot.
   This page is part of that commit, so it cannot print it. Look it up once:

```sh
git ls-remote https://github.com/prufyx/prufyx 'refs/tags/v0.1.0-beta.4^{}' 'refs/tags/v0.1.0-beta.4'
```

The commit is the 40 characters at the start of the line that ends in
`refs/tags/v0.1.0-beta.4^{}`, or of the only line if one comes back. The release page
(https://github.com/prufyx/prufyx/releases/tag/v0.1.0-beta.4) links to the same commit.
If the two differ, or you get no line, stop: nothing is pinned.

The change check is set only with `compare-fail-on`. The inputs `fail-on`, `format`,
`paths`, `knowledge-db`, `require-basis`, `resource-scope-complete`,
`target-api-apply-required`, `kubelet-version-min` and `kubelet-version-max`
belong to the scan of plain YAML folders: give none, and no scan runs; give one,
and the scan runs too and the job fails if either fails (without `paths` the scan
refuses its input).

## 4. What you see

Open Actions, the run of `Prufyx change check`, then Summary (the same text is in the
job log). The first line starts with `Prufyx change check:`. Under it: the images
and fields that change, for one version step; `Checks done:`; a reason and a next
step for each check that did not run; `What was rendered`. When the change holds no
upgrade step the report starts differently: see [section 6](#6-when-no-chart-is-found).

## 5. What the words mean

| Word | Meaning |
|---|---|
| `BLOCKED` | a check that ran found something that stops the upgrade |
| `UNKNOWN` | no blocker was found by the checks that ran. It is not a pass |
| `Nothing was compared` | the change was not understood or could not be rendered. It is not a pass |
| `not done` | this check did not run. The line says why |

The answer is never "safe". Most reports say `UNKNOWN`: the normal answer, with the
list of what was not checked; read each `Next step`. For `Nothing was compared`,
render both versions yourself and use the other form of the command.

What the job does:

| The pull request | Report | Job with the default |
|---|---|---|
| moves one chart or image version that is read, and a blocker is found | `BLOCKED` | fails |
| the same, no blocker found | `UNKNOWN`, with the checks that were done | does not fail |
| changes only text that no file names, such as a README outside a chart | `no upgrade step in this change; nothing was compared` | does not fail |
| moves two versions at once | `UNKNOWN`, nothing was compared | fails |
| changes only an image tag in the values of a chart that is not in your repository | `UNKNOWN`, nothing was compared | fails |
| changes only an image tag or digest in the values of a Flux `HelmRelease` with a `chartRef`, the chart not changing | `UNKNOWN`, nothing was compared, the release file is named | fails |
| moves the version of a chart from a private repository | `UNKNOWN`, nothing was compared | fails |
| moves one version and another changed file cannot be checked | `UNKNOWN`, the file is named | fails |
| moves the chart version of an Argo CD application that has a further source, such as a git `path` | `UNKNOWN`, the chart is compared and the other source is named as not read | does not fail, unless the change also touches a file that source can read; fails with `compare-fail-on: unknown` |
| changes or renders a manifest with an API version that the Kubernetes in `to` does not serve | the manifest or the finding is named | fails under every value |

**A green job is not a pass.** To also fail on the `UNKNOWN` of a comparison, add
`compare-fail-on: unknown`; a change with no upgrade step still passes, unless `to`
is set and a manifest in it uses an API version the target does not serve. The job
also fails on errors. It does not stop a merge by itself: to stop merges on
`BLOCKED`, make the job `compare` a required check in your branch protection (a
setting of GitHub, not tried here).

## 6. When no chart is found

The check looks for one version step. When the change holds none, for example only a
replica count changes, the job passes (unless a manifest in it uses an API version
that the Kubernetes in `to` does not serve) and the report is:

```text
no upgrade step in this change; nothing was compared
fixed fields not checked
These files changed without a version change and were not checked: web.yaml
```

When a version changes in a place the check does not read, the report is:

```text
Prufyx change check: UNKNOWN: the changed version is not a chart or image step the renderer knows. Next step: render both versions with your own tool and settings and give them to prufyx compare.
fixed fields not checked

Nothing was compared. This is not a pass: no check ran.

not compared: settings.yaml
```

There the job fails, by default too; only `compare-fail-on: none` lets it pass. The
same holds when a changed file cannot be read well enough to say which of the two
cases it is. Which files count is in
[compare-repository.md](compare-repository.md#no-upgrade-step-or-not-checked).

## 7. Switch it off

Delete the file `.github/workflows/prufyx.yml`. That removes everything.

## Reference

If your change is not one of these, the answer is `UNKNOWN` and the report says what
to do.

### What it reads, and what it does not

One version step per pull request. helmfile is not run, and no chart template of your
repository is run to find an Argo CD application.

| Read | Not read: the answer is `UNKNOWN` |
|---|---|
| Argo CD `Application`: the version of a chart (`chart` and `targetRevision`) from an `https` chart repository or a public OCI registry. Its values written in it, and values files of this repository written as `$ref/path` | a version of a git `path` source; a further source beside the chart, which is named as not read; `helm.parameters`; a values file written as a path inside the chart or taken from another repository |
| Argo CD `ApplicationSet` with one `list` generator, or one `git` generator with `files` of this repository | every other generator, `templatePatch`, template functions |
| an `Application` in the templates of a chart, when what it needs is written literally | one whose source, version or namespace the template sets |
| Flux `HelmRelease`: a chart version with a `HelmRepository`, or `ref.tag` of an `OCIRepository` written on a line of its own. Its values go into the render. A change of only an image tag in them is not compared. A ConfigMap of its own folder (generated by the kustomization there, or written as a manifest), and `postRenderers` patches and images | a chart from a `GitRepository` or a `Bucket`; values from a Secret or from a ConfigMap of another folder; one `OCIRepository` used by several releases; an image tag or digest in the values of a release with a `chartRef`; a chart version and an image line of its values in one change; the tags of several `OCIRepository` objects in one change |
| helmfile: the `version` of a release, with plain fields. `environments` of a file with no template are passed over | templates, `hooks`, `set`, `secrets` of a release and any other field |
| kustomize: `images` `newTag`, or the image of a manifest a kustomization builds | `helmCharts`, a remote address, plugins |
| your own chart: a dependency version in `Chart.yaml`, or an image tag in `values.yaml` | a change of its templates in the same request; a dependency from a private repository or registry |
| the image of a `Deployment` or `StatefulSet` that no tool renders | the image of other kinds of workload that no tool renders |

A private chart repository, two version steps in one request and a renamed or binary
file also give `UNKNOWN`. For an Argo CD values file or a `git` generator, the
command needs `--repository-url` and `--branch`; the workflow gives both. More
detail is in [compare-repository.md](compare-repository.md#what-it-reads).

### What it never does

**What runs on the runner.** `helm` and `kustomize` (or `kubectl kustomize`). The job uses the network to download prufyx and its
checksums from github.com, and to download charts. A chart address in your files is
used only when it is an `https` address or an OCI registry with a public host name;
where that repository sends `helm` for the chart file is for `helm` to follow. The
templates of the chart run in the job, with an empty kubeconfig, no cluster access
given, and none of the job's environment variables but `PATH`. Your own files are
read as they were before the change, with only the new version put in, so a template
that the pull request changes is not run.

**What the report shows.** It goes to the job summary and to the job log, so everybody
who can read the run can read it. It can show image references and, for a changed
field the Kubernetes API defines, an old and new number, switch, quantity or fixed
word; no other value of your files
([the list](render-compare.md#the-answer)). Names of objects, keys, flags and
variables are shown. With `redact: "true"` changed values are left out, and names and
paths are replaced or left out.

The compared files are renders. They can hold values that nobody can read in your
repository: what `helm --set` takes from a CI secret, decrypted SOPS or external
values, the defaults of a private chart. When you render with secrets, set
`redact`. The workflow above gives `helm` no CI secret.

**What it may do.** It needs `contents: read` and no secret of yours. It posts no
comment, writes nothing to the pull request, changes no file in your repository and
does not talk to your cluster. The action hands the token of the job to its
installation only, for the attestation check.
