# How do I put it into my repository: GitHub Actions

You get a report on every pull request that changes a version. You add one file to
your repository. It takes about five minutes, and you change two values in it. The
report says what the new version changes in what you deploy.

This page is for release `v0.1.0-beta.4`. The workflow installs that release and
checks the download against the release's checksums and its build attestation.
Nothing is built from source. **This has not been run on GitHub itself yet.** The
project's tests run the action's scripts.

## 1. Try it on your own machine (optional)

Skip to section 2 if you only want the workflow. You need git 2.41 or newer, `helm`
for charts and `kustomize` or `kubectl` for kustomization folders. Install prufyx
once (Linux amd64; for another system take the file with its name from the release
page). This checks the file against the release's `SHA256SUMS` before it unpacks
anything:

```sh
v=v0.1.0-beta.4; f=prufyx_${v}_linux_amd64.tar.gz; u=https://github.com/prufyx/prufyx/releases/download/$v; curl -fsSLO $u/$f && curl -fsSL $u/SHA256SUMS | grep " $f\$" | sha256sum -c - && tar xzf $f && mkdir -p ~/.local/bin && install prufyx_${v}_linux_amd64/prufyx ~/.local/bin/
export PATH="$HOME/.local/bin:$PATH"
prufyx help compare
```

`SHA256SUMS` comes from the same release, so it finds a damaged file but not a
wrongly built one. To check who built the file, run
`gh attestation verify "$f" --repo prufyx/prufyx` before you unpack it.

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
Both forms take `--fail-on blocked|unknown|none`, with the meaning it has for `scan`;
the command defaults to `unknown`, the workflow to `blocked`. When something was there
to compare and was not compared, the job fails under `blocked` and `unknown`; only
`none` lets it pass. A change with no upgrade step passes, and its report starts
`no upgrade step in this change; nothing was compared`. The flags of the two forms
cannot be mixed otherwise.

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
   it: the check still says what changes, the checks that need the version are not
   done, and the report says
   `Kubernetes version not stated: checks that need it were not done`.
2. The commit after `prufyx/prufyx@`. Pin the action to the full commit of the
   release, and keep the version after it as a comment. A tag name can be moved
   later; a full commit cannot. This page is part of that commit, so it cannot
   print it. Look it up once:

```sh
git ls-remote https://github.com/prufyx/prufyx 'refs/tags/v0.1.0-beta.4^{}' 'refs/tags/v0.1.0-beta.4'
```

The commit is the 40 characters at the start of the line that ends in
`refs/tags/v0.1.0-beta.4^{}`, or of the only line if one comes back. The release page
(https://github.com/prufyx/prufyx/releases/tag/v0.1.0-beta.4) shows the same commit.
If the two differ, or you get no line, stop: nothing is pinned.

The change check is set only with `compare-fail-on`, not with `fail-on`. The inputs
`fail-on`, `format`, `paths`, `knowledge-db`, `require-basis`,
`resource-scope-complete` and `target-api-apply-required` belong to the scan of
plain YAML folders. Give none, and no scan runs. Give one, and the scan runs too
and the job fails if either fails; without `paths` the scan refuses its input.

## 4. What you see

Open Actions in your repository, the run of `Prufyx change check`, then Summary.
The same text is in the job log. The first line starts with
`Prufyx change check:`. Under it: which images and fields change, for one version
step; `Checks done:`, how many of the checks could run; a reason and a next step
for each check that did not run; and `What was rendered`, the files and the step
used. When the change holds no upgrade step the report starts differently: see
[section 6](#6-when-no-chart-is-found).

## 5. What the words mean

| Word | Meaning |
|---|---|
| `BLOCKED` | a check that ran found something that stops the upgrade |
| `UNKNOWN` | no blocker was found by the checks that ran. It is not a pass |
| `Nothing was compared` | the change was not understood or could not be rendered. It is not a pass |
| `not done` | this check did not run. The line says why |

The answer is never "safe". Most reports will say `UNKNOWN`: the normal answer, with
the list of what was not checked. Read each `Next step`. If the job is red, open the
summary and read the first line. `BLOCKED`: the new version breaks something you
deploy, and the report names it. `Nothing was compared`: the change was not
understood; render both versions yourself and use the other form of the command.

What the job does:

| The pull request | Report | Job with the default |
|---|---|---|
| moves one chart or image version that is read, and a blocker is found | `BLOCKED` | fails |
| the same, no blocker found | `UNKNOWN`, with the checks that were done | does not fail |
| changes only text that no file names, such as a README outside a chart | `no upgrade step in this change; nothing was compared` | does not fail |
| moves two versions at once | `UNKNOWN`, nothing was compared | fails |
| changes only an image tag in the values of a chart that is not in your repository | `UNKNOWN`, nothing was compared | fails |
| moves the version of a chart from a private repository | `UNKNOWN`, nothing was compared | fails |
| moves one version and another changed file cannot be checked | `UNKNOWN`, the file is named | fails |
| moves the chart version of an Argo CD application that has a further source, such as a git `path` | `UNKNOWN`, the chart is compared and the other source is named as not read | does not fail, unless the change also touches a file that source can read; fails with `compare-fail-on: unknown` |
| changes or renders a manifest with an API version that the Kubernetes in `to` does not serve | the manifest or the finding is named | fails under every value |

**A green job is not a pass.** It means that no blocker was found by the checks that
ran, if any ran. To also fail on the `UNKNOWN` of a comparison, add
`compare-fail-on: unknown`; a change with no upgrade step still passes. The job also
fails on errors. It does not stop a merge by itself: to stop merges on `BLOCKED`,
make the job `compare` a required check in your branch protection (a setting of
GitHub, not tried here).

## 6. When no chart is found

The check looks for one version step. When the change holds none, for example only a
replica count changes, the job passes and the report is:

```text
no upgrade step in this change; nothing was compared
These files changed without a version change and were not checked: web.yaml
```

When a version changes in a place the check does not read, the report is:

```text
Prufyx change check: UNKNOWN: the changed version is not a chart or image step the renderer knows. Next step: render both versions with your own tool and settings and give them to prufyx compare.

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
| Flux `HelmRelease`: a chart version with a `HelmRepository`, or `ref.tag` of an `OCIRepository` written on a line of its own. Its values, a ConfigMap of its own folder (generated by the kustomization there, or written as a manifest), and `postRenderers` patches and images | a chart from a `GitRepository` or a `Bucket`; values from a Secret or from a ConfigMap of another folder; one `OCIRepository` used by several releases |
| helmfile: the `version` of a release, with plain fields. `environments` of a file with no template are passed over | templates, `hooks`, `set`, `secrets` of a release and any other field |
| kustomize: `images` `newTag`, or the image of a manifest a kustomization builds | `helmCharts`, a remote address, plugins |
| your own chart: a dependency version in `Chart.yaml`, or an image tag in `values.yaml` | a change of its templates in the same request; a dependency from a private repository or registry |
| the image of a `Deployment` or `StatefulSet` that no tool renders | the image of other kinds of workload that no tool renders |

A private chart repository, two version steps in one request and a renamed or binary
file also give `UNKNOWN`. For an Argo CD values file or a `git` generator, the
command needs `--repository-url` and `--branch`; the workflow gives both. More
detail is in [compare-repository.md](compare-repository.md#what-it-reads).

### What it never does

**What runs on the runner.** The job runs `helm` and `kustomize` (or
`kubectl kustomize`) from the runner. It uses the network to download prufyx and its
checksums from github.com, and to download charts. A chart address in your files is
used only when it is an `https` address or an OCI registry with a public host name;
where that repository sends `helm` for the chart file is for `helm` to follow. The
templates of the chart run in the job, with an empty kubeconfig, no cluster access
given, and none of the job's environment variables but `PATH`. Your own files are
read as they were before the change, with only the new version put in, so a template
that the pull request changes is not run.

**What the report shows.** It goes to the job summary and to the job log, so everybody
who can read the run can read it. It can show image references and, for a changed
field, the old and the new value. Secret data and ConfigMap entries are not printed.
With `redact: "true"` changed values are left out, and names and paths are replaced
or left out.

**What it may do.** It needs `contents: read` and no secret of yours. It posts no
comment, writes nothing to the pull request, changes no file in your repository and
does not talk to your cluster. The action hands the token of the job to its
installation only, for the attestation check.
