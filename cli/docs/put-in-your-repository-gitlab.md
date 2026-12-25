# How do I put it into my repository: GitLab CI

You get a report on every merge request that changes a version. You build one image,
add one file and edit `.gitlab-ci.yml`. The report says what the new version changes
in what you deploy.

This page is for release `v0.1.0-beta.4`. The release publishes the program as files
with checksums and no container image, so you build one small image once (section 2).

**Before you start** you need a registry your runners can pull from, a GitLab that
accepts `spec: inputs` with `include` (GitLab documents this from 17.0), a runner that
runs images, and permission to edit `.gitlab-ci.yml`. **You set this up by hand, and it
has not been run on a GitLab server.** The project's tests run the job file as a
script.

## 1. Try it on your own machine (optional)

Sections 2 to 4 are all needed; this one is not. You need git 2.41 or newer, `helm`
for charts and `kustomize` or `kubectl` for kustomization folders. Install prufyx once
(Linux amd64; for another system take the file with its name from the release page).
This checks the file against the release's `SHA256SUMS` before it unpacks anything:

```sh
v=v0.1.0-beta.4; f=prufyx_${v}_linux_amd64.tar.gz; u=https://github.com/prufyx/prufyx/releases/download/$v; curl -fsSLO $u/$f && curl -fsSL $u/SHA256SUMS | grep " $f\$" | sha256sum -c - && tar xzf $f && mkdir -p ~/.local/bin && install prufyx_${v}_linux_amd64/prufyx ~/.local/bin/
export PATH="$HOME/.local/bin:$PATH"
prufyx help compare
```

`SHA256SUMS` comes from the same release, so it finds a damaged file but not a
wrongly built one.

Go to the top folder of your own repository, on the branch with the change, with the
change committed. These commands write the same two folders as the job:

```sh
git fetch --quiet origin
git worktree add --quiet --detach ../prufyx-before "$(git merge-base origin/main HEAD)"
git worktree add --quiet --detach ../prufyx-after HEAD
prufyx compare --before ../prufyx-before --after ../prufyx-after \
  --to kubernetes=1.34.0 \
  --repository-url https://gitlab.example.com/GROUP/PROJECT --branch main
git worktree remove ../prufyx-before
git worktree remove ../prufyx-after
```

Put your branch for `main`, your Kubernetes version for `1.34.0` and the web address
of your project for `https://gitlab.example.com/GROUP/PROJECT`. The line that names
the `helm` version can differ. The command ends with status 10 for `BLOCKED` and 11
for `UNKNOWN`.

`prufyx compare --before DIR --after DIR` RUNS `helm` and `kustomize` (or
`kubectl kustomize`) on your machine. `prufyx compare --old FILE --new FILE`, on
renders you made yourself, runs no program. See [render-compare.md](render-compare.md).
Both forms take `--fail-on blocked|unknown|none`, with the meaning it has for `scan`;
the command defaults to `unknown`, the job to `blocked`. When something was there to
compare and was not compared, the job fails under `blocked` and `unknown`; only `none`
lets it pass. A change with no upgrade step passes, and its report starts
`no upgrade step in this change; nothing was compared`. The flags of the two forms
cannot be mixed otherwise.

## 2. Build an image

Save this as `Dockerfile` in an empty folder. It takes the release file by version and
checks it against the release's `SHA256SUMS`. The build stops if the version is not
set, the machine is not known, the checksum line is missing or doubled, the file does
not match, or the program does not know `compare`.

```dockerfile
FROM alpine:3.22
RUN apk add --no-cache bash git helm kustomize curl
ARG PRUFYX_VERSION
RUN set -eu; \
    case "${PRUFYX_VERSION}" in v[0-9]*) ;; *) echo "set PRUFYX_VERSION, for example v0.1.0-beta.4" >&2; exit 1 ;; esac; \
    case "$(uname -m)" in x86_64) a=amd64 ;; aarch64) a=arm64 ;; *) echo "unsupported machine" >&2; exit 1 ;; esac; \
    f="prufyx_${PRUFYX_VERSION}_linux_${a}.tar.gz"; \
    u="https://github.com/prufyx/prufyx/releases/download/${PRUFYX_VERSION}"; \
    cd /tmp; \
    curl -fsSLO "$u/$f"; \
    curl -fsSLO "$u/SHA256SUMS"; \
    grep " ${f}\$" SHA256SUMS > sum.txt; \
    test "$(wc -l < sum.txt)" -eq 1; \
    sha256sum -c sum.txt; \
    tar xzf "$f"; \
    install "prufyx_${PRUFYX_VERSION}_linux_${a}/prufyx" /usr/local/bin/prufyx; \
    rm -rf /tmp/*; \
    prufyx help compare > /dev/null
```

The project has not built this `Dockerfile` with this release yet. Build it and push
it to your registry. Use your own registry name.

```sh
docker build --build-arg PRUFYX_VERSION=v0.1.0-beta.4 -t registry.example.com/tools/prufyx:v0.1.0-beta.4 .
docker push registry.example.com/tools/prufyx:v0.1.0-beta.4
```

## 3. Add the job file

Copy `templates/compare.yml` of the release into your repository as
`.gitlab/prufyx-compare.yml`. Do not change it. Take it from the full commit of the
release: a tag name can be moved later; a full commit cannot. This page is part of
that commit, so it cannot print it. Look it up once:

```sh
git ls-remote https://github.com/prufyx/prufyx 'refs/tags/v0.1.0-beta.4^{}' 'refs/tags/v0.1.0-beta.4'
```

The commit is the 40 characters at the start of the line that ends in
`refs/tags/v0.1.0-beta.4^{}`, or of the only line if one comes back. The release page
(https://github.com/prufyx/prufyx/releases/tag/v0.1.0-beta.4) shows the same commit.
If the two differ, or you get no line, stop. Read the file at
`https://raw.githubusercontent.com/prufyx/prufyx/<full commit SHA of v0.1.0-beta.4>/templates/compare.yml`
before you commit it.

## 4. Include it and say when it runs

Add all of this to `.gitlab-ci.yml`. Put your image name, once. After that the one
value you change is the Kubernetes version in `to`.

```yaml
include:
  - local: .gitlab/prufyx-compare.yml
    inputs:
      image: registry.example.com/tools/prufyx:v0.1.0-beta.4
      to: kubernetes=1.34.0

prufyx-compare:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
```

**Do not leave out the `prufyx-compare` lines.** The job file holds the same rule, but
GitLab's documentation says that rules in an included file do not make merge request
pipelines start: they must be in `.gitlab-ci.yml` itself
([merge request pipelines](https://docs.gitlab.com/ci/pipelines/merge_request_pipelines/#configure-merge-request-pipelines)).

Before you merge this into a project that already has pipelines, check two things.
Both are from GitLab's documentation, and neither was tried here:

- If your `.gitlab-ci.yml` has `workflow: rules`, they must let merge request
  pipelines start. If they do not, this job never runs.
- If your other jobs run in branch pipelines, a push to a merge request now starts two
  pipelines. With **Pipelines must succeed** turned on, GitLab says it checks the
  merge request pipeline, not the branch pipeline
  ([two pipelines](https://docs.gitlab.com/ci/pipelines/mr_pipeline_troubleshooting/)).
  A failed job of yours in the branch pipeline may then no longer block the merge. To
  keep it blocking, run that job in merge request pipelines too.

You can also delete the `to` line. The check still says what changes, and says
`Kubernetes version not stated: checks that need it were not done`. The job needs no
folder list and no other job before it. It is in the stage `test`; if your pipeline
has no such stage, add the input `stage` with one of yours.

Then open a merge request that changes a chart version, and see that the job
`prufyx-compare` is in its pipeline. If it is not there, nothing was checked: the job
file has been run as a script by the project's tests, not on a GitLab server, so it
has not been tried that GitLab accepts the include and the rule.

## 5. What you see

Open the merge request, then the pipeline, then the job `prufyx-compare`. The report
is in the job log and under `Prufyx change check` in the job artifacts; GitLab may
also link it from the merge request. The first line starts with
`Prufyx change check:`. Under it: which images and fields change, for one version
step; `Checks done:`, how many of the checks could run; a reason and a next step for
each check that did not run; and `What was rendered`, the files and the step used.

## 6. What the words mean

| Word | Meaning |
|---|---|
| `BLOCKED` | a check that ran found something that stops the upgrade |
| `UNKNOWN` | no blocker was found by the checks that ran. It is not a pass |
| `Nothing was compared` | the change was not understood or could not be rendered. It is not a pass |
| `not done` | this check did not run. The line says why |

The answer is never "safe". Most reports will say `UNKNOWN`: the normal answer, with
the list of what was not checked. Read each `Next step`.

The job fails on `BLOCKED`, when something was not compared, on an API version the
target does not serve, and on errors. It does not fail on the `UNKNOWN` of a
comparison. **A green job is not a pass.** To also fail on that `UNKNOWN`, add the
input `fail-on: unknown` (on GitLab the input is `fail-on`; on GitHub it is
`compare-fail-on`). That includes a further Argo CD source beside the chart, which is
named as not read: with the default the job does not fail for it, unless the change
also touches a file that source can read. The job does not stop a merge by itself: to
stop merges on a failed job, turn on **Pipelines must succeed** in the project's merge
request settings (a setting of GitLab, not tried here).

## 7. When no chart is found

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

There the job fails, by default too; only `fail-on: none` lets it pass. The same holds
when a changed file cannot be read well enough to say which of the two cases it is. It
also fails when a version step was compared and another changed file was not: the
report names it.

## 8. Switch it off

Delete the `include` entry and the `prufyx-compare` lines from `.gitlab-ci.yml`. Then
delete `.gitlab/prufyx-compare.yml`.

## Reference

If your change is not one of these, the answer is `UNKNOWN` and the report says what
to do.

### What it reads, and what it does not

One version step per merge request. helmfile is not run, and no chart template of your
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
file also give `UNKNOWN`. For an Argo CD values file or a `git` generator, the command
needs `--repository-url` and `--branch`; the job gives both. More detail is in
[compare-repository.md](compare-repository.md#what-it-reads).

### What it never does

- It posts no comment on your merge request.
- It uses no access token.
- It does not talk to your cluster.
- It changes no file in your repository.

It uses the network to download the chart from the address written in your repository.
The chart's templates run in the job. Secret data is not printed.
