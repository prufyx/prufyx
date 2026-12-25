# How do I put it into my repository: GitLab CI

You get a report on every merge request that changes a version. The report says
what the new version changes in what you deploy.

**This is not released yet.** No release of `github.com/prufyx/prufyx` has this
form of `prufyx compare`, and no image is published. So you build from source,
at one commit, and you build the image once.

Replace `<full commit SHA>` on this page with the full commit SHA of the Prufyx
ref you have reviewed. It must be a commit that holds this page. Use the same
one for the program and for the job file.

**You set this up by hand, and it has not been run on a GitLab server.** The
project's tests run the job file as a script.

## 1. Try it on your own machine first

You need git, Go 1.26, `helm` for charts and `kustomize` or `kubectl` for
kustomization folders. Build prufyx once:

```sh
git clone https://github.com/prufyx/prufyx.git prufyx-src
git -C prufyx-src checkout --detach <full commit SHA>
cd prufyx-src/cli
CGO_ENABLED=0 GOFLAGS=-mod=vendor go build -trimpath -buildvcs=false -o "$HOME/prufyx-bin/prufyx" ./cmd/prufyx-community
export PATH="$HOME/prufyx-bin:$PATH"
```

Then go to the top folder of your own repository, on the branch with the change,
and commit it. These commands make the same two folders as the job does:

`prufyx compare` has two forms, and they differ in what they run:

- `prufyx compare --before DIR --after DIR` RUNS `helm` and `kustomize` (or
  `kubectl kustomize`) on your machine. This page and the job use it.
- `prufyx compare --old FILE --new FILE`, on renders you made yourself, runs no
  program. See [render-compare.md](render-compare.md).

Both forms take `--fail-on blocked|unknown|none`, with the meaning it has for
`scan`; it defaults to `unknown`. The job below passes `blocked`.
When something was there to compare and was not compared, the job fails under
`blocked` and `unknown`; only `none` lets it pass. A change with no upgrade
step passes and its report starts
`no upgrade step in this change; nothing was compared`, unless `--to` is given
and a manifest in it uses an API version the target does not serve: then it ends
with 10 or 11 under every `--fail-on`. With `--to` and more than 200 changed
manifests, a change that cannot be held against the target ends with 11 under
`blocked` and `unknown`, and 0 under `none`. The flags of the two
forms cannot be mixed otherwise.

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

Put your branch for `main`, your Kubernetes version for `1.34.0` and the web
address of your project for `https://gitlab.example.com/GROUP/PROJECT`. You get
the report of the job, from the same flags. The line that names the `helm`
version can differ. The command ends with status 10 for `BLOCKED` and 11 for
`UNKNOWN`. It takes any two folders, so git is not needed for them.

## 2. Build an image

Save this as `Dockerfile` in an empty folder.

```dockerfile
FROM golang:1.26-alpine AS build
RUN apk add --no-cache git
ARG PRUFYX_COMMIT
RUN test "${#PRUFYX_COMMIT}" -eq 40 \
 && git init -q /src \
 && git -C /src fetch -q --depth 1 https://github.com/prufyx/prufyx.git "$PRUFYX_COMMIT" \
 && git -C /src checkout -q --detach FETCH_HEAD
WORKDIR /src/cli
RUN CGO_ENABLED=0 GOFLAGS=-mod=vendor go build -trimpath -buildvcs=false -o /prufyx ./cmd/prufyx-community

FROM alpine:3.22
RUN apk add --no-cache bash git helm kustomize
COPY --from=build /prufyx /usr/local/bin/prufyx
```

The project has not built this `Dockerfile` yet. Build it and push it to your
registry. Use your own registry name.

```sh
docker build --build-arg PRUFYX_COMMIT=<full commit SHA> -t registry.example.com/tools/prufyx:local .
docker push registry.example.com/tools/prufyx:local
```

## 3. Add the job file

Copy the file
[`templates/compare.yml`](../../templates/compare.yml) from the same commit
into your repository as `.gitlab/prufyx-compare.yml`. Do not change it.

## 4. Include it and say when it runs

Add all of this to `.gitlab-ci.yml`. Put your image name, once. After that the
one value you change is the Kubernetes version in `to`.

```yaml
include:
  - local: .gitlab/prufyx-compare.yml
    inputs:
      image: registry.example.com/tools/prufyx:local
      to: kubernetes=1.34.0

prufyx-compare:
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
```

**Do not leave out the `prufyx-compare` lines.** The job file holds the same
rule, but the rule is repeated in `.gitlab-ci.yml` itself so that the job does
not depend on the rule of an included file. A pipeline with only the rule of the
job file was not tried here
([merge request pipelines](https://docs.gitlab.com/ci/pipelines/merge_request_pipelines/#configure-merge-request-pipelines)).

Before you merge this into a project that already has pipelines, check two
things. Both are from GitLab's documentation, and neither was tried here:

- If your `.gitlab-ci.yml` has `workflow: rules`, they must let merge request
  pipelines start. If they do not, this job never runs.
- If your other jobs run in branch pipelines, a push to a merge request now
  starts two pipelines. With **Pipelines must succeed** turned on, GitLab says
  it checks the merge request pipeline, not the branch pipeline
  ([two pipelines](https://docs.gitlab.com/ci/pipelines/mr_pipeline_troubleshooting/)).
  A failed job of yours in the branch pipeline may then no longer block the
  merge. To keep it blocking, run that job in merge request pipelines too.

You can also delete the `to` line. The check still says what changes, and says
`Kubernetes version not stated: checks that need it were not done`. The job
needs no folder list and no other job before it.

The job is in the stage `test`. If your pipeline has no such stage, add the
input `stage` with one of yours. The job runs in merge request pipelines only.

## 5. What you see

The job log shows the report. The merge request links it as
`Prufyx change check`. Its first line starts with `Prufyx change check:`. Under
it you find:

- which images and fields change, for one version step;
- `Checks done:` how many of the checks could run;
- reasons for each check that did not run, each with a next step;
- `What was rendered`: which files and which step were used.

## 6. What the words mean

| Word | Meaning |
|---|---|
| `BLOCKED` | a check that ran found something that stops the upgrade |
| `UNKNOWN` | no blocker was found by the checks that ran. It is not a pass |
| `Nothing was compared` | the change was not understood or could not be rendered. It is not a pass |
| `not done` | this check did not run. The line says why |

The answer is never "safe".

The job fails on `BLOCKED`, when something was not compared, on an API version
the target does not serve, and on errors. It does not fail on the `UNKNOWN` of a
comparison. **A green job is not a pass.** To also fail on that `UNKNOWN`, add
the input `fail-on: unknown`. That includes a further Argo CD source beside the
chart, which is named as not read: with the default the job does not fail for
it, unless the change also touches a file that source can read.

## 7. When no chart is found

The check looks for one version step. When the change holds none, for example
only a replica count changes, the job passes and the report is:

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

There the job fails, by default too; only `fail-on: none` lets it pass. The
same holds when a changed file cannot be read well enough to say which of the
two cases it is. It also fails when a version step was compared and another
changed file was not: the report names it.

## 8. What it reads, and what it does not

One version step per merge request. helmfile is not run, and no chart template
of your repository is run to find an Argo CD application.

| Read | Not read: the answer is `UNKNOWN` |
|---|---|
| Argo CD `Application`: the version of a chart (`chart` and `targetRevision`) from an `https` chart repository or a public OCI registry. Its values written in it, and values files of this repository written as `$ref/path` | a version of a git `path` source; a further source beside the chart, which is named as not read; `helm.parameters`; a values file written as a path inside the chart or taken from another repository |
| Argo CD `ApplicationSet` with one `list` generator, or one `git` generator with `files` of this repository | every other generator, `templatePatch`, template functions |
| an `Application` in the templates of a chart, when what it needs is written literally | one whose source, version or namespace the template sets |
| Flux `HelmRelease`: a chart version with a `HelmRepository`, or `ref.tag` of an `OCIRepository` written on a line of its own. Its values go into the render, but an image tag in them is not read today. A ConfigMap of its own folder (generated by the kustomization there, or written as a manifest), and `postRenderers` patches and images | a chart from a `GitRepository` or a `Bucket`; values from a Secret or from a ConfigMap of another folder; one `OCIRepository` used by several releases; an image tag or digest in the values of a release with a `chartRef`; a chart version and an image line of its values in one change; the tags of several `OCIRepository` objects in one change |
| helmfile: the `version` of a release, with plain fields. `environments` of a file with no template are passed over | templates, `hooks`, `set`, `secrets` of a release and any other field |
| kustomize: `images` `newTag`, or the image of a manifest a kustomization builds | `helmCharts`, a remote address, plugins |
| your own chart: a dependency version in `Chart.yaml`, or an image tag in `values.yaml` | a change of its templates in the same request; a dependency from a private repository or registry |
| the image of a `Deployment` or `StatefulSet` that no tool renders | the image of other kinds of workload that no tool renders |

A private chart repository, two version steps in one request and a renamed or
binary file also give `UNKNOWN`. For an Argo CD values file or a `git`
generator, the command needs `--repository-url` and `--branch`; the job gives
both. More detail is in [compare-repository.md](compare-repository.md#what-it-reads).

## 9. What it never does

- It posts no comment on your merge request.
- It uses no access token.
- It does not talk to your cluster.
- It changes no file in your repository.

It uses the network to download the chart from the address written in your
repository. The chart's templates run in the job. Secret data is not printed.

This job file has been run as a script by the project's tests, not on a GitLab
server. So it has not been tried that GitLab accepts the include and the rule,
or that a merge request starts the job. After you set it up, open a merge
request and see that the job `prufyx-compare` is in its pipeline. If it is not
there, nothing was checked.

## 10. Switch it off

Delete the `include` entry and the `prufyx-compare` lines from
`.gitlab-ci.yml`. Then delete `.gitlab/prufyx-compare.yml`.
