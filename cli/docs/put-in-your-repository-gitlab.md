# How do I put it into my repository: GitLab CI

You get a report on every merge request that changes a version. The report says
what the new version changes in what you deploy.

**This is not released yet.** It is on the branch `shelf/change-core` of
`github.com/prufyx/prufyx`. No image is published, so you build one once.

## 1. Build an image

Save this as `Dockerfile` in an empty folder.

```dockerfile
FROM golang:1.26-alpine AS build
RUN apk add --no-cache git
RUN git clone --depth 1 --branch shelf/change-core https://github.com/prufyx/prufyx.git /src
WORKDIR /src/cli
RUN CGO_ENABLED=0 GOFLAGS=-mod=vendor go build -trimpath -buildvcs=false -o /prufyx ./cmd/prufyx-community

FROM alpine:3.22
RUN apk add --no-cache bash git helm kustomize
COPY --from=build /prufyx /usr/local/bin/prufyx
```

The project has not built this `Dockerfile` yet. Build it and push it to your
registry. Use your own registry name.

```sh
docker build -t registry.example.com/tools/prufyx:local .
docker push registry.example.com/tools/prufyx:local
```

## 2. Add the job file

Copy the file
[`templates/check-change.yml`](../../templates/check-change.yml) from the branch
into your repository as `.gitlab/prufyx-check-change.yml`. Do not change it.

## 3. Include it

Add this to `.gitlab-ci.yml`. Put your image name and your Kubernetes version.

```yaml
include:
  - local: .gitlab/prufyx-check-change.yml
    inputs:
      image: registry.example.com/tools/prufyx:local
      to: kubernetes=1.34.0
```

The job is in the stage `test`. If your pipeline has no such stage, add the
input `stage` with one of yours. The job runs in merge request pipelines only.

## 4. What you see

The job log shows the report. The merge request links it as
`Prufyx change check`. Its first line starts with `Prufyx change check:`. Under
it you find:

- which images and fields change, for one version step;
- `Checks done:` how many of the checks could run;
- reasons for each check that did not run, each with a next step;
- `What was rendered`: which files and which step were used.

## 5. What the words mean

| Word | Meaning |
|---|---|
| `BLOCKED` | a check that ran found something that stops the upgrade |
| `UNKNOWN` | no blocker was found by the checks that ran. It is not a pass |
| `Nothing was compared` | the change was not understood or could not be rendered. It is not a pass |
| `not done` | this check did not run. The line says why |

The answer is never "safe".

The job fails on `BLOCKED`, on an API version the target does not serve, and on
errors. It does not fail on `UNKNOWN`. **A green job is not a pass.** To also
fail on `UNKNOWN`, add the input `fail-on: unknown`.

## 6. What it never does

- It posts no comment on your merge request.
- It uses no access token.
- It does not talk to your cluster.
- It changes no file in your repository.

It uses the network to download the chart from the address written in your
repository. The chart's templates run in the job. Secret data is not printed.

## 7. What it can read

One version step per merge request: for example a chart version in a Flux
`HelmRelease` or an Argo CD `Application`. The full list is in
[check-change.md](check-change.md#what-it-reads). For anything else it says
`UNKNOWN` and names the reason.

This job file has been run as a script by the project's tests, not on a GitLab
server.

## 8. Switch it off

Delete the `include` entry from `.gitlab-ci.yml`. Then delete
`.gitlab/prufyx-check-change.yml`.
