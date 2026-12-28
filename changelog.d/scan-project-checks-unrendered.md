### Changed

- A `scan` project check now blocks only when the whole input was read and is of kinds the check knows. A file or document that was not read (a README, a chart archive, a kustomization, a values file, a template, a Terraform file), a deployer object or another custom resource, a patch directive, or text that may still be substituted gives an unknown result that names the file. Pass the rendered manifests of the component, and nothing else.
- A `scan` project check is unknown, and names the file, when any image of the project in the input is one it does not read: another, floating or missing tag, a digest without a tag, another registry, a Job, CronJob, Pod or other kind, or an init container.
- With only `--to`, `scan` runs no project check, also when the manifests show the current version.
- `grafana.ini` is read as Grafana reads it, in `scan` and in `check project`. A byte order mark at the start is skipped, so a blocker behind it is now reported. A section header with spaces inside, a line ending in `\`, a value beginning with `"""` or a backtick, and in `[alerting]` a quoted key or a `:` before `=` give an unknown result.
- A `mariadb-operator` field set to null is not set, in `check project` and in `scan`: the API server drops it.
- A ConfigMap key that is also in `stringData` or `binaryData` is not read by a project check.
- `scan` does not run the `argo-workflows` project check from manifests; the gap names the `check project` command.
- On a path of several hops, a blocker of a project check belongs to the whole upgrade, so `plan` shows it on the last step, not the first.
- Where no project check was run, `scan` says so instead of saying that only the project checks ran.
