### Changed

- A `scan` project check now blocks only when the whole input was read and is of kinds the check knows. A file or document that was not read (a README, a chart archive, a kustomization, a values file, a template, a Terraform file), a deployer object or another custom resource, a patch directive, or text that may still be substituted gives an unknown result that names the file. Pass the rendered manifests of the component, and nothing else.
- A `mariadb-operator` field set to null is not set, in `check project` and in `scan`: the API server drops it.
- A ConfigMap key that is also in `stringData` or `binaryData` is not read by a project check.
- `scan` does not run the `argo-workflows` project check from manifests; the gap names the `check project` command.
- On a path of several hops, a blocker of a project check belongs to the whole upgrade, so `plan` shows it on the last step, not the first.
- Where no project check was run, `scan` says so instead of saying that only the project checks ran.
