# Own manifests, application image raised

Upgrade steps for people who write their own manifests: apply release X, then
change only the application image to Y (plus Y's custom resource definitions).
No community chart is used.

| project | newest patch of the last six release lines | steps in `own.json` |
|---|---|---|
| Argo Workflows | 3.4.18, 3.5.15, 3.6.19, 3.7.18, 4.0.17, 4.1.8 | 5 |
| Vault | 1.19.5, 1.20.4, 1.21.4, 2.0.4, 2.1.2, 2.2.3 | 5 |
| Argo CD | 3.1.16, 3.2.12, 3.3.19, 3.4.19, 3.5.13, 3.6.7 | 5 |

- `own.json`: the steps, as lists of manifest addresses (X, then Y).
- `argo-workflows/`: the controller configuration, the two deployments for each
  release, and the database the archive option needs. Account and permission
  objects come from the release's `install.yaml`.
- `vault/`: the configuration and one StatefulSet for each release.
- `argo-cd/`: the three configuration maps, and `workloads.yaml`, written after
  the 3.1.16 `install.yaml`. One commit per release changes only its image tag;
  `own.json` names each release's file by commit.
- `sources.py`: names, for every option and release, the file and line of that
  release's tag (github.com/argoproj/argo-cd, github.com/argoproj/argo-workflows,
  github.com/hashicorp/vault) where the option is found.

Limits of a Vault step: the pod counts as ready when the server answers, sealed
and not initialised. It shows whether release Y starts with this configuration,
not whether a filled store opens. No workflow is submitted in the Argo Workflows
steps, so the executor is not exercised. No Application is synced in the Argo CD
steps.

Vault option pages: https://developer.hashicorp.com/vault/docs/configuration

The results of the runs are not kept here.
