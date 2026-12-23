# Own manifests, application image raised

Fifteen upgrade steps for people who write their own manifests: apply release X,
then change only the application image to Y (plus Y's custom resource
definitions). No community chart is used.

| project | newest patch of the last six release lines |
|---|---|
| Argo CD | 3.1.16, 3.2.12, 3.3.19, 3.4.19, 3.5.13, 3.6.7 |
| Argo Workflows | 3.4.18, 3.5.15, 3.6.19, 3.7.18, 4.0.17, 4.1.8 |
| Vault | 1.19.5, 1.20.4, 1.21.4, 2.0.4, 2.1.2, 2.2.3 |

- `argo-cd/`, `argo-workflows/`: the options laid over the project's own
  `install.yaml` of release X.
- `vault/`: a configuration and a StatefulSet written here.
- `render.py`: writes the X and Y kustomizations of one step.
- `sources.py`: names, for every option and release, the file and line of that
  release's tag (github.com/argoproj/argo-cd, github.com/argoproj/argo-workflows,
  github.com/hashicorp/vault) where the option is found.

Vault option pages: https://developer.hashicorp.com/vault/docs/configuration

No step has been run yet: there are no results here.
