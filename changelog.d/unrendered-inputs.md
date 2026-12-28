### Fixed

- `scan` no longer passes a Kubernetes upgrade over an input that holds a kustomize, Flux, k3s or Argo CD deployer object (for example a `HelmRelease` or an `Application`). It answers `UNKNOWN`, names the files and asks for the rendered output; removed API versions in the other manifests still block.
