### Fixed

- `scan` no longer passes a Kubernetes upgrade over an input that holds a kustomize, Flux, k3s or Argo CD deployer object (for example a `HelmRelease` or an `Application`). It answers `UNKNOWN`, names the files and asks for the rendered output; removed API versions in the other manifests still block.
- `scan` no longer reads a patch as an applied object. A removed API version that is a patch, or that a patch reaches through what its kustomization includes (by kind and name), is `UNKNOWN` and both files are named; it blocks nothing until the manifests are rendered. Other removed API versions still block.
