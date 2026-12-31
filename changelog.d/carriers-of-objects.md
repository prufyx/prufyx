### Fixed

- `scan` passed (exit `0`), beside at least one clean manifest, over a removed API version carried inside an object that applies it: a `ManifestWork` or `ManifestWorkReplicaSet`, a Fleet `Bundle`, a Crossplane `Object` or `Composition`, a k3s `HelmChartConfig` or an OpenShift `Template`. A Kubernetes upgrade over such an object is now `UNKNOWN`, with the file named. The custom-resource sets use the same list of carriers, and so are incomplete beside a kustomize `Component` or an OpenShift `Template` too.
