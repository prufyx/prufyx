### Changed

- The CRD version extractor (2.19.0) no longer refuses the attestation of a release line for a changed excluded file when both releases prove that it is a decoded kustomization or `Chart.yaml` that defines no custom resource and names the exact same external references. The path and both SHA-256 digests of the change are recorded under `completeness.excludedChanges`. Every other changed excluded file keeps its refusal.
