### Changed

- The CRD version extractor (2.18.0) no longer stops a release or reports a conflict for an `apiextensions.k8s.io/v1beta1` definition that sits beside the `v1` definition of the same name, group and kind, in the listed paths or elsewhere in the repository. The v1 definition is the source; the v1beta1 one is recorded (the `legacy` member of an inventory; in the scan a `legacy-copy` finding with the reason `v1beta1-superseded`), and such a pair is not attested. Every other v1beta1 shape keeps its earlier outcome.
