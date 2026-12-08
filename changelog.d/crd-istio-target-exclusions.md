### Changed

- The Istio CRD target declares that `pkg/config/schema/metadata.yaml` defines no CustomResourceDefinition (checked at every release), so a change to that code-generation list no longer keeps an Istio line from attestation. The reviewed exclusion of the whole `tests/integration/pilot/testdata/` directory is narrowed to its two MCS API templates: the Gateway API and inference extension copies there are in Kubernetes-reserved API groups and are left out by the default rule, and any other definition in the directory now blocks attestation.
