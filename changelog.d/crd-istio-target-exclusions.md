### Changed

- The Istio CRD target declares that `pkg/config/schema/metadata.yaml` defines no CustomResourceDefinition (checked at every release), so a change to that code-generation list no longer keeps an Istio line from attestation. The reviewed exclusion of `tests/integration/pilot/testdata/` is removed: its copies of Gateway API, inference extension and MCS API definitions are in Kubernetes-reserved API groups and are left out by the default rule, and any other definition there now blocks attestation.
