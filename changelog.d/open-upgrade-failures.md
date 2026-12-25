### Changed

- Upgrades of Volcano into 1.14 or 1.15, KubeMod into 0.19 and Strimzi into 1.0 are no longer PASS: `scan` and `check` answer UNKNOWN and name what is open, with its upstream source (a Job that applying the new manifests cannot change; `status.storedVersions`, which is not checked). BLOCKED answers are unchanged.
- A result about custom-resource versions alone, for one step or for the steps of a longer upgrade, now ends with "custom-resource versions only; upgrade path not checked" when neither a reviewed path policy nor an upstream limit on the order of versions checks the step. In JSON the same words open the result's `scope`. No status, verdict or exit code changes.
