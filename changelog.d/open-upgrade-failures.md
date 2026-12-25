### Changed

- Upgrades of Volcano into 1.14 or 1.15, KubeMod into 0.19 and Strimzi into 1.0 are no longer PASS: `scan` and `check` answer UNKNOWN and name what is open, with its upstream source (a Job that applying the new manifests cannot change; `status.storedVersions`, which is not checked). BLOCKED answers are unchanged.
