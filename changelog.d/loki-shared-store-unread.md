### Fixed

- The Loki compactor check answers `UNKNOWN` when `shared_store` is set in a place the check does not read. For a file with a top-level `compactor` section it used to answer `PASS`. This covers Helm values files that carry the Loki configuration under `loki.structuredConfig` or `loki.config`, and the `shared_store` setting of the `boltdb_shipper` and `tsdb_shipper` sections (these two also used to answer `PASS`). A file whose top-level `compactor` section sets `shared_store` still answers `BLOCKED`. For a Helm values file, pass the plain Loki configuration file to get an answer.
