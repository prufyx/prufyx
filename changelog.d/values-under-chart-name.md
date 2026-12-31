### Fixed

- `check cert-manager-values` passed on a parent chart's values that hold a removed key under `cert-manager`. A values file with that root key is now `UNKNOWN`, unless a removed key at the top level blocks it. Known limit: `check` does not read values written under another name for this chart (a sub-chart alias, for example `cm:`) or under `global:`, and can answer `PASS` on them.
