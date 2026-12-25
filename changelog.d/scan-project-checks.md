### Changed

- `scan` now runs the Grafana, Loki, Argo Workflows and MariaDB Operator checks when the manifests hold both the workload and its configuration; such a step can be BLOCKED or name what is missing. It never gives a PASS.
