### Added

- `prufyx scan` decides the reviewed Prometheus configuration-key rules from the `prometheus.yml` in a ConfigMap that the Prometheus container of your rendered manifests mounts and names with `--config.file`. It answers UNKNOWN with the reason when that file cannot be followed exactly, or when jobs, alertmanager mappings or the remote-write HTTP/2 need give different answers. The rest of the Prometheus upgrade stays unchecked, so the scan never passes it.
