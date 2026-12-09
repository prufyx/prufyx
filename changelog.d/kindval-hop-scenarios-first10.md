### Added

- `kindval` hop scenario files (claims v4, values profile `chart-defaults`, no values override) for the two newest upgrade pairs of coredns, kube-state-metrics, metrics-server and ingress-nginx: 8 files under `cli/internal/tools/kindval/scenarios/<project>/`.
- Each scenario pins both chart packages by sha256, names only seed objects without `data` or `stringData`, and lists probes the contract defines. fluent-bit is refused with the reason `no-ready-condition-probe`: under chart defaults its workload has no readiness condition to probe.
- A test decodes every scenario strictly and refuses a non-public repository, a missing or malformed digest, a `data` member and another profile.
