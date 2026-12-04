### Changed

- The reviewed chart-source records for the external-secrets, istio gateway, keda and opentelemetry-collector charts are withdrawn: their cited lines do not name the chart, and for istio the upstream repository address also changed. A scan that declares one of these charts is refused and evaluates nothing.
