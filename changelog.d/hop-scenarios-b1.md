kindval: hop scenarios (chart-defaults) for argo-cd 3.3 to 3.5, external-dns 0.22 to 0.24, velero 1.16 to 1.18 and keda 2.19 to 2.21.
Typed refusal chart-requires-values: cert-manager 1.19 to 1.20 and 1.20 to 1.21 (the chart installs no CRDs under its defaults, so no workload becomes Available).
Object names come from the chart naming helpers and are not confirmed by a render.
