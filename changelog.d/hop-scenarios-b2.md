### Added

- kindval: hop scenarios (chart-defaults) for harbor 2.13 to 2.15 and kyverno 1.17 to 1.19, two pairs each, chart packages pinned by sha256.
- Refusals recorded as a judgement, no scenario written, and this PR adds no code that emits them: cilium (not-an-addon-hop-on-kind, the chart replaces the cluster network plugin), istio base chart (judgement, not tested: no-ready-condition-probe, the chart holds no workload; the repository index was not fetchable, HTTP 403), longhorn (judgement, not tested: no-ready-condition-probe, needs node-level storage tooling that a kind node lacks).
- Object names come from the chart naming helpers and are not confirmed by a render.
