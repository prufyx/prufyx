// SPDX-License-Identifier: AGPL-3.0-only

package cncfprepare

import "testing"

// The Collector reads "::" in a key as nesting (confmap.KeyDelimiter,
// confmap/confmap.go lines 23-37 at v0.111.0). This reader does not take such a
// key apart, so a file that holds one is not decided.
func TestOpenTelemetryDoesNotDecideDelimiterKeys(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"root":                 "exporters:\n  debug: {}\nexporters::logging:\n  verbosity: detailed\n",
		"root with a name":     "exporters:\n  debug: {}\n\"exporters::logging/x\": {}\n",
		"deeper in the path":   "exporters:\n  debug: {}\nservice::pipelines::traces::exporters: [logging]\n",
		"inside service":       "exporters:\n  debug: {}\nservice:\n  telemetry::metrics:\n    level: none\n",
		"inside an exporter":   "exporters:\n  debug:\n    a::b: 1\n",
		"inside a processor":   "exporters:\n  debug: {}\nprocessors:\n  batch:\n    a::b: 1\n",
		"inside a sequence":    "exporters:\n  debug: {}\nprocessors:\n  x:\n    - a::b: 1\n",
		"with a logging entry": "exporters:\n  logging: {}\nreceivers::otlp: {}\n",
	} {
		t.Run(name, func(t *testing.T) {
			prepared, err := PrepareOpenTelemetryCollector([]byte(raw), OpenTelemetryFrom, OpenTelemetryTo, OpenTelemetryOfficialDistribution, true, true)
			if err != nil || prepared.State != StateUnknown || prepared.Reason != ReasonOpenTelemetryUnsupported {
				t.Fatalf("%q: state %s reason %s err %v", raw, prepared.State, prepared.Reason, err)
			}
			metrics, err := PrepareOpenTelemetryInternalMetrics([]byte(raw), OpenTelemetryFrom, OpenTelemetryTo, OpenTelemetryOfficialDistribution, "true", "true", true, true)
			if err != nil || metrics.State != StateUnknown {
				t.Fatalf("%q: metrics state %s err %v", raw, metrics.State, err)
			}
		})
	}
	// A value may hold "::".
	prepared, err := PrepareOpenTelemetryCollector([]byte("receivers:\n  otlp:\n    endpoint: \"[::]:4317\"\nexporters:\n  debug: {}\n"), OpenTelemetryFrom, OpenTelemetryTo, OpenTelemetryOfficialDistribution, true, true)
	if err != nil || prepared.State != StatePrepared || prepared.Reason != ReasonOpenTelemetryAbsent {
		t.Fatalf("value: state %s reason %s err %v", prepared.State, prepared.Reason, err)
	}
}
