// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package scanrun

import (
	"slices"
	"testing"
)

// TestChartValuesUnderTheChartNameDoNotPass: the values of a parent chart put
// this chart's keys under its name, where they are not read, so a refused key
// there must not pass its rule.
func TestChartValuesUnderTheChartNameDoNotPass(t *testing.T) {
	knowledge := installCharts(t, baseChartEntries(""))
	report := chartScan(t, knowledge, []string{"auth:\n  token: x\nkeda:\n  legacy:\n    key: 1\n"}, "--helm-set", `a\.b=1`, "--helm-values-complete", "--to", "kubernetes=1.31.0").Report
	if slices.Contains(passIDs(report), chartForbidID) {
		t.Fatalf("passed over a refused key under the chart name: %v %+v", passIDs(report), report.Gaps)
	}
}
