// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package scanrun

import (
	"slices"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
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

// TestChartValuesUnderAnotherKey: keys under the chart name, an alias or
// "global" are not read, so no values rule passes and the reason says why.
func TestChartValuesUnderAnotherKey(t *testing.T) {
	knowledge := installCharts(t, baseChartEntries(""))
	const own = "auth:\n  token: x\n"
	decided := []string{"--helm-set", `a\.b=1`, "--helm-values-complete", "--to", "kubernetes=1.31.0"}
	for name, tc := range map[string]struct {
		values []string
		extra  []string
	}{
		"under the chart name":        {values: []string{own + "keda:\n  legacy:\n    key: 1\n"}},
		"chart name, nothing refused": {values: []string{own + "keda:\n  replicas: 2\n"}},
		"chart name, empty":           {values: []string{own + "keda: {}\n"}},
		"under global":                {values: []string{own + "global:\n  legacy:\n    key: 1\n"}},
		"under global and the name":   {values: []string{own + "global:\n  keda:\n    legacy:\n      key: 1\n"}},
		"under an alias":              {values: []string{own + "scaler:\n  legacy:\n    key: 1\n"}},
		"under two parents":           {values: []string{own + "platform:\n  scaler:\n    legacy:\n      key: 1\n"}},
		"required key under an alias": {values: []string{own + "scaler:\n  auth:\n    token: y\n"}},
		"set under the chart name":    {values: []string{own}, extra: []string{"--helm-set", "keda.legacy.key=1"}},
		"set under an alias":          {values: []string{own}, extra: []string{"--helm-set", "scaler.legacy.key=1"}},
		"set under global":            {values: []string{own}, extra: []string{"--helm-set", "global.legacy.key=1"}},
		"second file under an alias":  {values: []string{own, "scaler:\n  legacy:\n    key: 1\n"}},
		"first file under the chart":  {values: []string{own + "keda:\n  legacy:\n    key: 1\n", "replicas: 2\n"}},
		"second file under the chart": {values: []string{own, "keda:\n  legacy:\n    key: 1\n"}},
	} {
		t.Run(name, func(t *testing.T) {
			report := chartScan(t, knowledge, tc.values, append(append([]string{}, decided...), tc.extra...)...).Report
			for _, id := range []string{chartRequireID, chartForbidID} {
				if slices.Contains(passIDs(report), id) || findingOf(report, id) != nil {
					t.Fatalf("decided %s: %v %+v", id, passIDs(report), report.Findings)
				}
				if !gapWith(report, "rule "+id+" could not be decided ("+string(cncfprepare.ReasonHelmValuesUnderAnotherKey)+")") {
					t.Fatalf("no reason for %s: %+v", id, report.Gaps)
				}
			}
		})
	}
}

// TestChartValuesRefusedKeyAtTheTopStillBlocks: a refused key at the top
// level blocks whatever stands under another key.
func TestChartValuesRefusedKeyAtTheTopStillBlocks(t *testing.T) {
	knowledge := installCharts(t, baseChartEntries(""))
	report := chartScan(t, knowledge, []string{"legacy:\n  key: 1\nkeda:\n  legacy:\n    key: 1\n"}, "--helm-values-complete").Report
	if findingOf(report, chartForbidID) == nil || slices.Contains(passIDs(report), chartForbidID) {
		t.Fatalf("not blocked: %+v %v", report.Findings, passIDs(report))
	}
}

// TestChartOrdinaryValuesStillPass: a chart's own values, with nested keys
// that share only a part of a named path, keep their answer.
func TestChartOrdinaryValuesStillPass(t *testing.T) {
	knowledge := installCharts(t, baseChartEntries(""))
	values := "auth:\n  token: x\n  keda: y\nlegacy:\n  other: 1\nimage:\n  keda:\n    tag: v1\nscaler:\n  key: 1\n  token: z\nnotes: [{legacy: {key: 1}}]\n"
	report := chartScan(t, knowledge, []string{values}, "--helm-set", `a\.b=1`, "--helm-values-complete", "--to", "kubernetes=1.31.0").Report
	for _, id := range []string{chartRequireID, chartForbidID} {
		if !slices.Contains(passIDs(report), id) {
			t.Fatalf("%s did not pass: %v %+v", id, passIDs(report), report.Gaps)
		}
	}
}
