// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package scanrun

import (
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/communityidentity"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanconfig"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A project of the community identity list is never detected: a workload
// label neither selects it nor gives its version.
func TestDetectCurrentSkipsListedProjects(t *testing.T) {
	now := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	lookup := func() (chartLookup, error) { return fakeCharts{}, nil }
	docs := []intake.Document{workload(appLabels("kube-state-metrics", "2.10.0"), nil)}
	target := scanconfig.Value[string]{Value: "2.11.0", Set: true, Source: scanconfig.FromFlag}
	detect := func(key string) (scanconfig.Effective, *scanreport.Report) {
		effective := scanconfig.Effective{Target: map[string]scanconfig.Value[string]{key: target}}
		report := &scanreport.Report{}
		if err := detectCurrent(&effective, nil, docs, now, report, lookup, false); err != nil {
			t.Fatal(err)
		}
		return effective, report
	}

	// Control: without a row the label names the project and its version. No
	// image of the workload confirms the version, so the scan does not take it
	// as the current one and says so; the note is what shows the project was
	// detected.
	effective, report := detect("kube-state-metrics")
	if got := effective.Current["kube-state-metrics"]; got.Set || len(report.Notes) != 1 || !strings.Contains(report.Notes[0], "2.10.0") || !strings.Contains(report.Notes[0], "kube-state-metrics") || !strings.Contains(report.Notes[0], "do not confirm") {
		t.Fatalf("control: current %+v notes %v", got, report.Notes)
	}

	repository := "https://github.com/kube/state-metrics"
	list, err := communityidentity.NewList([]communityidentity.Identity{{
		Slug: "kube-state-metrics", Repository: repository, RepositoryID: 11, License: "Apache-2.0",
		LicenseSource: repository + "/blob/" + strings.Repeat("a", 40) + "/LICENSE",
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer communityidentity.Use(list)()
	for _, key := range []string{"kube/state-metrics", "kube-state-metrics"} {
		effective, report := detect(key)
		if len(effective.Current) != 0 || len(report.Notes) != 0 || len(report.Gaps) != 0 {
			t.Errorf("%s: current %v notes %v gaps %v", key, effective.Current, report.Notes, report.Gaps)
		}
	}
}
