// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package coveragereport

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/communityidentity"
)

// A project of the community identity list is a community project in every
// count: with its lines and a changelog target, the fleet totals, the
// priority totals, the pack and changelog counts and the A/B split are what
// they are without it, and the project has a line of its own.
func TestListedProjectIsCommunityInTheReport(t *testing.T) {
	const (
		prometheus = "pkg:github/prometheus/prometheus"
		listed     = "pkg:github/kube/state-metrics"
	)
	both := []byte(fmt.Sprintf(`{"schema":%q,"projects":{"kube-state-metrics":{"lines":["2.9","2.10","2.11"]},"prometheus":{"lines":["1.8","1.9","1.10"]}}}`, LinesSchema))
	alone := Input{Pack: pack(nil, nil), Lines: lines("prometheus", "1.8", "1.9", "1.10"), Now: baselineNow,
		ChangelogTargetComponents: map[string]string{"prometheus": prometheus}}
	with := Input{Pack: pack(nil, nil), Lines: both, Now: baselineNow,
		ChangelogTargetComponents: map[string]string{"prometheus": prometheus, "kube-state-metrics": listed}}
	want, err := Compute(alone)
	if err != nil {
		t.Fatal(err)
	}

	// Control: a slug of no list is a CNCF project, so it moves the counts.
	control, err := Compute(with)
	if err != nil {
		t.Fatal(err)
	}
	if reflect.DeepEqual(control.Fleet, want.Fleet) && control.changelog.targets == want.changelog.targets {
		t.Fatal("control: the unlisted slug did not move the counts, so the test would not see a listed one")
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

	got, err := Compute(with)
	if err != nil {
		t.Fatal(err)
	}
	same := map[string][2]any{
		"fleet":                {got.Fleet, want.Fleet},
		"priority":             {got.Priority, want.Priority},
		"pack projects":        {got.PackProjects, want.PackProjects},
		"crd published":        {got.CRDPublishedProjects, want.CRDPublishedProjects},
		"crd version projects": {got.CRDVersionProjects, want.CRDVersionProjects},
		"crd split":            {got.crd, want.crd},
		"changelog":            {got.changelog, want.changelog},
		"a/b split":            {got.split, want.split},
	}
	for name, pair := range same {
		if !reflect.DeepEqual(pair[0], pair[1]) {
			t.Errorf("%s moved:\n got %+v\nwant %+v", name, pair[0], pair[1])
		}
	}
	if len(got.Projects) != 2 || got.Projects[0].Project != "kube-state-metrics" || got.Projects[0].Catalog != CatalogCommunity || got.Projects[1].Catalog != "" {
		t.Fatalf("rows %+v", got.Projects)
	}
	if got.CommunityCatalog == nil || got.CommunityCatalog.Projects != 1 {
		t.Fatalf("the project has no line of its own: %+v", got.CommunityCatalog)
	}
	if !(*CatalogSet)(nil).Community("kube-state-metrics") || (*CatalogSet)(nil).Community("prometheus") {
		t.Fatal("the embedded set does not read both lists")
	}
}
