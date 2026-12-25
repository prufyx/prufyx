// SPDX-License-Identifier: AGPL-3.0-only

package knowledgerelease

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/customresources"
)

// shippedCommunityProjects are the community projects the embedded knowledge
// holds data for, so a release carries a target for each of them.
func shippedCommunityProjects(t *testing.T) []string {
	t.Helper()
	var slugs []string
	for _, p := range customresources.CommunityProjects() {
		has, err := cncfcheck.CommunityProjectHasData(p.Slug)
		if err != nil {
			t.Fatal(err)
		}
		if has {
			slugs = append(slugs, p.Slug)
		}
	}
	return slugs
}

// The community projects of the pinned oldest client's own source tree are the
// reviewed row of the publisher, exactly: a row is a fact about a release, and
// the publisher's refusal to guess rests on it. The name keeps the test in the
// CI step that builds the pinned client (it matches that step's -run filter).
func TestOldestClientRefusesListedFamilyTooNewCommunityRow(t *testing.T) {
	src := os.Getenv(pinnedClientSourceEnv)
	if src == "" {
		t.Skipf("integration test: set %s to the source tree of the oldest supported client", pinnedClientSourceEnv)
	}
	raw, err := os.ReadFile(filepath.Join(src, "cli", "internal", "customresources", "table.json"))
	if err != nil {
		t.Fatalf("%s holds no custom-resource table: %v", pinnedClientSourceEnv, err)
	}
	var table struct {
		Projects []struct {
			Slug    string `json:"slug"`
			Catalog string `json:"catalog"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, p := range table.Projects {
		if p.Catalog == cncfcheck.CatalogCommunity {
			want = append(want, p.Slug)
		}
	}
	sort.Strings(want)
	pin := pinFileVersion(t)
	// The pin is either a release with a reviewed row or at the floor.
	if _, err := cncfcheck.CommunityTargetShips("kueue", pin); err != nil {
		t.Fatalf("the oldest supported client %s has no reviewed row: %v", pin, err)
	}
	row, ok := cncfcheck.CommunityProjectsOfRelease(pin)
	if !ok {
		// A pin at or above the floor reads every project: nothing to compare.
		if ships, err := cncfcheck.CommunityTargetShips("zz-future-operator", pin); err != nil || !ships {
			t.Fatalf("pin %s: no row and not at the floor: %v %v", pin, ships, err)
		}
		return
	}
	if strings.Join(row, ",") != strings.Join(want, ",") {
		t.Fatalf("the row of %s differs from the community table of its pinned source tree:\nrow   %v\ntable %v", pin, row, want)
	}
}

// The community floor equals the publication floor (both v0.1.0-beta.3), so a
// release for the lowest oldest client it accepts leaves out no community
// project, and a release for an older one is refused before anything is signed:
// the leave-out path (a release below the community floor) cannot be reached at
// release level without a pin below the publication floor. The leave-out is
// proved where the floor and the table of known projects can be injected, in
// cncfcheck (communityfloor_test.go), and not here. This test holds what is
// left at release level: the counts agree with the index, every listed
// community project is known to that client, and every project the knowledge
// holds is listed.
func TestReleaseCountsTheCommunityProjectsTheOldestClientDoesNotKnow(t *testing.T) {
	o := projectsFixture(t)
	o.OldestClient = cncfcheck.PublicationClientFloor
	result, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	if result.CommunityProjectsExcluded != len(result.CommunityProjectsLeftOut) {
		t.Fatalf("receipt counts %d, names %v", result.CommunityProjectsExcluded, result.CommunityProjectsLeftOut)
	}
	index, err := cncfcheck.ParseExternalIndex(writtenIndex(t, o))
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, entry := range index.Entries() {
		listed[entry.Project] = true
		if entry.Catalog == cncfcheck.CatalogCommunity {
			if ships, err := cncfcheck.CommunityTargetShips(entry.Project, o.OldestClient); err != nil || !ships {
				t.Fatalf("the index lists %s, which %s does not know: %v", entry.Project, o.OldestClient, err)
			}
		}
	}
	for _, slug := range shippedCommunityProjects(t) {
		ships, err := cncfcheck.CommunityTargetShips(slug, o.OldestClient)
		if err != nil {
			t.Fatal(err)
		}
		left := false
		for _, name := range result.CommunityProjectsLeftOut {
			left = left || name == slug
		}
		if ships == left || listed[slug] != ships {
			t.Fatalf("%s: client knows it %v, left out %v, listed %v", slug, ships, left, listed[slug])
		}
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if has := strings.Contains(string(raw), `"communityProjectsExcluded"`); has != (result.CommunityProjectsExcluded > 0) {
		t.Fatalf("receipt %s: the count is shown %v for %d left out", raw, has, result.CommunityProjectsExcluded)
	}
}

// An oldest client the publisher cannot place is refused before anything is
// signed, while community data is published, and nothing is written.
func TestReleaseRefusesAnOldestClientWithoutAReviewedCommunityList(t *testing.T) {
	if len(shippedCommunityProjects(t)) == 0 {
		t.Skip("the embedded knowledge holds no community data: nothing needs the list")
	}
	for _, oldest := range []string{"", "v0.0.1-alpha.1", "v0.1.0-beta.0"} {
		o := projectsFixture(t)
		o.OldestClient = oldest
		_, err := Run(o)
		if !errors.Is(err, ErrRejected) || !errors.Is(err, cncfcheck.ErrCommunityClientUnknown) {
			t.Fatalf("oldest client %q: %v", oldest, err)
		}
		if _, statErr := os.Stat(o.OutputDir); statErr == nil {
			t.Fatalf("oldest client %q: output written for a refused release", oldest)
		}
	}
}

// A release for an oldest client below the publication floor is refused before
// anything is signed, with the one sentence of the floor, for the releases that
// have a reviewed community list too (v0.1.0-beta.1, v0.1.0-beta.2).
func TestReleaseRefusesAnOldestClientBelowThePublicationFloor(t *testing.T) {
	for _, oldest := range []string{"v0.1.0-beta.1", "v0.1.0-beta.2"} {
		o := projectsFixture(t)
		o.OldestClient = oldest
		_, err := Run(o)
		if !errors.Is(err, ErrRejected) || !errors.Is(err, cncfcheck.ErrPublicationClientTooOld) {
			t.Fatalf("oldest client %q: %v", oldest, err)
		}
		if _, statErr := os.Stat(o.OutputDir); statErr == nil {
			t.Fatalf("oldest client %q: output written for a refused release", oldest)
		}
	}
}

// From the floor every community project ships: nothing is left out.
func TestReleaseFromTheCommunityFloorLeavesNothingOut(t *testing.T) {
	o := projectsFixture(t)
	o.OldestClient = cncfcheck.CommunityTargetFloor
	result, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	if result.CommunityProjectsExcluded != 0 || len(result.CommunityProjectsLeftOut) != 0 {
		t.Fatalf("left out %v at the floor", result.CommunityProjectsLeftOut)
	}
	index, err := cncfcheck.ParseExternalIndex(writtenIndex(t, o))
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, entry := range index.Entries() {
		listed[entry.Project] = true
	}
	for _, slug := range shippedCommunityProjects(t) {
		if !listed[slug] {
			t.Fatalf("%s is missing at the floor", slug)
		}
	}
}
