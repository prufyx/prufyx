// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
)

// The publisher leaves out the target and the index entry of every community
// project that the oldest supported client does not know, counts it, and
// refuses when it cannot tell what that client knows.

// Versions of the synthetic client table of these tests: a client below
// testCommunityFloor that has a row, and releases without one.
const (
	testCommunityFloor = "v0.5.0"
	testRowClient      = "v0.4.0"
)

func sameRevision(string, func(string) ([]byte, error)) (string, error) { return "7", nil }

// shippedKnownTo is the row of a synthetic client that knows every community
// project the shipped data holds except except, and one more (so the row is
// never empty).
func shippedKnownTo(t *testing.T, except ...string) []string {
	t.Helper()
	skip := map[string]bool{}
	for _, slug := range except {
		skip[slug] = true
	}
	known := map[string]bool{"kueue": !skip["kueue"]}
	for slug := range shippedCommunityData(t) {
		if !skip[slug] {
			known[slug] = true
		}
	}
	var row []string
	for slug, ok := range known {
		if ok {
			row = append(row, slug)
		}
	}
	sort.Strings(row)
	return row
}

func clientPolicy(oldest string, row ...string) *listedPolicy {
	return &listedPolicy{oldestClient: oldest, forClient: true, communityFloor: testCommunityFloor, communityTable: map[string][]string{testRowClient: row}}
}

func buildWith(t *testing.T, b bundle, p *listedPolicy) (ExternalTarget, []ExternalTarget, error) {
	t.Helper()
	index, targets, _, err := buildExternalTargetsPolicy(b, "7", "synthetic_test_only", sameRevision, p)
	return index, targets, err
}

func indexProjects(t *testing.T, index ExternalTarget) map[string]ExternalIndexEntry {
	t.Helper()
	var doc externalIndexDocument
	if err := json.Unmarshal(index.Bytes, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]ExternalIndexEntry{}
	for _, entry := range doc.Projects {
		out[entry.Project] = entry
	}
	return out
}

func TestPublisherLeavesOutCommunityProjectsTheOldestClientDoesNotKnow(t *testing.T) {
	t.Parallel()
	b := communityBundle(t)
	fullIndex, full := buildCommunityTargets(t, b)
	if _, ok := indexProjects(t, fullIndex)[communitySlug]; !ok {
		t.Fatal("the control package does not carry the community project")
	}
	p := clientPolicy(testRowClient, shippedKnownTo(t, communitySlug)...)
	index, targets, err := buildWith(t, b, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.communityLeftOut) != 1 || p.communityLeftOut[0] != communitySlug {
		t.Fatalf("left out %v, want [%s]", p.communityLeftOut, communitySlug)
	}
	entries := indexProjects(t, index)
	if _, ok := entries[communitySlug]; ok {
		t.Fatal("the index still lists the unknown community project")
	}
	if len(targets) != len(full)-1 || len(entries) != len(indexProjects(t, fullIndex))-1 {
		t.Fatalf("%d targets and %d entries, want one less than %d and %d", len(targets), len(entries), len(full), len(indexProjects(t, fullIndex)))
	}
	byPath := map[string][]byte{}
	for _, target := range full {
		byPath[target.Path] = target.Bytes
	}
	for _, target := range targets {
		if target.Path == ProjectTargetPath(communitySlug) {
			t.Fatal("the target of the unknown community project is shipped")
		}
		if !bytes.Equal(target.Bytes, byPath[target.Path]) {
			t.Fatalf("%s differs from the package that holds every project", target.Path)
		}
	}
	parsed, err := parseExternalIndex(index.Bytes, &b)
	if err != nil {
		t.Fatalf("the reduced index is refused: %v", err)
	}
	for _, target := range targets {
		slug, _ := ProjectFromTargetPath(target.Path)
		if _, err := AdmitExternalProjectTarget(parsed, slug, target.Bytes); err != nil {
			t.Fatalf("%s: %v", slug, err)
		}
	}
	// The data stays in the repository knowledge: the bundle still holds it.
	if !b.communityHasData(communitySlug) {
		t.Fatal("the build removed the data from its input")
	}
}

func TestPublisherShipsEveryProjectTheOldestClientKnowsWithTheBytesOfToday(t *testing.T) {
	t.Parallel()
	b := communityBundle(t)
	fullIndex, full := buildCommunityTargets(t, b)
	for _, tc := range []struct {
		name   string
		policy *listedPolicy
	}{
		{"a client whose list holds every project", clientPolicy(testRowClient, append(shippedKnownTo(t), communitySlug)...)},
		{"a client at the floor", clientPolicy(testCommunityFloor)},
		{"a client above the floor", clientPolicy("v0.6.1")},
	} {
		index, targets, err := buildWith(t, b, tc.policy)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		// The index of a publication is the plain one plus the base capability.
		if indexDocumentOf(t, index.Bytes).BaseCapabilityDigest == "" {
			t.Fatalf("%s: the publication carries no base capability", tc.name)
		}
		if len(tc.policy.communityLeftOut) != 0 || !bytes.Equal(withoutMark(t, index.Bytes), withoutMark(t, fullIndex.Bytes)) || len(targets) != len(full) {
			t.Fatalf("%s: left out %v, index equal %v, %d targets", tc.name, tc.policy.communityLeftOut, bytes.Equal(withoutMark(t, index.Bytes), withoutMark(t, fullIndex.Bytes)), len(targets))
		}
		for i := range targets {
			if targets[i].Path != full[i].Path || !bytes.Equal(targets[i].Bytes, full[i].Bytes) {
				t.Fatalf("%s: %s differs", tc.name, targets[i].Path)
			}
		}
	}
}

// An oldest client that is not a version, or a release below the floor
// without a reviewed list, is refused and nothing is built.
func TestPublisherRefusesWhenItCannotTellWhatTheOldestClientKnows(t *testing.T) {
	t.Parallel()
	b := communityBundle(t)
	// Valid versions without a row, and the empty (unknown) one.
	for _, oldest := range []string{"", "v0.3.0", "v0.4.1", "v0.5.0-beta.1"} {
		p := clientPolicy(oldest, shippedKnownTo(t)...)
		index, targets, err := buildWith(t, b, p)
		if !errors.Is(err, ErrCommunityClientUnknown) || !errors.Is(err, ErrIntegrity) || targets != nil || index.Bytes != nil {
			t.Fatalf("oldest client %q: %v", oldest, err)
		}
	}
	// A value that is not a version is refused too (the listed family reads
	// it first and names its own cause).
	for _, oldest := range []string{"latest", "0.4.0", "v0.4"} {
		p := clientPolicy(oldest, shippedKnownTo(t)...)
		index, targets, err := buildWith(t, b, p)
		if !errors.Is(err, ErrIntegrity) || (!errors.Is(err, ErrCommunityClientUnknown) && !errors.Is(err, ErrListedFloorInvalid)) || targets != nil || index.Bytes != nil {
			t.Fatalf("oldest client %q: %v", oldest, err)
		}
	}
	// A list that is empty is no list.
	if _, _, err := buildWith(t, b, clientPolicy(testRowClient)); !errors.Is(err, ErrCommunityClientUnknown) {
		t.Fatalf("empty row: %v", err)
	}
	// A floor that is not a version refuses as well.
	p := clientPolicy(testRowClient, shippedKnownTo(t)...)
	p.communityFloor = "soon"
	if _, _, err := buildWith(t, b, p); !errors.Is(err, ErrCommunityClientUnknown) {
		t.Fatalf("floor that is not a version: %v", err)
	}
}

// Without a community project in the pack the bytes of the publication are
// those of every publication before this rule, whatever the oldest client is,
// plus the base capability in the index.
func TestPublisherWithOnlyKnownProjectsPublishesTheSameBytes(t *testing.T) {
	t.Parallel()
	plain := plainShippedBundle(t)
	for _, oldest := range []string{PublicationClientFloor, testRowClient, "v0.3.0"} {
		want := &listedPolicy{oldestClient: oldest}
		got := &listedPolicy{oldestClient: oldest, forClient: true, communityFloor: testCommunityFloor, communityTable: map[string][]string{}}
		wantIndex, wantTargets, wantErr := buildWith(t, plain, want)
		gotIndex, gotTargets, gotErr := buildWith(t, plain, got)
		if wantErr != nil || gotErr != nil {
			t.Fatalf("oldest %q: %v / %v", oldest, wantErr, gotErr)
		}
		if indexDocumentOf(t, gotIndex.Bytes).BaseCapabilityDigest == "" || indexDocumentOf(t, wantIndex.Bytes).BaseCapabilityDigest != "" {
			t.Fatalf("oldest %q: only the publication carries the base capability", oldest)
		}
		if !bytes.Equal(withoutMark(t, wantIndex.Bytes), withoutMark(t, gotIndex.Bytes)) || len(wantTargets) != len(gotTargets) || len(got.communityLeftOut) != 0 {
			t.Fatalf("oldest %q: the bytes changed", oldest)
		}
		for i := range wantTargets {
			if wantTargets[i].Path != gotTargets[i].Path || !bytes.Equal(wantTargets[i].Bytes, gotTargets[i].Bytes) {
				t.Fatalf("oldest %q: %s differs", oldest, wantTargets[i].Path)
			}
		}
	}
}

// The builders that predate the rule leave every target in, as before.
func TestBuildersWithoutTheCommunityRuleKeepEveryProject(t *testing.T) {
	t.Parallel()
	b := communityBundle(t)
	fullIndex, _ := buildCommunityTargets(t, b)
	p := &listedPolicy{oldestClient: testRowClient}
	index, _, err := buildWith(t, b, p)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := indexProjects(t, index)[communitySlug]; !ok || len(indexProjects(t, index)) != len(indexProjects(t, fullIndex)) {
		t.Fatal("a policy without the community rule left a project out")
	}
}

// The last guard refuses any community entry it cannot place.
func TestCommunityShippedGuard(t *testing.T) {
	t.Parallel()
	b := communityBundle(t)
	community := ExternalIndexEntry{Project: communitySlug, Catalog: CatalogCommunity}
	cncf := ExternalIndexEntry{Project: "kubernetes"}
	undecided := &listedPolicy{}
	if err := undecided.checkCommunityShipped(b, []ExternalIndexEntry{cncf}); err != nil {
		t.Fatalf("a CNCF entry: %v", err)
	}
	if err := undecided.checkCommunityShipped(b, []ExternalIndexEntry{community}); !errors.Is(err, ErrCommunityClientUnknown) {
		t.Fatalf("a community entry without a decision: %v", err)
	}
	// A community project that is not marked as one is still found by the table.
	if err := undecided.checkCommunityShipped(b, []ExternalIndexEntry{{Project: communitySlug}}); !errors.Is(err, ErrCommunityClientUnknown) {
		t.Fatalf("an unmarked community entry without a decision: %v", err)
	}
	leaving := &listedPolicy{community: communityDecision{decided: true, known: map[string]bool{"kueue": true}}}
	if err := leaving.checkCommunityShipped(b, []ExternalIndexEntry{community}); !errors.Is(err, ErrCommunityClientUnknown) {
		t.Fatalf("an entry the client does not know: %v", err)
	}
	knowing := &listedPolicy{community: communityDecision{decided: true, known: map[string]bool{communitySlug: true}}}
	if err := knowing.checkCommunityShipped(b, []ExternalIndexEntry{community, cncf}); err != nil {
		t.Fatalf("an entry the client knows: %v", err)
	}
	everything := &listedPolicy{community: communityDecision{decided: true, everything: true}}
	if err := everything.checkCommunityShipped(b, []ExternalIndexEntry{community}); err != nil {
		t.Fatalf("a client that reads every project: %v", err)
	}
}

func TestCommunityKnownForDecisions(t *testing.T) {
	t.Parallel()
	table := map[string][]string{testRowClient: {"kueue", "gateway-api"}}
	known, everything, err := communityKnownFor(table, testCommunityFloor, testRowClient)
	if err != nil || everything || !known["kueue"] || !known["gateway-api"] || known["cluster-api"] {
		t.Fatalf("row: %v %v %v", known, everything, err)
	}
	if _, everything, err := communityKnownFor(table, testCommunityFloor, testCommunityFloor); err != nil || !everything {
		t.Fatalf("at the floor: %v %v", everything, err)
	}
	if _, everything, err := communityKnownFor(table, testCommunityFloor, "v1.0.0"); err != nil || !everything {
		t.Fatalf("above the floor: %v %v", everything, err)
	}
	for _, oldest := range []string{"", "x", "v0.1.0", "v0.4.1"} {
		if _, _, err := communityKnownFor(table, testCommunityFloor, oldest); !errors.Is(err, ErrCommunityClientUnknown) || !errors.Is(err, ErrIntegrity) {
			t.Fatalf("oldest %q: %v", oldest, err)
		}
	}
	if _, _, err := communityKnownFor(table, "", testRowClient); !errors.Is(err, ErrCommunityClientUnknown) {
		t.Fatalf("no floor: %v", err)
	}
	// The exported question answers from the reviewed table.
	if _, err := CommunityTargetShips("kueue", ""); !errors.Is(err, ErrCommunityClientUnknown) {
		t.Fatalf("unknown client: %v", err)
	}
	if ships, err := CommunityTargetShips("kueue", CommunityTargetFloor); err != nil || !ships {
		t.Fatalf("at the floor: %v %v", ships, err)
	}
	if ships, err := CommunityTargetShips("kueue", "v0.1.0-beta.1"); err != nil || !ships {
		t.Fatalf("a project of the pinned release: %v %v", ships, err)
	}
	if ships, err := CommunityTargetShips("zz-future-operator", "v0.1.0-beta.1"); err != nil || ships {
		t.Fatalf("a project of no release: %v %v", ships, err)
	}
}

// The reviewed rows are well formed.
func TestCommunityKnownRowsAreWellFormed(t *testing.T) {
	t.Parallel()
	slugRE := regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	if !buildidentity.ValidVersion(CommunityTargetFloor) {
		t.Fatalf("floor %q is not a version", CommunityTargetFloor)
	}
	for version, row := range communityKnownByClient {
		if !buildidentity.ValidVersion(version) || buildidentity.AtLeast(version, CommunityTargetFloor) {
			t.Errorf("row %q is not a release below the floor %s", version, CommunityTargetFloor)
		}
		if len(row) == 0 || !sort.StringsAreSorted(row) {
			t.Errorf("row %s is empty or not sorted", version)
		}
		for i, slug := range row {
			if !slugRE.MatchString(slug) || len(slug) > 64 || (i > 0 && row[i-1] == slug) {
				t.Errorf("row %s: slug %q", version, slug)
			}
		}
	}
	// A newer release knows every project an older one knows: a community
	// project is never dropped from the table between releases.
	for older, olderRow := range communityKnownByClient {
		for newer, newerRow := range communityKnownByClient {
			if older == newer || !buildidentity.AtLeast(newer, older) {
				continue
			}
			have := map[string]bool{}
			for _, slug := range newerRow {
				have[slug] = true
			}
			for _, slug := range olderRow {
				if !have[slug] {
					t.Errorf("row %s lacks %s, which the older release %s knows", newer, slug, older)
				}
			}
		}
	}
}

// CheckCommunityTargetsForClient holds a set of targets that the publisher did
// not build to the same rule: an index that lists a community project the oldest
// supported client does not know is refused, one that lists only known projects
// is not, and an oldest client it cannot place is refused when a community
// project is listed.
func TestCheckCommunityTargetsForClient(t *testing.T) {
	t.Parallel()
	b := communityBundle(t)
	index, _ := buildCommunityTargets(t, b)
	const beta1, beta2 = "v0.1.0-beta.1", "v0.1.0-beta.2"
	// The control package lists cluster-api, the shipped one every community
	// project with shipped data. A release below the floor accepts either only
	// while it knows every listed community project: a project with data that
	// a release does not know is the case the publisher leaves out, and the
	// check names it.
	shippedIndex, _, err := BuildEmbeddedExternalTargets("1", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, listed := range []struct {
		index  ExternalTarget
		oldest string
	}{{index, beta1}, {index, beta2}, {shippedIndex, beta1}, {shippedIndex, beta2}} {
		index, oldest := listed.index, listed.oldest
		unknown := ""
		for slug, entry := range indexProjects(t, index) {
			if entry.Catalog != CatalogCommunity {
				continue
			}
			ships, err := CommunityTargetShips(slug, oldest)
			if err != nil {
				t.Fatal(err)
			}
			if !ships {
				unknown = slug
			}
		}
		err := CheckCommunityTargetsForClient(index.Bytes, oldest)
		if unknown == "" && err != nil {
			t.Errorf("oldest %s knows every listed community project: %v", oldest, err)
		}
		if unknown != "" && (!errors.Is(err, ErrCommunityTargetTooNew) || !errors.Is(err, ErrIntegrity)) {
			t.Errorf("oldest %s does not know %s: %v", oldest, unknown, err)
		}
	}
	for _, oldest := range []string{CommunityTargetFloor, "v1.0.0"} {
		if err := CheckCommunityTargetsForClient(index.Bytes, oldest); err != nil {
			t.Errorf("oldest %s: %v", oldest, err)
		}
	}
	for _, oldest := range []string{"", "latest", "v0.1.0-beta.0", "v0.1.0-beta.2.1"} {
		if err := CheckCommunityTargetsForClient(index.Bytes, oldest); !errors.Is(err, ErrIntegrity) {
			t.Errorf("oldest %q: %v", oldest, err)
		}
	}
	// A synthetic table: one release that does not know the listed project and
	// one that does. (The shipped knowledge lists only projects every reviewed
	// release knows, so the real table cannot show the refusal.)
	without := map[string][]string{testRowClient: {"kueue"}}
	with := map[string][]string{testRowClient: append(shippedKnownTo(t), communitySlug)}
	if err := checkCommunityTargets(without, testCommunityFloor, index.Bytes, testRowClient); !errors.Is(err, ErrCommunityTargetTooNew) || !errors.Is(err, ErrIntegrity) {
		t.Fatalf("an index listing %s for a client that does not know it: %v", communitySlug, err)
	}
	if err := checkCommunityTargets(with, testCommunityFloor, index.Bytes, testRowClient); err != nil {
		t.Fatalf("a client that knows every listed project: %v", err)
	}
	if err := checkCommunityTargets(without, testCommunityFloor, index.Bytes, testCommunityFloor); err != nil {
		t.Fatalf("a client at the floor: %v", err)
	}
	if err := checkCommunityTargets(without, testCommunityFloor, index.Bytes, "v0.4.1"); !errors.Is(err, ErrCommunityClientUnknown) {
		t.Fatalf("a release without a row: %v", err)
	}
	// An index without a community project never needs the client.
	plain, _ := buildCommunityTargets(t, plainShippedBundle(t))
	for _, oldest := range []string{"", "latest", beta1} {
		if err := CheckCommunityTargetsForClient(plain.Bytes, oldest); err != nil {
			t.Errorf("no community project, oldest %q: %v", oldest, err)
		}
	}
	// An index that cannot be read is refused.
	if err := CheckCommunityTargetsForClient([]byte("{}"), beta2); err == nil {
		t.Fatal("an unreadable index was accepted")
	}
}

// landscapeSlugOf returns a project of the landscape that the control package
// lists under the CNCF path.
func landscapeSlugOf(t *testing.T, b bundle) string {
	t.Helper()
	index, _ := buildCommunityTargets(t, b)
	for slug, entry := range indexProjects(t, index) {
		if entry.Catalog == "" && b.hasProject(slug) {
			return slug
		}
	}
	t.Fatal("the control package lists no landscape project")
	return ""
}

// A project that the oldest client holds as a community project, and that this
// build holds in the landscape, would be listed under the CNCF path, which that
// client refuses for a slug it knows as a community one. The publisher leaves
// it out and counts it; the targets directory and the last guard refuse one
// that remains. Synthetic table: no shipped project has changed catalogue.
func TestPublisherLeavesOutAProjectThatChangedCatalogue(t *testing.T) {
	t.Parallel()
	b := communityBundle(t)
	moved := landscapeSlugOf(t, b)
	fullIndex, full := buildCommunityTargets(t, b)

	// A client that knows every community project of the control package, and
	// moved as a community project.
	knownToAll := append(shippedKnownTo(t), communitySlug)
	p := clientPolicy(testRowClient, append(append([]string(nil), knownToAll...), moved)...)
	index, targets, err := buildWith(t, b, p)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.communityLeftOut) != 1 || p.communityLeftOut[0] != moved {
		t.Fatalf("left out %v, want [%s]", p.communityLeftOut, moved)
	}
	entries := indexProjects(t, index)
	if _, ok := entries[moved]; ok {
		t.Fatal("the index still lists the project that changed catalogue")
	}
	if len(entries) != len(indexProjects(t, fullIndex))-1 || len(targets) != len(full)-1 {
		t.Fatalf("%d entries and %d targets", len(entries), len(targets))
	}
	for _, target := range targets {
		if target.Path == ProjectTargetPath(moved) {
			t.Fatal("the target of the project that changed catalogue is shipped")
		}
	}
	// The same table without that slug: nothing is left out.
	p = clientPolicy(testRowClient, knownToAll...)
	index, _, err = buildWith(t, b, p)
	if err != nil || len(p.communityLeftOut) != 0 || !bytes.Equal(withoutMark(t, index.Bytes), withoutMark(t, fullIndex.Bytes)) {
		t.Fatalf("a client that does not know %s as community: %v left out %v", moved, err, p.communityLeftOut)
	}
	// A client at the floor reads the project in either catalogue as before.
	p = clientPolicy(testCommunityFloor)
	if _, _, err := buildWith(t, b, p); err != nil || len(p.communityLeftOut) != 0 {
		t.Fatalf("a client at the floor: %v left out %v", err, p.communityLeftOut)
	}
}

// The last guard and the targets-directory check refuse a CNCF-path entry of a
// slug the oldest client holds as a community project.
func TestCatalogueChangeIsRefusedWhereItRemains(t *testing.T) {
	t.Parallel()
	b := communityBundle(t)
	moved := landscapeSlugOf(t, b)
	entry := ExternalIndexEntry{Project: moved}
	knows := &listedPolicy{community: communityDecision{decided: true, known: map[string]bool{moved: true}}}
	if err := knows.checkCommunityShipped(b, []ExternalIndexEntry{entry}); !errors.Is(err, ErrCommunityTargetTooNew) || !errors.Is(err, ErrIntegrity) {
		t.Fatalf("guard, client knows it as community: %v", err)
	}
	other := &listedPolicy{community: communityDecision{decided: true, known: map[string]bool{"kueue": true}}}
	if err := other.checkCommunityShipped(b, []ExternalIndexEntry{entry}); err != nil {
		t.Fatalf("guard, client does not know it: %v", err)
	}
	reads := &listedPolicy{community: communityDecision{decided: true, everything: true}}
	if err := reads.checkCommunityShipped(b, []ExternalIndexEntry{entry}); err != nil {
		t.Fatalf("guard, client at the floor: %v", err)
	}

	index, _ := buildCommunityTargets(t, b)
	knownToAll := append(shippedKnownTo(t), communitySlug)
	with := map[string][]string{testRowClient: append(append([]string(nil), knownToAll...), moved)}
	without := map[string][]string{testRowClient: knownToAll}
	if err := checkCommunityTargets(with, testCommunityFloor, index.Bytes, testRowClient); !errors.Is(err, ErrCommunityTargetTooNew) || !errors.Is(err, ErrIntegrity) {
		t.Fatalf("targets, client knows %s as community: %v", moved, err)
	}
	if err := checkCommunityTargets(without, testCommunityFloor, index.Bytes, testRowClient); err != nil {
		t.Fatalf("targets, client does not know it: %v", err)
	}
	if err := checkCommunityTargets(with, testCommunityFloor, index.Bytes, testCommunityFloor); err != nil {
		t.Fatalf("targets, client at the floor: %v", err)
	}
	// An index without a community project is read against the row too.
	plain, _ := buildCommunityTargets(t, plainShippedBundle(t))
	plainMoved := landscapeSlugOf(t, plainShippedBundle(t))
	row := map[string][]string{testRowClient: {plainMoved}}
	if err := checkCommunityTargets(row, testCommunityFloor, plain.Bytes, testRowClient); !errors.Is(err, ErrCommunityTargetTooNew) {
		t.Fatalf("plain index, client knows %s as community: %v", plainMoved, err)
	}
}

// Today's fact, which the two rules above rest on: no project of any reviewed
// row is a landscape project of this build.
func TestNoRowSlugIsALandscapeProjectToday(t *testing.T) {
	t.Parallel()
	base, err := load()
	if err != nil {
		t.Fatal(err)
	}
	for version, row := range communityKnownByClient {
		for _, slug := range row {
			if base.hasProject(slug) {
				t.Errorf("row %s names %s, which this build holds in the landscape: a client of that release refuses it under the CNCF path", version, slug)
			}
		}
	}
}

func communityPinVersion(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "knowledge", "oldest-supported-client.txt"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "version=") {
		t.Fatalf("pin file %q", raw)
	}
	return strings.TrimPrefix(lines[1], "version=")
}

// The oldest supported client is either at the floor or has a reviewed row:
// moving the pin without a row would make every publication refuse.
func TestOldestSupportedClientHasACommunityRowOrIsAtTheFloor(t *testing.T) {
	pin := communityPinVersion(t)
	if !buildidentity.ValidVersion(pin) {
		t.Fatalf("the pinned version %q is not a version", pin)
	}
	if _, err := CommunityTargetShips("kueue", pin); err != nil {
		t.Fatalf("the oldest supported client %s: %v", pin, err)
	}
}

// The floor is above the oldest supported client: below it the publisher
// still has to leave projects out.
func TestCommunityFloorIsAboveThePin(t *testing.T) {
	pin := communityPinVersion(t)
	if buildidentity.AtLeast(pin, CommunityTargetFloor) {
		return // a pin at the floor: nothing is left out any more
	}
	if !buildidentity.AtLeast(CommunityTargetFloor, ListedFamilyFloor) {
		t.Fatalf("the community floor %s is below the listed-family floor %s", CommunityTargetFloor, ListedFamilyFloor)
	}
}

// ---- the real release tags -------------------------------------------------

func realTags(t *testing.T) []string {
	t.Helper()
	out, err := exec.Command("git", "tag", "--list", "v*").Output()
	if err != nil {
		unreadable(t, "git is not usable here: "+err.Error())
	}
	tags := strings.Fields(string(out))
	if len(tags) == 0 {
		unreadable(t, "the checkout has no release tags (fetch them: fetch-depth 0)")
	}
	return tags
}

// unreadable is a failure on CI and a skip elsewhere: a missing proof is never a pass there.
func unreadable(t *testing.T, reason string) {
	t.Helper()
	if os.Getenv("CI") != "" {
		t.Fatalf("CI cannot read the release tags: %s", reason)
	}
	t.Skip(reason)
}

// Every row is the community table of the release it names, read from that
// release's own tag: a row is a fact about a release, not a guess.
func TestCommunityRowsAgainstTheRealTags(t *testing.T) {
	tags := realTags(t)
	have := map[string]bool{}
	for _, tag := range tags {
		have[tag] = true
	}
	for version, row := range communityKnownByClient {
		if !have[version] {
			t.Fatalf("row %s names a release without a tag", version)
		}
		out, err := exec.Command("git", "show", version+":cli/internal/customresources/table.json").Output()
		if err != nil {
			unreadable(t, "the tag "+version+" cannot be read: "+err.Error())
		}
		var table struct {
			Projects []struct {
				Slug    string `json:"slug"`
				Catalog string `json:"catalog"`
			} `json:"projects"`
		}
		if err := json.Unmarshal(out, &table); err != nil {
			t.Fatal(err)
		}
		var want []string
		for _, p := range table.Projects {
			if p.Catalog == CatalogCommunity {
				want = append(want, p.Slug)
			}
		}
		sort.Strings(want)
		if strings.Join(want, ",") != strings.Join(row, ",") {
			t.Fatalf("row %s differs from the community table of the release:\nrow  %v\ntable %v", version, row, want)
		}
	}
}

// The floor separates the releases that predate the behaviour from the ones
// that hold it, in this checkout's real tags.
func TestCommunityFloorAgainstTheRealTags(t *testing.T) {
	names := realTags(t)
	added, err := exec.Command("git", "log", "--diff-filter=A", "--format=%H", "--", "communityfuture.go").Output()
	lines := strings.Fields(string(added))
	if err != nil || len(lines) == 0 {
		unreadable(t, "the checkout has no history back to the commit that added the behaviour")
	}
	behaviour := lines[len(lines)-1]
	var tags []releaseTag
	for _, name := range names {
		holds := exec.Command("git", "merge-base", "--is-ancestor", behaviour, name).Run() == nil
		tags = append(tags, releaseTag{name, holds})
	}
	if p := floorProblems(CommunityTargetFloor, tags); len(p) != 0 {
		t.Fatalf("floor %s: %v", CommunityTargetFloor, p)
	}
}

// The tag rule itself: a release cut at or above the floor from a tree without
// the behaviour fails it, as does a release that holds the behaviour below the
// floor. This is what keeps the next release (the floor) from being cut
// without this code.
func TestCommunityFloorRuleCatchesAReleaseWithoutTheCode(t *testing.T) {
	t.Parallel()
	before := []releaseTag{{"v0.0.1-alpha.1", false}, {"v0.1.0-beta.0", false}, {"v0.1.0-beta.1", false}, {"v0.1.0-beta.2", false}}
	if p := floorProblems(CommunityTargetFloor, before); len(p) != 0 {
		t.Fatalf("the releases before the behaviour: %v", p)
	}
	if p := floorProblems(CommunityTargetFloor, append(append([]releaseTag(nil), before...), releaseTag{CommunityTargetFloor, true}, releaseTag{"v0.2.0", true})); len(p) != 0 {
		t.Fatalf("releases that hold the behaviour at the floor and above: %v", p)
	}
	if p := floorProblems(CommunityTargetFloor, append(append([]releaseTag(nil), before...), releaseTag{CommunityTargetFloor, false})); len(p) != 1 {
		t.Fatalf("the floor release cut without the behaviour: %v", p)
	}
	if p := floorProblems(CommunityTargetFloor, []releaseTag{{"v0.1.0-beta.2", true}}); len(p) != 1 {
		t.Fatalf("a release below the floor that holds the behaviour: %v", p)
	}
	// The floor must be the release after the newest one that has a row.
	if CommunityTargetFloor != "v0.1.0-beta.3" {
		t.Fatalf("floor %s changed: update this test with the release it names", CommunityTargetFloor)
	}
}

// ---- the report a pull request shows ----------------------------------------

// TestCommunityProjectsLeftOutForThePin states which community projects the
// package of the current knowledge would leave out for the oldest supported
// client. It is a report, not a gate: any number of projects passes. It fails
// only when the publisher cannot tell what the pinned client knows. On CI the
// report is added to the job summary.
func TestCommunityProjectsLeftOutForThePin(t *testing.T) {
	pin := communityPinVersion(t)
	_, _, left, err := BuildEmbeddedExternalTargetsForClient("1", nil, pin)
	if err != nil {
		t.Fatalf("the package cannot be built for the oldest supported client %s: %v", pin, err)
	}
	report := fmt.Sprintf("- community projects left out of the package (oldest supported client %s): %d", pin, len(left.CommunityProjects))
	if len(left.CommunityProjects) > 0 {
		report += " (" + strings.Join(left.CommunityProjects, ", ") + ")"
	}
	t.Log(report)
	if path := os.Getenv("GITHUB_STEP_SUMMARY"); path != "" {
		if f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600); err == nil {
			_, _ = f.WriteString(report + "\n")
			_ = f.Close()
		}
	}
}
