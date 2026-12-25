// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
	"github.com/prufyx/prufyx/cli/internal/relnotes"
)

const (
	notesAeraki     = "pkg:github/aeraki-mesh/aeraki"
	notesHarbor     = "pkg:github/goharbor/harbor"
	notesPrometheus = "pkg:github/prometheus/prometheus"
	notesKubernetes = "pkg:github/kubernetes/kubernetes"
)

// notesRecord is a valid record of one component over final versions (the
// odd ones carry a text).
func notesRecord(component, readAt, validUntil string, versions ...string) relnotes.Record {
	r := relnotes.Record{
		Component: component, Repository: "https://github.com/" + strings.TrimPrefix(component, "pkg:github/"),
		Derivation: relnotes.Derivation, ReadAt: readAt, ValidUntil: validUntil,
	}
	for i, v := range versions {
		rel := relnotes.Release{Version: v, Tag: "v" + v, Commit: strings.Repeat("a", 40), Text: relnotes.TextNone}
		if i%2 == 1 {
			rel.Text, rel.TextDigest = relnotes.TextPresent, "sha256:"+strings.Repeat("c", 64)
		}
		r.Releases = append(r.Releases, rel)
	}
	return r
}

func notesSection(t *testing.T, records ...relnotes.Record) json.RawMessage {
	t.Helper()
	raw, err := relnotes.Marshal(records)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func aerakiNotes(t *testing.T) json.RawMessage {
	return notesSection(t, notesRecord(notesAeraki, "2026-12-23", "2027-01-22", "1.2.0", "1.3.0", "1.4.0"))
}

func entryOf(t *testing.T, index ExternalTarget, project string, b bundle) ExternalIndexEntry {
	t.Helper()
	parsed, err := parseExternalIndex(index.Bytes, &b)
	if err != nil {
		t.Fatalf("index: %v", err)
	}
	entry, ok := parsed.Entry(project)
	if !ok {
		t.Fatalf("the index lists no target for %s", project)
	}
	return entry
}

// A pack with the section loads at its own schema level and answers lookups;
// a pack without it is the level it was before and holds no record.
func TestReleaseNotesSectionAdmission(t *testing.T) {
	plain := recordsBase(t, recordSections{})
	if plain.relNotes.Len() != 0 || plain.pack.Schema != shippedSchemaLevel(t) {
		t.Fatalf("a pack without the section changed: %d records, schema %s", plain.relNotes.Len(), plain.pack.Schema)
	}
	b := recordsBase(t, recordSections{ReleaseNotes: aerakiNotes(t)})
	if b.pack.Schema != packSchemaReleaseNotes {
		t.Fatalf("schema %s, want %s", b.pack.Schema, packSchemaReleaseNotes)
	}
	record, ok := b.relNotes.For(notesAeraki)
	if !ok || len(record.Releases) != 3 {
		t.Fatalf("lookup: %+v %v", record, ok)
	}
	if _, ok := b.relNotes.For(notesHarbor); ok {
		t.Fatal("found a record that is not in the section")
	}
}

func TestReleaseNotesSectionRefusals(t *testing.T) {
	good := string(aerakiNotes(t))
	cases := []struct {
		name    string
		section string
	}{
		{"component the catalog has no project for", strings.ReplaceAll(good, "aeraki-mesh/aeraki", "nobody/nothing")},
		{"a text field smuggled into a record", strings.Replace(good, `"releases":`, `"text":"x","releases":`, 1)},
		{"a title smuggled into a release", strings.Replace(good, `"text":"none"`, `"text":"none","title":"x"`, 1)},
		{"an empty section", `[]`},
		{"a prerelease", strings.Replace(strings.Replace(good, `"version":"1.3.0"`, `"version":"1.3.0-rc.1"`, 1), `"tag":"v1.3.0"`, `"tag":"v1.3.0-rc.1"`, 1)},
		{"unsorted releases", strings.Replace(strings.Replace(good, `"1.2.0"`, `"1.9.0"`, 1), `"v1.2.0"`, `"v1.9.0"`, 1)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.section == good {
				t.Fatal("the mutation changed nothing")
			}
			if _, err := assembleSynthetic(recordsPack(t, recordSections{ReleaseNotes: json.RawMessage(c.section)}), nil); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("admitted: %v", err)
			}
		})
	}
	// The schema must be the section's level, and the member name exact.
	raw := recordsPack(t, recordSections{ReleaseNotes: aerakiNotes(t)})
	if _, err := assembleSynthetic(bytes.Replace(raw, []byte(packSchemaReleaseNotes), []byte(shippedSchemaLevel(t)), 1), nil); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("the section under the older schema was admitted: %v", err)
	}
	if _, err := assembleSynthetic(bytes.Replace(raw, []byte(`"releaseNotes"`), []byte(`"ReleaseNotes"`), 1), nil); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("a variant member name was admitted: %v", err)
	}
}

// A record never shares a component with another record of the pack. The same
// rule holds on the project target, where only that project's records are.
func TestReleaseNotesBesideOtherRecords(t *testing.T) {
	projects := recordsBase(t, recordSections{}).knowledgeProjects()
	pack := func(section json.RawMessage) []byte {
		raw, err := json.Marshal(rulePack{Schema: packSchemaReleaseNotes, Entries: []Entry{}, ReleaseNotes: section})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	k8s := notesSection(t, notesRecord(notesKubernetes, "2026-12-23", "2027-01-22", "1.30.0"))
	if _, err := admitReleaseNotes(pack(k8s), k8s, projects, recordSections{}); err != nil {
		t.Fatalf("a component with no other record: %v", err)
	}
	if _, err := admitReleaseNotes(pack(k8s), k8s, projects, recordSections{ServedAPIs: extServedSection("1.29", "v1 ConfigMap")}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("beside a served-API list: %v", err)
	}
	if _, err := admitReleaseNotes(pack(k8s), nil, projects, recordSections{}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("a field that is not the section's bytes: %v", err)
	}
}

// The split sends a record to the target of the project whose component it
// names; a target that holds nothing else loads and has an end date; the
// record never lowers the end date of a target that holds rules; the index
// names the floor; the scan view answers the lookup from the targets.
func TestReleaseNotesSplitExpiryAndStore(t *testing.T) {
	notes := notesSection(t,
		notesRecord(notesAeraki, "2026-12-23", "2027-01-22", "1.2.0", "1.3.0"),
		// Ends before every rule of the project does.
		notesRecord(notesHarbor, "2026-12-01", "2026-12-31", "2.1.0", "2.2.0"),
	)
	plain := recordsBase(t, recordSections{})
	plainIndex, _ := splitAt(t, plain, "7")
	b := recordsBase(t, recordSections{ReleaseNotes: notes})
	index, targets := splitAt(t, b, "7")
	parsed, err := parseExternalIndex(index.Bytes, &b)
	if err != nil {
		t.Fatalf("index: %v", err)
	}
	if parsed.document.Schema != ExternalIndexSchemaRecords || parsed.document.MinClientVersion != ReleaseNotesFloor {
		t.Fatalf("index %s names floor %q", parsed.document.Schema, parsed.document.MinClientVersion)
	}
	only := entryOf(t, index, "aeraki-mesh", b)
	if !only.Records || only.EvidenceExpiresAt != "2027-01-22T23:59:59Z" {
		t.Fatalf("a target of notes alone: %+v", only)
	}
	withRules := entryOf(t, index, "harbor", b)
	if withRules.NotesOnly || !withRules.Records || withRules.EvidenceExpiresAt != entryOf(t, plainIndex, "harbor", plain).EvidenceExpiresAt {
		t.Fatalf("a target with rules: %s, without the record %s", withRules.EvidenceExpiresAt, entryOf(t, plainIndex, "harbor", plain).EvidenceExpiresAt)
	}
	if got := len(parsed.Entries()); got != len(entriesOf(t, plainIndex, plain))+1 {
		t.Fatalf("%d targets; the project with notes alone adds exactly one", got)
	}
	bundles := map[string]ExternalBundle{}
	for _, project := range []string{"aeraki-mesh", "harbor"} {
		admitted, err := AdmitExternalProjectTarget(parsed, project, targets[project])
		if err != nil {
			t.Fatalf("%s: %v", project, err)
		}
		bundles[project] = admitted
	}
	admission, _ := bundles["aeraki-mesh"].Admission()
	if admission.HasRule || !admission.HasRecords {
		t.Fatalf("admission %+v", admission)
	}
	k, err := NewStoreScanKnowledge(bundles)
	if err != nil {
		t.Fatal(err)
	}
	if r, ok := k.ReleaseNotesFor(notesAeraki); !ok || len(r.Releases) != 2 {
		t.Fatalf("the scan view: %+v %v", r, ok)
	}
	if _, ok := k.ReleaseNotesFor(notesPrometheus); ok {
		t.Fatal("a record for a project the store did not open")
	}
	// A record never rides in another project's target.
	var pack rulePack
	pack.ReleaseNotes = notes
	if recordsOwnedBy(pack, "aeraki-mesh", b.knowledgeProjects()) || !recordsOwnedBy(rulePack{ReleaseNotes: aerakiNotes(t)}, "aeraki-mesh", b.knowledgeProjects()) || recordsOwnedBy(rulePack{ReleaseNotes: aerakiNotes(t)}, "agones", b.knowledgeProjects()) {
		t.Fatal("record ownership")
	}
}

func entriesOf(t *testing.T, index ExternalTarget, b bundle) []ExternalIndexEntry {
	t.Helper()
	parsed, err := parseExternalIndex(index.Bytes, &b)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Entries()
}

// Below the floor, and when the oldest client is not known, the section is
// left out and counted; at the floor and above it is kept as it is.
func TestExcludeReleaseNotes(t *testing.T) {
	sec := aerakiNotes(t)
	ExcludeReleaseNotes := func(section json.RawMessage, oldest string) (json.RawMessage, int, error) {
		return excludeReleaseNotes(section, oldest, ReleaseNotesFloor)
	}
	for _, pin := range []string{"", "v0.1.0-beta.0", "v0.1.0-beta.3"} {
		kept, n, err := ExcludeReleaseNotes(sec, pin)
		if err != nil || n != 1 || kept != nil {
			t.Fatalf("pin %q: kept=%s n=%d err=%v", pin, kept, n, err)
		}
	}
	for _, pin := range []string{ReleaseNotesFloor, "v0.1.0", "v9.9.9"} {
		kept, n, err := ExcludeReleaseNotes(sec, pin)
		if err != nil || n != 0 || !bytes.Equal(kept, sec) {
			t.Fatalf("pin %q at or above the floor: n=%d err=%v", pin, n, err)
		}
	}
	if kept, n, err := ExcludeReleaseNotes(nil, "v0.1.0-beta.0"); err != nil || n != 0 || kept != nil {
		t.Fatalf("absent: %q %d %v", kept, n, err)
	}
	for _, bad := range []string{"latest", "0.1", "v1", " v0.1.0"} {
		if _, _, err := ExcludeReleaseNotes(sec, bad); !errors.Is(err, ErrNotesFloorInvalid) {
			t.Errorf("pin %q: %v", bad, err)
		}
	}
	if _, _, err := ExcludeReleaseNotes(json.RawMessage(`[{"x":1}]`), "v0.1.0-beta.0"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("a section that does not parse was counted: %v", err)
	}
	if _, _, err := excludeReleaseNotes(sec, ReleaseNotesFloor, "latest"); !errors.Is(err, ErrNotesFloorInvalid) {
		t.Fatalf("a malformed floor: %v", err)
	}
}

// The published package leaves the section out below the floor and carries it
// from the floor, with the floor in the index; a package below the floor is the
// package without any record.
func TestPinnedBuildShipsNotesOnlyFromTheFloor(t *testing.T) {
	pack := recordsPack(t, recordSections{ReleaseNotes: aerakiNotes(t)})
	for _, pin := range []string{"", "v0.1.0-beta.3"} {
		index, targets, _, err := BuildExternalTargetsFromPackPinned(pack, "5", pin)
		if err != nil {
			t.Fatal(err)
		}
		if v, _ := ExternalIndexMinClient(index.Bytes); v != "" {
			t.Fatalf("pin %q: a package without records names %q", pin, v)
		}
		for _, target := range targets {
			if bytes.Contains(target.Bytes, []byte(relnotes.PackMember)) || strings.HasSuffix(target.Path, "/aeraki-mesh.v1.json") {
				t.Fatalf("pin %q: %s carries the section", pin, target.Path)
			}
		}
		if err := CheckReleaseNotesShipping(index.Bytes, rawTargets(targets), pin); err != nil {
			t.Fatalf("pin %q: %v", pin, err)
		}
	}
	// The same package is byte-identical to the one built from the pack without the section.
	_, below, _, _ := BuildExternalTargetsFromPackPinned(pack, "5", "v0.1.0-beta.3")
	_, none, _, _ := BuildExternalTargetsFromPackPinned(recordsPack(t, recordSections{}), "5", "v0.1.0-beta.3")
	if len(below) != len(none) {
		t.Fatalf("%d targets below the floor, %d without the section", len(below), len(none))
	}
	for i := range below {
		if below[i].Path != none[i].Path || !bytes.Equal(below[i].Bytes, none[i].Bytes) {
			t.Fatalf("%s differs from the package without the section", below[i].Path)
		}
	}
	index, targets, _, err := BuildExternalTargetsFromPackPinned(pack, "5", ReleaseNotesFloor)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := ExternalIndexMinClient(index.Bytes); v != ReleaseNotesFloor {
		t.Fatalf("a package with records names %q", v)
	}
	if err := CheckReleaseNotesShipping(index.Bytes, rawTargets(targets), ReleaseNotesFloor); err != nil {
		t.Fatal(err)
	}
	// Both families: the higher floor is named.
	both := recordsPack(t, recordSections{LineAttestations: listedOnlySection(t), ReleaseNotes: aerakiNotes(t)})
	index, _, _, err = BuildExternalTargetsFromPackPinned(both, "5", ReleaseNotesFloor)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := ExternalIndexMinClient(index.Bytes); v != ReleaseNotesFloor {
		t.Fatalf("both families name %q", v)
	}
}

// A package that carries the section without the floor is refused, whatever
// else the index says.
func TestCheckReleaseNotesShipping(t *testing.T) {
	pack := recordsPack(t, recordSections{ReleaseNotes: aerakiNotes(t)})
	good, goodTargets, _, err := BuildExternalTargetsFromPackPinned(pack, "5", ReleaseNotesFloor)
	if err != nil {
		t.Fatal(err)
	}
	raws := rawTargets(goodTargets)
	if err := CheckReleaseNotesShipping(good.Bytes, raws, ReleaseNotesFloor); err != nil {
		t.Fatal(err)
	}
	withFloor := func(value string, remove bool) []byte {
		var doc map[string]any
		if err := json.Unmarshal(good.Bytes, &doc); err != nil {
			t.Fatal(err)
		}
		if remove {
			delete(doc, "minClientVersion")
		} else {
			doc["minClientVersion"] = value
		}
		out, _ := json.Marshal(doc)
		return out
	}
	refused := map[string][]byte{
		"absent":                  withFloor("", true),
		"the version before":      withFloor("v0.1.0-beta.3", false),
		"the listed-family floor": withFloor(ListedFamilyFloor, false),
		"malformed":               withFloor("latest", false),
		"empty":                   withFloor("", false),
		"not JSON":                []byte("x"),
	}
	for name, index := range refused {
		if err := CheckReleaseNotesShipping(index, raws, ReleaseNotesFloor); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if err := CheckReleaseNotesFloor(index, raws); err == nil {
			t.Errorf("%s: the admission check accepted", name)
		}
	}
	for _, pin := range []string{"", "v0.1.0-beta.3", "latest"} {
		if err := CheckReleaseNotesShipping(good.Bytes, raws, pin); err == nil {
			t.Errorf("a package with records accepted for pin %q", pin)
		}
	}
	if err := CheckReleaseNotesShipping(good.Bytes, [][]byte{[]byte("{")}, ReleaseNotesFloor); err == nil {
		t.Error("an unreadable project target was accepted")
	}
	// No records: no constraint, whatever the index says.
	_, plain, _, err := BuildExternalTargetsFromPackPinned(pack, "5", "v0.1.0-beta.3")
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckReleaseNotesShipping(withFloor("", true), rawTargets(plain), "v0.1.0-beta.3"); err != nil {
		t.Fatalf("a package without records was refused: %v", err)
	}
}

// The floor is v0.1.0-beta.5 and nothing below it holds the section; a
// release at or above it does.
func TestReleaseNotesFloorValueAndTags(t *testing.T) {
	if ReleaseNotesFloor != "v0.1.0-beta.5" {
		t.Fatalf("the release notes floor is %q", ReleaseNotesFloor)
	}
	if !buildidentity.AtLeast(ReleaseNotesFloor, ListedFamilyFloor) {
		t.Fatal("the release notes floor is below the listed-family floor")
	}
	// v0.1.0-beta.3 does not hold the section, and the problems list says so
	// for any floor that includes it.
	before := []releaseTag{{"v0.1.0-beta.2", false}, {"v0.1.0-beta.3", false}}
	if p := floorProblems(ReleaseNotesFloor, before); len(p) != 0 {
		t.Fatalf("%v", p)
	}
	if p := floorProblems("v0.1.0-beta.3", before); len(p) != 1 {
		t.Fatalf("a floor that lets beta.3 through: %v", p)
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "knowledge", "oldest-supported-client.txt"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], "version=") {
		t.Fatalf("pin file %q", raw)
	}
	pin := strings.TrimPrefix(lines[1], "version=")
	if !buildidentity.ValidVersion(pin) {
		t.Fatalf("the oldest supported client %q is not a version", pin)
	}
	// What is true on both sides of the day the oldest client reaches the
	// floor: below it nothing of the section ships, at or above it the section
	// ships and the index names the floor (or higher).
	pack := recordsPack(t, recordSections{ReleaseNotes: aerakiNotes(t)})
	index, targets, _, err := BuildExternalTargetsFromPackPinned(pack, "5", pin)
	if err != nil {
		t.Fatal(err)
	}
	carries := false
	for _, target := range targets {
		if bytes.Contains(target.Bytes, []byte(relnotes.PackMember)) {
			carries = true
		}
	}
	min, _ := ExternalIndexMinClient(index.Bytes)
	if buildidentity.AtLeast(pin, ReleaseNotesFloor) {
		if !carries || !buildidentity.ValidVersion(min) || !buildidentity.AtLeast(min, ReleaseNotesFloor) {
			t.Fatalf("the oldest client %s is at the floor %s but the package carries %v and names %q", pin, ReleaseNotesFloor, carries, min)
		}
	} else if carries {
		t.Fatalf("the oldest client %s is below the floor %s and the package carries the section", pin, ReleaseNotesFloor)
	}
}

// The floor against this checkout's real release tags: a tag below it must not
// hold the package of the section, a tag at or above it must. On CI an
// unreadable tag list is a failure, never a pass.
func TestReleaseNotesFloorAgainstTheRealTags(t *testing.T) {
	out, err := exec.Command("git", "tag", "--list", "v*").Output()
	names := strings.Fields(string(out))
	reason := ""
	switch {
	case err != nil:
		reason = "git is not usable here: " + err.Error()
	case len(names) == 0:
		reason = "the checkout has no release tags (fetch them: fetch-depth 0)"
	}
	if reason != "" {
		if os.Getenv("CI") != "" {
			t.Fatalf("CI cannot read the release tags: %s", reason)
		}
		t.Skip(reason)
	}
	var tags []releaseTag
	for _, name := range names {
		has := exec.Command("git", "cat-file", "-e", name+":cli/internal/relnotes/relnotes.go").Run() == nil
		tags = append(tags, releaseTag{name, has})
	}
	if p := floorProblems(ReleaseNotesFloor, tags); len(p) != 0 {
		t.Fatalf("floor %s: %v", ReleaseNotesFloor, p)
	}
}

// One lapsed address-only target never holds back the knowledge of the other
// projects: the end the index states for the whole feed is the one it has
// without the record, however long ago the record ended. Its own entry still
// carries its own end, and the flag cannot be put on a target that is not a
// records target.
func TestLapsedNotesOnlyTargetDoesNotLowerTheIndexExpiry(t *testing.T) {
	plain := recordsBase(t, recordSections{})
	plainIndex, _ := splitAt(t, plain, "7")
	plainParsed, err := parseExternalIndex(plainIndex.Bytes, &plain)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := plainParsed.Admission()
	// Read 60 days before the end of the earliest rule: the record has run out
	// long before any rule of the pack does.
	lapsed := notesSection(t, notesRecord(notesAeraki, "2026-10-01", "2026-10-31", "1.2.0", "1.3.0"))
	b := recordsBase(t, recordSections{ReleaseNotes: lapsed})
	index, targets := splitAt(t, b, "7")
	parsed, err := parseExternalIndex(index.Bytes, &b)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := parsed.Admission()
	if got.EvidenceExpiresAt != want.EvidenceExpiresAt {
		t.Fatalf("the feed ends %s with a lapsed address record, %s without", got.EvidenceExpiresAt, want.EvidenceExpiresAt)
	}
	only := entryOf(t, index, "aeraki-mesh", b)
	if !only.NotesOnly || !only.Records || only.EvidenceExpiresAt != "2026-10-31T23:59:59Z" {
		t.Fatalf("the address-only entry: %+v", only)
	}
	for _, e := range parsed.Entries() {
		if e.Project != "aeraki-mesh" && e.NotesOnly {
			t.Fatalf("%s is marked address-only", e.Project)
		}
	}
	// The target states the same, and a target that states otherwise is refused.
	admitted, err := AdmitExternalProjectTarget(parsed, "aeraki-mesh", targets["aeraki-mesh"])
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := admitted.Admission(); !a.NotesOnly {
		t.Fatal("the target does not say it holds addresses alone")
	}
	// The flag on an entry that is not a records entry is refused.
	bad := bytes.Replace(index.Bytes, []byte(`"records":true,"notesOnly":true`), []byte(`"notesOnly":true`), 1)
	if bytes.Equal(bad, index.Bytes) {
		t.Fatal("the index does not carry the flag where expected")
	}
	if _, err := parseExternalIndex(bad, &b); err == nil {
		t.Fatal("an address-only entry that is not a records entry was admitted")
	}
	// An index that says a target is address-only when it holds rules is refused
	// when that target is read.
	forged := bytes.Replace(index.Bytes, []byte(`"records":true,"notesOnly":true`), []byte(`"records":true`), 1)
	if bytes.Equal(forged, index.Bytes) {
		t.Fatal("the index does not carry the flag where expected")
	}
	forgedIndex, err := parseExternalIndex(forged, &b)
	if err != nil {
		t.Fatalf("an index that only drops the flag must parse: %v", err)
	}
	if _, err := AdmitExternalProjectTarget(forgedIndex, "aeraki-mesh", targets["aeraki-mesh"]); err == nil {
		t.Fatal("a target that holds addresses alone was admitted under an index that says otherwise")
	}
}

// The dangerous direction: an index that marks a target as holding addresses
// alone when it holds rules or attestations. The mark would take the entry's
// end out of the feed's, so the target is refused when it is read, and the
// entry's own end date is still compared with the target's.
func TestNotesOnlyMarkOnATargetThatHoldsRecordsIsRefused(t *testing.T) {
	b := recordsBase(t, recordSections{LineAttestations: validAttestations(t), ReleaseNotes: aerakiNotes(t)})
	index, targets := splitAt(t, b, "7")
	var doc externalIndexDocument
	if err := json.Unmarshal(index.Bytes, &doc); err != nil {
		t.Fatal(err)
	}
	marked := ""
	for i, entry := range doc.Projects {
		if entry.Records && !entry.NotesOnly {
			doc.Projects[i].NotesOnly = true
			marked = entry.Project
			break
		}
	}
	if marked == "" {
		t.Fatal("no records target that holds more than addresses")
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseExternalIndex(raw, &b)
	if err != nil {
		t.Fatalf("the forged index is not refused at the index, so it must be at the target: %v", err)
	}
	if _, err := AdmitExternalProjectTarget(parsed, marked, targets[marked]); err == nil {
		t.Fatalf("the target of %s, which holds records, was admitted under a notes-only mark", marked)
	}
	// Every other entry of the same index is still admitted: the refusal is the mark's.
	for _, entry := range doc.Projects {
		if entry.Project != marked {
			if _, err := AdmitExternalProjectTarget(parsed, entry.Project, targets[entry.Project]); err != nil {
				t.Fatalf("%s: %v", entry.Project, err)
			}
		}
	}
	// The same mark with an end date the target does not have is refused too.
	for i := range doc.Projects {
		if doc.Projects[i].Project == marked {
			doc.Projects[i].EvidenceExpiresAt = "2000-01-01T23:59:59Z"
		}
	}
	if raw, err = json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
	if parsed, err = parseExternalIndex(raw, &b); err != nil {
		t.Fatalf("the index with a false end date must parse, so the target is what refuses: %v", err)
	}
	if _, err := AdmitExternalProjectTarget(parsed, marked, targets[marked]); err == nil {
		t.Fatal("a target was admitted under a mark and a false end date")
	}
}

// A record never rides beside another record of its component in the pack: a
// line attestation (the change-list and custom-resource definition records are
// line attestations), a path policy or a served-API list. Each refusal is
// paired with the same pack carrying a record for a component that holds
// nothing else, so the refusal is the component's, not the pack's.
func TestReleaseNotesRefusedBesideOtherRecordsOfTheComponent(t *testing.T) {
	for name, tc := range map[string]struct {
		others    recordSections
		component string
	}{
		"line attestation": {recordSections{LineAttestations: validAttestations(t)}, k8sComponent},
		"path policy":      {recordSections{PathPolicies: validPolicies(t)}, ciliumComponent},
		"served list":      {recordSections{ServedAPIs: extServedSection("1.29", "v1 ConfigMap")}, k8sComponent},
	} {
		t.Run(name, func(t *testing.T) {
			with := func(component string) error {
				sections := tc.others
				sections.ReleaseNotes = notesSection(t, notesRecord(component, "2026-12-23", "2027-01-22", "1.2.0"))
				_, err := assembleSynthetic(recordsPack(t, sections), nil)
				return err
			}
			if err := with(notesAeraki); err != nil {
				t.Fatalf("a component that holds nothing else, beside the same records: %v", err)
			}
			if err := with(tc.component); !errors.Is(err, ErrIntegrity) {
				t.Fatalf("beside a %s of the same component: %v", name, err)
			}
		})
	}
}

// A build with no policy names no client, so it leaves the notes out, and it
// counts them as the publication path does. A policy for a client below the
// floor leaves the section out, counts it, and an unreadable section or client
// is refused, so the section never reaches such a client.
func TestBuildLeavesTheNotesOutAndCountsThemBelowTheFloor(t *testing.T) {
	same := func(string, func(string) ([]byte, error)) (string, error) { return "5", nil }
	base := recordsBase(t, recordSections{ReleaseNotes: aerakiNotes(t)})
	for name, build := range map[string]func() ([]ExternalTarget, PublishExclusions, error){
		"no policy": func() ([]ExternalTarget, PublishExclusions, error) {
			_, targets, excl, err := buildExternalTargetsWithExclusions(base, "5", "operator_provided", same)
			return targets, excl, err
		},
		"a client below the floor": func() ([]ExternalTarget, PublishExclusions, error) {
			p := &listedPolicy{oldestClient: PublicationClientFloor, forClient: true}
			_, targets, excl, err := buildForClient(base, "5", nil, p)
			return targets, excl, err
		},
	} {
		targets, excl, err := build()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if excl.ReleaseNotes != 1 {
			t.Errorf("%s: %d notes records counted, want 1", name, excl.ReleaseNotes)
		}
		if carriesNotes(targets) {
			t.Errorf("%s: a target carries the notes section", name)
		}
	}
	bad := &listedPolicy{oldestClient: "latest", forClient: true}
	if _, _, _, err := buildForClient(base, "5", nil, bad); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("a client that is not a version: %v", err)
	}
}

// Every new entry point is handed nothing: no panic, and nothing is shipped,
// found or admitted from an empty argument.
func TestReleaseNotesZeroArguments(t *testing.T) {
	if _, err := ReleaseNotesShip(""); err == nil {
		// An unknown oldest client does not ship the section.
		if ship, _ := ReleaseNotesShip(""); ship {
			t.Error("an unknown oldest client ships the section")
		}
	}
	if kept, n, _ := excludeReleaseNotes(nil, "", ReleaseNotesFloor); len(kept) != 0 || n != 0 {
		t.Errorf("an empty section: %s %d", kept, n)
	}
	// The build step with no records and an unknown client leaves nothing out;
	// a client that is not a version is refused.
	if n, err := dropReleaseNotes(&bundle{}, nil, nil, "", ReleaseNotesFloor); err != nil || n != 0 {
		t.Errorf("no records, unknown client: %d %v", n, err)
	}
	if _, err := dropReleaseNotes(&bundle{}, nil, nil, "not-a-version", ReleaseNotesFloor); !errors.Is(err, ErrNotesFloorInvalid) {
		t.Errorf("a client that is not a version: %v", err)
	}
	if SectionCarriesReleaseNotes(nil) {
		t.Error("nil carries the section")
	}
	// Nothing carried: nothing to hold to the floor. A target that cannot be
	// read, or that carries the section under an empty index, is refused.
	if err := CheckReleaseNotesFloor(nil, nil); err != nil {
		t.Errorf("no target: %v", err)
	}
	if err := CheckReleaseNotesFloor(nil, [][]byte{nil}); err == nil {
		t.Error("an unreadable target is admitted")
	}
	carrier := [][]byte{[]byte(`{"pack":{"releaseNotes":[]}}`)}
	if err := CheckReleaseNotesFloor(nil, carrier); err == nil {
		t.Error("the section under an empty index is admitted")
	}
	if err := CheckReleaseNotesShipping(nil, carrier, ""); err == nil {
		t.Error("the section under an empty index and an unknown client is admitted for shipping")
	}
	k, err := NewStoreScanKnowledge(map[string]ExternalBundle{})
	if err == nil {
		if _, ok := k.ReleaseNotesFor(""); ok {
			t.Error("an empty component has a record")
		}
	}
	if _, ok := (&ScanKnowledge{}).ReleaseNotesFor(""); ok {
		t.Error("a zero knowledge has a record")
	}
}
