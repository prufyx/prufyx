// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
)

// A community project this build does not know is accepted by the shape of its
// path and its index entry, also at an equal engine capability, and never read.
// Everything that holds for any target still holds.

const unknownCommunitySlug = "zz-future-operator"

type futureFixture struct {
	base    bundle
	doc     externalIndexDocument
	targets []ExternalTarget
}

func newFutureFixture(t *testing.T) futureFixture {
	t.Helper()
	b := communityBundle(t)
	index, targets := buildCommunityTargets(t, b)
	var doc externalIndexDocument
	if err := json.Unmarshal(index.Bytes, &doc); err != nil {
		t.Fatal(err)
	}
	return futureFixture{base: b, doc: doc, targets: targets}
}

// body is a target of the index's identity whose pack this build cannot read.
func (f futureFixture) body(t *testing.T, edit func(map[string]json.RawMessage)) []byte {
	t.Helper()
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(f.targets[0].Bytes, &envelope); err != nil {
		t.Fatal(err)
	}
	rev, err := json.Marshal(f.doc.Revision)
	if err != nil {
		t.Fatal(err)
	}
	envelope["revision"] = rev
	envelope["pack"] = json.RawMessage(`{"entries":[{"unreadable":true}],"schema":"prufyx.io/future-community-pack/v9"}`)
	if edit != nil {
		edit(envelope)
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f futureFixture) entry(slug string, body []byte) ExternalIndexEntry {
	return ExternalIndexEntry{Project: slug, TargetPath: ExternalCommunityTargetPrefix + slug + ExternalProjectTargetSuffix, Revision: f.doc.Revision, Length: int64(len(body)), Digest: digest(body), RuleDigest: digest([]byte("rule")), EvidenceExpiresAt: "2999-01-01T00:00:00Z", Catalog: CatalogCommunity}
}

// index is the index document with the entries added, sorted by project.
func (f futureFixture) index(t *testing.T, entries ...ExternalIndexEntry) []byte {
	t.Helper()
	doc := f.doc
	doc.Projects = append(append([]ExternalIndexEntry(nil), f.doc.Projects...), entries...)
	sort.SliceStable(doc.Projects, func(i, j int) bool { return doc.Projects[i].Project < doc.Projects[j].Project })
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestFutureCommunityPathShape(t *testing.T) {
	t.Parallel()
	good := ExternalCommunityTargetPrefix + unknownCommunitySlug + ExternalProjectTargetSuffix
	if slug, ok := FutureCommunityProjectFromTargetPath(good); !ok || slug != unknownCommunitySlug {
		t.Fatalf("well-formed community path of an unknown project: %q %v", slug, ok)
	}
	if _, ok := ProjectFromTargetPath(good); ok {
		t.Fatal("the strict reader names an unknown community project")
	}
	for _, tc := range []struct{ name, path string }{
		{"a community project this build knows", ExternalCommunityTargetPrefix + communitySlug + ExternalProjectTargetSuffix},
		{"a landscape project under the community prefix", ExternalCommunityTargetPrefix + "kubernetes" + ExternalProjectTargetSuffix},
		{"an unknown slug under the CNCF prefix", ExternalProjectTargetPrefix + unknownCommunitySlug + ExternalProjectTargetSuffix},
		{"a community project under the CNCF prefix", ExternalProjectTargetPrefix + communitySlug + ExternalProjectTargetSuffix},
		{"upper case", ExternalCommunityTargetPrefix + "Zz-Future" + ExternalProjectTargetSuffix},
		{"another version", ExternalCommunityTargetPrefix + unknownCommunitySlug + ".v2.json"},
		{"no suffix", ExternalCommunityTargetPrefix + unknownCommunitySlug},
		{"a nested path", ExternalCommunityTargetPrefix + "x/" + unknownCommunitySlug + ExternalProjectTargetSuffix},
		{"a parent step", ExternalCommunityTargetPrefix + "../cncf/projects/" + unknownCommunitySlug + ExternalProjectTargetSuffix},
		{"a double separator", ExternalCommunityTargetPrefix + "zz--future" + ExternalProjectTargetSuffix},
		{"a leading separator", ExternalCommunityTargetPrefix + "-zz" + ExternalProjectTargetSuffix},
		{"65 characters", ExternalCommunityTargetPrefix + strings.Repeat("a", 65) + ExternalProjectTargetSuffix},
		{"another prefix", "knowledge/communities/projects/" + unknownCommunitySlug + ExternalProjectTargetSuffix},
		{"empty", ""},
	} {
		if slug, ok := FutureCommunityProjectFromTargetPath(tc.path); ok {
			t.Fatalf("%s: %s names the unknown project %q", tc.name, tc.path, slug)
		}
	}
	// 64 characters is the limit and fits.
	long := strings.Repeat("a", 64)
	if _, ok := FutureCommunityProjectFromTargetPath(ExternalCommunityTargetPrefix + long + ExternalProjectTargetSuffix); !ok {
		t.Fatal("a 64 character slug is refused")
	}
}

func TestFutureCommunityIndexEntryIsAcceptedAtEqualCapability(t *testing.T) {
	t.Parallel()
	f := newFutureFixture(t)
	body := f.body(t, nil)
	parsed, err := parseExternalIndex(f.index(t, f.entry(unknownCommunitySlug, body)), &f.base)
	if err != nil {
		t.Fatalf("index with an unknown community project refused: %v", err)
	}
	if parsed.Compat() {
		t.Fatal("an equal capability is read as compat")
	}
	if parsed.Readable(unknownCommunitySlug) || !parsed.UnknownCommunityProject(unknownCommunitySlug) {
		t.Fatal("the unknown project is readable or not told apart")
	}
	if parsed.UnknownCommunityProject(communitySlug) || parsed.UnknownCommunityProject("kubernetes") || parsed.UnknownCommunityProject("not-listed") {
		t.Fatal("a known or unlisted project is told as unknown")
	}
	if len(parsed.Entries()) != len(f.doc.Projects)+1 {
		t.Fatalf("%d entries", len(parsed.Entries()))
	}
	// The project is kept as signed bytes and never read ...
	if _, err := AdmitExternalProjectTarget(parsed, unknownCommunitySlug, body); !errors.Is(err, ErrUnreadableTarget) || errors.Is(err, ErrIntegrity) {
		t.Fatalf("admission of the unknown project: %v", err)
	}
	// ... and every known project is admitted exactly as before.
	for _, target := range f.targets {
		slug, ok := ProjectFromTargetPath(target.Path)
		if !ok {
			t.Fatalf("target path %s", target.Path)
		}
		if _, err := AdmitExternalProjectTarget(parsed, slug, target.Bytes); err != nil {
			t.Fatalf("%s: %v", slug, err)
		}
	}
	// An index without the unknown project is the one it was.
	if _, err := parseExternalIndex(f.index(t), &f.base); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func TestFutureCommunityIndexRefusals(t *testing.T) {
	t.Parallel()
	f := newFutureFixture(t)
	body := f.body(t, nil)
	with := func(edit func(*ExternalIndexEntry)) []byte {
		e := f.entry(unknownCommunitySlug, body)
		edit(&e)
		return f.index(t, e)
	}
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"entry without the community marker", with(func(e *ExternalIndexEntry) { e.Catalog = "" })},
		{"unknown catalog", with(func(e *ExternalIndexEntry) { e.Catalog = "cncf" })},
		{"community marker on a CNCF prefix path", with(func(e *ExternalIndexEntry) { e.TargetPath = ProjectTargetPath(unknownCommunitySlug) })},
		{"path of another slug", with(func(e *ExternalIndexEntry) {
			e.TargetPath = ExternalCommunityTargetPrefix + "zz-other" + ExternalProjectTargetSuffix
		})},
		{"path with another suffix", with(func(e *ExternalIndexEntry) {
			e.TargetPath = ExternalCommunityTargetPrefix + unknownCommunitySlug + ".v2.json"
		})},
		{"slug of 65 characters", f.index(t, f.entry(strings.Repeat("a", 65), body))},
		{"slug with upper case", f.index(t, f.entry("Zz-Future", body))},
		{"landscape project under the community prefix", f.index(t, f.entry("visual-studio-code-kubernetes-tools", body))},
		{"length zero", with(func(e *ExternalIndexEntry) { e.Length = 0 })},
		{"length above the target limit", with(func(e *ExternalIndexEntry) { e.Length = int64(MaxExternalTargetBytes) + 1 })},
		{"digest that is not a digest", with(func(e *ExternalIndexEntry) { e.Digest = "sha256:zz" })},
		{"expiry that is not canonical", with(func(e *ExternalIndexEntry) { e.EvidenceExpiresAt = "2999-01-01T00:00:00+00:00" })},
		{"revision that is not a revision", with(func(e *ExternalIndexEntry) { e.Revision = "x" })},
		{"the same project twice", f.index(t, f.entry(unknownCommunitySlug, body), f.entry(unknownCommunitySlug, body))},
	} {
		if _, err := parseExternalIndex(tc.raw, &f.base); err == nil {
			t.Fatalf("%s accepted", tc.name)
		}
	}
	// The entry of a project this build knows keeps its own rule: a known
	// community project under the CNCF prefix is an integrity failure.
	doc := f.doc
	doc.Projects = append([]ExternalIndexEntry(nil), f.doc.Projects...)
	for i := range doc.Projects {
		if doc.Projects[i].Catalog == CatalogCommunity {
			doc.Projects[i].TargetPath = ExternalProjectTargetPrefix + doc.Projects[i].Project + ExternalProjectTargetSuffix
			break
		}
	}
	confused, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseExternalIndex(confused, &f.base); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("known community project under the CNCF prefix: %v", err)
	}
}

// Only a community project is read by its shape in exact mode: an unknown
// project of the CNCF prefix is still refused there, as before.
func TestFutureCNCFPrefixProjectIsStillRefusedAtEqualCapability(t *testing.T) {
	t.Parallel()
	f := newFutureFixture(t)
	e := f.entry("zz-future-cncf", f.body(t, nil))
	e.TargetPath, e.Catalog = ProjectTargetPath("zz-future-cncf"), ""
	if _, err := parseExternalIndex(f.index(t, e), &f.base); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an unknown CNCF project at an equal capability: %v", err)
	}
}

func TestFutureCommunityTargetKeepsEveryIntegrityCheck(t *testing.T) {
	t.Parallel()
	f := newFutureFixture(t)
	// admit lists body in the index and offers raw to the admission.
	admit := func(body, raw []byte) error {
		parsed, err := parseExternalIndex(f.index(t, f.entry(unknownCommunitySlug, body)), &f.base)
		if err != nil {
			t.Fatalf("index: %v", err)
		}
		_, err = AdmitExternalProjectTarget(parsed, unknownCommunitySlug, raw)
		return err
	}
	good := f.body(t, nil)
	if err := admit(good, good); !errors.Is(err, ErrUnreadableTarget) {
		t.Fatalf("control: %v", err)
	}
	flipped := append([]byte(nil), good...)
	flipped[len(flipped)/2] ^= 1
	longer := append(append([]byte(nil), good...), ' ')
	duplicate := bytes.Replace(good, []byte(`"pack":`), []byte(`"pack":{},"pack":`), 1)
	alias := bytes.Replace(good, []byte(`"pack":`), []byte(`"pack":{},"Pack":`), 1)
	member := func(name, value string) []byte {
		return f.body(t, func(m map[string]json.RawMessage) { m[name] = json.RawMessage(value) })
	}
	for _, tc := range []struct {
		name      string
		body, raw []byte
	}{
		{"bytes of another digest", good, flipped},
		{"bytes of another length", good, longer},
		{"no bytes", good, nil},
		{"not a JSON object", []byte(`[]`), []byte(`[]`)},
		{"a duplicate member", duplicate, duplicate},
		{"a case alias of a member", alias, alias},
		{"another capability", member("engineCapabilityDigest", `"sha256:`+strings.Repeat("ab", 32)+`"`), nil},
		{"another revision", member("revision", `"8"`), nil},
		{"another purpose", member("purpose", `"operator_provided"`), nil},
		{"no envelope schema", member("schema", `""`), nil},
		{"a null in the data", member("pack", `{"entries":null}`), nil},
		{"data nested past the limit", member("pack", strings.Repeat(`[`, 4096)+strings.Repeat(`]`, 4096)), nil},
	} {
		raw := tc.raw
		if tc.name != "no bytes" && raw == nil {
			raw = tc.body
		}
		if err := admit(tc.body, raw); err == nil || errors.Is(err, ErrUnreadableTarget) {
			t.Fatalf("%s: the target is kept: %v", tc.name, err)
		}
	}
}
