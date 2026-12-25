// SPDX-License-Identifier: AGPL-3.0-only

package communityidentity

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
)

const testCommit = "0123456789abcdef0123456789abcdef01234567"

// identityFor is a valid row of a repository.
func identityFor(t testing.TB, owner, name string, id int64) Identity {
	t.Helper()
	slug, refusal := ComputeSlug(owner, name)
	if refusal != nil {
		t.Fatalf("slug of %s/%s: %v", owner, name, refusal)
	}
	repository := "https://github.com/" + owner + "/" + name
	return Identity{Slug: slug, Repository: repository, RepositoryID: id, License: "Apache-2.0", LicenseSource: repository + "/blob/" + testCommit + "/LICENSE"}
}

// listOf is the list of valid rows, sorted by slug.
func listOf(t testing.TB, rows ...Identity) List {
	t.Helper()
	sort.Slice(rows, func(i, j int) bool { return rows[i].Slug < rows[j].Slug })
	l, err := NewList(rows)
	if err != nil {
		t.Fatalf("list refused: %v", err)
	}
	return l
}

func rowJSON(slug, repository string, id int, license, source string) string {
	return fmt.Sprintf(`{"slug":%q,"repository":%q,"repositoryId":%d,"license":%q,"licenseSource":%q}`, slug, repository, id, license, source)
}

func fileOf(rows ...string) []byte {
	return []byte(`{"schema":"` + Schema + `","projects":[` + strings.Join(rows, ",") + `]}`)
}

func goodRow() string {
	return rowJSON("acme-widget", "https://github.com/acme/widget", 7, "MIT", "https://github.com/acme/widget/blob/"+testCommit+"/LICENSE")
}

func wantKind(t *testing.T, raw []byte, kind string) {
	t.Helper()
	_, err := Parse(raw)
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Kind != kind || !errors.Is(err, ErrRefused) {
		t.Fatalf("want a %q refusal, got %v", kind, err)
	}
}

func TestShippedListIsEmpty(t *testing.T) {
	if got := Shipped().Len(); got != 0 {
		t.Fatalf("the shipped list holds %d rows; it ships empty", got)
	}
	if Active().Len() != 0 || IsListed("acme-widget") {
		t.Fatal("the active list is not the empty shipped list")
	}
	canonical, err := Marshal(Shipped())
	if err != nil || !bytes.Equal(canonical, shippedRaw) {
		t.Fatalf("the shipped file is not the canonical empty file: %v\n%s", err, shippedRaw)
	}
}

func TestValidFileLoadsAndRoundTrips(t *testing.T) {
	l, err := Parse(fileOf(goodRow()))
	if err != nil || l.Len() != 1 {
		t.Fatalf("%v", err)
	}
	row, ok := l.Lookup("acme-widget")
	if !ok || row.Display() != "acme/widget" || row.Component() != "pkg:github/acme/widget" {
		t.Fatalf("%+v", row)
	}
	if again, err := Marshal(l); err != nil {
		t.Fatal(err)
	} else if reparsed, err := Parse(again); err != nil || reparsed.Len() != 1 {
		t.Fatalf("round trip: %v", err)
	}
	if got := (Identity{License: NoAssertion}).licenseLabel(); got != "not identified" {
		t.Fatalf("label %q", got)
	}
}

func TestComponentIsLowerCaseAndDisplayKeepsSpelling(t *testing.T) {
	row := identityFor(t, "Acme-Labs", "Widget.JS", 9)
	if row.Slug != "acme-labs-widget-js" || row.Display() != "Acme-Labs/Widget.JS" || row.Component() != "pkg:github/acme-labs/widget.js" {
		t.Fatalf("%+v display %q component %q", row, row.Display(), row.Component())
	}
}

func TestSlugRules(t *testing.T) {
	long := func(n int) (string, string) { return strings.Repeat("a", 20), strings.Repeat("b", n) }
	owner, name := long(43)
	if slug, r := ComputeSlug(owner, name); r != nil || len(slug) != 64 {
		t.Fatalf("64 characters are admitted: %v", r)
	}
	owner, name = long(44)
	if _, r := ComputeSlug(owner, name); r == nil || r.Kind != KindTooLong {
		t.Fatalf("65 characters: %v", r)
	}
	for _, c := range []struct{ owner, name, kind string }{
		{"acme", ".github", KindLeadingDot},
		{"acme", "..", KindLeadingDot},
		{"acme", "a--b", KindDoubleSeparator},
		{"acme", "a_-b", KindDoubleSeparator},
		{"acme", "a.-b", KindDoubleSeparator},
		{"acme", "_x", KindDoubleSeparator},
		{"acme", "x-", KindSeparatorEdge},
		{"acme", "x.", KindSeparatorEdge},
	} {
		if _, r := ComputeSlug(c.owner, c.name); r == nil || r.Kind != c.kind {
			t.Errorf("%s/%s: want %s, got %v", c.owner, c.name, c.kind, r)
		}
	}
	// One character that is not a letter or digit becomes one hyphen.
	if slug, r := ComputeSlug("acme", "a.b_c"); r != nil || slug != "acme-a-b-c" {
		t.Fatalf("%q %v", slug, r)
	}
}

func TestRefusalPerRule(t *testing.T) {
	license := "https://github.com/acme/widget/blob/" + testCommit + "/LICENSE"
	over := strings.Repeat("a", 20)
	overRepo := strings.Repeat("b", 44)
	cases := []struct {
		name string
		raw  []byte
		kind string
	}{
		{"65 characters", fileOf(rowJSON(over+"-"+overRepo, "https://github.com/"+over+"/"+overRepo, 7, "MIT", "")), KindTooLong},
		{"leading dot", fileOf(rowJSON("acme--github", "https://github.com/acme/.github", 7, "MIT", "")), KindLeadingDot},
		{"double separator", fileOf(rowJSON("acme-a--b", "https://github.com/acme/a--b", 7, "MIT", "")), KindDoubleSeparator},
		{"trailing separator", fileOf(rowJSON("acme-x-", "https://github.com/acme/x-", 7, "MIT", "")), KindSeparatorEdge},
		{"slug is not the computed one", fileOf(rowJSON("acme-other", "https://github.com/acme/widget", 7, "MIT", license)), KindSlugMismatch},
		{"unsorted", fileOf(rowJSON("acme-widget", "https://github.com/acme/widget", 7, "MIT", license), rowJSON("acme-gadget", "https://github.com/acme/gadget", 8, "MIT", "https://github.com/acme/gadget/blob/"+testCommit+"/LICENSE")), KindOrder},
		{"duplicate row", fileOf(goodRow(), goodRow()), KindDuplicate},
		{"duplicate repository id", fileOf(goodRow(), rowJSON("acme-zeta", "https://github.com/acme/zeta", 7, "MIT", "https://github.com/acme/zeta/blob/"+testCommit+"/LICENSE")), KindDuplicate},
		{"unknown field", []byte(`{"schema":"` + Schema + `","projects":[{"slug":"acme-widget","repository":"https://github.com/acme/widget","repositoryId":7,"license":"MIT","licenseSource":"` + license + `","name":"Widget"}]}`), KindUnknownField},
		{"unknown top-level field", []byte(`{"schema":"` + Schema + `","projects":[],"extra":1}`), KindUnknownField},
		{"duplicate key", []byte(`{"schema":"` + Schema + `","projects":[{"slug":"acme-widget","slug":"acme-widget","repository":"https://github.com/acme/widget","repositoryId":7,"license":"MIT","licenseSource":"` + license + `"}]}`), KindDuplicateKey},
		{"duplicate top-level key", []byte(`{"schema":"` + Schema + `","schema":"` + Schema + `","projects":[]}`), KindDuplicateKey},
		{"trailing bytes", append(fileOf(goodRow()), []byte(`{}`)...), KindTrailing},
		{"not a document", []byte(`[]`), KindDecode},
		{"empty", nil, KindDecode},
		{"projects missing", []byte(`{"schema":"` + Schema + `"}`), KindDecode},
		{"projects null", []byte(`{"schema":"` + Schema + `","projects":null}`), KindDecode},
		{"wrong schema", []byte(`{"schema":"prufyx.io/community-identities/v2","projects":[]}`), KindSchema},
		{"repository id zero", fileOf(rowJSON("acme-widget", "https://github.com/acme/widget", 0, "MIT", license)), KindRepositoryID},
		{"repository id negative", fileOf(rowJSON("acme-widget", "https://github.com/acme/widget", -3, "MIT", license)), KindRepositoryID},
		{"licence outside the closed list", fileOf(rowJSON("acme-widget", "https://github.com/acme/widget", 7, "WTFPL", license)), KindLicense},
		{"licence source of another repository", fileOf(rowJSON("acme-widget", "https://github.com/acme/widget", 7, "MIT", "https://github.com/acme/other/blob/"+testCommit+"/LICENSE")), KindLicenseSource},
		{"licence source on a branch", fileOf(rowJSON("acme-widget", "https://github.com/acme/widget", 7, "MIT", "https://github.com/acme/widget/blob/main/LICENSE")), KindLicenseSource},
		{"licence source missing", fileOf(rowJSON("acme-widget", "https://github.com/acme/widget", 7, "MIT", "")), KindLicenseSource},
		{"licence source not a licence file", fileOf(rowJSON("acme-widget", "https://github.com/acme/widget", 7, "MIT", "https://github.com/acme/widget/blob/"+testCommit+"/README.md")), KindLicenseSource},
		{"repository on another host", fileOf(rowJSON("acme-widget", "https://gitlab.com/acme/widget", 7, "MIT", license)), KindRepository},
		{"repository without https", fileOf(rowJSON("acme-widget", "http://github.com/acme/widget", 7, "MIT", license)), KindRepository},
		{"repository with a suffix", fileOf(rowJSON("acme-widget", "https://github.com/acme/widget/", 7, "MIT", license)), KindRepository},
		{"repository with a query", fileOf(rowJSON("acme-widget", "https://github.com/acme/widget?x=1", 7, "MIT", license)), KindRepository},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { wantKind(t, c.raw, c.kind) })
	}
}

func TestNoAssertionNeedsNoLicenseFile(t *testing.T) {
	if _, err := Parse(fileOf(rowJSON("acme-widget", "https://github.com/acme/widget", 7, NoAssertion, ""))); err != nil {
		t.Fatalf("NOASSERTION without a source: %v", err)
	}
	wantKind(t, fileOf(rowJSON("acme-widget", "https://github.com/acme/widget", 7, NoAssertion, "https://example.com/LICENSE")), KindLicenseSource)
}

func TestTooManyRowsAndDeepNesting(t *testing.T) {
	rows := make([]Identity, MaxRows+1)
	if _, err := NewList(rows); err == nil {
		t.Fatal("more than the limit of rows was admitted")
	}
	deep := []byte(`{"schema":"` + Schema + `","projects":[` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + `]}`)
	wantKind(t, deep, KindDecode)
}

// GitHub names are not case sensitive: any letter case finds the row, the row
// keeps its spelling, and the slug is never an input name.
func TestByDisplayIgnoresCaseAndKeepsTheRowSpelling(t *testing.T) {
	l := listOf(t, identityFor(t, "Kube", "State-Metrics", 11))
	for _, input := range []string{"Kube/State-Metrics", "kube/state-metrics", "KUBE/STATE-METRICS"} {
		row, ok := l.ByDisplay(input)
		if !ok || row.Display() != "Kube/State-Metrics" {
			t.Errorf("%q: %q %v", input, row.Display(), ok)
		}
	}
	for _, input := range []string{"kube-state-metrics", "kube/state-metrics ", "kube", "state-metrics", "kube/other", ""} {
		if _, ok := l.ByDisplay(input); ok {
			t.Errorf("%q resolves as input", input)
		}
	}
}

// Two rows that differ only by letter case give one slug: the second is
// refused, whatever its repository identifier.
func TestRowsThatDifferOnlyByCaseAreRefused(t *testing.T) {
	a := identityFor(t, "Acme", "Widget", 7)
	b := identityFor(t, "acme", "widget", 8)
	if a.Slug != b.Slug {
		t.Fatalf("slugs differ: %s %s", a.Slug, b.Slug)
	}
	_, err := NewList([]Identity{a, b})
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Kind != KindDuplicate {
		t.Fatalf("want a duplicate refusal, got %v", err)
	}
}

// The coverage report's catalogue split built from another tree (CatalogSet)
// and the batch kind do not read this list yet. Until they do, a row would be
// counted in the catalogue of such a report, so the shipped file must stay
// empty. A change that adds a row must first make both read the list, and then
// replace this test with one that holds them to it.
func TestShippedListStaysEmptyUntilTheCatalogueSplitReadsIt(t *testing.T) {
	if n := Shipped().Len(); n != 0 {
		t.Fatalf("the shipped list holds %d rows: the catalogue split of the coverage report (CatalogSet) and the batch kind must read the list first", n)
	}
}

// The numeric repository identifier of a row is checked only to be positive
// and unique in the list; nothing compares it with the real repository on the
// host. The embedded file therefore stays empty until that check exists.
func TestShippedFileStaysEmptyUntilTheIdentifierIsCheckedAgainstTheHost(t *testing.T) {
	list, err := Parse(shippedRaw)
	if err != nil {
		t.Fatalf("the embedded identities.json does not parse: %v", err)
	}
	if n := list.Len(); n != 0 {
		t.Fatalf("identities.json holds %d rows: a row needs a check of its repository identifier against the host first, and none exists", n)
	}
}

func TestClashesAndDrop(t *testing.T) {
	list := listOf(t, identityFor(t, "acme", "widget", 7), identityFor(t, "grafana", "grafana", 9), identityFor(t, "kube", "state-metrics", 11))
	taken := NewTaken()
	taken.AddComponent("registry", "pkg:github/Grafana/Grafana")
	taken.AddSlug("table", "kube-state-metrics")
	clashes := list.Clashes(taken)
	if len(clashes) != 2 || clashes[0].Slug != "grafana-grafana" || clashes[1].Slug != "kube-state-metrics" {
		t.Fatalf("%v", clashes)
	}
	for _, c := range clashes {
		if c.Kind != KindClash || !errors.Is(c, ErrRefused) {
			t.Fatalf("%v", c)
		}
	}
	raw, err := Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	out, dropped, err := Drop(raw, taken)
	if err != nil || len(dropped) != 2 {
		t.Fatalf("%v %v", dropped, err)
	}
	kept, err := Parse(out)
	if err != nil || kept.Len() != 1 {
		t.Fatalf("%v", err)
	}
	if _, ok := kept.Lookup("acme-widget"); !ok {
		t.Fatal("the row without a clash was dropped")
	}
	// A file that does not parse is never rewritten.
	if _, _, err := Drop([]byte(`{`), taken); err == nil {
		t.Fatal("a broken file was rewritten")
	}
	// Nothing to drop: the file stays as it is.
	again, none, err := Drop(out, taken)
	if err != nil || len(none) != 0 || !bytes.Equal(again, out) {
		t.Fatalf("%v %v", none, err)
	}
}
