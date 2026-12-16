// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// Projects that stayed at L0 because no repository was known for their release
// lines. The fixtures are the projects themselves. testdata/lines_pin_authority
// holds, for each project the authority fixture names under its own slug, the
// tags of the row's repository as git ls-remote --tags listed them on
// 2026-12-15 (strict X.Y.Z tags of the newest 8 release lines, first and last
// patch of each) and the authority file: one row per project, written under the
// project's own slug. A row is written under a project's own slug only, so a
// project whose repository is named otherwise than the project has none:
// eck-operator's repository is elastic/cloud-on-k8s (the negative case of
// TestPinAuthorityRowNeedsTheProjectsOwnName).

const (
	pinAuthorityDir = "testdata/lines_pin_authority"
	// pinAuthorityOld is the capture date of the stale entries of the fixture trees;
	// the shipped snapshot dates its own entries 2026-10-31.
	pinAuthorityOld = "2026-11-10"
	// pinAuthorityMaxAgeDays is the age a snapshot may have for the scorecard's C1
	// (coveragescorecard.MaxSnapshotAgeDays; that package imports this one).
	pinAuthorityMaxAgeDays = 14
)

var (
	// pinAuthorityPinned are the fixture projects that are entries of the pinned
	// snapshot; pinAuthorityAdded are the ones that are entries of the additions file.
	pinAuthorityPinned = []string{"calico", "external-dns", "fluent-bit", "grafana", "kube-state-metrics", "loki", "metrics-server", "rancher"}
	pinAuthorityAdded  = []string{"burrito", "chaosblade-operator", "furiko", "github-actions-runner-operator", "k8s-cleaner", "kubemod", "movetokube-postgres-operator", "ollama-operator"}
	// pinAuthorityNoURL are the stale pinned projects no one GitHub repository is known
	// for; curiefense has no repository and cohdi only an organisation URL, so
	// none of them has a row.
	pinAuthorityNoURL = []string{"argo-workflows", "cluster-api", "cluster-autoscaler", "elasticsearch", "gateway-api", "ingress-nginx", "kibana",
		"kong-ingress-controller", "kueue", "mongodb-kubernetes", "node-feature-discovery", "percona-postgresql-operator", "prometheus-operator", "traefik"}
	// pinAuthorityOtherSlug are the stale pinned projects whose repository is named
	// otherwise than the project (eck-operator: elastic/cloud-on-k8s): a row is
	// written under a project's own slug only, so they have no row and stay
	// unresolved.
	pinAuthorityOtherSlug = []string{"eck-operator"}
	pinAuthorityNoRow     = slices.Concat(pinAuthorityNoURL, pinAuthorityOtherSlug, []string{"cohdi", "curiefense"})
)

type pinAuthorityProject struct {
	slug, repo string
	listing    []byte
	tags       []string
}

// pinAuthorityFixtures reads the projects of the authority fixture: tags from
// <slug>.tags, repository from the row.
func pinAuthorityFixtures(t *testing.T) map[string]*pinAuthorityProject {
	t.Helper()
	var doc struct {
		Rows []authRow `json:"rows"`
	}
	if err := json.Unmarshal(pinAuthorityAuthority(t), &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]*pinAuthorityProject{}
	for _, row := range doc.Rows {
		raw, err := os.ReadFile(filepath.Join(pinAuthorityDir, row.Slug+".tags"))
		if err != nil {
			t.Fatal(err)
		}
		tags, err := parseListing(raw)
		if err != nil {
			t.Fatalf("%s: %v", row.Slug, err)
		}
		p := &pinAuthorityProject{slug: row.Slug, repo: strings.TrimPrefix(row.RepositoryURL, "https://github.com/"), listing: raw}
		for _, tag := range tags {
			p.tags = append(p.tags, tag.Name)
		}
		out[row.Slug] = p
	}
	if len(out) != len(pinAuthorityPinned)+len(pinAuthorityAdded) {
		t.Fatalf("the authority fixture has %d rows, want %d", len(out), len(pinAuthorityPinned)+len(pinAuthorityAdded))
	}
	return out
}

func pinAuthorityAuthority(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(pinAuthorityDir, "repository-authority.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseRepositoryAuthority(raw); err != nil {
		t.Fatalf("the authority fixture is not a valid file: %v", err)
	}
	return raw
}

// lines is the release lines the project's tags give, by the producer's rule.
func (p *pinAuthorityProject) lines(t *testing.T) []string {
	t.Helper()
	f, err := coveragereport.LinesFromTags(map[string][]byte{p.slug: p.listing}, nil, pinAuthorityOld)
	if err != nil {
		t.Fatal(err)
	}
	return f.Projects[p.slug].Lines
}

// stale is the entry the pin held before the newest two lines were released:
// the project's tags without those lines (at least the oldest line stays).
func (p *pinAuthorityProject) stale(t *testing.T) (coveragereport.ProjectLines, []byte) {
	t.Helper()
	all := p.lines(t)
	keep := all[:max(1, len(all)-2)]
	var raw strings.Builder
	for _, tag := range p.tags {
		if line, ok := coveragereport.LineOfTag(p.slug, tag); ok && slices.Contains(keep, line) {
			raw.WriteString("refs/tags/" + tag + "\n")
		}
	}
	f, err := coveragereport.LinesFromTags(map[string][]byte{p.slug: []byte(raw.String())}, nil, pinAuthorityOld)
	if err != nil {
		t.Fatal(err)
	}
	return f.Projects[p.slug], []byte(raw.String())
}

// pinAuthorityExpected is the projects of fx whose tags give a full window of lines,
// the ones that can reach L1 once their snapshot is fresh.
func pinAuthorityExpected(t *testing.T, fx map[string]*pinAuthorityProject) []string {
	t.Helper()
	var out []string
	for slug, p := range fx {
		if len(p.lines(t)) >= coveragereport.DefaultWindow {
			out = append(out, slug)
		}
	}
	slices.Sort(out)
	return out
}

// pinAuthorityTree is a base tree: the pinned fixture projects, the 14 without a URL and
// the ones under another slug as stale entries of the pin, the added fixture
// projects as stale additions (the real shape), and the given authority file
// (nil: none). A slug of moved is a pinned entry instead of an addition.
func pinAuthorityTree(t *testing.T, fx map[string]*pinAuthorityProject, authority []byte, moved ...string) Tree {
	t.Helper()
	tr := shippedSlice(t)
	writeFloor(t, tr, coveragereport.Baseline{})
	pin := coveragereport.LinesFile{Schema: coveragereport.LinesSchema, CapturedOn: pinAuthorityOld, Projects: map[string]coveragereport.ProjectLines{}}
	entries := map[string]coveragereport.AdditionEntry{}
	for _, slug := range slices.Concat(pinAuthorityPinned, pinAuthorityAdded) {
		entry, raw := fx[slug].stale(t)
		if slices.Contains(pinAuthorityPinned, slug) || slices.Contains(moved, slug) {
			pin.Projects[slug] = entry
			continue
		}
		e, err := coveragereport.SealAddition(slug, raw, pinAuthorityOld, false, "")
		if err != nil {
			t.Fatal(err)
		}
		entries[slug] = e
		writeFile(t, tagPath(tr, slug), raw)
	}
	for _, slug := range slices.Concat(pinAuthorityNoURL, pinAuthorityOtherSlug) {
		pin.Projects[slug] = entryOf("1.0.0")
	}
	writePin(t, tr, pin)
	adds, err := coveragereport.MarshalAdditions(coveragereport.AdditionsFile{Additions: entries})
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, addPath(tr), adds)
	// None of the projects is in the landscape: that is why they have no repository.
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(pinLandscapePath)), baseLandscape())
	if authority != nil {
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(authPath)), authority)
	}
	return tr
}

func pinAuthorityListings(fx map[string]*pinAuthorityProject) map[string][]byte {
	out := map[string][]byte{}
	for slug, p := range fx {
		out[slug] = p.listing
	}
	return out
}

// pinAuthoritySource is what the gate reads: the same tags, by repository.
func pinAuthoritySource(fx map[string]*pinAuthorityProject) *pinTags {
	src := &pinTags{tags: map[string][]string{}}
	for _, p := range fx {
		src.tags["github.com/"+p.repo] = p.tags
	}
	return src
}

// pinAuthorityHead is a tree like base that holds pin as its snapshot.
func pinAuthorityHead(t *testing.T, fx map[string]*pinAuthorityProject, authority, pin []byte, moved ...string) Tree {
	t.Helper()
	h := pinAuthorityTree(t, fx, authority, moved...)
	writeFile(t, pinPath(h), pin)
	return h
}

// The producer reads a stale project through the authority row of the base and
// binds its entry to the row's repository; the gate reproduces the result from
// the same tags; the entry is fresh and holds a full window. The number of
// projects that go from L0 to L1 is the count of the pinned fixtures with a
// full window, derived from the tags and never typed.
func TestPinAuthorityAuthorityRowRefreshesStalePinProjects(t *testing.T) {
	t.Parallel()
	pinAuthorityRefreshCheck(t, pinAuthorityPinned)
}

// pinAuthorityRefreshCheck runs the producer on the base tree and checks every project
// of group with a full window against the refresh, then has the gate reproduce
// the whole result from the same tags.
func pinAuthorityRefreshCheck(t *testing.T, group []string) {
	t.Helper()
	fx := pinAuthorityFixtures(t)
	authority := pinAuthorityAuthority(t)
	base := pinAuthorityTree(t, fx, authority)
	var want []string
	for _, slug := range pinAuthorityExpected(t, fx) {
		if slices.Contains(group, slug) {
			want = append(want, slug)
		}
	}
	t.Logf("expected L0 to L1: %d %v", len(want), want)

	got, err := RepinLines(base, pinAuthorityListings(fx), pinNew)
	if err != nil {
		t.Fatal(err)
	}
	was := pinMembers(t, pinAuthorityRead(t, base, coveragereport.PinnedLinesPath))
	members := pinMembers(t, got.Pin)
	refreshed := 0
	for _, slug := range want {
		t.Run(slug, func(t *testing.T) {
			if !slices.Contains(got.Refreshed, slug) {
				t.Errorf("not refreshed through its authority row (kept: %q, held: %q)", got.Kept[slug], got.Held[slug])
				return
			}
			refreshed++
			if _, bound := was[slug]["repository"]; bound {
				t.Errorf("the stale entry is already bound: %v", was[slug])
			}
			if members[slug]["repository"] != fx[slug].repo {
				t.Errorf("the refreshed entry is bound to %v, want %s", members[slug]["repository"], fx[slug].repo)
			}
			pin, err := coveragereport.ParseLines(got.Pin)
			if err != nil {
				t.Fatal(err)
			}
			entry := pin.Projects[slug]
			day := cmpOrDate(entry.CapturedOn, pin.CapturedOn)
			age := int(pinNow.Sub(day).Hours() / 24)
			if age > pinAuthorityMaxAgeDays {
				t.Errorf("its snapshot is %d days old at the gate's date, more than %d", age, pinAuthorityMaxAgeDays)
			}
			if len(entry.Lines) < coveragereport.DefaultWindow {
				t.Errorf("it holds %d lines, below the window of %d", len(entry.Lines), coveragereport.DefaultWindow)
			}
			if newest := fx[slug].lines(t); !slices.Contains(entry.Lines, newest[len(newest)-1]) {
				t.Errorf("its newest line %s is not in the entry %v", newest[len(newest)-1], entry.Lines)
			}
		})
	}
	if refreshed != len(want) {
		t.Errorf("%d of the %d projects with a full window were refreshed", refreshed, len(want))
	}

	// The gate reproduces what the producer wrote, from the same tags.
	head := pinAuthorityHead(t, fx, authority, got.Pin)
	src := pinAuthoritySource(fx)
	if err := linesIntegrity(base, head, src, pinNow); err != nil {
		t.Fatal(err)
	}
}

func cmpOrDate(own, file string) time.Time {
	if own == "" {
		own = file
	}
	d, err := time.Parse("2006-01-02", own)
	if err != nil {
		panic(err)
	}
	return d
}

func pinAuthorityRead(t *testing.T, tr Tree, rel string) []byte {
	t.Helper()
	raw, err := tr.Read(rel, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A project whose tags give fewer lines than the window stays below it after the
// refresh (the scorecard names that LINES_BELOW_WINDOW) and is not counted.
func TestPinAuthorityFewLinesStayBelowTheWindow(t *testing.T) {
	t.Parallel()
	fx := pinAuthorityFixtures(t)
	authority := pinAuthorityAuthority(t)
	few := ""
	for slug, p := range fx {
		if len(p.lines(t)) < coveragereport.DefaultWindow {
			few = slug
		}
	}
	if few == "" {
		t.Fatal("no fixture with fewer lines than the window")
	}
	if slices.Contains(pinAuthorityExpected(t, fx), few) {
		t.Fatalf("%s is counted as reaching L1", few)
	}
	// As a stale entry of the pin, which is what a refresh through a row needs.
	base := pinAuthorityTree(t, fx, authority, few)
	got, err := RepinLines(base, map[string][]byte{few: fx[few].listing}, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := coveragereport.ParseLines(got.Pin)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(pin.Projects[few].Lines); n >= coveragereport.DefaultWindow {
		t.Fatalf("%s holds %d lines after the refresh", few, n)
	}
}

// The 14 stale projects with no URL, curiefense (no repository) and cohdi (an
// organisation URL) have no row: the producer keeps their entry and says there is
// no repository, and the gate refuses an organisation URL as a row.
func TestPinAuthorityProjectsWithoutARowStayUnresolved(t *testing.T) {
	t.Parallel()
	fx := pinAuthorityFixtures(t)
	base := pinAuthorityTree(t, fx, pinAuthorityAuthority(t))
	listings := map[string][]byte{}
	for _, slug := range pinAuthorityNoRow {
		listings[slug] = lsRemoteOf("v1.0.0", "v1.1.0", "v2.0.0")
	}
	got, err := RepinLines(base, listings, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Refreshed)+len(got.Added) != 0 {
		t.Fatalf("refreshed %v added %v", got.Refreshed, got.Added)
	}
	for _, slug := range pinAuthorityNoRow {
		if !strings.Contains(got.Kept[slug], "no one GitHub repository") {
			t.Errorf("%s: kept %q, want the no-repository reason", slug, got.Kept[slug])
		}
	}
	if was := pinAuthorityRead(t, base, coveragereport.PinnedLinesPath); !bytes.Equal(got.Pin, was) {
		t.Fatal("a project without a row moved the pin")
	}

	// An organisation URL is no repository: the file is refused whole.
	org := authFile(authRowOf("cohdi", "https://github.com/CoHDI"))
	if _, err := parseRepositoryAuthority(org); err == nil || !strings.Contains(err.Error(), "not one plain GitHub repository URL") {
		t.Fatalf("an organisation URL row: %v", err)
	}
	withOrg := pinAuthorityTree(t, fx, org)
	if _, err := RepinLines(withOrg, listings, pinNew); err == nil || !strings.Contains(err.Error(), "repository authority") {
		t.Fatalf("the producer read a file with an organisation row: %v", err)
	}
	head := pinAuthorityTree(t, fx, org)
	wantRefused(t, authorityFileValid(base, head), "the change's file is invalid")
}

// An authority row that only the head holds admits nothing: the base names no
// repository for any of the projects, so nothing is read and the refresh is
// refused (forged-head control).
func TestPinAuthorityHeadOnlyAuthorityRowAdmitsNothing(t *testing.T) {
	t.Parallel()
	fx := pinAuthorityFixtures(t)
	authority := pinAuthorityAuthority(t)
	honest := pinAuthorityTree(t, fx, authority)
	got, err := RepinLines(honest, pinAuthorityListings(fx), pinNew)
	if err != nil {
		t.Fatal(err)
	}
	base := pinAuthorityTree(t, fx, nil)
	head := pinAuthorityHead(t, fx, authority, got.Pin)
	src := pinAuthoritySource(fx)
	wantRefused(t, linesIntegrity(base, head, src, pinNow), "no one GitHub repository")
	wantReads(t, src)

	// The producer on the base without the file reads none of them either.
	again, err := RepinLines(base, pinAuthorityListings(fx), pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Refreshed) != 0 {
		t.Fatalf("refreshed %v without an authority row", again.Refreshed)
	}
}

// A stale entry bound to no repository is bound by its first read through a row;
// a later, different row is refused as a changed repository, by the producer and
// by the gate; a head that binds another repository than the row's is refused.
func TestPinAuthorityFirstBindingThenChangedRowIsRefused(t *testing.T) {
	t.Parallel()
	fx := pinAuthorityFixtures(t)
	authority := pinAuthorityAuthority(t)
	first, err := RepinLines(pinAuthorityTree(t, fx, authority), pinAuthorityListings(fx), pinNew)
	if err != nil {
		t.Fatal(err)
	}
	const slug, other = "grafana", "grafana/loki"
	if got := pinMembers(t, first.Pin)[slug]["repository"]; got != fx[slug].repo {
		t.Fatalf("first read binds %v, want %s", got, fx[slug].repo)
	}

	// Another repository bound by the head than the base row names.
	forged := bytes.Replace(first.Pin, []byte(`"repository": "`+fx[slug].repo+`"`), []byte(`"repository": "evil/`+slug+`"`), 1)
	wantRefused(t, linesIntegrity(pinAuthorityTree(t, fx, authority), pinAuthorityHead(t, fx, authority, forged), pinAuthoritySource(fx), pinNow), "not the one the base branch names")

	// The row changes after the binding.
	var doc struct {
		Rows []authRow `json:"rows"`
	}
	if err := json.Unmarshal(authority, &doc); err != nil {
		t.Fatal(err)
	}
	for i := range doc.Rows {
		if doc.Rows[i].Slug == slug {
			doc.Rows[i].RepositoryURL = "https://github.com/" + other
		}
	}
	changed := authFile(doc.Rows...)
	bound := func(rows []byte) Tree { return pinAuthorityHead(t, fx, rows, first.Pin) }

	later := "2026-12-20"
	again, err := RepinLines(bound(changed), pinAuthorityListings(fx), later)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(again.Kept[slug], "repository changed") || slices.Contains(again.Refreshed, slug) {
		t.Fatalf("kept %q refreshed %v", again.Kept[slug], again.Refreshed)
	}
	// The honest later refresh (the row unchanged) is refused against the changed base.
	next, err := RepinLines(bound(authority), pinAuthorityListings(fx), later)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(next.Refreshed, slug) {
		t.Fatalf("the later refresh with the row unchanged: kept %q", next.Kept[slug])
	}
	head := pinAuthorityHead(t, fx, changed, next.Pin)
	wantRefused(t, linesIntegrity(bound(changed), head, pinAuthoritySource(fx), pinNow), "repository changed")
}

// pinAuthorityRows are the rows of the authority fixture whose slug is in group.
func pinAuthorityRows(t *testing.T, group []string) []authRow {
	t.Helper()
	var doc struct {
		Rows []authRow `json:"rows"`
	}
	if err := json.Unmarshal(pinAuthorityAuthority(t), &doc); err != nil {
		t.Fatal(err)
	}
	var out []authRow
	for _, r := range doc.Rows {
		if slices.Contains(group, r.Slug) {
			out = append(out, r)
		}
	}
	return out
}

// A row is written under a project's own slug only. The repository of
// eck-operator is elastic/cloud-on-k8s, whose name is not the project's slug,
// so the project has no row: it stays unresolved and L0 with the
// no-repository reason, no fixture carries its tags, and a bot row under the
// repository's own name names no entry of the base pin.
func TestPinAuthorityRowNeedsTheProjectsOwnName(t *testing.T) {
	t.Parallel()
	fx := pinAuthorityFixtures(t)
	authority := pinAuthorityAuthority(t)
	for _, slug := range pinAuthorityOtherSlug {
		if _, ok := fx[slug]; ok {
			t.Errorf("%s has a fixture row", slug)
		}
		if bytes.Contains(authority, []byte(`"slug": "`+slug+`"`)) {
			t.Errorf("the authority fixture has a row for %s", slug)
		}
	}
	if bytes.Contains(authority, []byte("cloud-on-k8s")) {
		t.Error("the authority fixture names the repository under its own name")
	}

	// The producer keeps the stale entry and says there is no repository.
	base := pinAuthorityTree(t, fx, authority)
	got, err := RepinLines(base, map[string][]byte{"eck-operator": lsRemoteOf("v1.0.0", "v1.1.0", "v2.0.0")}, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(got.Refreshed, "eck-operator") || !strings.Contains(got.Kept["eck-operator"], "no one GitHub repository") {
		t.Fatalf("refreshed %v, kept %q", got.Refreshed, got.Kept["eck-operator"])
	}

	// A bot row under the repository's own name is no row of an entry of the pin.
	pinned := pinAuthorityRows(t, pinAuthorityPinned)
	if len(pinned) != len(pinAuthorityPinned) {
		t.Fatalf("%d fixture rows for %d pinned projects", len(pinned), len(pinAuthorityPinned))
	}
	noAuth := pinAuthorityTree(t, fx, nil)
	if rows, err := botAuthorityRowsRule(noAuth, pinAuthorityTree(t, fx, authFile(pinned...))); err != nil {
		t.Fatalf("the %d rows of the pinned projects are refused for a bot: %v", len(rows), err)
	}
	other := append(slices.Clone(pinned), rowOf("cloud-on-k8s", "elastic/cloud-on-k8s"))
	_, err = botAuthorityRowsRule(noAuth, pinAuthorityTree(t, fx, sortedAuthFile(other...)))
	wantRefused(t, err, "is not an entry of the base pin")
}

// An entry of the additions file is not an entry of the base pin: a bot row for
// such a project is refused as a row for a slug the base pin does not hold. Only
// the owner may name the repository of an additions entry.
func TestPinAuthorityBotRowForAnAdditionsEntryIsRefused(t *testing.T) {
	t.Parallel()
	fx := pinAuthorityFixtures(t)
	noAuth := pinAuthorityTree(t, fx, nil)
	rows := pinAuthorityRows(t, pinAuthorityAdded)
	if len(rows) != len(pinAuthorityAdded) {
		t.Fatalf("%d fixture rows for %d added projects", len(rows), len(pinAuthorityAdded))
	}
	_, err := botAuthorityRowsRule(noAuth, pinAuthorityTree(t, fx, authFile(rows...)))
	wantRefused(t, err, "is not an entry of the base pin")
}
