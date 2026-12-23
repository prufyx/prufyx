// SPDX-License-Identifier: AGPL-3.0-only

package scanlisted

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/goldenfile"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// coverageSlugs reads the projects of the coverage data that makes the README
// table.
func coverageSlugs(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(SourcePath)))
	if err != nil {
		t.Fatal(err)
	}
	lines, err := coveragereport.ParseLines(raw)
	if err != nil {
		t.Fatal(err)
	}
	var slugs []string
	for slug := range lines.Projects {
		slugs = append(slugs, slug)
	}
	sort.Strings(slugs)
	return slugs
}

// readmeSlugs reads the projects of the per-project table of the README
// coverage block itself.
func readmeSlugs(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	_, rest, ok := strings.Cut(text, coveragereport.READMEBegin)
	if !ok {
		t.Fatal("no coverage block in the README")
	}
	block, _, ok := strings.Cut(rest, coveragereport.READMEEnd)
	if !ok {
		t.Fatal("no end of the coverage block in the README")
	}
	var slugs []string
	for _, line := range strings.Split(block, "\n") {
		cells := strings.Split(line, "|")
		if len(cells) < 10 {
			continue
		}
		slug := strings.TrimSpace(cells[1])
		if slugRE.MatchString(slug) {
			slugs = append(slugs, slug)
		}
	}
	return slugs
}

// A project of the README table that scan does not list is a failure: scan must
// never refuse a name the README publishes.
func TestEveryReadmeProjectIsListed(t *testing.T) {
	table := readmeSlugs(t)
	if len(table) < 200 {
		t.Fatalf("read %d projects of the README table", len(table))
	}
	for _, slug := range table {
		if !Listed(slug) {
			t.Errorf("%s is in the README table and unknown to scan", slug)
		}
	}
	for _, slug := range coverageSlugs(t) {
		if !Listed(slug) {
			t.Errorf("%s is in the coverage data and unknown to scan", slug)
		}
	}
}

var update = flag.Bool("update", false, "regenerate data/readme-projects.json from the coverage data")

// The generated list is the list of the coverage data: not stale. With
// -update the file is regenerated from the coverage data.
func TestGeneratedListIsCurrent(t *testing.T) {
	rendered, err := Render(coverageSlugs(t))
	if err != nil {
		t.Fatal(err)
	}
	goldenfile.Check(t, filepath.Join("data", "readme-projects.json"), rendered, *update, "regenerate: go test ./internal/scanlisted -run TestGeneratedListIsCurrent -update")
	if err := Check(embedded, coverageSlugs(t)); err != nil {
		t.Fatal(err)
	}
	if len(ReadmeOnly()) == 0 {
		t.Fatal("the generated list is empty")
	}
	// Every project of the list is in the coverage data and in none of the
	// other lists; every project of the coverage data that no other list holds
	// is in it.
	table := map[string]bool{}
	for _, slug := range coverageSlugs(t) {
		table[slug] = true
	}
	for _, slug := range ReadmeOnly() {
		if !table[slug] || Base(slug) {
			t.Errorf("%s does not belong to the generated list", slug)
		}
	}
	for slug := range table {
		if !Base(slug) && !readme()[slug] {
			t.Errorf("%s is missing from the generated list", slug)
		}
	}
}

// A stale list fails the check, in every way it can go stale.
func TestStaleListFailsTheCheck(t *testing.T) {
	table := coverageSlugs(t)
	good := EmbeddedList()
	if err := Check(good, table); err != nil {
		t.Fatal(err)
	}
	listed := ReadmeOnly()
	first := listed[0]
	cases := map[string][]byte{
		"a project missing":     bytes.Replace(good, []byte("    \""+first+"\",\n"), nil, 1),
		"a project added":       bytes.Replace(good, []byte("\"projects\": ["), []byte("\"projects\": [\n    \"aaa-extra\","), 1),
		"a project of a source": bytes.Replace(good, []byte("\"projects\": ["), []byte("\"projects\": [\n    \"kubernetes\","), 1),
		"another schema":        bytes.Replace(good, []byte(Schema), []byte("prufyx.io/scan-listed-projects/v0"), 1),
		"not canonical":         append(append([]byte(nil), good...), '\n'),
		"empty":                 nil,
		"unknown member":        bytes.Replace(good, []byte("\"schema\""), []byte("\"extra\": 1, \"schema\""), 1),
	}
	for name, raw := range cases {
		if err := Check(raw, table); err == nil {
			t.Errorf("%s: the check passed", name)
		}
	}
	// A table with a project that no list holds makes the committed list stale.
	if err := Check(good, append(append([]string(nil), table...), "zz-new-project")); err == nil {
		t.Error("a new project of the table did not make the list stale")
	}
	// A project that the other lists hold is not in the list.
	rendered, err := Render([]string{"kubernetes"})
	if err != nil || bytes.Contains(rendered, []byte("kubernetes")) {
		t.Errorf("a catalogue project entered the list: %v %s", err, rendered)
	}
}

// Parsing is strict: a list that is unsorted, has duplicates or a bad slug is
// never read.
func TestListParsingIsStrict(t *testing.T) {
	head := `{"schema":"` + Schema + `","source":"cli/` + SourcePath + `","projects":`
	for name, body := range map[string]string{
		"unsorted":  `["b","a"]}`,
		"duplicate": `["a","a"]}`,
		"upper":     `["A"]}`,
		"empty":     `[""]}`,
		"path":      `["a/b"]}`,
		"trailing":  `["a"]} {}`,
	} {
		if _, err := parse([]byte(head + body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if projects, err := parse([]byte(head + `["a","b"]}`)); err != nil || len(projects) != 2 {
		t.Errorf("a valid list was refused: %v", err)
	}
}

// Names that are in none of the lists are not listed.
func TestUnlistedNames(t *testing.T) {
	for _, slug := range []string{"", "cillium", "authentik", "kube-prometheus-stack", "no-such-project", "Traefik ", "../x"} {
		if Listed(slug) {
			t.Errorf("%q is listed", slug)
		}
	}
	// The sources: the catalogue, the custom-resource table and the
	// project-check registry hold names.
	for _, slug := range []string{"kubernetes", "cilium"} {
		if !Listed(slug) || !Base(slug) {
			t.Errorf("%q is not listed", slug)
		}
	}
	// A project with a separate check route is told apart from one without.
	if HasProjectCheck("kubernetes") {
		t.Error("kubernetes has no project check")
	}
}
