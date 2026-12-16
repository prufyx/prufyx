// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// --additions-out writes the additions file without the entry the re-pin
// graduated into the snapshot, every other entry as it was, and the output
// names the graduated project on a line of its own. The tree is the shipped
// snapshot with the shipped additions file, the tag files of its entries and
// one authority row for one of them; the live listing is its committed tag file
// plus a pre-release, which adds no line and no release.
func TestMaintainerCLI_CoverageRepinGraduatesAnAdditionsEntry(t *testing.T) {
	const slug = "burrito"
	repo := filepath.Join("..", "..", "..")
	root, tags, written := t.TempDir(), t.TempDir(), t.TempDir()
	put := func(dir, rel string, raw []byte) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(rel string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// The additions file and the tag files of its entries.
	adds, err := coveragereport.ParseAdditions(read(coveragereport.PinnedAdditionsPath))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := adds.Additions[slug]; !ok || len(adds.Additions) < 2 {
		t.Fatalf("%s is not one of several entries of the shipped additions file", slug)
	}
	for name := range adds.Additions {
		rel := coveragereport.PinnedTagsDir + "/" + coveragereport.TagFileName(name)
		put(root, rel, read(rel))
	}
	put(root, coveragereport.PinnedLinesPath, read(coveragereport.PinnedLinesPath))
	put(root, coveragereport.PinnedAdditionsPath, read(coveragereport.PinnedAdditionsPath))
	// One authority row for the entry: the base names its repository.
	type rowT struct {
		Slug          string `json:"slug"`
		RepositoryURL string `json:"repositoryURL"`
		Source        string `json:"source"`
		SourceDigest  string `json:"sourceDigest"`
	}
	doc := struct {
		Schema string `json:"schema"`
		Rows   []rowT `json:"rows"`
	}{knowledgegate.RepositoryAuthoritySchema, []rowT{{slug, "https://github.com/padok-team/burrito", "factory-import-catalogue", "sha256:" + strings.Repeat("a", 64)}}}
	authority, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	put(root, knowledgegate.RepositoryAuthorityPath, append(authority, '\n'))
	// A landscape that names no repository of the entry.
	put(root, "cli/internal/cncfcheck/data/landscape-projects.json", []byte(`{"projects":[{"slug":"delta","repositoryURL":"https://github.com/o/delta"}]}`))
	// What the coverage numbers are computed from, and an empty floor.
	targets, err := filepath.Glob(filepath.Join(repo, "cli", "internal", "extract", "crdversions", "target-*.json"))
	if err != nil || len(targets) == 0 {
		t.Fatalf("targets: %v", err)
	}
	rels := []string{
		"cli/internal/cncfcheck/data/rules.json", "cli/internal/projectcheck/data/rules.json",
		"cli/docs/generated/community-support-inventory.json", "cli/internal/customresources/table.json",
	}
	for _, p := range targets {
		rels = append(rels, "cli/internal/extract/crdversions/"+filepath.Base(p))
	}
	for _, rel := range rels {
		put(root, rel, read(rel))
	}
	put(root, coveragereport.BaselinePath, []byte(`{"decidedPairs":0,"crdPublishedProjects":0,"withdrawals":[]}`))
	// The listing: the committed tag file plus one line in the form of its lines.
	committed := read(coveragereport.PinnedTagsDir + "/" + coveragereport.TagFileName(slug))
	put(tags, coveragereport.TagFileName(slug), append(bytes.Clone(committed), []byte(strings.Repeat("b", 40)+"\trefs/tags/v0.16.0-rc.1\n")...))
	// The run is captured the day after the date the shipped tree is evaluated
	// on: later than the snapshot's date and than every entry's, whichever they
	// are, so the test does not die when the shipped date moves.
	shipped, err := coveragereport.ParseLines(read(coveragereport.PinnedLinesPath))
	if err != nil {
		t.Fatal(err)
	}
	evalOn, err := coveragereport.EvaluationClockDate(shipped, adds)
	if err != nil {
		t.Fatal(err)
	}
	day, err := time.Parse("2006-01-02", evalOn)
	if err != nil {
		t.Fatal(err)
	}
	runOn := day.AddDate(0, 0, 1).Format("2006-01-02")
	// What the written additions file must be: the shipped one without the entry.
	delete(adds.Additions, slug)
	want, err := coveragereport.MarshalAdditions(adds)
	if err != nil {
		t.Fatal(err)
	}

	pin, addsOut := filepath.Join(written, "pin.json"), filepath.Join(written, "additions.json")
	var stdout, stderr bytes.Buffer
	args := []string{"coverage", "repin", "--root", root, "--tags-dir", tags, "--captured-on", runOn, "--out", pin, "--additions-out", addsOut}
	if err := run(args, &stdout, &stderr); err != nil {
		t.Fatalf("the re-pin: %v", err)
	}
	raw, err := os.ReadFile(addsOut)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, want) {
		t.Errorf("the additions file written is not the shipped one without %s:\n%s", slug, raw)
	}
	var named bool
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.HasPrefix(line, "graduated "+slug) {
			named = true
		}
	}
	if !named {
		t.Errorf("the output does not name %s as graduated:\n%s", slug, stdout.String())
	}
	// The snapshot written holds the entry, bound to the repository of its row.
	raw, err = os.ReadFile(pin)
	if err != nil {
		t.Fatal(err)
	}
	file, err := coveragereport.ParseLines(raw)
	if err != nil {
		t.Fatal(err)
	}
	if entry, ok := file.Projects[slug]; !ok || entry.Repository != "padok-team/burrito" {
		t.Errorf("%s is not an entry of the snapshot bound to its row: %+v", slug, entry)
	}
}
