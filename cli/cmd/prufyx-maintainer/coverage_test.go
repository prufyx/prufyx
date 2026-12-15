// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/k8sservedapis"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

const coverageFixtures = "../../internal/maintainer/coveragereport/testdata/"

func coverageArgs(extra ...string) []string {
	return append([]string{"coverage", "report", "--pack", coverageFixtures + "pack-cncf-2026-09-13.4-reduced.json", "--lines", coverageFixtures + "lines-2026-10-08.json", "--now", "2026-10-08T12:00:00Z"}, extra...)
}

func TestMaintainerCLI_CoverageReport(t *testing.T) {
	dir := t.TempDir()
	jsonPath, mdPath := filepath.Join(dir, "r.json"), filepath.Join(dir, "r.md")
	var out, errOut bytes.Buffer
	if err := run(coverageArgs("--json-out", jsonPath, "--md-out", mdPath), &out, &errOut); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Fleet struct{ A, B, S, Pairs, C1 int }
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	if f := report.Fleet; f.A != 0 || f.B != 0 || f.S != 44 || f.Pairs != 275 || f.C1 != 53 {
		t.Fatalf("fleet = %+v", f)
	}
	if md, err := os.ReadFile(mdPath); err != nil || !bytes.Contains(md, []byte("# Coverage report")) {
		t.Fatalf("markdown: %v", err)
	}
	// Without output files the JSON goes to stdout, byte-identical.
	out.Reset()
	if err := run(coverageArgs(), &out, &errOut); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), raw) {
		t.Fatal("stdout differs from the written report")
	}
}

func TestMaintainerCLI_CoverageRejectsBadUsage(t *testing.T) {
	for _, args := range [][]string{
		{"coverage"},
		{"coverage", "nope"},
		{"coverage", "report"},
		{"coverage", "report", "--lines", coverageFixtures + "lines-2026-10-08.json"},
		{"coverage", "report", "--lines", coverageFixtures + "lines-2026-10-08.json", "--now", "yesterday"},
		{"coverage", "report", "--lines", "/nonexistent", "--now", "2026-10-08T12:00:00Z"},
		{"coverage", "report", "--lines", coverageFixtures + "lines-2026-10-08.json", "--now", "2026-10-08T12:00:00Z", "--window", "1"},
		{"coverage", "report", "--lines", coverageFixtures + "lines-2026-10-08.json", "--lines", "x", "--now", "2026-10-08T12:00:00Z"},
	} {
		var out, errOut bytes.Buffer
		if err := run(args, &out, &errOut); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}

func TestMaintainerCLI_CoverageLinesFromTags(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "demo.tags"), []byte("aaaa\trefs/tags/v1.2.0\nbbbb\trefs/tags/v1.3.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "lines.json")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"coverage", "lines-from-tags", "--tags-dir", dir, "--out", out, "--priority", "demo", "--captured-on", "2026-10-08"}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil || !bytes.Contains(raw, []byte(`"1.3"`)) || !bytes.Contains(raw, []byte(`"priority": true`)) {
		t.Fatalf("lines file: %v %s", err, raw)
	}
}

func TestMaintainerCLI_CoverageRepin(t *testing.T) {
	root, tags := t.TempDir(), t.TempDir()
	put := func(dir, rel, content string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pin, err := coveragereport.MarshalLines(coveragereport.LinesFile{CapturedOn: "2026-12-10", Projects: map[string]coveragereport.ProjectLines{
		"alpha": {Lines: []string{"1.0"}, Releases: map[string][]string{"1.0": {"1.0.0"}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	put(root, coveragereport.PinnedLinesPath, string(pin))
	put(root, "cli/internal/cncfcheck/data/landscape-projects.json", `{"projects":[{"slug":"delta","repositoryURL":"https://github.com/o/delta"}]}`)
	put(tags, "delta.tags", "v0.1.0\nv0.2.0\n")
	// What the coverage numbers are computed from, and an empty floor.
	repo := filepath.Join("..", "..", "..")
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
		raw, err := os.ReadFile(filepath.Join(repo, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		put(root, rel, string(raw))
	}
	put(root, coveragereport.BaselinePath, `{"decidedPairs":0,"crdPublishedProjects":0,"withdrawals":[]}`)
	out, canon := filepath.Join(tags, "pin.json"), filepath.Join(tags, "canon.json")
	args := []string{"coverage", "repin", "--root", root, "--tags-dir", tags, "--captured-on", "2026-12-14", "--out", out, "--canonical-out", canon}
	var stdout, stderr bytes.Buffer
	if err := run(args, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "added 1") || !strings.Contains(stdout.String(), "held 0") || !strings.Contains(stdout.String(), "added delta\n") {
		t.Fatalf("summary: %s", stdout.String())
	}
	for _, p := range []string{out, canon} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		f, err := coveragereport.ParseLines(raw)
		if err != nil || len(f.Projects) != 2 {
			t.Fatalf("%s: %v %s", p, err, raw)
		}
	}
	// A second, newer listing holds what was released since the first.
	newer := t.TempDir()
	put(newer, "delta.tags", "v0.1.0\nv0.2.0\nv0.3.0\n")
	lateOut := filepath.Join(tags, "late.json")
	stdout.Reset()
	if err := run([]string{"coverage", "repin", "--root", root, "--tags-dir", tags, "--recheck-tags-dir", newer, "--captured-on", "2026-12-14", "--out", lateOut}, &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	// A project left out is counted, never named as added.
	if !strings.Contains(stdout.String(), "late or incomplete, next run: delta: ") || !strings.Contains(stdout.String(), "added 0") || !strings.Contains(stdout.String(), "late or incomplete 1") || strings.Contains(stdout.String(), "added delta") {
		t.Fatalf("summary: %s", stdout.String())
	}
	for _, dir := range []string{t.TempDir(), filepath.Join(newer, "missing"), ""} {
		unwritten := filepath.Join(tags, "unwritten.json")
		if err := run([]string{"coverage", "repin", "--root", root, "--tags-dir", tags, "--recheck-tags-dir", dir, "--captured-on", "2026-12-14", "--out", unwritten}, &stdout, &stderr); err == nil {
			t.Errorf("recheck directory %q accepted", dir)
		}
		if _, err := os.Stat(unwritten); !os.IsNotExist(err) {
			t.Errorf("a refused run wrote a pin: %v", err)
		}
	}
	for _, bad := range [][]string{
		{"coverage", "repin"},
		{"coverage", "repin", "--root", root, "--tags-dir", tags, "--out", out},
		{"coverage", "repin", "--root", root, "--tags-dir", tags, "--captured-on", "2026-12-09", "--out", out},
		{"coverage", "repin", "--root", t.TempDir(), "--tags-dir", tags, "--captured-on", "2026-12-14", "--out", out},
		{"coverage", "repin", "--root", root, "--tags-dir", t.TempDir(), "--captured-on", "2026-12-14", "--out", out},
	} {
		if err := run(bad, &stdout, &stderr); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	// A floor the tree does not meet gives no output file.
	put(root, coveragereport.BaselinePath, `{"decidedPairs":100000,"crdPublishedProjects":0,"withdrawals":[]}`)
	refused := filepath.Join(tags, "refused.json")
	err = run([]string{"coverage", "repin", "--root", root, "--tags-dir", tags, "--captured-on", "2026-12-14", "--out", refused}, &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "coverage floor") {
		t.Fatalf("floor: %v", err)
	}
	if _, err := os.Stat(refused); !os.IsNotExist(err) {
		t.Fatalf("a refused run wrote a pin: %v", err)
	}
}

func TestMaintainerCLI_CoverageWindow(t *testing.T) {
	var def, six, all, errOut bytes.Buffer
	if err := run(coverageArgs(), &def, &errOut); err != nil {
		t.Fatal(err)
	}
	if err := run(coverageArgs("--window", "6"), &six, &errOut); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(def.Bytes(), six.Bytes()) || !bytes.Contains(def.Bytes(), []byte(`"window": 6`)) {
		t.Fatal("--window 6 differs from the default")
	}
	if err := run(coverageArgs("--window", "ALL"), &all, &errOut); err != nil {
		t.Fatal(err)
	}
	var report struct {
		Window    int
		WindowAll bool
		Projects  []struct {
			Project  string
			Complete bool
			Pairs    []struct{}
		}
	}
	if err := json.Unmarshal(all.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.Window != 0 || !report.WindowAll || len(report.Projects) == 0 {
		t.Fatalf("ALL report = window %d all %v projects %d", report.Window, report.WindowAll, len(report.Projects))
	}
	for _, p := range report.Projects {
		if p.Complete {
			t.Errorf("%s is complete without any attestation", p.Project)
		}
	}
}

func TestMaintainerCLI_CoverageCompleteUsage(t *testing.T) {
	dir := t.TempDir()
	badDeclared := filepath.Join(dir, "declared.json")
	if err := os.WriteFile(badDeclared, []byte(`{"schema":"x","declarations":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, extra := range [][]string{
		{"--complete", "--json-out", filepath.Join(dir, "r.json")},
		{"--complete", "--md-out", filepath.Join(dir, "r.md")},
		{"--complete", "--window", "6"},
		{"--window", "many"},
		{"--window", "all"},
		{"--declared", badDeclared},
		{"--window", "ALL", "--declared", badDeclared},
		{"--window", "ALL", "--declared", filepath.Join(dir, "missing.json")},
	} {
		var out, errOut bytes.Buffer
		err := run(coverageArgs(extra...), &out, &errOut)
		if err == nil {
			t.Errorf("%v accepted", extra)
			continue
		}
		var ce *commandError
		if !errors.As(err, &ce) || ce.code != 2 || out.Len() != 0 {
			t.Errorf("%v: err %v, stdout %q", extra, err, out.String())
		}
	}
}

// --complete prints one project per line, only complete ones; none gives an
// empty output and exit 0.
func TestMaintainerCLI_CoverageComplete(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := run(coverageArgs("--complete"), &out, &errOut); err != nil || out.Len() != 0 {
		t.Fatalf("no complete project: err %v stdout %q", err, out.String())
	}
	ex := k8sservedapis.New(0)
	dir, files := ex.SourceFiles()
	set, err := extract.CodeFiles(extract.FrameworkSource(), extract.SourceSet{Dir: dir, Files: files})
	if err != nil {
		t.Fatal(err)
	}
	rev := strings.Repeat("1", 40)
	var atts []lineattest.LineAttestation
	for _, line := range []string{"1.20", "1.21"} {
		atts = append(atts, lineattest.LineAttestation{
			Component: "pkg:github/kubernetes/kubernetes", Line: line, FactFamily: lineattest.FamilyKubernetesRemovedServedGVK,
			Completeness: lineattest.Completeness, RuleIDs: []string{},
			Evidence: lineattest.Evidence{
				Basis:      constraintengine.BasisMechanical,
				Extractor:  &constraintengine.Extractor{ID: ex.ID(), Version: ex.Version(), CodeDigest: extract.CodeDigest(set)},
				DerivedAt:  "2026-10-01T00:00:00Z",
				ReviewedAt: "2026-10-01T00:00:00Z",
				ValidUntil: "2026-12-15T00:00:00Z",
				Sources:    []constraintengine.SourceEvidence{{ID: "src-a", URL: "https://github.com/kubernetes/kubernetes/blob/" + rev + "/api/file.go", Revision: rev, ContentDigest: "sha256:" + strings.Repeat("a", 64), StartLine: 1, EndLine: 2}},
			},
		})
	}
	section, err := lineattest.Marshal(atts)
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	packPath, linesPath := filepath.Join(tmp, "pack.json"), filepath.Join(tmp, "lines.json")
	if err := os.WriteFile(packPath, []byte(`{"schema":"test","revision":"synthetic","entries":[],"lineAttestations":`+string(section)+`}`), 0o600); err != nil {
		t.Fatal(err)
	}
	lines := `{"schema":"prufyx.io/coverage-lines/v1","capturedOn":"2026-10-08","projects":{"kubernetes":{"lines":["1.19","1.20","1.21"]},"other-project":{"lines":["1.0","1.1"]}}}`
	if err := os.WriteFile(linesPath, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	complete := func(now string) string {
		var out bytes.Buffer
		if err := run([]string{"coverage", "report", "--pack", packPath, "--lines", linesPath, "--now", now, "--complete"}, &out, &errOut); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	if got := complete("2026-10-08T12:00:00Z"); got != "kubernetes\n" {
		t.Fatalf("complete = %q", got)
	}
	// Two weeks on the snapshot is stale: nothing is complete.
	if got := complete("2026-10-23T12:00:00Z"); got != "" {
		t.Fatalf("stale snapshot: complete = %q", got)
	}
}

func TestMaintainerCLI_CoverageAdditions(t *testing.T) {
	dir := t.TempDir()
	var plain, errOut bytes.Buffer
	if err := run(coverageArgs(), &plain, &errOut); err != nil {
		t.Fatal(err)
	}
	// An empty additions file changes nothing.
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var withEmpty bytes.Buffer
	if err := run(coverageArgs("--additions", empty), &withEmpty, &errOut); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(withEmpty.Bytes(), plain.Bytes()) {
		t.Fatal("an empty additions file changed the report")
	}
	// A real addition adds a project and reports both digests.
	e, err := coveragereport.SealAddition("zz-new", []byte("v1.1.0\nv1.2.0\nv1.3.0\n"), "2026-10-08", false, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := coveragereport.MarshalAdditions(coveragereport.AdditionsFile{Additions: map[string]coveragereport.AdditionEntry{"zz-new": e}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "add.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	var with bytes.Buffer
	if err := run(coverageArgs("--additions", path), &with, &errOut); err != nil {
		t.Fatal(err)
	}
	var a, b struct {
		Fleet     struct{ Projects int }
		Additions *struct {
			Entries int
			ClockOn string
		}
	}
	if err := json.Unmarshal(plain.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(with.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	if b.Fleet.Projects != a.Fleet.Projects+1 || b.Additions == nil || b.Additions.Entries != 1 {
		t.Fatalf("projects %d -> %d, additions %+v", a.Fleet.Projects, b.Fleet.Projects, b.Additions)
	}
	// Refused: missing file, invalid file.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"schema":"x"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(dir, "missing.json"), bad} {
		if err := run(coverageArgs("--additions", p), &bytes.Buffer{}, &errOut); err == nil {
			t.Errorf("--additions %s accepted", p)
		}
	}
}

func TestMaintainerCLI_CoverageReadmeJSONOut(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	readme, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	begin := bytes.Index(readme, []byte(coveragereport.READMEBegin))
	end := bytes.Index(readme, []byte(coveragereport.READMEEnd))
	if begin < 0 || end < begin {
		t.Fatal("README markers missing")
	}
	block := string(readme[begin+len(coveragereport.READMEBegin)+1 : end])
	dir := t.TempDir()
	run1 := func(path string, extra ...string) error {
		var out, errOut bytes.Buffer
		return run(append([]string{"coverage", "readme", "--root", root, "--json-out", path}, extra...), &out, &errOut)
	}
	a, b := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json")
	cases := []struct {
		name  string
		extra []string
		path  string
	}{
		{"check", []string{"--check"}, a},
		{"check again", []string{"--check"}, b},
	}
	for _, c := range cases {
		if err := run1(c.path, c.extra...); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	rawA, _ := os.ReadFile(a)
	rawB, _ := os.ReadFile(b)
	if !bytes.Equal(rawA, rawB) || !bytes.HasSuffix(rawA, []byte("\n")) {
		t.Fatal("two runs differ or no trailing newline")
	}
	var doc struct {
		Schema            string
		Report            struct{ Fleet struct{ Pairs int } }
		InventoryCounts   map[string]int
		ReadmeBlockSha256 string
	}
	if err := json.Unmarshal(rawA, &doc); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(block))
	if doc.Schema != coveragereport.READMECountsSchema || doc.ReadmeBlockSha256 != hex.EncodeToString(sum[:]) || len(doc.InventoryCounts) != 8 {
		t.Fatalf("doc = %+v", doc)
	}
	if !strings.Contains(block, "("+strconv.Itoa(doc.Report.Fleet.Pairs)+" upgrades between consecutive release lines)") {
		t.Fatalf("fleet.pairs %d is not what the block prints", doc.Report.Fleet.Pairs)
	}
	// A bad path is an error and nothing is written.
	bad := filepath.Join(dir, "missing", "x.json")
	if err := run1(bad, "--check"); err == nil {
		t.Fatal("bad path accepted")
	} else if _, serr := os.Stat(filepath.Dir(bad)); serr == nil {
		t.Fatal("bad path created something")
	}
	// An existing file is never replaced: the run fails and the file keeps its bytes.
	existing := filepath.Join(dir, "existing.json")
	if err := os.WriteFile(existing, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run1(existing, "--check"); err == nil {
		t.Fatal("existing file replaced")
	}
	if got, _ := os.ReadFile(existing); string(got) != "keep" {
		t.Fatalf("existing file changed: %q", got)
	}
	// A symlink at the path is neither followed nor replaced.
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte("target"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := run1(link, "--check"); err == nil {
		t.Fatal("symlink path accepted")
	}
	if got, _ := os.ReadFile(target); string(got) != "target" {
		t.Fatalf("symlink target changed: %q", got)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("symlink replaced")
	}
	// A stale README still fails with --check, and the file is written.
	stale := t.TempDir()
	if err := copyTree(root, stale); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(stale, "README.md")
	sr, _ := os.ReadFile(p)
	if err := os.WriteFile(p, bytes.Replace(sr, []byte("Generated on"), []byte("Generated at"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	sj := filepath.Join(dir, "s.json")
	err = run([]string{"coverage", "readme", "--check", "--root", stale, "--json-out", sj}, &out, &errOut)
	var ce *commandError
	if !errors.As(err, &ce) || ce.code != 1 {
		t.Fatalf("stale check err = %v", err)
	}
	if got, _ := os.ReadFile(sj); !bytes.Equal(got, rawA) {
		t.Fatal("stale run wrote different counts")
	}
}

// copyTree copies the regular files of src to dst, without .git and vendor.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), raw, 0o644)
	})
}
