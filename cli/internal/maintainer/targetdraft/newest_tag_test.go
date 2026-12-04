// SPDX-License-Identifier: AGPL-3.0-only

package targetdraft

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The list a person gets from "git tag": several releases per line, release
// candidates and a build of an already final version.
var newestAll = []string{"v1.1.0", "v1.1.9", "v1.1.10", "v1.2.0", "v1.2.3", "v1.2.3-rc1", "v1.2.3+build.1", "v1.2.4-rc.1", "v1.3.0-alpha.0", "v1.3.0-beta"}

var newestPicked = []string{"v1.1.10", "v1.2.3"}

var newestFiles = []string{"a/target-demo.json", "a/table-row.json", "b/target-demo.json", "b/changelog.md", "report.json"}

// runNewest runs "generate" over trees for exactly the tags in have.
func runNewest(t *testing.T, have, tags []string) (int, string, map[string][]byte) {
	t.Helper()
	src := mpSource(have, nil)
	out := filepath.Join(t.TempDir(), "o")
	var so, se bytes.Buffer
	code := run([]string{"generate", "--dir", "x", "--slug", "demo", "--name", "Demo", "--repo", "github.com/example/demo",
		"--tags", strings.Join(tags, ","), "--out", out}, &so, &se, func(string) Source { return src })
	var files map[string][]byte
	if _, err := os.Stat(out); err == nil {
		files = map[string][]byte{}
		for _, f := range newestFiles {
			files[f] = readFile(t, filepath.Join(out, filepath.FromSlash(f)))
		}
	}
	return code, so.String() + se.String(), files
}

func reportMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	m := map[string]any{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func jsonValue(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestGeneratePicksNewestFinalTagPerLine(t *testing.T) {
	code, output, files := runNewest(t, newestAll, newestAll)
	if code != 0 || files == nil {
		t.Fatalf("exit %d: %s", code, output)
	}
	rep := reportMap(t, files["report.json"])
	want := jsonValue(t, `[
	 {"line": "1.1", "picked": "v1.1.10", "skipped": [{"tag": "v1.1.0", "reason": "older-final"}, {"tag": "v1.1.9", "reason": "older-final"}]},
	 {"line": "1.2", "picked": "v1.2.3", "skipped": [{"tag": "v1.2.0", "reason": "older-final"}, {"tag": "v1.2.3+build.1", "reason": "build"}, {"tag": "v1.2.3-rc1", "reason": "pre-release"}, {"tag": "v1.2.4-rc.1", "reason": "pre-release"}]},
	 {"line": "1.3", "skipped": [{"tag": "v1.3.0-alpha.0", "reason": "pre-release"}, {"tag": "v1.3.0-beta", "reason": "pre-release"}]}
	]`)
	if !reflect.DeepEqual(rep["tagSelection"], want) {
		t.Fatalf("tagSelection: %v", rep["tagSelection"])
	}

	// Byte for byte the draft of a run given only the picked tags; the report
	// differs by tagSelection alone.
	code, output, hand := runNewest(t, newestAll, newestPicked)
	if code != 0 || hand == nil {
		t.Fatalf("hand-picked: exit %d: %s", code, output)
	}
	for _, f := range newestFiles[:4] {
		if !bytes.Equal(files[f], hand[f]) {
			t.Fatalf("%s differs from the hand-picked run", f)
		}
	}
	if bytes.Contains(hand["report.json"], []byte("tagSelection")) {
		t.Fatal("a run that skipped nothing grew a tagSelection field")
	}
	delete(rep, "tagSelection")
	if !reflect.DeepEqual(rep, reportMap(t, hand["report.json"])) {
		t.Fatal("the report differs from the hand-picked run beyond tagSelection")
	}

	// Input order is irrelevant.
	reversed := make([]string, len(newestAll))
	for i, tag := range newestAll {
		reversed[len(newestAll)-1-i] = tag
	}
	rotated := append(append([]string(nil), newestAll[4:]...), newestAll[:4]...)
	for _, order := range [][]string{reversed, rotated} {
		code, output, again := runNewest(t, newestAll, order)
		if code != 0 || !reflect.DeepEqual(files, again) {
			t.Fatalf("order %v changed the result: exit %d: %s", order, code, output)
		}
	}
}

func TestGeneratePickTypedStops(t *testing.T) {
	cases := []struct {
		label string
		tags  []string
		code  string
	}{
		{"two schemes on one line", []string{"v1.1.0", "v1.2.0", "1.2.3"}, StopTagPrefixMixed},
		{"two schemes, same version", []string{"v1.1.0", "v1.2.3", "1.2.3"}, StopTagPrefixMixed},
		{"other scheme only as pre-release", []string{"v1.1.0", "v1.2.0", "chart-1.2.0-rc1"}, StopTagPrefixMixed},
		{"unknown suffix", []string{"v1.1.0", "v1.2.0", "v1.2.1-hotfix1"}, StopTagGrammar},
		{"numeric suffix", []string{"v1.1.0", "v1.2.0", "v1.2.0-1"}, StopTagGrammar},
		{"padded candidate number", []string{"v1.1.0", "v1.2.0", "v1.2.1-rc01"}, StopTagGrammar},
		{"two component tag", []string{"v1.1.0", "v1.2.0", "v1.2"}, StopTagGrammar},
		{"padded patch", []string{"v1.1.0", "v1.2.0", "v1.2.01"}, StopTagGrammar},
		{"empty element", []string{"v1.1.0", "v1.2.0", ""}, StopTagGrammar},
		{"final listed twice", []string{"v1.1.0", "v1.2.0", "v1.2.0"}, StopTagGrammar},
		{"candidate listed twice", []string{"v1.1.0", "v1.2.0", "v1.2.0-rc1", "v1.2.0-rc1"}, StopTagGrammar},
		{"build newer than the final", []string{"v1.1.0", "v1.2.0", "v1.2.1+k3s1"}, StopTagGrammar},
		{"line with builds only", []string{"v1.1.0", "v1.2.0", "v1.3.0+k3s1"}, StopTagGrammar},
		{"no final at all", []string{"v1.1.0-rc1", "v1.2.0-rc1"}, StopBadInput},
	}
	for _, c := range cases {
		code, output, files := runNewest(t, c.tags, c.tags)
		if code != 1 || !strings.Contains(output, "STOP "+c.code) || files != nil {
			t.Errorf("%s: exit %d, want STOP %s: %s", c.label, code, c.code, output)
		}
	}
}

// A newest final tag that cannot be read stops the run: no older tag of the
// line stands in for it.
func TestGeneratePickNeverFallsBack(t *testing.T) {
	code, output, files := runNewest(t, []string{"v1.1.0", "v1.2.0"}, []string{"v1.1.0", "v1.2.0", "v1.2.3"})
	if code != 1 || !strings.Contains(output, "STOP "+StopTagUnreadable) || !strings.Contains(output, "v1.2.3") || files != nil {
		t.Fatalf("exit %d: %s", code, output)
	}
}

// Only the "generate" command picks. Generate, which record and the recipe
// checks replay, still refuses an unpicked list, so a recipe can never pick
// again later.
func TestGenerateFunctionStillRefusesUnpickedTags(t *testing.T) {
	for _, c := range []struct {
		tags []string
		code string
	}{
		{[]string{"v1.1.0", "v1.2.0", "v1.2.3"}, StopTagLineDuplicate},
		{[]string{"v1.1.0", "v1.2.3", "v1.2.4-rc1"}, StopTagGrammar},
		{[]string{"v1.1.0", "v1.2.3", "v1.2.3+build.1"}, StopTagGrammar},
	} {
		res, err := Generate(mpInput(c.tags, mpSource(c.tags, nil), false, false))
		wantCollapseStop(t, strings.Join(c.tags, ","), res, err, c.code)
	}
}

// The record step takes the picked tags: the recipe pins exactly them and its
// report is the generate report without tagSelection.
func TestRecordPinsPickedTags(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	dir := t.TempDir()
	for p, b := range collapseBase().files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git(t, dir, "init", "-q")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "fixture")
	all := []string{"v1.1.0", "v1.1.1", "v1.2.0", "v1.2.1-rc1"}
	for _, tag := range all {
		git(t, dir, "tag", tag)
	}
	out := filepath.Join(t.TempDir(), "o")
	var so, se bytes.Buffer
	if code := Run([]string{"generate", "--dir", dir, "--slug", "demo", "--name", "Demo", "--repo", "github.com/example/demo",
		"--tags", strings.Join(all, ","), "--out", out}, &so, &se); code != 0 {
		t.Fatalf("exit %d: %s %s", code, so.String(), se.String())
	}
	target := readFile(t, filepath.Join(out, "a", "target-demo.json"))
	row := readFile(t, filepath.Join(out, "a", "table-row.json"))
	in := Input{Slug: "demo", Name: "Demo", Repo: "github.com/example/demo", Tags: []string{"v1.1.1", "v1.2.0"}}
	rec, err := RecordDraft(in, GitSource{Dir: dir}, target, row)
	if err != nil {
		t.Fatal(err)
	}
	recipe, err := ParseRecipe(rec.Recipe)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(recipe.Tags, ",") != "v1.1.1,v1.2.0" || len(recipe.Commits) != 2 {
		t.Fatalf("recipe pins %v %v", recipe.Tags, recipe.Commits)
	}
	rep := reportMap(t, readFile(t, filepath.Join(out, "report.json")))
	delete(rep, "tagSelection")
	if !reflect.DeepEqual(rep, reportMap(t, rec.Report)) {
		t.Fatal("recorded report differs from the generate report beyond tagSelection")
	}
	in.Tags = all
	if got, err := RecordDraft(in, GitSource{Dir: dir}, target, row); err == nil || got != nil {
		t.Fatal("record accepted an unpicked tag list")
	}
}
