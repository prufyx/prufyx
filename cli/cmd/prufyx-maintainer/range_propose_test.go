// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/maintainer/rangepropose"
)

func TestRangeProposeRefusesBadInvocations(t *testing.T) {
	dir := t.TempDir()
	tree := filepath.Join(dir, "tree")
	if err := os.MkdirAll(filepath.Join(tree, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	repos := filepath.Join(dir, "repos.json")
	if err := os.WriteFile(repos, []byte(`{"projects":{"demo":{"repo":"acme/demo","path":"/nonexistent"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	args := func(out, reposFile string) []string {
		return []string{"range-propose", "--rules-repo", dir, "--rules-commit", "0000000000000000000000000000000000000000", "--repos", reposFile, "--out", out}
	}
	good := func() []string { return args(filepath.Join(dir, "out"), repos) }
	// empty returns a complete invocation with one flag's value emptied.
	empty := func(flag string) []string {
		argv := good()
		for i := range argv {
			if argv[i] == flag {
				argv[i+1] = ""
			}
		}
		return argv
	}
	const inTree = "range propose: the output directory is inside a git work tree"
	for name, tc := range map[string]struct {
		argv []string
		want string
	}{
		"no flags":        {[]string{"range-propose"}, rangeProposeUsage},
		"extra argument":  {append(good(), "x"), rangeProposeUsage},
		"unknown flag":    {append(good(), "--token", "x"), rangeProposeUsage},
		"no rules repo":   {empty("--rules-repo"), rangeProposeUsage},
		"empty commit":    {empty("--rules-commit"), rangeProposeUsage},
		"no repos file":   {empty("--repos"), rangeProposeUsage},
		"no out":          {empty("--out"), rangeProposeUsage},
		"repeated flag":   {append(good(), "--out", dir), "prufyx-maintainer: duplicate option rejected"},
		"work tree out":   {args(filepath.Join(tree, "out"), repos), inTree},
		"out comes first": {args(filepath.Join(tree, "out"), filepath.Join(dir, "none.json")), inTree},
		"missing repos":   {args(filepath.Join(dir, "out"), filepath.Join(dir, "none.json")), "range propose: projects file unreadable"},
		"no rules commit": {good(), "range propose: the rules commit is not in the rules repository"},
	} {
		var out bytes.Buffer
		err := run(tc.argv, &out, &out)
		var command *commandError
		if !errors.As(err, &command) || command.code != 2 || command.message != tc.want {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(dir, "out")); !os.IsNotExist(err) {
		t.Fatal("a refused run created the output directory")
	}
}

// The declaration comes from the reviewed table in cncfcheck and from nowhere
// else: the command has no flag or file that passes a list of facts.
func TestRangeProposeHasNoFreeLineNeutralInput(t *testing.T) {
	dir := t.TempDir()
	base := []string{"range-propose", "--rules-repo", dir, "--rules-commit", "0000000000000000000000000000000000000000",
		"--repos", filepath.Join(dir, "repos.json"), "--out", filepath.Join(dir, "out")}
	for _, name := range []string{"--line-neutral", "--line-neutral-facts", "--line-neutral-file", "--neutral", "--neutral-facts", "--facts", "--declare", "--declaration"} {
		for _, argv := range [][]string{append(append([]string{}, base...), name, "x"), append(append([]string{}, base...), name+"=x")} {
			var out bytes.Buffer
			err := run(argv, &out, &out)
			var command *commandError
			if !errors.As(err, &command) || command.code != 2 || command.message != rangeProposeUsage {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	// The flag set is exactly the documented one.
	source, err := os.ReadFile("range_propose.go")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range regexp.MustCompile(`flags\.(\w+)\(("[^"]*")?`).FindAllStringSubmatch(string(source), -1) {
		if m[1] == "Parse" || m[1] == "NArg" || m[1] == "SetOutput" {
			continue
		}
		names = append(names, m[1]+m[2])
	}
	want := `String"rules-repo" String"rules-commit" String"repos" String"clone-dir" String"out" String"gaps"`
	if got := strings.Join(names, " "); got != want {
		t.Errorf("flags\n%s\nwant\n%s", got, want)
	}
	if strings.Contains(string(source), "LineNeutralFacts = ") && !strings.Contains(string(source), "lineNeutralOptions()") {
		t.Error("the declaration is not taken from the reviewed table")
	}
}

// The command fills the proposer's declaration from the reviewed table, and
// only from it.
func TestRangeProposeFillsTheDeclarationFromTheTable(t *testing.T) {
	facts, err := cncfcheck.LineNeutralFacts()
	if err != nil || len(facts) == 0 {
		t.Fatalf("table: %v %v", facts, err)
	}
	got, err := lineNeutralOptions()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(facts) {
		t.Fatalf("declaration holds %d facts, the table %d", len(got), len(facts))
	}
	for _, f := range facts {
		if !got[rangepropose.FactKey{Component: f.Key.Component, FactID: f.Key.FactID}] {
			t.Errorf("table entry missing from the declaration: %+v", f.Key)
		}
	}
	if !got[rangepropose.FactKey{Component: "pkg:github/falcosecurity/falco", FactID: "component.falco.distribution"}] {
		t.Error("falco distribution is not declared")
	}
	if got[rangepropose.FactKey{Component: "pkg:github/fluent/fluentd", FactID: "component.fluentd.current_default_used"}] {
		t.Error("fluentd is declared")
	}
}

// A stale or unknown entry fails the run before any work and any output.
func TestRangeProposeFailsOnAStaleTable(t *testing.T) {
	dir := t.TempDir()
	saved := loadLineNeutral
	defer func() { loadLineNeutral = saved }()
	loadLineNeutral = func() ([]cncfcheck.LineNeutralFact, error) {
		return nil, errors.New("entry names no fact of the registry")
	}
	argv := []string{"range-propose", "--rules-repo", dir, "--rules-commit", "0000000000000000000000000000000000000000",
		"--repos", filepath.Join(dir, "none.json"), "--out", filepath.Join(dir, "out")}
	var out bytes.Buffer
	err := run(argv, &out, &out)
	var command *commandError
	if !errors.As(err, &command) || command.code != 2 || command.message != "range propose: line-neutral table: entry names no fact of the registry" {
		t.Fatalf("stale table: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "out")); !os.IsNotExist(err) {
		t.Fatal("a refused run created the output directory")
	}
}
