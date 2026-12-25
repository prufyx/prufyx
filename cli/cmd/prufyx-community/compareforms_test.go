// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// One verb: prufyx compare has a form over two renders and a form over two
// folders of a repository.

func runArgs(args ...string) (string, string, int) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, &stdout, &stderr)
	return stdout.String(), stderr.String(), code
}

func TestOneVerbCompare(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	t.Setenv("PATH", filepath.Join(c.dir, "path")+string(os.PathListSeparator)+os.Getenv("PATH"))
	folders := []string{"--before", c.before, "--after", c.after, "--to", "kubernetes=1.34.0"}

	out, note, code := runArgs(append([]string{"check-change"}, folders...)...)
	if code != 2 || out != "" || !strings.Contains(note, "unknown command") || c.helmRan() {
		t.Errorf("a second verb is accepted: %d %q %q", code, out, note)
	}
	out, note, code = runArgs(append([]string{"compare"}, folders...)...)
	if code != 11 || !strings.Contains(out, "6.5.0 -> 6.6.0") || !c.helmRan() {
		t.Errorf("the folder form of compare: %d\n%s\n%s", code, out, note)
	}
}

// Flags of the two forms may not mix: refused before anything runs, and the
// message names both forms' flag that was given.
func TestCompareFormsDoNotMix(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	t.Setenv("PATH", filepath.Join(c.dir, "path")+string(os.PathListSeparator)+os.Getenv("PATH"))
	renders := map[string][]string{
		"--old": {"--old", "a"}, "--new": {"--new", "b"}, "--old-again": {"--old-again=a"}, "--new-again": {"-new-again", "b"},
		"--plain-files": {"--plain-files"}, "--rendered-for": {"--rendered-for", "1.34"},
		"--renders-include-crds": {"--renders-include-crds"}, "--option-records": {"--option-records", c.dir},
		"--kubernetes-not-stated": {"--kubernetes-not-stated"},
	}
	for name, extra := range renders {
		args := append([]string{"compare", "--before", c.before, "--after", c.after, "--to", "kubernetes=1.34.0"}, extra...)
		out, note, code := runArgs(args...)
		if code != 2 || out != "" || !strings.Contains(note, "cannot be mixed") || !strings.Contains(note, name+" ") || !strings.Contains(note, "--before ") {
			t.Errorf("%s with the folders: %d %q %q", name, code, out, note)
		}
	}
	folders := map[string][]string{
		"--before": {"--before", c.before}, "--after": {"--after=" + c.after}, "--config": {"--config", "prufyx.yaml"},
		"--repository-url": {"--repository-url", projectURL}, "--branch": {"-branch", "main"},
	}
	for name, extra := range folders {
		args := append([]string{"compare", "--old", "hunter2secret", "--new", "b", "--to", "kubernetes=1.34.0"}, extra...)
		out, note, code := runArgs(args...)
		if code != 2 || out != "" || !strings.Contains(note, "cannot be mixed") || !strings.Contains(note, name+" ") || !strings.Contains(note, "--old ") || strings.Contains(note, "hunter2secret") {
			t.Errorf("%s with the renders: %d %q %q", name, code, out, note)
		}
	}
	if c.helmRan() {
		t.Error("helm ran")
	}
}

// A refusal of one form names no flag that only the other form has.
func TestCompareRefusalNamesOnlyItsOwnForm(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	only := []string{"--old", "--new", "--plain-files", "--rendered-for", "--renders-include-crds", "--option-records", "--kubernetes-not-stated"}
	for _, args := range [][]string{
		{"--before", c.before},
		{"--before", c.before, "--after", c.after, "--format", "sarif"},
		{"--before", c.before, "--after", c.after, "--unknown-flag"},
		{"--before", c.before, "--after", c.after, "extra"},
		{"--before", c.before, "--after", c.after, "--help"},
		{"--config", "prufyx.yaml"},
	} {
		out, note, code := runArgs(append([]string{"compare"}, args...)...)
		if code != 2 || out != "" || !strings.Contains(note, "--before") && !strings.Contains(note, "--format is") {
			t.Errorf("%q: %d %q %q", args, code, out, note)
		}
		for _, flag := range only {
			if strings.Contains(note, flag) {
				t.Errorf("%q names %s: %q", args, flag, note)
			}
		}
	}
	for _, args := range [][]string{{}, {"--old", "a"}, {"--old", "a", "--new", "b", "--unknown-flag"}} {
		_, note, code := runArgs(append([]string{"compare"}, args...)...)
		if code != 2 || !strings.Contains(note, "--old") || strings.Contains(note, "--before") || strings.Contains(note, "--after") {
			t.Errorf("%q: %d %q", args, code, note)
		}
	}
}

// The form over two renders starts no program, also when helm, kustomize and
// kubectl are there to start.
func TestCompareOfRendersRunsNoProgram(t *testing.T) {
	dir := t.TempDir()
	mark := filepath.Join(dir, "ran")
	for _, name := range []string{"helm", "kustomize", "kubectl"} {
		writeFile(t, filepath.Join(dir, "path", name), "#!/bin/sh\n: > '"+mark+"'\n", 0o700)
	}
	t.Setenv("PATH", filepath.Join(dir, "path"))
	writeFile(t, filepath.Join(dir, "old.yaml"), deployment, 0o600)
	writeFile(t, filepath.Join(dir, "new.yaml"), deployment+"# proposed\n", 0o600)
	out, note, code := runArgs("compare", "--old", filepath.Join(dir, "old.yaml"), "--new", filepath.Join(dir, "new.yaml"), "--plain-files", "--to", "kubernetes=1.34.0")
	if code != 11 || out == "" {
		t.Fatalf("%d %q %q", code, out, note)
	}
	if _, err := os.Stat(mark); !os.IsNotExist(err) {
		t.Errorf("a program ran: %v", err)
	}
}

// The help says for each form whether it runs a program and what --fail-on is.
func TestCompareHelpSaysBothForms(t *testing.T) {
	for _, args := range [][]string{{"help", "compare"}, {"compare", "--help"}} {
		out, _, code := runArgs(args...)
		renders, folders, two := strings.Cut(out, "prufyx compare --before DIR --after DIR")
		if code != 0 || !two {
			t.Fatalf("%q: %d\n%s", args, code, out)
		}
		for _, want := range []string{"prufyx compare --old FILE|DIR", "This form runs no program.", "--fail-on defaults to unknown."} {
			if !strings.Contains(renders, want) {
				t.Errorf("the renders form lacks %q:\n%s", want, renders)
			}
		}
		for _, want := range []string{"This form RUNS helm and kustomize", "[--fail-on blocked|unknown|none]", "--fail-on means what it means for scan and defaults to unknown.", "What was there to compare and was not: only none gives exit 0.", "A change with no upgrade step in it exits 0; its report says so.", "exits 10 or 11 under every --fail-on", "more than 200 changed manifests exits 11 under blocked and unknown"} {
			if !strings.Contains(folders, want) {
				t.Errorf("the folder form lacks %q:\n%s", want, folders)
			}
		}
	}
}

// Both pages say the same, per form.
func TestPagesSayWhatEachFormRuns(t *testing.T) {
	for _, one := range localPages {
		raw, err := os.ReadFile(filepath.Join("..", "..", "docs", one.page))
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(strings.Fields(string(raw)), " ")
		for _, want := range []string{
			"`prufyx compare --before DIR --after DIR` RUNS `helm` and `kustomize` (or `kubectl kustomize`) on your machine.",
			"`prufyx compare --old FILE --new FILE`, on renders you made yourself, runs no program.",
			"Both forms take `--fail-on blocked|unknown|none`, with the meaning it has for `scan`; it defaults to `unknown`.",
			"When something was there to compare and was not compared, the job fails under `blocked` and `unknown`; only `none` lets it pass.",
			"A change with no upgrade step passes and its report starts `no upgrade step in this change; nothing was compared`, unless `--to` is given",
			"then it ends with 10 or 11 under every `--fail-on`.",
			"With `--to` and more than 200 changed manifests, a change that cannot be held against the target ends with 11 under `blocked` and `unknown`, and 0 under `none`.",
		} {
			if !strings.Contains(text, want) {
				t.Errorf("%s lacks %q", one.page, want)
			}
		}
		if strings.Contains(string(raw), "check-change") {
			t.Errorf("%s names a second verb", one.page)
		}
	}
}
