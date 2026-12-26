// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --fail-on of the folder form has the words, the default and the meaning of the
// one of scan: unknown (default) keeps every verdict's exit code, blocked turns
// UNKNOWN into 0, none turns both into 0, and an API version the target does not
// serve is never lowered.

func loweredNote(verdict, policy string) string {
	code := "11"
	if verdict == "BLOCKED" {
		code = "10"
	}
	return "prufyx: note: verdict " + verdict + " (exit " + code + ") reported as exit 0 by --fail-on " + policy + "; this is not a PASS\n"
}

func TestCompareFoldersFailOn(t *testing.T) {
	for _, one := range []struct {
		name    string
		edits   map[string][2]string
		helm    string
		cluster bool
		verdict string
		// exit codes under no flag, unknown, blocked and none.
		codes [4]int
	}{
		{"compared, unknown", fluxEdit, fakeHelm, false, "UNKNOWN", [4]int{11, 11, 0, 0}},
		{"blocked", fluxEdit, blockingHelm, true, "BLOCKED", [4]int{10, 10, 10, 0}},
		{"API version not served", fluxEdit, removedAPIHelm, false, "", [4]int{-1, -1, -1, -1}},
		{"nothing compared", fluxEdit, "#!/bin/sh\nexit 1\n", false, "UNKNOWN", [4]int{11, 11, 11, 0}},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, "flux", one.edits)
			writeFile(t, filepath.Join(c.dir, "path", "helm"), one.helm, 0o700)
			args := declared()
			if one.cluster {
				args = append(args, "--cluster-matches-old")
			}
			report, _, plain := c.check(t, args...)
			for i, policy := range []string{"", "unknown", "blocked", "none"} {
				all := args
				if policy != "" {
					all = append(append([]string{}, args...), "--fail-on", policy)
				}
				got, note, code := c.check(t, all...)
				want := one.codes[i]
				if want < 0 {
					// Never lowered: the verdict's own code under every policy.
					want = plain
					if plain != 10 && plain != 11 {
						t.Fatalf("plain exit %d", plain)
					}
				}
				if code != want || got != report || got == "" {
					t.Errorf("--fail-on %q: exit %d, want %d\n%s\n%s", policy, code, want, got, note)
				}
				if lowered := code == 0; lowered != strings.Contains(note, "reported as exit") ||
					lowered && !strings.Contains(note, loweredNote(one.verdict, policy)) {
					t.Errorf("--fail-on %q: note %q", policy, note)
				}
			}
		})
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

// Nothing that is not a verdict is lowered, and no other word is taken.
func TestCompareFoldersFailOnRefuses(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	for _, args := range [][]string{
		{"--fail-on", ""}, {"--fail-on", "never"}, {"--fail-on", "Blocked"}, {"--fail-on", "blocked,unknown"},
		{"--fail-on", "none "}, {"--fail-on"}, {"--fail-on", "unknown", "--fail-on", "none"}, {"--fail-on=none", "--fail-on=none"},
		{"--fail-on", "none", "--format", "sarif"}, {"--fail-on", "none", "--unknown-flag"}, {"--fail-on", "none", "extra"},
		{"--fail-on", "none", "--old", "a"},
	} {
		report, note, code := c.check(t, append(declared(), args...)...)
		if code != 2 || report != "" || strings.Contains(note, "reported as exit") {
			t.Errorf("%q: %d %q %q", args, code, report, note)
		}
	}
	if c.helmRan() {
		t.Error("helm ran")
	}
	missing := change{dir: c.dir, before: c.before, after: filepath.Join(c.dir, "nothing")}
	if report, note, code := missing.check(t, append(declared(), "--fail-on", "none")...); code != 2 || report != "" {
		t.Errorf("missing folder: %d %q %q", code, report, note)
	}
	// A report that cannot be written is an error under every policy.
	t.Setenv("PATH", filepath.Join(c.dir, "path")+string(os.PathListSeparator)+os.Getenv("PATH"))
	var stderr bytes.Buffer
	code := run(context.Background(), []string{"compare", "--before", c.before, "--after", c.after, "--to", "kubernetes=1.34.0", "--fail-on", "none"}, brokenWriter{}, &stderr)
	if code != 3 || strings.Contains(stderr.String(), "reported as exit") {
		t.Errorf("broken output: %d %q", code, stderr.String())
	}
}

// Each skin gives the command its own value, the documented blocked by default.
func TestCompareSkinsPassFailOn(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	repo, base, head := c.commitFolders(t)
	argv := filepath.Join(c.dir, "argv")
	c.binary = "#!/usr/bin/env bash\nprintf '%s\\n' \"$*\" >>'" + argv + "'\nPRUFYX_TEST_AS_MAIN=1 exec \"$TEST_BINARY\" \"$@\"\n"
	for given, passed := range map[string]string{"": "blocked", "blocked": "blocked", "unknown": "unknown", "none": "none"} {
		env, inputs := []string{}, map[string]string{}
		if given != "" {
			env, inputs["fail-on"] = []string{"PRUFYX_IN_CHECK_FAIL_ON=" + given}, given
		}
		_ = os.Remove(argv)
		c.github(t, repo, base, head, env...)
		c.gitlab(t, repo, base, head, inputs)
		raw, _ := os.ReadFile(argv)
		if got := strings.Count(string(raw), " --fail-on "+passed+"\n") + strings.Count(string(raw), " --fail-on "+passed+" "); got != 2 {
			t.Errorf("%q: %d calls pass %s:\n%s", given, got, passed, raw)
		}
	}
}

// Exit 0 of the command is accepted by a skin only with the note that says the
// policy of that run lowered a verdict it may lower.
func TestCompareSkinsRefuseAnUnexplainedZero(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	repo, base, head := c.commitFolders(t)
	notServed := "prufyx: the new side uses an API version the target does not serve\n"
	for _, one := range []struct{ name, failOn, notes string }{
		{"no note", "blocked", ""},
		{"no note under none", "none", ""},
		{"under unknown", "unknown", loweredNote("UNKNOWN", "unknown")},
		{"a BLOCKED under blocked", "blocked", loweredNote("BLOCKED", "blocked")},
		{"the note of another policy", "blocked", loweredNote("UNKNOWN", "none")},
		{"part of a line", "blocked", "x " + loweredNote("UNKNOWN", "blocked")},
		{"not served", "none", notServed + loweredNote("UNKNOWN", "none")},
		{"nothing compared under blocked", "blocked", "prufyx: nothing was compared\n" + loweredNote("UNKNOWN", "blocked")},
		{"no step and nothing compared", "blocked", "prufyx: no upgrade step in this change; nothing was compared\nprufyx: nothing was compared\n"},
		{"no step and not served", "blocked", notServed + "prufyx: no upgrade step in this change; nothing was compared\n"},
		{"part of the no step line", "blocked", "x prufyx: no upgrade step in this change; nothing was compared\n"},
	} {
		c.binary = "#!/usr/bin/env bash\nprintf 'a report\\n'\nprintf '%s' '" + one.notes + "' >&2\nexit 0\n"
		github := c.github(t, repo, base, head, "PRUFYX_IN_CHECK_FAIL_ON="+one.failOn)
		gitlab := c.gitlab(t, repo, base, head, map[string]string{"fail-on": one.failOn})
		if github.code == 0 || gitlab.code == 0 {
			t.Errorf("%s: github %d, gitlab %d\n%s\n%s", one.name, github.code, gitlab.code, github.log, gitlab.log)
		}
	}
}
