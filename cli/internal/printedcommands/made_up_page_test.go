// SPDX-License-Identifier: AGPL-3.0-only

package printedcommands

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These tests use a small made-up page and a program that only prints a line
// and exits, so they need no build.

func madeUp(t *testing.T, page string, exit int, out string) (cli, program string, items []printed) {
	t.Helper()
	cli = t.TempDir()
	docs := filepath.Join(cli, "docs")
	if err := os.MkdirAll(docs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(docs, "p.md"), []byte(page), 0o600); err != nil {
		t.Fatal(err)
	}
	program = filepath.Join(t.TempDir(), "fake")
	script := fmt.Sprintf("#!/bin/sh\necho '%s'\nexit %d\n", out, exit)
	if err := os.WriteFile(program, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return cli, program, collect(t, docs)
}

func listOf(t *testing.T, lines ...string) map[string]entry {
	t.Helper()
	list, err := parseList("list", strings.Join(lines, "\n")+"\n")
	if err != nil {
		t.Fatal(err)
	}
	return list
}

// A folder or file the page does not give is no input: the exit 2 the program
// answers is not something the page promises.
func TestMissingInputFolderIsNotARun(t *testing.T) {
	for _, command := range []string{
		"prufyx scan manifests/ --to kubernetes=1.2.3",
		"prufyx plan rendered/ --to kubernetes=1.2.3",
		"prufyx scan --to kubernetes=1.2.3 --config=./prufyx.yaml",
		"prufyx db status --profile cncf --db-root ./store",
	} {
		page := "```sh\n" + command + "\n```\n"
		cli, program, items := madeUp(t, page, 2, "prufyx: input cannot be read")
		list := listOf(t, "run\t2\t\tp.md\t"+items[0].command)
		got := checkAll(cli, program, items, list)
		if len(got) != 1 || !strings.Contains(got[0], "does not give the input") {
			t.Errorf("%q: want a refusal naming the missing input, got %q", command, got)
		}
	}
}

// An input the page does give by a heredoc is a real run.
func TestGivenInputIsRun(t *testing.T) {
	page := "```sh\ncat > m.yaml <<'YAML'\na: b\nYAML\nprufyx scan m.yaml --to kubernetes=1.2.3\n```\n\n```\nBLOCKED: one\n```\n"
	cli, program, items := madeUp(t, page, 10, "BLOCKED: one")
	list := listOf(t, "run\t10\t\tp.md\t"+items[0].command)
	if got := checkAll(cli, program, items, list); len(got) != 0 {
		t.Errorf("want no failure, got %q", got)
	}
	// The same page with another answer is a failure that names both lines.
	cli, program, items = madeUp(t, page, 11, "UNKNOWN: one")
	if got := checkAll(cli, program, items, list); len(got) != 1 || !strings.Contains(got[0], "exit 11, the list says 10") {
		t.Errorf("want the exit mismatch, got %q", got)
	}
}

const answered = "```sh\nprufyx check x --from 1.0.0 --to 2.0.0\n```\n\n```\nBLOCKED  1 must fix\n```\n"

// The update never changes a listed exit code and never writes a note: where
// the program no longer agrees it stops with page, promised and got.
func TestUpdateKeepsThePromisedExitCode(t *testing.T) {
	cli, program, items := madeUp(t, answered, 11, "UNKNOWN  0 must fix")
	name := filepath.Join(t.TempDir(), "list")
	if err := os.WriteFile(name, []byte("# pinned: 2026-01-01T00:00:00Z\nrun\t10\t\tp.md\t"+items[0].command+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	text, problems := regenerate(cli, program, name, items)
	if len(problems) != 1 || !strings.Contains(problems[0], "p.md") || !strings.Contains(problems[0], "promises exit 10") || !strings.Contains(problems[0], "gives 11") {
		t.Fatalf("want one problem naming page, promised and got, got %q", problems)
	}
	if !strings.Contains(text, "\nrun\t10\t\tp.md") || strings.Contains(text, "\tno first-line check") {
		t.Errorf("the listed exit code or note was changed:\n%s", text)
	}
}

// A new command takes its exit code from the page text; without one it is left out.
func TestUpdateNewCommand(t *testing.T) {
	stated := answered + "\nThe exit code is `10`.\n"
	cli, program, items := madeUp(t, stated, 10, "BLOCKED  1 must fix")
	text, problems := regenerate(cli, program, filepath.Join(t.TempDir(), "none"), items)
	if len(problems) != 0 || !strings.Contains(text, "run\t10\t\tp.md\tprufyx check x") {
		t.Errorf("want a run line with the stated exit 10, got %q\n%s", problems, text)
	}
	cli, program, items = madeUp(t, answered, 10, "BLOCKED  1 must fix")
	text, problems = regenerate(cli, program, filepath.Join(t.TempDir(), "none"), items)
	if len(problems) != 1 || !strings.Contains(problems[0], "write the promised exit code by hand") || strings.Contains(text, "run\t") {
		t.Errorf("want the command left out with a request, got %q\n%s", problems, text)
	}
	cli, program, items = madeUp(t, stated, 11, "UNKNOWN  0 must fix")
	if _, problems = regenerate(cli, program, filepath.Join(t.TempDir(), "none"), items); len(problems) != 1 {
		t.Errorf("a program that disagrees with the stated exit must stop the update, got %q", problems)
	}
}

// One new pinned time in the commands, nothing else; printed output lines are listed.
func TestSetPinnedDate(t *testing.T) {
	docs := t.TempDir()
	list := filepath.Join(t.TempDir(), "list")
	page := "```sh\nprufyx scan a.yaml --now 2026-01-01T00:00:00Z\n```\n\n```\nBLOCKED\nevaluated at 2026-01-01T00:00:00Z; input sha256:abc\n```\n"
	if err := os.WriteFile(filepath.Join(docs, "p.md"), []byte(page), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(list, []byte("# pinned: 2026-01-01T00:00:00Z\nrun\t10\t\tp.md\tprufyx scan a.yaml --now 2026-01-01T00:00:00Z\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rewritePinned(docs, list, "2026-02-02"); err == nil {
		t.Error("a time that is not RFC 3339 UTC must be refused")
	}
	touched, manual, err := rewritePinned(docs, list, "2026-02-02T00:00:00Z")
	if err != nil || len(touched) != 2 {
		t.Fatalf("touched %v, err %v", touched, err)
	}
	got, _ := os.ReadFile(filepath.Join(docs, "p.md"))
	if !strings.Contains(string(got), "--now 2026-02-02T00:00:00Z") || !strings.Contains(string(got), "evaluated at 2026-01-01T00:00:00Z") {
		t.Errorf("only the command may change:\n%s", got)
	}
	if len(manual) != 1 || !strings.Contains(manual[0], "evaluated at") {
		t.Errorf("the printed line must be listed for a person, got %q", manual)
	}
}
