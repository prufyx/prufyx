// SPDX-License-Identifier: AGPL-3.0-only

package printedcommands

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// madeUpErr is madeUp with a program that prints out on standard output and
// then errOut on standard error.
func madeUpErr(t *testing.T, page string, exit int, out, errOut string) (cli, program string, items []printed) {
	t.Helper()
	cli, program, items = madeUp(t, page, exit, out)
	script := fmt.Sprintf("#!/bin/sh\necho '%s'\necho '%s' >&2\nexit %d\n", out, errOut, exit)
	if err := os.WriteFile(program, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return cli, program, items
}

// checkAll is checkRuns with the calendar rule off.
func checkAll(cli, program string, items []printed, list map[string]entry) []string {
	failures, _ := checkRuns(cli, program, items, list, false)
	return failures
}

// The answer is the next untagged block before the next printed command, however
// much prose lies between; a changed output is red.
func TestAnswerAfterProseIsCompared(t *testing.T) {
	page := "```sh\nprufyx check x --from 1.0.0 --to 2.0.0\n```\n\nOne.\nTwo.\nThree.\n\n```\nBLOCKED  1 must fix\n```\n"
	cli, program, items := madeUp(t, page, 10, "BLOCKED  1 must fix")
	list := listOf(t, "run\t10\t\tp.md\t"+items[0].command)
	if got := checkAll(cli, program, items, list); len(got) != 0 {
		t.Errorf("same output after prose: want green, got %q", got)
	}
	cli, program, items = madeUp(t, page, 10, "UNKNOWN  0 must fix")
	if got := checkAll(cli, program, items, list); len(got) != 1 || !strings.Contains(got[0], "printed output differs") {
		t.Errorf("changed output after three lines of prose: want red, got %q", got)
	}
	// A tagged block in between is not the answer; the next printed command ends the search.
	two := "```sh\nprufyx check a --from 1.0.0 --to 2.0.0\n```\n\n```json\n{}\n```\n\n```sh\nprufyx check b --from 1.0.0 --to 2.0.0\n```\n\n```\nBLOCKED\n```\n"
	_, _, items = madeUp(t, two, 10, "BLOCKED")
	if items[0].answer != "" || items[1].answer != "BLOCKED" {
		t.Errorf("answers %q and %q", items[0].answer, items[1].answer)
	}
}

// A page that shortens the output with an ellipsis: the first printed line that
// is not an ellipsis must stand in the program output as a whole line.
func TestShortenedOutputMustStandAsAWholeLine(t *testing.T) {
	page := "```sh\nprufyx check x --from 1.0.0 --to 2.0.0\n```\n\n```\n...\nBLOCKED  1 must fix\n```\n"
	cli, program, items := madeUp(t, page, 10, "header\nBLOCKED  1 must fix")
	list := listOf(t, "run\t10\t\tp.md\t"+items[0].command)
	if got := checkAll(cli, program, items, list); len(got) != 0 {
		t.Errorf("want green, got %q", got)
	}
	cli, program, items = madeUp(t, page, 10, "header\nBLOCKED  2 must fix")
	if got := checkAll(cli, program, items, list); len(got) != 1 {
		t.Errorf("a changed line must be red, got %q", got)
	}
}

// Every printed line is held against the output: a wrong line anywhere, a line
// the page leaves out without an ellipsis, lines in another order, lines after
// the last printed one, and a mark other than a line of three dots are all red.
func TestWholePrintedOutputIsCompared(t *testing.T) {
	const out = "one\ntwo\nthree\nfour"
	run := func(page, program string) []string {
		t.Helper()
		page = "```sh\nprufyx check x --from 1.0.0 --to 2.0.0\n```\n\n```\n" + page + "\n```\n"
		cli, prog, items := madeUp(t, page, 10, program)
		return checkAll(cli, prog, items, listOf(t, "run\t10\t\tp.md\t"+items[0].command))
	}
	for name, c := range map[string]struct {
		page, program string
		red           bool
	}{
		"same":                      {"one\ntwo\nthree\nfour", out, false},
		"wrong third line":          {"one\ntwo\nTHREE\nfour", out, true},
		"missing line":              {"one\ntwo\nfour", out, true},
		"wrong order":               {"one\nthree\ntwo\nfour", out, true},
		"extra line":                {"one\ntwo\nthree\nfour\nfive", out, true},
		"ends early":                {"one\ntwo", out, true},
		"starts late":               {"two\nthree\nfour", out, true},
		"ellipsis in the middle":    {"one\n...\nfour", out, false},
		"ellipsis at the end":       {"one\ntwo\n...", out, false},
		"ellipsis at the start":     {"...\nthree\nfour", out, false},
		"ellipsis, wrong order":     {"one\n...\nthree\n...\ntwo", out, true},
		"ellipsis, wrong line":      {"one\n...\nthree\n...\nFOUR", out, true},
		"ellipsis, nothing missing": {"one\n...\ntwo\nthree\nfour", out, false},
		"a part of a line":          {"one\ntw\nthree\nfour", out, true},
		"brackets are no wildcard":  {"one\n[...]\nfour", out, true},
		"dots and a word":           {"one\n... and more\nfour", out, true},
	} {
		got := run(c.page, c.program)
		if c.red && len(got) != 1 || !c.red && len(got) != 0 {
			t.Errorf("%s: red=%v, got %q", name, c.red, got)
		}
		if c.red && len(got) == 1 && !strings.Contains(got[0], "printed output differs") {
			t.Errorf("%s: unexpected message %q", name, got[0])
		}
	}
}

// Indentation and blank lines between printed lines are compared too. The
// common left margin of the printed block is taken away first, so a block
// that sits inside a list or an indented fence still holds.
func TestIndentationAndBlankLinesAreCompared(t *testing.T) {
	const out = "head\n  entry one\n  entry two\n\ntail"
	for _, c := range []struct {
		name, page, program string
		red                 bool
	}{
		{"same", "head\n  entry one\n  entry two\n\ntail", out, false},
		{"whole block indented", "    head\n      entry one\n      entry two\n\n    tail", out, false},
		{"entry moved to column 0", "head\nentry one\n  entry two\n\ntail", out, true},
		{"entry indented more", "head\n    entry one\n  entry two\n\ntail", out, true},
		{"all entries moved to column 0", "head\nentry one\nentry two\n\ntail", out, true},
		{"lost blank line", "head\n  entry one\n  entry two\ntail", out, true},
		{"blank line the program does not print", "head\n\n  entry one\n  entry two\n\ntail", out, true},
		{"blank line moved", "head\n  entry one\n\n  entry two\ntail", out, true},
		{"blank lines around the page are no lines", "\n\nhead\n  entry one\n  entry two\n\ntail\n\n", out, false},
		{"blank next to dots", "head\n...\n\ntail", out, false},
		{"dots and indentation", "head\n...\n  entry two\n...\ntail", out, false},
		{"dots and lost indentation", "head\n...\nentry two\n...\ntail", out, true},
		{"trailing spaces are not seen", "head  \n  entry one\n  entry two \n\ntail", out, false},
	} {
		page := "```sh\nprufyx check x --from 1.0.0 --to 2.0.0\n```\n\n```\n" + c.page + "\n```\n"
		cli, prog, items := madeUp(t, page, 10, c.program)
		got := checkAll(cli, prog, items, listOf(t, "run\t10\t\tp.md\t"+items[0].command))
		if c.red && len(got) != 1 || !c.red && len(got) != 0 {
			t.Errorf("%s: red=%v, got %q", c.name, c.red, got)
		}
	}
}

// The message says what to do when the page stops short, and says how the
// output is read when a line of standard error is involved.
func TestMessagesNameTheFix(t *testing.T) {
	const fix = "add a line of three dots where lines are left out"
	const order = "the output is read as stdout first, then stderr"
	for _, c := range []struct {
		name, page, out, errOut string
		want, notWant           string
	}{
		{"ends early", "one\ntwo", "one\ntwo\nthree", "", fix, order},
		{"begins late", "two\nthree", "one\ntwo\nthree", "", fix, order},
		{"ends early, the rest is stderr", "one", "one", "err", fix, ""},
		{"ends early, stderr named", "one", "one", "err", order, ""},
		{"wrong stderr line", "one\nERR", "one", "err", order, fix},
		{"wrong stdout line, stderr present", "ONE", "one", "err", "", order},
		{"wrong line", "one\nTWO\nthree", "one\ntwo\nthree", "", "not what the program prints", fix},
	} {
		page := "```sh\nprufyx check x --from 1.0.0 --to 2.0.0\n```\n\n```\n" + c.page + "\n```\n"
		var cli, prog string
		var items []printed
		if c.errOut == "" {
			cli, prog, items = madeUp(t, page, 10, c.out)
		} else {
			cli, prog, items = madeUpErr(t, page, 10, c.out, c.errOut)
		}
		got := checkAll(cli, prog, items, listOf(t, "run\t10\t\tp.md\t"+items[0].command))
		if len(got) != 1 {
			t.Errorf("%s: want one failure, got %q", c.name, got)
			continue
		}
		if c.want != "" && !strings.Contains(got[0], c.want) {
			t.Errorf("%s: message lacks %q: %s", c.name, c.want, got[0])
		}
		if c.notWant != "" && strings.Contains(got[0], c.notWant) {
			t.Errorf("%s: message has %q: %s", c.name, c.notWant, got[0])
		}
	}
}

// The digest of the embedded knowledge at the end of the "evaluated at" line may
// be written "sha256:..." on a page and then stands for 64 hex digits; nowhere
// else is that text open, and a pinned digest that is no longer the program's is red.
func TestKnowledgeDigestMayBeLeftOpenInOnePlaceOnly(t *testing.T) {
	in := strings.Repeat("a", 64)
	k1, k2 := strings.Repeat("b", 64), strings.Repeat("c", 64)
	line := func(input, knowledge string) string {
		return "evaluated at 2026-12-25T00:00:00Z; input sha256:" + input + "; knowledge embedded cncf-2026-09-13.8 sha256:" + knowledge
	}
	for name, c := range map[string]struct {
		page, program string
		red           bool
	}{
		"open digest, any 64 hex":      {"BLOCKED\n" + line(in, "..."), "BLOCKED\n" + line(in, k1), false},
		"another build, another value": {"BLOCKED\n" + line(in, "..."), "BLOCKED\n" + line(in, k2), false},
		"pinned and equal":             {"BLOCKED\n" + line(in, k1), "BLOCKED\n" + line(in, k1), false},
		"pinned and stale":             {"BLOCKED\n" + line(in, k1), "BLOCKED\n" + line(in, k2), true},
		"open digest, 63 digits":       {"BLOCKED\n" + line(in, "..."), "BLOCKED\n" + line(in, k1[1:]), true},
		"open digest, not hex":         {"BLOCKED\n" + line(in, "..."), "BLOCKED\n" + line(in, strings.Repeat("g", 64)), true},
		"open digest, more text":       {"BLOCKED\n" + line(in, "..."), "BLOCKED\n" + line(in, k1) + " x", true},
		"input digest still exact":     {"BLOCKED\n" + line(in, "..."), "BLOCKED\n" + line(strings.Repeat("d", 64), k1), true},
		"another line is no wildcard":  {"BLOCKED\nvalues digest: sha256:...", "BLOCKED\nvalues digest: sha256:" + k1, true},
		"the knowledge name is exact":  {"BLOCKED\n" + line(in, "..."), "BLOCKED\n" + strings.Replace(line(in, k1), "cncf-2026-09-13.8", "cncf-2026-09-14.1", 1), true},
	} {
		page := "```sh\nprufyx check x --from 1.0.0 --to 2.0.0\n```\n\n```\n" + c.page + "\n```\n"
		cli, prog, items := madeUp(t, page, 10, c.program)
		got := checkAll(cli, prog, items, listOf(t, "run\t10\t\tp.md\t"+items[0].command))
		if c.red && len(got) != 1 || !c.red && len(got) != 0 {
			t.Errorf("%s: red=%v, got %q", name, c.red, got)
		}
	}
}

// After the end of the knowledge the runs that promise exit 0 are logged, not
// compared; before it they are compared as always. Dates are made up.
func TestExitZeroRunsAfterTheEndOfTheKnowledge(t *testing.T) {
	status := "embedded knowledge: the earliest active rule ends 2030-05-01\n"
	day := func(s string) time.Time { v, _ := time.Parse("2006-01-02", s); return v }
	for _, c := range []struct {
		now   string
		ended bool
	}{{"2030-04-30", false}, {"2030-05-01", true}, {"2031-01-01", true}} {
		got, _, err := endReached(status, day(c.now))
		if err != nil || got != c.ended {
			t.Errorf("%s: ended %v, err %v", c.now, got, err)
		}
	}
	if _, _, err := endReached("no such line\n", day("2030-01-01")); err == nil {
		t.Error("a status without the end must be refused")
	}
	page := "```sh\nprufyx check x --from 1.0.0 --to 2.0.0\n```\n\n```\nPASS\n```\n"
	cli, program, items := madeUp(t, page, 11, "UNKNOWN")
	list := listOf(t, "run\t0\t\tp.md\t"+items[0].command)
	if failures, n := checkRuns(cli, program, items, list, false); len(failures) != 1 || n != 0 {
		t.Errorf("before the end the run is compared: %q %d", failures, n)
	}
	if failures, n := checkRuns(cli, program, items, list, true); len(failures) != 0 || n != 1 {
		t.Errorf("after the end the run is logged, not compared: %q %d", failures, n)
	}
}

// After the end of the knowledge a run without --now is not compared at all,
// whatever its exit code; a run with --now still has its exit code compared.
func TestRunsWithoutNowAfterTheEnd(t *testing.T) {
	page := "```sh\nprufyx check x --from 1.0.0 --to 2.0.0\n```\n\n```\nBLOCKED\n```\n"
	cli, program, items := madeUp(t, page, 11, "UNKNOWN")
	list := listOf(t, "run\t10\t\tp.md\t"+items[0].command)
	if failures, n := checkRuns(cli, program, items, list, false); len(failures) != 1 || n != 0 {
		t.Errorf("before the end: %q %d", failures, n)
	}
	if failures, n := checkRuns(cli, program, items, list, true); len(failures) != 0 || n != 1 {
		t.Errorf("after the end a run without --now is not compared: %q %d", failures, n)
	}
	pinned := strings.Replace(page, "--to 2.0.0", "--to 2.0.0 --now 2026-12-25T00:00:00Z", 1)
	cli, program, items = madeUp(t, pinned, 11, "UNKNOWN")
	list = listOf(t, "run\t10\t\tp.md\t"+items[0].command)
	if failures, _ := checkRuns(cli, program, items, list, true); len(failures) != 1 {
		t.Errorf("a run with --now keeps its exit code: %q", failures)
	}
}

// A wrong early end must not switch the comparisons off unseen.
func TestEndOnOrBeforeThePinnedDateFails(t *testing.T) {
	head := "# pinned: 2026-12-25T00:00:00Z\n"
	for end, fails := range map[string]bool{"2026-12-24": true, "2026-12-25": true, "2027-01-25": false} {
		if got := checkEnd(end, head); (got != "") != fails {
			t.Errorf("end %s: %q", end, got)
		}
	}
	if checkEnd("2027-01-25", "") == "" {
		t.Error("a list without a pinned date must be refused")
	}
}

// A page that names its program "$PREVIEW_DIR/prufyx-community" and copies an
// example into $PREVIEW_DIR is read as the same command with the file in the
// run folder, and an exit code that no longer holds is red.
func TestPreviewDirFormIsSeenAndRun(t *testing.T) {
	page := "```sh\numask 077\ncp cli/examples/a.txt \"$PREVIEW_DIR/a.txt\"\n\"$PREVIEW_DIR/prufyx-community\" check project \\\n  --effective-config \"$PREVIEW_DIR/a.txt\" \\\n  --now 2026-12-25T00:00:00Z\n```\n"
	cli, program, items := madeUp(t, page, 10, "BLOCKED")
	if err := os.MkdirAll(filepath.Join(cli, "examples"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cli, "examples", "a.txt"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].command != "prufyx check project --effective-config a.txt --now 2026-12-25T00:00:00Z" {
		t.Fatalf("items: %+v", items)
	}
	list := listOf(t, "run\t10\tno first-line check: made up\tp.md\t"+items[0].command)
	if got := checkAll(cli, program, items, list); len(got) != 0 {
		t.Errorf("want green, got %q", got)
	}
	list = listOf(t, "run\t11\tno first-line check: made up\tp.md\t"+items[0].command)
	if got := checkAll(cli, program, items, list); len(got) != 1 || !strings.Contains(got[0], "exit 10") {
		t.Errorf("a changed exit code must be red, got %q", got)
	}
}

// The README of the repository is a page: its clone, its change into the
// example folder and its printed answer are read, and a changed answer is red.
func TestReadmeBlockIsRunAndItsAnswerCompared(t *testing.T) {
	readme := "```sh\ngit clone --depth 1 https://github.com/prufyx/prufyx.git\ncd prufyx/examples/c && chmod 600 in.yaml\nprufyx scan\n```\n\nReal output (exit `10`):\n\n```\nBLOCKED: 1 problem\n```\n"
	cli, program, _ := madeUp(t, "no command here\n", 10, "BLOCKED: 1 problem")
	root := filepath.Dir(cli)
	if err := os.MkdirAll(filepath.Join(root, "examples", "c"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "examples", "c", "in.yaml"), []byte("x: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "README.md"), []byte(readme), 0o600); err != nil {
		t.Fatal(err)
	}
	items := collect(t, filepath.Join(cli, "docs"))
	if len(items) != 1 || items[0].page != readmePage || items[0].stated != 10 || items[0].answer != "BLOCKED: 1 problem" {
		t.Fatalf("items: %+v", items)
	}
	list := listOf(t, "run\t10\t\t"+readmePage+"\t"+items[0].command)
	if got := checkAll(cli, program, items, list); len(got) != 0 {
		t.Errorf("want green, got %q", got)
	}
	_, program, _ = madeUp(t, "no command here\n", 10, "BLOCKED: 2 problems")
	if got := checkAll(cli, program, items, list); len(got) != 1 || !strings.Contains(got[0], "printed output differs") {
		t.Errorf("an old answer must be red, got %q", got)
	}
}

// The README of an example folder is a page: its old promise is red, and a
// bare prufyx-community command is read as the program.
func TestExampleReadmeIsAPage(t *testing.T) {
	cli, program, _ := madeUp(t, "no command here\n", 10, "BLOCKED: 1 problem")
	dir := filepath.Join(cli, "examples", "e", "deep")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	page := "```sh\nprufyx-community check x --from 1.0.0 --to 2.0.0 --now 2026-09-01T00:00:00Z\n```\n\nExit `10`:\n\n```\nBLOCKED: 1 problem\n```\n"
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte(page), 0o600); err != nil {
		t.Fatal(err)
	}
	items := collect(t, filepath.Join(cli, "docs"))
	want := "../examples/e/deep/README.md"
	if len(items) != 1 || items[0].page != want || items[0].stated != 10 || items[0].args[0] != "check" {
		t.Fatalf("items: %+v", items)
	}
	list := listOf(t, "run\t10\t\t"+want+"\t"+items[0].command)
	if got := checkAll(cli, program, items, list); len(got) != 0 {
		t.Errorf("want green, got %q", got)
	}
	_, program, _ = madeUp(t, "no command here\n", 11, "UNKNOWN")
	if got := checkAll(cli, program, items, list); len(got) != 1 || !strings.Contains(got[0], "exit 11") {
		t.Errorf("a promise the program no longer gives must be red, got %q", got)
	}
}

// An old --now on an example page is red also where the command is not run, and
// a --now behind a variable is read from the fixed text of the page.
func TestOldNowOnAnExamplePageIsRed(t *testing.T) {
	cli, _, _ := madeUp(t, "no command here\n", 0, "x")
	dir := filepath.Join(cli, "examples", "e")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	page := "```sh\nat='2026-09-12T01:00:00Z'\n\"$BIN\" check x --now 2026-09-11T00:00:00Z \\\n  --now \"$at\" || r=$?\nprufyx check y --now 2026-12-25T00:00:00Z\nprufyx check z --now 2027-01-01T00:00:00Z\n```\n"
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte(page), 0o600); err != nil {
		t.Fatal(err)
	}
	got := staleExampleDates(filepath.Join(cli, "docs"), "# pinned: 2026-12-25T00:00:00Z\n")
	if len(got) != 2 || !strings.Contains(got[0], "README.md:3 pins --now 2026-09-11") || !strings.Contains(got[1], "README.md:4 pins --now 2026-09-12") {
		t.Errorf("want the two old times, got %q", got)
	}
	if tail := exampleTail("prufyx check x --format json >blocked.json || code=$?"); tail != "prufyx check x --format json" {
		t.Errorf("tail: %q", tail)
	}
	if tail := exampleTail("prufyx check x > a.json 2> b.txt"); tail != "prufyx check x" {
		t.Errorf("tail: %q", tail)
	}
	if tail := exampleTail("prufyx check x 2>&1"); tail != "prufyx check x 2>&1" {
		t.Errorf("a form that needs a shell must stay: %q", tail)
	}
}

// A note "prints no output" is wrong when a json, text or console block follows directly.
func TestTaggedOutputBlockNeedsNoNote(t *testing.T) {
	page := "```sh\nprufyx check x --from 1.0.0 --to 2.0.0\n```\n\n```json\n{\"a\": 1}\n```\n"
	cli, program, items := madeUp(t, page, 0, "{}")
	list := listOf(t, "run\t0\tno first-line check: prints none\tp.md\t"+items[0].command)
	if got := checkAll(cli, program, items, list); len(got) != 1 || !strings.Contains(got[0], "tagged block") {
		t.Errorf("want a failure naming the tagged block, got %q", got)
	}
	list = listOf(t, "run\t0\tno first-line check: the json block is another example\tp.md\t"+items[0].command)
	if got := checkAll(cli, program, items, list); len(got) != 0 {
		t.Errorf("a note that says it is another example must do, got %q", got)
	}
	other := "```sh\nprufyx check x --from 1.0.0 --to 2.0.0\n```\n\n```json\n{}\n```\n\n```sh\nprufyx check y --from 1.0.0 --to 2.0.0\n```\n"
	_, _, items = madeUp(t, other, 0, "{}")
	if items[0].tagged != true || items[1].tagged {
		t.Errorf("tagged flags: %v %v", items[0].tagged, items[1].tagged)
	}
}

// After the end of the knowledge no first line is compared, but exit codes still are.
func TestNoFirstLineAfterTheEndOfTheKnowledge(t *testing.T) {
	pinned := strings.Replace(answered, "--to 2.0.0", "--to 2.0.0 --now 2026-12-25T00:00:00Z", 1)
	cli, program, items := madeUp(t, pinned, 10, "BLOCKED  1 must fix; 2 areas were not checked")
	list := listOf(t, "run\t10\t\tp.md\t"+items[0].command)
	if failures, _ := checkRuns(cli, program, items, list, false); len(failures) != 1 {
		t.Errorf("before the end a changed first line is red: %q", failures)
	}
	if failures, _ := checkRuns(cli, program, items, list, true); len(failures) != 0 {
		t.Errorf("after the end a changed first line is not red: %q", failures)
	}
	cli, program, items = madeUp(t, pinned, 11, "UNKNOWN")
	if failures, _ := checkRuns(cli, program, items, list, true); len(failures) != 1 {
		t.Errorf("after the end exit 10 turned into 11 is still red: %q", failures)
	}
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
		list := listOf(t, "run\t2\tno first-line check: test\tp.md\t"+items[0].command)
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
	text, problems, _ := regenerate(cli, program, name, items)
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
	none := filepath.Join(t.TempDir(), "none")
	cli, program, items := madeUp(t, stated, 10, "BLOCKED  1 must fix")
	text, problems, _ := regenerate(cli, program, none, items)
	if len(problems) != 0 || !strings.Contains(text, "run\t10\t\tp.md\tprufyx check x") {
		t.Errorf("want a run line with the stated exit 10, got %q\n%s", problems, text)
	}
	cli, program, items = madeUp(t, answered, 10, "BLOCKED  1 must fix")
	text, problems, _ = regenerate(cli, program, none, items)
	if len(problems) != 1 || !strings.Contains(problems[0], "write the promised exit code by hand") || strings.Contains(text, "run\t") {
		t.Errorf("want the command left out with a request, got %q\n%s", problems, text)
	}
	cli, program, items = madeUp(t, stated, 11, "UNKNOWN  0 must fix")
	if _, problems, _ = regenerate(cli, program, none, items); len(problems) != 1 {
		t.Errorf("a program that disagrees with the stated exit must stop the update, got %q", problems)
	}
}

// One new pinned time in the commands, nothing else; printed output lines are listed.
func TestSetPinnedDate(t *testing.T) {
	docs, list, page := pinnedFixture(t)
	if _, _, _, err := rewritePinned(docs, list, "2026-02-02"); err == nil {
		t.Error("a time that is not RFC 3339 UTC must be refused")
	}
	touched, manual, _, err := rewritePinned(docs, list, "2026-02-02T00:00:00Z")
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
	_ = page
}

func pinnedFixture(t *testing.T) (docs, list, page string) {
	t.Helper()
	docs = t.TempDir()
	list = filepath.Join(t.TempDir(), "list")
	page = "```sh\nprufyx scan a.yaml --now 2026-01-01T00:00:00Z\n```\n\n```\nBLOCKED\nevaluated at 2026-01-01T00:00:00Z; input sha256:abc\n```\n"
	if err := os.WriteFile(filepath.Join(docs, "p.md"), []byte(page), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(list, []byte("# pinned: 2026-01-01T00:00:00Z\nrun\t10\t\tp.md\tprufyx scan a.yaml --now 2026-01-01T00:00:00Z\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return docs, list, page
}

// When the check fails after the new time was written, undo puts everything back.
func TestSetPinnedDateWritesNothingWhenTheCheckFails(t *testing.T) {
	docs, list, page := pinnedFixture(t)
	before, _ := os.ReadFile(list)
	_, _, undo, err := rewritePinned(docs, list, "2026-02-02T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	undo()
	gotPage, _ := os.ReadFile(filepath.Join(docs, "p.md"))
	gotList, _ := os.ReadFile(list)
	if string(gotPage) != page || string(gotList) != string(before) {
		t.Errorf("undo must restore the page and the list:\n%s\n%s", gotPage, gotList)
	}
}

// Nothing that talks to a cluster, a network or a path behind a short flag is ever run.
func TestClusterAndNetworkCommandsAreNeverRun(t *testing.T) {
	for _, command := range []string{
		"prufyx assess --kubeconfig k.yaml ctx",
		"prufyx collect ctx",
		"prufyx capture ctx",
		"prufyx check x --context c",
		"prufyx check x --kubeconfig=./k.yaml",
		"prufyx check x --acknowledge-kubeconfig-exec-risk",
		"prufyx check x --source ssh://host/r",
		"prufyx check x -o/out",
		"prufyx check x -kubeconfig k.yaml",
		"prufyx check x -kube-anything=1",
		"prufyx check x -context=c",
		"prufyx check x -server host:443",
		"prufyx check x --registry=r",
		"prufyx check x -url u",
		"prufyx check x -listen :80",
		"prufyx check x --addr=a",
		"prufyx check x -host=h",
	} {
		page := "```sh\ncat > k.yaml <<'YAML'\na: b\nYAML\nchmod 600 k.yaml\n" + command + "\n```\n"
		cli, program, items := madeUp(t, page, 2, "prufyx: refused")
		list := listOf(t, "run\t2\tno first-line check: test\tp.md\t"+items[0].command)
		got := checkAll(cli, program, items, list)
		if len(got) != 1 || !strings.Contains(got[0], "cannot run as printed") {
			t.Errorf("%q: want a refusal, got %q", command, got)
		}
	}
}

// The program runs with an empty PATH folder inside its folder, no KUBECONFIG, HOME inside.
func TestProgramEnvironment(t *testing.T) {
	cli, _, items := madeUp(t, "```sh\nprufyx check x --from 1 --to 2\n```\n", 0, "")
	program := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(program, []byte("#!/bin/sh\necho \"$PATH|${KUBECONFIG-unset}|$HOME\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KUBECONFIG", "/should/not/be/seen")
	got := execute(cli, program, items[0])
	parts := strings.Split(got.first, "|")
	if got.err != "" || len(parts) != 3 || !strings.HasSuffix(parts[0], "/empty") || parts[1] != "unset" || !strings.HasPrefix(parts[0], parts[2]) {
		t.Errorf("environment: %+v", got)
	}
}

// The exit code the page states must be the one in the list.
func TestPageStatesAnotherExitCode(t *testing.T) {
	page := answered + "\nThe exit code is `10`.\n"
	cli, program, items := madeUp(t, page, 11, "BLOCKED  1 must fix")
	list := listOf(t, "run\t11\t\tp.md\t"+items[0].command)
	if got := checkAll(cli, program, items, list); len(got) != 1 || !strings.Contains(got[0], "states exit 10") {
		t.Errorf("want the stated exit named, got %q", got)
	}
}

// A run whose page prints no answer needs a note written by hand.
func TestRunWithoutPrintedAnswerNeedsANote(t *testing.T) {
	page := "```sh\nprufyx check x --from 1.0.0 --to 2.0.0\n```\n\nSome prose.\n"
	cli, program, items := madeUp(t, page, 0, "PASS")
	cmd := items[0].command
	if got := checkAll(cli, program, items, listOf(t, "run\t0\t\tp.md\t"+cmd)); len(got) != 1 || !strings.Contains(got[0], "prints no answer") {
		t.Errorf("want a failure for the run without answer or note, got %q", got)
	}
	if got := checkAll(cli, program, items, listOf(t, "run\t0\tno first-line check: the page prints none\tp.md\t"+cmd)); len(got) != 0 {
		t.Errorf("a note written by hand must do, got %q", got)
	}
}

// A skip counts only with the machine's reason of today or "by hand: ", and the head holds the runs.
func TestSkipMustBeTheMachineReason(t *testing.T) {
	cli, program, items := madeUp(t, "```sh\nprufyx check x --from 1.0.0 --to 2.0.0\n```\n", 0, "PASS")
	cmd := items[0].command
	for _, c := range []struct {
		reason string
		fails  bool
	}{{"because I said so", true}, {"by hand: the output depends on the day", false}} {
		got := checkAll(cli, program, items, listOf(t, "skip\t"+c.reason+"\t\tp.md\t"+cmd))
		if (len(got) != 0) != c.fails {
			t.Errorf("skip %q: failures %q", c.reason, got)
		}
	}
	cli, program, items = madeUp(t, "```sh\nprufyx check x --input FILE\n```\n", 0, "PASS")
	machine := cannotRun(items[0])
	if got := checkAll(cli, program, items, listOf(t, "skip\t"+machine+"\t\tp.md\t"+items[0].command)); len(got) != 0 {
		t.Errorf("the machine reason must do, got %q", got)
	}
	if got := checkAll(cli, program, items, listOf(t, "skip\tsome other words\t\tp.md\t"+items[0].command)); len(got) != 1 {
		t.Errorf("another reason must fail, got %q", got)
	}
	list := listOf(t, "run\t0\tno first-line check: x\tp.md\tprufyx a")
	if runsHeader("# runs: 2\n", list) == "" || runsHeader("# runs: 1\n", list) != "" || runsHeader("", list) == "" {
		t.Error("the head must hold the exact number of runs")
	}
}

// The update writes new skips with the machine reason, counts them, and keeps
// what a person wrote.
func TestUpdateSkipReasons(t *testing.T) {
	cli, program, items := madeUp(t, "```sh\nprufyx check x --input FILE\n```\n", 0, "PASS")
	machine := cannotRun(items[0])
	dir := t.TempDir()
	name := filepath.Join(dir, "list")
	text, problems, newSkips := regenerate(cli, program, name, items)
	if len(problems) != 0 || newSkips != 1 || !strings.Contains(text, "skip\t"+machine+"\t\tp.md") {
		t.Errorf("new skip: %q %d\n%s", problems, newSkips, text)
	}
	write := func(reason string) {
		if err := os.WriteFile(name, []byte("skip\t"+reason+"\t\tp.md\t"+items[0].command+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("by hand: depends on the day")
	text, _, newSkips = regenerate(cli, program, name, items)
	if newSkips != 0 || !strings.Contains(text, "by hand: depends on the day") {
		t.Errorf("a reason written by hand must stay: %d\n%s", newSkips, text)
	}
	write("old machine words")
	text, _, newSkips = regenerate(cli, program, name, items)
	if newSkips != 0 || !strings.Contains(text, "skip\t"+machine+"\t\tp.md") {
		t.Errorf("a machine reason is refreshed and not counted as new: %d\n%s", newSkips, text)
	}
}

// A command in any fenced block (~~~, tab, sudo, VAR=x, a path, cd x && ...) is
// found and listed, never run when it is not the plain program.
func TestEveryFencedCommandIsListed(t *testing.T) {
	for name, page := range map[string]string{
		"tilde fence": "~~~\nprufyx scan a.yaml --to kubernetes=1.2.3\n~~~\n",
		"sudo":        "```\nsudo prufyx scan a.yaml\n```\n",
		"variable":    "```\nFOO=1 prufyx scan a.yaml\n```\n",
		"path":        "```\nbin/prufyx scan a.yaml\n```\n",
		"cd and":      "```\ncd x && prufyx scan a.yaml\n```\n",
		"tab fence":   "\t```\nprufyx scan a.yaml\n\t```\n",
	} {
		cli, program, items := madeUp(t, page, 0, "")
		if len(items) != 1 {
			t.Errorf("%s: want one command, got %d", name, len(items))
			continue
		}
		if got := checkAll(cli, program, items, listOf(t)); len(got) != 1 || !strings.Contains(got[0], "neither run nor skipped") {
			t.Errorf("%s: an unlisted command must fail, got %q", name, got)
		}
	}
	page := "Run `prufyx scan a.yaml` in a sentence.\n\n```sh\nprufyx scan a.yaml\n```\n\n```\nprufyx: note: something\n```\n"
	if _, _, items := madeUp(t, page, 0, ""); len(items) != 1 {
		t.Errorf("a sentence and an output line are no commands, got %d", len(items))
	}
}

// A command printed twice is checked at every place, not only at the first.
func TestUpdateChecksEveryPlaceOfACommandPrintedTwice(t *testing.T) {
	block := "```sh\nprufyx check x --from 1.0.0 --to 2.0.0\n```\n\nThe exit code is `%d`.\n\n"
	page := fmt.Sprintf(block, 10) + fmt.Sprintf(block, 11)
	cli, program, items := madeUp(t, page, 10, "BLOCKED")
	name := filepath.Join(t.TempDir(), "list")
	if err := os.WriteFile(name, []byte("run\t10\tno first-line check: test\tp.md\t"+items[0].command+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, problems, _ := regenerate(cli, program, name, items)
	if len(problems) != 1 {
		t.Errorf("the second place states another exit and must be a problem, got %q", problems)
	}
}
