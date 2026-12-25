// SPDX-License-Identifier: AGPL-3.0-only

package printedcommands

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The check: every `prufyx ...` command printed in a page of cli/docs, in the
// README of the repository or in the README.md of a folder of cli/examples is either
// run with the program built from this tree, in an empty folder of its own and
// with the input the page gives, or is skipped with a reason in words. Both
// are written in printed_commands.list. A printed command that is in neither
// fails, and so does a list line for a command that is no longer printed. A
// run command must exit with the listed code, and every line the page prints
// under it must be a whole line of its output, in the same order (see answerOK).
//
// Nothing here evaluates shell text: a printed command is split into
// arguments and passed; a command with a pipe, a redirection, an expansion,
// an absolute path or a word that means a network is never run.

var update = flag.Bool("update-printed-list", false, "add the new printed commands to printed_commands.list; it never changes a listed exit code and never writes a first-line note")

var setPinned = flag.String("set-pinned-date", "", "replace the pinned --now time in all pages and in the list with this UTC time (RFC 3339), then run the check")

type printed struct {
	page    string   // path relative to cli/docs
	key     string   // page + TAB + normalised command
	command string   // normalised command text
	args    []string // arguments after the program name; nil when the text cannot be split
	splitOK string   // reason the text cannot be split, empty when it can
	prep    []string // lines before the command in its block, other commands left out
	earlier []string // the lines of the earlier blocks of the page
	shown   []string // every line the page prints under the command, ellipses included; nil when none
	answer  string   // first line the page prints under the command that is not an ellipsis; empty when none
	tagged  bool     // a json, text or console block follows the command's block directly
	line    int
	stated  int // exit code the page states under the command; -1 when it states none
}

type entry struct {
	verb   string // run or skip
	exit   int
	reason string // for skip, and the note of a run without a first-line check
	first  bool   // compare the first line
	page   string
	cmd    string
}

func TestPrintedCommandsRunAsPrinted(t *testing.T) {
	cli, _ := filepath.Abs(filepath.Join("..", ".."))
	docs := filepath.Join(cli, "docs")
	listPath := "printed_commands.list"
	if *setPinned != "" {
		touched, manual, undo, err := rewritePinned(docs, listPath, *setPinned)
		if err != nil {
			t.Fatal(err)
		}
		// Whatever stops the test later (build, db status, a failure): put the files back.
		t.Cleanup(func() {
			if t.Failed() {
				undo()
			}
		})
		t.Logf("changed the pinned time in: %s", strings.Join(touched, ", "))
		for _, m := range manual {
			t.Logf("for a person (not rewritten): %s", m)
		}
	}
	items := collect(t, docs)
	if *update {
		text, problems, newSkips := regenerate(cli, build(t, cli), listPath, items)
		for _, p := range problems {
			t.Error(p)
		}
		if len(problems) == 0 {
			if err := os.WriteFile(listPath, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		fmt.Fprintf(os.Stderr, "printed_commands.list: new skips written: %d\n", newSkips) // seen without -v
		return
	}
	raw, err := os.ReadFile(listPath)
	if err != nil {
		t.Fatal(err)
	}
	list, err := parseList(listPath, string(raw))
	if err != nil {
		t.Fatal(err)
	}
	program := build(t, cli)
	status, err := programStatus(program)
	if err != nil {
		t.Fatal(err)
	}
	// A PASS only holds until the first rule of the embedded knowledge ends;
	// after that day no request may go red because time has passed.
	ended, end, err := endReached(status, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	failures, notCompared := checkRuns(cli, program, items, list, ended)
	if m := checkEnd(end, string(raw)); m != "" {
		failures = append(failures, m)
	}
	failures = append(failures, staleExampleDates(docs, string(raw))...)
	if ended {
		t.Logf("the embedded knowledge ends %s and today is on or after it: %d runs (exit 0, or without --now) are not compared and no first line is compared; exit codes of the others still are", end, notCompared)
	}
	if m := runsHeader(string(raw), list); m != "" {
		failures = append(failures, m)
	}
	for _, m := range failures {
		t.Error(m)
	}
}

// checkAll compares the pages with the list and runs the listed commands.
func checkRuns(cli, program string, items []printed, list map[string]entry, ended bool) ([]string, int) {
	var failures []string
	notCompared := 0
	seen := map[string]bool{}
	for _, it := range items {
		seen[it.key] = true
		if _, ok := list[it.key]; !ok {
			failures = append(failures, fmt.Sprintf("%s:%d prints a command that is neither run nor skipped in the list:\n  %s", it.page, it.line, it.command))
		}
	}
	for key, e := range list {
		if !seen[key] && (e.verb == "run" || e.verb == "skip") {
			failures = append(failures, fmt.Sprintf("the list holds a command no page prints any more (%s): %s", e.page, e.cmd))
		}
	}
	gate := make(chan struct{}, max(2, runtime.NumCPU()))
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, it := range items {
		e, ok := list[it.key]
		if ok && e.verb == "skip" && !strings.HasPrefix(e.reason, "by hand: ") {
			// A skip counts only with the reason the check itself gives today.
			dir, why := stage(cli, it)
			if dir != "" {
				os.RemoveAll(dir)
				failures = append(failures, fmt.Sprintf("%s:%d is skipped (%q) but the check can run it: make it a run, or write a reason that begins \"by hand: \"\n  %s", it.page, it.line, e.reason, it.command))
			} else if why != e.reason {
				failures = append(failures, fmt.Sprintf("%s:%d the skip reason is not the one the check gives now.\n  list: %q\n  now:  %q\n  %s", it.page, it.line, e.reason, why, it.command))
			}
		}
		if !ok || e.verb != "run" {
			continue
		}
		if ended && (e.exit == 0 || !slices.ContainsFunc(it.args, func(a string) bool { return a == "--now" || strings.HasPrefix(a, "--now=") })) {
			// A PASS with --now is evaluated again at today's date, and a run
			// without --now reads today's date: neither is promised past the end.
			notCompared++
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			gate <- struct{}{}
			defer func() { <-gate }()
			got := execute(cli, program, it)
			if msg := compare(it, e, got, ended); msg != "" {
				mu.Lock()
				failures = append(failures, msg)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.Strings(failures)
	return failures, notCompared
}

var nowFlag = regexp.MustCompile(`--now[ =]"?([^\s"\\]+)"?`)

// staleExampleDates reads every example page as text, also where a command is
// not run (a script, a shell function): a --now before the pinned time of the
// list promises an answer from before the last review of the embedded
// knowledge. A --now that names a variable is read from its fixed text on the page.
func staleExampleDates(docs, listText string) []string {
	m := pinnedLine.FindStringSubmatch(listText)
	if m == nil {
		return nil // checkEnd reports the missing line
	}
	pinned, err := time.Parse(time.RFC3339, m[1])
	if err != nil {
		return nil
	}
	pages, err := examplePagesOf(docs)
	if err != nil {
		return []string{err.Error()}
	}
	var out []string
	for _, page := range pages {
		raw, err := os.ReadFile(filepath.Join(docs, page))
		if err != nil {
			out = append(out, err.Error())
			continue
		}
		lines := strings.Split(string(raw), "\n")
		literals := map[string]string{}
		for _, l := range lines {
			if v := literalVar.FindStringSubmatch(l); v != nil {
				literals[v[1]] = v[2]
			}
		}
		for n, l := range lines {
			for _, v := range nowFlag.FindAllStringSubmatch(l, -1) {
				value := v[1]
				if strings.HasPrefix(value, "$") {
					value = literals[strings.Trim(value, "${}")]
				}
				at, err := time.Parse(time.RFC3339, value)
				if err == nil && at.Before(pinned) {
					out = append(out, fmt.Sprintf("%s:%d pins --now %s, before the pinned time %s of the list: the answer under it may no longer be given", page, n+1, value, m[1]))
				}
			}
		}
	}
	return out
}

// checkEnd refuses an end of the knowledge on or before the pinned date of the
// list: a wrong early end would switch comparisons off unseen.
func checkEnd(end, listText string) string {
	m := pinnedLine.FindStringSubmatch(listText)
	if m == nil {
		return "the list has no \"# pinned: TIME\" line"
	}
	pinned, err := time.Parse(time.RFC3339, m[1])
	endDay, err2 := time.Parse("2006-01-02", end)
	if err != nil || err2 != nil || !endDay.After(pinned) {
		return fmt.Sprintf("the knowledge ends %s, which is not after the pinned time %s of the list", end, m[1])
	}
	return ""
}

var knowledgeEnd = regexp.MustCompile(`earliest active rule ends (\d{4}-\d{2}-\d{2})`)

// endReached tells whether the date has reached the end of the knowledge the
// program carries, from the text of its db status; it also gives that end.
func endReached(status string, now time.Time) (bool, string, error) {
	m := knowledgeEnd.FindStringSubmatch(status)
	if m == nil {
		return false, "", fmt.Errorf("db status does not say when the embedded knowledge ends:\n%s", status)
	}
	end, err := time.Parse("2006-01-02", m[1])
	return !now.Before(end), m[1], err
}

// programStatus is what the program says about its own embedded knowledge.
func programStatus(program string) (string, error) {
	dir, err := os.MkdirTemp("", "printed-status-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	cmd := exec.Command(program, "db", "status")
	cmd.Dir, cmd.Env = dir, []string{"PATH=" + dir, "HOME=" + dir, "TMPDIR=" + dir}
	out, _ := cmd.CombinedOutput() // it exits 11 when no database is selected
	return string(out), nil
}

type outcome struct {
	err   string
	exit  int
	first string
	lines []string // every non-blank line of the output, both streams
	// whole is the output as lines with their indentation and the blank lines
	// between them (trailing spaces off; no blank line at its start or end):
	// standard output, then standard error. stdoutLines of them are standard output.
	whole       []string
	stdoutLines int
}

// wholeOutput reads the two streams as one list of lines, stdout first.
func wholeOutput(stdout, stderr string) ([]string, int) {
	split := func(s string) []string {
		var out []string
		for _, l := range strings.Split(strings.TrimSuffix(s, "\n"), "\n") {
			out = append(out, strings.TrimRight(l, " \t\r"))
		}
		if len(out) == 1 && out[0] == "" {
			return nil
		}
		return out
	}
	o, e := split(stdout), split(stderr)
	all := append(append([]string(nil), o...), e...)
	lead := 0
	for lead < len(all) && all[lead] == "" {
		lead++
	}
	all = all[lead:]
	n := max(len(o)-lead, 0)
	for len(all) > 0 && all[len(all)-1] == "" {
		all = all[:len(all)-1]
	}
	return all, min(n, len(all))
}

func compare(it printed, e entry, got outcome, ended bool) string {
	if got.err != "" {
		return fmt.Sprintf("%s:%d cannot run as printed: %s\n  %s", it.page, it.line, got.err, it.command)
	}
	if it.stated >= 0 && it.stated != e.exit {
		return fmt.Sprintf("%s:%d the page states exit %d, the list says %d\n  %s", it.page, it.line, it.stated, e.exit, it.command)
	}
	if got.exit != e.exit {
		return fmt.Sprintf("%s:%d exit %d, the list says %d (first line: %q)\n  %s", it.page, it.line, got.exit, e.exit, got.first, it.command)
	}
	if it.answer == "" && e.first {
		return fmt.Sprintf("%s:%d the page prints no answer for this command: the run line needs a note written by hand (no first-line check: reason)\n  %s", it.page, it.line, it.command)
	}
	if it.tagged && !e.first && !strings.Contains(e.reason, "another example") {
		return fmt.Sprintf("%s:%d a tagged block (json, text or console) follows this command directly: it is the output (compare it, take the note away) or another example (the note must say so)\n  %s", it.page, it.line, it.command)
	}
	if it.answer != "" && !e.first {
		return fmt.Sprintf("%s:%d the page prints an answer, so the note switches off a check that can be made: take the note away\n  %s", it.page, it.line, it.command)
	}
	if e.first && !ended && !answerOK(it, got) {
		return fmt.Sprintf("%s:%d printed output differs: %s\n  page:    %q\n  program: %q\n  %s", it.page, it.line, shownDiff(it.shown, got.whole, got.stdoutLines), it.shown, got.whole, it.command)
	}
	return ""
}

func build(t *testing.T, cli string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "prufyx")
	command := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", path, "./cmd/prufyx-community")
	command.Dir = cli
	command.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTOOLCHAIN=local", "GOWORK=off", "GOPROXY=off", "GOSUMDB=off", "GOFLAGS=-mod=vendor -buildvcs=false")
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return path
}

// ---- reading the pages ----

var programWord = regexp.MustCompile(`^(\$ )?(\./|/tmp/)?prufyx( |$)`)

// pagesOf lists the pages under docs (relative, sorted), without generated/ and release notes.
func pagesOf(docs string) ([]string, error) {
	var pages []string
	err := filepath.WalkDir(docs, func(path string, d fs.DirEntry, err error) error {
		rel, _ := filepath.Rel(docs, path)
		switch {
		case err != nil:
			return err
		case d.IsDir() && rel == "generated":
			return filepath.SkipDir
		case !d.IsDir() && strings.HasSuffix(rel, ".md") && !strings.HasPrefix(d.Name(), "release-notes-"):
			pages = append(pages, rel)
		}
		return nil
	})
	sort.Strings(pages)
	return pages, err
}

// readmePage is how the list names the README of the repository.
const readmePage = "../README.md"

// examplePagesOf lists the README.md of every folder of cli/examples, named
// relative to docs (../examples/...), sorted. A tree without cli/examples has none.
func examplePagesOf(docs string) ([]string, error) {
	root := filepath.Join(docs, "..", "examples")
	var pages []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) && path == root {
				return filepath.SkipAll
			}
			return err
		}
		if !d.IsDir() && d.Name() == "README.md" {
			rel, _ := filepath.Rel(root, path)
			pages = append(pages, "../examples/"+filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(pages)
	return pages, err
}

func collect(t *testing.T, docs string) []printed {
	t.Helper()
	pages, err := pagesOf(docs)
	if err != nil {
		t.Fatal(err)
	}
	var out []printed
	for _, page := range pages {
		raw, err := os.ReadFile(filepath.Join(docs, page))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, parsePage(page, strings.Split(string(raw), "\n"))...)
	}
	// The README of the repository is a page too: its examples are the first
	// thing a reader runs.
	if raw, err := os.ReadFile(filepath.Join(docs, "..", "..", "README.md")); err == nil {
		out = append(out, parsePage(readmePage, strings.Split(string(raw), "\n"))...)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
	// The README of every example folder is a page too: it promises an answer
	// for the input that lies next to it.
	examples, err := examplePagesOf(docs)
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range examples {
		raw, err := os.ReadFile(filepath.Join(docs, page))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, parsePage(page, strings.Split(string(raw), "\n"))...)
	}
	return out
}

type block struct {
	tag   string
	start int // index of the first body line in the page
	body  []string
}

// fence gives the marker of a fence line (``` or ~~~, behind spaces or tabs).
func fence(l string) string {
	t := strings.TrimLeft(l, " \t")
	if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
		return t[:3]
	}
	return ""
}

// previewProgram is how some pages name the program they built (also
// ./prufyx-community): a command that starts with it is the same program as
// `prufyx`, and the folder the page
// calls $PREVIEW_DIR is the folder the check runs in.
const previewProgram = `"$PREVIEW_DIR/prufyx-community"`

// pageLine reads the private folder variable of the pages as the run folder.
func pageLine(l string) string {
	t := strings.TrimLeft(l, " \t")
	switch {
	case strings.HasPrefix(t, previewProgram):
		l = strings.Replace(l, previewProgram, "prufyx", 1)
	case strings.HasPrefix(t, "./prufyx-community "):
		l = strings.Replace(l, "./prufyx-community ", "prufyx ", 1)
	case strings.HasPrefix(t, "prufyx-community "):
		l = strings.Replace(l, "prufyx-community ", "prufyx ", 1)
	}
	return strings.ReplaceAll(l, "$PREVIEW_DIR/", "")
}

// literalVar is a line of an example page that sets a variable to a fixed text
// (a time, a folder of the repository).
var literalVar = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)='([^'$\\]*)'\s*$`)

// folderVar is a line of an example page that makes the folder the page works
// in: a variable set to a new temporary folder or to a folder under $PREVIEW_DIR.
// The check runs every command in a folder of its own, so a path under that
// variable is a path in the run folder.
var folderVar = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)="?(\$\(mktemp -d[^)]*\)|\$PREVIEW_DIR(/[^"\s]*)?)"?\s*$`)

// exampleLine reads the forms the example pages use for their private folder
// and for the program they built; it is used for example pages only.
func exampleLine(l string, folders []string, literals map[string]string) string {
	if folderVar.MatchString(l) {
		return "# the folder this page works in"
	}
	if literalVar.MatchString(l) {
		return "# a fixed text of this page"
	}
	for name, value := range literals {
		l = strings.ReplaceAll(l, "${"+name+"}", value)
		l = regexp.MustCompile(`\$`+name+`\b`).ReplaceAllLiteralString(l, value)
	}
	for _, v := range folders {
		for _, p := range []string{"$" + v, "${" + v + "}"} {
			l = strings.ReplaceAll(l, `"`+p+`/`, `"`)
			l = strings.ReplaceAll(l, p+"/", "")
			l = strings.ReplaceAll(l, `"`+p+`"/`, "")
			l = strings.ReplaceAll(l, `"`+p+`"`, `"."`)
		}
	}
	l = captureStart.ReplaceAllString(l, "${1}prufyx${2}")
	t := strings.TrimLeft(l, " \t")
	for _, w := range []string{`"$PRUFYX_BIN" `, `"prufyx-community" `, `"prufyx" `} {
		if strings.HasPrefix(t, w) {
			return strings.Replace(l, w, "prufyx ", 1)
		}
	}
	return l
}

// captureStart is "name=$(" in front of the program: the page keeps the output.
var captureStart = regexp.MustCompile(`^(\s*)[A-Za-z_][A-Za-z0-9_]*=\$\((?:"\$PRUFYX_BIN"|"prufyx-community"|"prufyx"|prufyx)(\s)`)

var (
	captureExit = regexp.MustCompile(`\s+\|\|\s+[A-Za-z_][A-Za-z0-9_]*=\$\?$`)
	redirectOut = regexp.MustCompile(`\s+>\s*"?[A-Za-z0-9_./-]+"?(\s+2>\s*"?[A-Za-z0-9_./-]+"?)?$`)
)

// exampleTail takes off the two endings of an example command that only keep
// its output or its exit code for the lines after it: "|| name=$?" and a
// redirection of the output into a file of the run folder.
func exampleTail(joined string) string {
	joined = captureExit.ReplaceAllString(joined, "")
	if strings.Count(joined, ")") > strings.Count(joined, "(") {
		// the end of "name=$(prufyx ...)": the page keeps the output in a variable
		joined = strings.TrimSpace(strings.TrimSuffix(joined, ")"))
	}
	return redirectOut.ReplaceAllString(joined, "")
}

func parsePage(page string, rawLines []string) []printed {
	lines := make([]string, len(rawLines))
	example := strings.HasPrefix(page, "../examples/")
	var folders []string
	literals := map[string]string{}
	if example {
		for _, l := range rawLines {
			if m := folderVar.FindStringSubmatch(l); m != nil {
				folders = append(folders, m[1])
			}
			if m := literalVar.FindStringSubmatch(l); m != nil {
				literals[m[1]] = m[2]
			}
		}
	}
	for i, l := range rawLines {
		if example {
			l = exampleLine(l, folders, literals)
		}
		lines[i] = pageLine(l)
	}
	var blocks []block
	for i := 0; i < len(lines); i++ {
		marker := fence(lines[i])
		if marker == "" {
			continue
		}
		end := i + 1
		for end < len(lines) && fence(lines[end]) != marker {
			end++
		}
		tag := strings.TrimSpace(strings.TrimLeft(lines[i], " \t")[3:])
		blocks = append(blocks, block{tag: tag, start: i + 1, body: lines[i+1 : min(end, len(lines))]})
		i = end
	}
	var out []printed
	var earlier []string
	for bi, b := range blocks {
		stated := -1
		if commands := countCommands(b.body); commands == 1 {
			stated = statedExit(lines[min(b.start+len(b.body)+1, len(lines)):])
		}
		var prep []string
		for li := 0; li < len(b.body); li++ {
			text := b.body[li]
			if !isCmd(text) {
				prep = append(prep, text)
				continue
			}
			start := li
			joined := strings.TrimSpace(text)
			for strings.HasSuffix(joined, `\`) && li+1 < len(b.body) {
				li++
				joined = strings.TrimSuffix(joined, `\`) + " " + strings.TrimSpace(b.body[li])
			}
			joined = strings.TrimSpace(strings.TrimPrefix(joined, "$ "))
			if example && programWord.MatchString(strings.TrimSpace(text)) {
				joined = exampleTail(joined)
			}
			it := printed{page: page, stated: stated, line: b.start + start + 1, prep: append([]string(nil), prep...), earlier: append([]string(nil), earlier...)}
			words, why := splitCommand(joined)
			if !programWord.MatchString(strings.TrimSpace(text)) {
				// sudo, VAR=x, a path before the name, cd x && ...: listed, never run
				words, why = nil, "needs shell syntax"
			}
			if len(words) > 0 {
				words[0] = "prufyx"
			}
			it.command = strings.Join(words, " ")
			if why != "" {
				it.command = strings.Join(strings.Fields(joined), " ")
				it.splitOK = why
			} else {
				it.args = words[1:]
			}
			it.key = page + "\t" + it.command
			it.shown = printedAnswer(blocks, bi, li)
			it.answer = firstShown(it.shown)
			if next := bi + 1; next < len(blocks) && countCommands(b.body[li+1:]) == 0 && countCommands(blocks[next].body) == 0 {
				it.tagged = slices.Contains([]string{"json", "text", "console"}, blocks[next].tag)
			}
			out = append(out, it)
		}
		earlier = append(earlier, b.body...)
	}
	return out
}

// mention is a line that holds the word prufyx as a command: at the start, or
// after $ , sudo, VAR=x, a path, &&, a pipe, $( or run: . Inline code in a
// sentence is outside any block and is not looked at.
var mention = regexp.MustCompile(`(^|&&|\|\||\||\$\(|\brun:)\s*(\$ )?((sudo|env)\s+|[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*([A-Za-z0-9_./-]*/)?prufyx(\s+\S|\s*$)`)

func isCmd(l string) bool { return mention.MatchString(l) }

func countCommands(body []string) int {
	n := 0
	for _, l := range body {
		if isCmd(l) {
			n++
		}
	}
	return n
}

// exitWord reads only an exit code written in backticks after the word exit
// ("The exit code is `10`", "exits `11`"), not a number in running prose.
var exitWord = regexp.MustCompile("(?i)\\bexits?(?: code)?(?: is(?: again)?)? `([0-9]{1,3})`")

// statedExit is the one exit code the prose after a block names (up to the next
// block and past the plain block that prints the answer, up to the next heading
// or tagged block, at most 40 lines); -1 when it names none or more than one.
func statedExit(after []string) int {
	found := -1
	inside := false // inside the plain block that prints the answer
	for i, l := range after {
		t := strings.TrimLeft(l, " ")
		if i >= 40 || (!inside && strings.HasPrefix(t, "#")) {
			break
		}
		if strings.HasPrefix(t, "```") {
			if !inside && strings.TrimSpace(t[3:]) != "" {
				break
			}
			inside = !inside
			continue
		}
		if inside {
			continue
		}
		for _, m := range exitWord.FindAllStringSubmatch(l, -1) {
			n, _ := strconv.Atoi(m[1])
			if found != -1 && found != n {
				return -1
			}
			found = n
		}
	}
	return found
}

// ellipsis is the one mark of a shortened output: a line of three dots, which
// stands for any number of lines. No page uses another mark, so no other is read.
var ellipsis = regexp.MustCompile(`^\.\.\.$`)

// shownLines are the lines up to the next printed command, with the blank lines
// between them (none at the start or end) and with the left margin common to
// all printed lines taken away, so that the indentation inside the block is
// kept. A line of dots stands as "...". It gives nothing when the lines hold
// only ellipses.
func shownLines(lines []string) []string {
	var out []string
	real := false
	for _, l := range lines {
		if isCmd(l) {
			break
		}
		l = strings.TrimRight(l, " \t\r")
		if t := strings.TrimLeft(l, " \t"); t != "" && !ellipsis.MatchString(t) {
			real = true
		}
		out = append(out, l)
	}
	if !real {
		return nil
	}
	for len(out) > 0 && strings.TrimSpace(out[0]) == "" {
		out = out[1:]
	}
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	margin := -1
	for _, l := range out {
		t := strings.TrimLeft(l, " \t")
		if t != "" && !ellipsis.MatchString(t) && (margin < 0 || len(l)-len(t) < margin) {
			margin = len(l) - len(t)
		}
	}
	for i, l := range out {
		t := strings.TrimLeft(l, " \t")
		switch {
		case t == "":
			out[i] = ""
		case ellipsis.MatchString(t):
			out[i] = "..."
		default:
			out[i] = l[min(margin, len(l)-len(t)):]
		}
	}
	return out
}

// printedAnswer is every line the page prints for the command at body line li
// of block bi: the lines under it in the same plain block, else those of the
// next plain (untagged) block however much prose lies between, but never past
// the next printed command. A hand note on the run says so where that is wrong.
func printedAnswer(blocks []block, bi, li int) []string {
	rest := blocks[bi].body[li+1:]
	if blocks[bi].tag == "" {
		if a := shownLines(rest); a != nil {
			return a
		}
	}
	if countCommands(rest) > 0 {
		return nil
	}
	for _, next := range blocks[bi+1:] {
		if countCommands(next.body) > 0 {
			return nil
		}
		if next.tag == "" {
			return shownLines(next.body)
		}
	}
	return nil
}

// firstShown is the first line a page prints that is not an ellipsis.
func firstShown(shown []string) string {
	for _, l := range shown {
		if l != "" && !ellipsis.MatchString(l) {
			return strings.TrimSpace(l)
		}
	}
	return ""
}

// splitCommand splits a command line into words. Single and double quotes group
// a word; anything that would need a shell to mean what it says is refused.
func splitCommand(s string) ([]string, string) {
	var words []string
	var cur strings.Builder
	have := false
	var quote rune
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else if quote == '"' && (r == '$' || r == '`' || r == '\\') {
				return nil, "needs shell syntax"
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, have = r, true
		case r == ' ' || r == '\t':
			if have {
				words, cur, have = append(words, cur.String()), strings.Builder{}, false
			}
		case strings.ContainsRune("|&;<>()$`\\*?{}#~!", r):
			return nil, "needs shell syntax"
		default:
			cur.WriteRune(r)
			have = true
		}
	}
	if quote != 0 {
		return nil, "unbalanced quote"
	}
	if have {
		words = append(words, cur.String())
	}
	return words, ""
}

// ---- the list ----

func parseList(name, text string) (map[string]entry, error) {
	out := map[string]entry{}
	var failure error
	for n, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		bad := func(why string) {
			if failure == nil {
				failure = fmt.Errorf("%s:%d: %s", name, n+1, why)
			}
		}
		if len(f) != 5 {
			bad("want 5 tab-separated fields: verb, exit or reason, note, page, command")
			continue
		}
		e := entry{verb: f[0], reason: f[2], page: f[3], cmd: f[4]}
		switch f[0] {
		case "run":
			code, err := strconv.Atoi(f[1])
			if err != nil || code < 0 || code > 255 {
				bad("run needs the promised exit code")
			}
			e.exit = code
			e.first = f[2] == ""
			if f[2] != "" && !strings.HasPrefix(f[2], "no first-line check: ") {
				bad("a run note must start with \"no first-line check: \" and give the reason")
			}
		case "skip":
			if strings.TrimSpace(f[1]) == "" || f[2] != "" {
				bad("skip needs a reason in words in the second field and an empty third field")
			}
			e.reason = f[1]
		default:
			bad("the verb is run or skip")
		}
		key := e.page + "\t" + e.cmd
		if _, dup := out[key]; dup {
			bad("duplicate command")
		}
		out[key] = e
	}
	return out, failure
}

// regenerate returns the new text of the list and the problems that stop it.
// A listed run keeps its exit code and its note: when the program or the first
// line no longer agrees, that is a problem naming page, promised and got, never
// a change of the list. A command that is new gets the exit code the page
// states; when the page states none it is left out and a person writes it.
// A first-line note is only ever written by hand.
func regenerate(cli, program, name string, items []printed) (string, []string, int) {
	var b strings.Builder
	var problems []string
	b.WriteString("# Every `prufyx` command printed in cli/docs, the README and the README.md of cli/examples, run or skipped.\n")
	b.WriteString("# Fields (tab separated): run<TAB>promised exit code<TAB>empty or \"no first-line check: reason\"<TAB>page<TAB>command\n")
	b.WriteString("#                         skip<TAB>reason in words<TAB>empty<TAB>page<TAB>command\n")
	old, pinned := map[string]entry{}, ""
	if raw, err := os.ReadFile(name); err == nil {
		if list, err := parseList(name, string(raw)); err == nil {
			old = list
		}
		if m := pinnedLine.FindStringSubmatch(string(raw)); m != nil {
			pinned = m[1]
		}
	}
	if pinned != "" {
		fmt.Fprintf(&b, "# pinned: %s\n", pinned)
	}
	var body strings.Builder
	runs, newSkips := 0, 0
	done := map[string]bool{}
	for _, it := range items {
		first := !done[it.key] // the list line is written once; every place is checked
		done[it.key] = true
		o, listed := old[it.key]
		line := func(verb, field2, field3 string) {
			if first {
				fmt.Fprintf(&body, "%s\t%s\t%s\t%s\t%s\n", verb, field2, field3, it.page, it.command)
				if verb == "run" {
					runs++
				}
			}
		}
		skip := func(reason string) {
			if first && !(listed && o.verb == "skip" && o.reason == reason) {
				if !listed || o.verb != "skip" {
					newSkips++
				}
			}
			line("skip", reason, "")
		}
		if listed && o.verb == "skip" && strings.HasPrefix(o.reason, "by hand: ") {
			line("skip", o.reason, "")
			continue
		}
		dir, why := stage(cli, it)
		if dir == "" {
			if listed && o.verb == "run" {
				problems = append(problems, fmt.Sprintf("%s:%d is listed as run but is not run: %s\n  %s", it.page, it.line, why, it.command))
				line("run", strconv.Itoa(o.exit), o.reason)
				continue
			}
			skip(why)
			continue
		}
		got := runIn(dir, program, it)
		os.RemoveAll(dir)
		switch {
		case listed && o.verb == "run":
			if msg := compare(it, o, got, false); msg != "" {
				problems = append(problems, fmt.Sprintf("%s:%d the page promises exit %d, the program gives %d (first line %q): %s", it.page, it.line, o.exit, got.exit, got.first, msg))
			}
			line("run", strconv.Itoa(o.exit), o.reason)
		case it.stated < 0:
			problems = append(problems, fmt.Sprintf("%s:%d new command, the page states no exit code: write the promised exit code by hand\n  %s", it.page, it.line, it.command))
		case got.exit != it.stated || (it.answer != "" && !answerOK(it, got)):
			problems = append(problems, fmt.Sprintf("%s:%d the page promises exit %d and %q, the program gives %d and %q\n  %s", it.page, it.line, it.stated, it.answer, got.exit, got.first, it.command))
		default:
			line("run", strconv.Itoa(it.stated), "")
		}
	}
	fmt.Fprintf(&b, "# runs: %d\n", runs)
	b.WriteString(body.String())
	return b.String(), problems, newSkips
}

// runsHeader compares the number of runs the list declares in its head with the runs it holds.
func runsHeader(raw string, list map[string]entry) string {
	runs := 0
	for _, e := range list {
		if e.verb == "run" {
			runs++
		}
	}
	m := runsLine.FindStringSubmatch(raw)
	if m == nil {
		return fmt.Sprintf("the list head has no \"# runs: N\" line; it holds %d runs", runs)
	}
	if n, _ := strconv.Atoi(m[1]); n != runs {
		return fmt.Sprintf("the list head says %d runs, the list holds %d: a run that became a skip (or the reverse) must be changed in the head by hand", n, runs)
	}
	return ""
}

var runsLine = regexp.MustCompile(`(?m)^# runs: (\d+)$`)

var pinnedLine = regexp.MustCompile(`(?m)^# pinned: (\S+)$`)

// rewritePinned replaces the pinned --now time of the list header in all pages
// and in the list by the new one. It changes dates and nothing else. It also
// returns the other printed lines that hold the old time or a digest, for a person.
func rewritePinned(docs, listPath, newTime string) (touched, manual []string, undo func(), err error) {
	// undo puts every changed file back: a pinned time that does not hold writes nothing.
	originals := map[string][]byte{}
	undo = func() {
		for f, body := range originals {
			_ = os.WriteFile(f, body, 0o644)
		}
	}
	if _, e := time.Parse(time.RFC3339, newTime); e != nil || !strings.HasSuffix(newTime, "Z") {
		return nil, nil, undo, fmt.Errorf("the new time %q is not a UTC RFC 3339 time", newTime)
	}
	raw, err := os.ReadFile(listPath)
	if err != nil {
		return nil, nil, undo, err
	}
	m := pinnedLine.FindStringSubmatch(string(raw))
	if m == nil {
		return nil, nil, undo, fmt.Errorf("%s has no \"# pinned: TIME\" line", listPath)
	}
	oldTime := m[1]
	pages, e := pagesOf(docs)
	if e != nil {
		return nil, nil, undo, e
	}
	examples, e := examplePagesOf(docs)
	if e != nil {
		return nil, nil, undo, e
	}
	pages = append(pages, examples...)
	files := []string{listPath}
	for _, p := range pages {
		files = append(files, filepath.Join(docs, p))
	}
	for _, f := range files {
		body, e := os.ReadFile(f)
		if e != nil {
			return nil, nil, undo, e
		}
		text := string(body)
		if f == listPath {
			text = strings.ReplaceAll(text, oldTime, newTime)
		} else {
			text = strings.ReplaceAll(text, "--now "+oldTime, "--now "+newTime)
			for n, l := range strings.Split(text, "\n") {
				if strings.Contains(l, oldTime) || digestLine.MatchString(l) {
					manual = append(manual, fmt.Sprintf("%s:%d %s", filepath.Base(f), n+1, clip(l)))
				}
			}
		}
		if text != string(body) {
			originals[f] = body
			if e := os.WriteFile(f, []byte(text), 0o644); e != nil {
				undo()
				return nil, nil, func() {}, e
			}
			touched = append(touched, filepath.Base(f))
		}
	}
	return touched, manual, undo, nil
}

var digestLine = regexp.MustCompile(`^(evaluated at |.*knowledge embedded .* sha256:)`)

func clip(s string) string {
	if len(s) > 110 {
		return s[:110] + "..."
	}
	return s
}

var placeholder = regexp.MustCompile(`\.\.\.|\bSLUG\b|\bFILE\b|\bRFC3339\b|\bX\.Y\b|\bX\.Y\.Z\b|\[|\]|<[A-Za-z0-9_. -]+>|[^ ]\|[^ ]|\bNAME\b|\bPATH\b|\bDIR\b|\bVERSION\b|\bURL\b|\bPROJECT\b|\bCOMPONENT\b|\bTAG\b`)

var fileLike = regexp.MustCompile(`^[A-Za-z0-9_./-]+\.(json|ya?ml|toml|ini|cnf|conf|pem|crt|txt|md)$|^Corefile$`)

var networkWord = regexp.MustCompile(`(^| )(update|fetch|download|pull|push|publish|sync)( |$)|https?://|--url|--server|--registry`)

// cannotRun gives the reason a printed command is never run, from the text alone.
func cannotRun(it printed) string {
	switch {
	case placeholder.MatchString(it.command):
		return "a template or synopsis with placeholders or alternatives, not a command with its input"
	case it.splitOK != "":
		return "the printed text " + it.splitOK + " (pipe, redirection, expansion or similar), which this check never evaluates"
	case networkWord.MatchString(it.command):
		return "needs a network"
	}
	for _, a := range it.args {
		flag, _, _ := strings.Cut(a, "=")
		name := strings.TrimLeft(flag, "-") // Go accepts one dash as well as two
		switch {
		case clusterWord.MatchString(a) || (name != flag && (kubeFlag.MatchString(name) || strings.HasPrefix(name, "context") || strings.HasSuffix(name, "exec-risk"))):
			return "talks to a cluster or reads a kubeconfig, which this check never does"
		case name != flag && netFlag.MatchString(name):
			return "needs a network"
		case strings.Contains(a, "://"):
			return "needs a network"
		case strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "/"):
			return "names a path behind a short flag, which this check cannot place inside its folder"
		case strings.HasPrefix(a, "/") || strings.Contains(a, "..") || strings.Contains(a, "=/"):
			return "names a path outside its own folder"
		}
	}
	return ""
}

// kubeFlag: the flags that point at a kubeconfig or a cluster (not --kubelet-... or --kubeedge-..., which name versions and distributions).
var kubeFlag = regexp.MustCompile(`^(kubeconfig|kube-|kubectl)`)

var netFlag = regexp.MustCompile(`^(server|registry|url|listen|addr|host)`)

var clusterWord = regexp.MustCompile(`^(assess|collect|capture)$`)

// ---- running ----

// stage makes the empty folder of a command and the input the page gives. It
// returns the folder, or the reason the command is not run ("" folder). The
// caller removes the folder.
func stage(cli string, it printed) (dir, why string) {
	if why := cannotRun(it); why != "" {
		return "", why
	}
	dir, err := os.MkdirTemp("", "printed-")
	if err != nil {
		return "", err.Error()
	}
	fail := func(why string) (string, string) {
		os.RemoveAll(dir)
		return "", why
	}
	if err := os.Mkdir(filepath.Join(dir, "empty"), 0o700); err != nil {
		return fail(err.Error())
	}
	if err := prepare(cli, dir, it); err != nil {
		return fail("the page does not give the input in a form the check can create: " + err.Error())
	}
	// Any argument that names a file or folder must exist in the folder, made
	// from the page alone; an answer to a missing input is not a promise.
	for _, a := range it.args {
		path := a
		if strings.HasPrefix(a, "--") {
			if _, value, ok := strings.Cut(a, "="); ok {
				path = value
			}
		}
		if strings.HasPrefix(path, "-") || !(strings.Contains(path, "/") || fileLike.MatchString(path)) {
			continue
		}
		if _, err := os.Stat(filepath.Join(cwdIn(dir), path)); err != nil {
			return fail("the page does not give the input " + path + " (the program only answers that it is missing)")
		}
	}
	return dir, ""
}

func execute(cli, program string, it printed) outcome {
	dir, why := stage(cli, it)
	if dir == "" {
		return outcome{err: why}
	}
	defer os.RemoveAll(dir)
	return runIn(dir, program, it)
}

// runIn runs the program in the staged folder: PATH is an empty folder inside
// it, HOME is inside it, no KUBECONFIG and nothing else of the environment.
func runIn(dir, program string, it printed) outcome {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, it.args...)
	cmd.Dir = cwdIn(dir)
	cmd.Env = []string{"PATH=" + filepath.Join(dir, "empty"), "HOME=" + dir, "TZ=UTC", "LC_ALL=C", "TMPDIR=" + dir}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			return outcome{err: "run: " + err.Error()}
		}
		code = ee.ExitCode()
	}
	var lines []string
	for _, l := range strings.Split(stdout.String()+"\n"+stderr.String(), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	first := ""
	if len(lines) > 0 {
		first = lines[0]
	}
	whole, nOut := wholeOutput(stdout.String(), stderr.String())
	return outcome{exit: code, first: first, lines: lines, whole: whole, stdoutLines: nOut}
}

// answerOK: every line the page prints under the command is a whole line of the
// output, in the same order. A line that is only an ellipsis stands for any
// number of lines, also none; nothing else is a wildcard. Without an ellipsis
// at its start the page begins at the first line of the output, and without
// one at its end it ends at the last. Indentation counts (after the margin the
// whole printed block has in common is taken away), and so does a blank line
// between two printed lines: it must stand where the program prints one.
func answerOK(it printed, got outcome) bool {
	return shownDiff(it.shown, got.whole, got.stdoutLines) == ""
}

// shownDiff is "" when shown holds in lines (the first nOut of them are
// standard output, the rest standard error), else the first place it does not.
func shownDiff(shown, lines []string, nOut int) string {
	var segs [][]string
	var cur []string
	flush := func() {
		for len(cur) > 0 && cur[0] == "" {
			cur = cur[1:]
		}
		for len(cur) > 0 && cur[len(cur)-1] == "" {
			cur = cur[:len(cur)-1]
		}
		if len(cur) > 0 {
			segs = append(segs, cur)
		}
		cur = nil
	}
	for _, l := range shown {
		if ellipsis.MatchString(l) {
			flush()
			continue
		}
		cur = append(cur, l)
	}
	flush()
	if len(segs) == 0 {
		return ""
	}
	atStart := !ellipsis.MatchString(shown[0])
	atEnd := !ellipsis.MatchString(shown[len(shown)-1])
	pos := 0
	for i, seg := range segs {
		first, last := i == 0 && atStart, i == len(segs)-1 && atEnd
		at := -1 // where the segment stands in lines
		switch {
		case first && last:
			at = 0
			if len(lines) != len(seg) {
				at = -1
			}
		case first:
			at = 0
		case last:
			at = len(lines) - len(seg)
			if at < pos {
				at = -1
			}
		default:
			for p := pos; p+len(seg) <= len(lines); p++ {
				if sameLines(seg, lines[p:p+len(seg)]) {
					at = p
					break
				}
			}
		}
		if at >= 0 && at+len(seg) <= len(lines) && sameLines(seg, lines[at:at+len(seg)]) {
			pos = at + len(seg)
			continue
		}
		return describeMiss(seg, lines, pos, nOut, first, last)
	}
	return ""
}

// knowledgeDigestLine is the one place a page may leave a digest open: the end
// of the "evaluated at" line, where the digest of the knowledge embedded in the
// program stands. It changes with every knowledge batch, so a page writes
// "sha256:..." there and the program line must hold 64 hex digits instead. The
// rest of the line, the input digest included, is compared exactly.
var knowledgeDigestLine = regexp.MustCompile(`^(evaluated at [^;]+; input sha256:[0-9a-f]{64}; knowledge embedded \S+ )sha256:\.\.\.$`)

var digestTail = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// sameLine: a page line and a program line are the same whole line.
func sameLine(page, got string) bool {
	if page == got {
		return true
	}
	if m := knowledgeDigestLine.FindStringSubmatch(page); m != nil {
		return strings.HasPrefix(got, m[1]) && digestTail.MatchString(got[len(m[1]):])
	}
	return false
}

func sameLines(page, got []string) bool {
	return slices.EqualFunc(page, got, sameLine)
}

// describeMiss names the first printed line of seg that does not stand where
// the segment has to stand, and the line the program has there.
func describeMiss(seg, lines []string, pos, nOut int, first, last bool) string {
	msg, idx := missText(seg, lines, pos, first, last)
	if nOut < len(lines) && idx >= nOut {
		msg += " (the output is read as stdout first, then stderr)"
	}
	return msg
}

// missText gives the words of the miss and the index of the first line of the
// output that is involved in it.
func missText(seg, lines []string, pos int, first, last bool) (string, int) {
	const fix = "add a line of three dots where lines are left out"
	best, bestN := pos, 0
	for p := pos; p <= len(lines); p++ {
		if first && p > 0 || !first && last && p != max(len(lines)-len(seg), pos) {
			continue
		}
		n := 0
		for n < len(seg) && p+n < len(lines) && sameLine(seg[n], lines[p+n]) {
			n++
		}
		if n > bestN {
			best, bestN = p, n
		}
	}
	idx := best + bestN
	if bestN == len(seg) && idx < len(lines) {
		return fmt.Sprintf("the page ends before the output ends: %s (the next output line is %q)", fix, lines[idx]), idx
	}
	if first && bestN == 0 {
		for q := 1; q < len(lines); q++ {
			if sameLine(seg[0], lines[q]) {
				return fmt.Sprintf("the page begins after the start of the output: %s (the output starts with %q)", fix, lines[0]), 0
			}
		}
	}
	if last && !first {
		for q := pos; q < len(lines)-1; q++ {
			if sameLine(seg[len(seg)-1], lines[q]) {
				return fmt.Sprintf("the page ends before the output ends: %s (the next output line is %q)", fix, lines[q+1]), q + 1
			}
		}
	}
	got := "(the output ends)"
	if idx < len(lines) {
		got = strconv.Quote(lines[idx])
	}
	return fmt.Sprintf("page line %q is not what the program prints there: %s", seg[bestN], got), idx
}

// prepare creates the files the page gives, in dir: heredoc files of the
// earlier blocks and of the lines before the command, copies of repository
// examples, and the modes the page sets. Any other line is refused.
func prepare(cli, dir string, it printed) error {
	umask := os.FileMode(0o022)
	example := strings.HasPrefix(it.page, "../examples/")
	cwd := "" // folder of the run, relative to dir, set by a `cd` of the page
	apply := func(lines []string, strict bool) error {
		for i := 0; i < len(lines); i++ {
			l := strings.TrimSpace(lines[i])
			if parts := strings.Split(l, " && "); len(parts) > 1 && (strings.HasPrefix(l, "cd ") || strings.HasPrefix(l, "mkdir ")) {
				// "cd x && chmod 600 f": two lines, each read on its own.
				lines = append(append(append([]string(nil), lines[:i]...), parts...), lines[i+1:]...)
				i--
				continue
			}
			f := strings.Fields(l)
			switch {
			case l == "" || strings.HasPrefix(l, "#"):
			case strings.HasPrefix(l, "cat > ") && strings.Contains(l, " <<'"):
				rest := strings.TrimPrefix(l, "cat > ")
				name, tag, _ := strings.Cut(rest, " <<'")
				tag = strings.TrimSuffix(tag, "'")
				if example {
					name = strings.Trim(name, `"'`)
				}
				var body []string
				i++
				for ; i < len(lines) && strings.TrimSpace(lines[i]) != tag && lines[i] != tag; i++ {
					body = append(body, lines[i])
				}
				if i >= len(lines) {
					return fmt.Errorf("heredoc %s is not closed", name)
				}
				if err := putFile(dir, filepath.Join(cwd, name), []byte(strings.Join(body, "\n")+"\n"), 0o666&^umask); err != nil {
					return err
				}
			case strings.HasPrefix(l, "echo '") && strings.Contains(l, "' > "):
				// echo 'TEXT' > file: one line of single-quoted text into a file.
				text, name, _ := strings.Cut(strings.TrimPrefix(l, "echo '"), "' > ")
				if strings.Contains(text, "'") || len(strings.Fields(name)) != 1 {
					if strict {
						return fmt.Errorf("unsupported line before the command: %q", l)
					}
					continue
				}
				if err := putFile(dir, filepath.Join(cwd, name), []byte(text+"\n"), 0o666&^umask); err != nil {
					return err
				}
			case len(f) == 2 && f[0] == "umask":
				v, err := strconv.ParseUint(f[1], 8, 32)
				if err != nil {
					return err
				}
				umask = os.FileMode(v)
			case len(f) >= 3 && f[0] == "chmod" && f[1] == "600" && !(example && strings.Contains(l, "*")):
				for _, name := range f[2:] {
					if example {
						name = strings.Trim(name, `"'`)
					}
					if !strict && strings.ContainsAny(name, "$`") {
						continue // a shell variable folder of an earlier block
					}
					p, err := inside(dir, filepath.Join(cwd, name))
					if err != nil {
						return err
					}
					if err := os.Chmod(p, 0o600); err != nil && strict {
						return fmt.Errorf("chmod %s: the page does not create that file with a heredoc", name)
					}
				}
			case len(f) == 3 && f[0] == "cp":
				src := strings.TrimPrefix(strings.Trim(f[1], `"'`), "cli/")
				if example && !strings.HasPrefix(src, "examples/") && !strings.HasPrefix(src, "/") && !strings.Contains(src, "..") {
					// a file that lies next to the page
					src = "examples/" + path.Join(path.Dir(strings.TrimPrefix(it.page, "../examples/")), src)
				}
				if !strings.HasPrefix(src, "examples/") || strings.Contains(src, "..") {
					if strict {
						return fmt.Errorf("copy from %s: only files of examples/ are copied", f[1])
					}
					continue
				}
				raw, err := os.ReadFile(filepath.Join(cli, src))
				if err != nil {
					if strict {
						return fmt.Errorf("copy from %s: no such example file", f[1])
					}
					continue
				}
				dest := strings.Trim(f[2], `"'`)
				if !strict && strings.ContainsAny(dest, "$`") {
					continue // a copy into a shell variable folder of an earlier block
				}
				if err := putFile(dir, filepath.Join(cwd, dest), raw, 0o666&^umask); err != nil {
					return err
				}
			case len(f) == 2 && f[0] == "cd" && strings.HasPrefix(f[1], "/tmp/prufyx-"):
				cwd = "" // the folder the page works in is the run folder
			case len(f) == 3 && f[0] == "mkdir" && f[1] == "-p" && strings.HasPrefix(f[2], "/tmp/prufyx-"):
			case len(f) == 2 && f[0] == "cd" && !filepath.IsAbs(f[1]) && !strings.ContainsAny(f[1], "$`*?~") && !strings.Contains(f[1], ".."):
				// A folder of the cloned repository, made below.
				next := filepath.Join(cwd, f[1])
				if info, err := os.Stat(filepath.Join(dir, next)); err == nil && info.IsDir() {
					cwd = next
				} else if strict {
					return fmt.Errorf("cd %s: the page does not give that folder", f[1])
				}
			case len(f) == 5 && f[0] == "git" && f[1] == "clone" && f[2] == "--depth" && f[3] == "1" && f[4] == "https://github.com/prufyx/prufyx.git":
				// The clone is the examples of this tree, with no network.
				if err := copyTree(filepath.Join(filepath.Dir(cli), "examples"), filepath.Join(dir, "prufyx", "examples")); err != nil {
					return err
				}
			case example && len(f) > 0 && (f[0] == "set" || f[0] == "trap" || f[0] == ":"):
				// shell options, a trap that removes the folder, a variable check: no file is made
			case example && len(f) == 3 && f[0] == "chmod" && f[1] == "700" && f[2] == `"."`:
			case example && len(f) == 4 && f[0] == "mkdir" && f[1] == "-m" && f[2] == "700":
			case example && len(f) > 2 && f[0] == "go" && strings.Contains(l, " build ") && strings.Contains(l, "./cmd/prufyx-community"):
				// The build of the program: the program under check stands for it.
			case example && (strings.HasPrefix(l, "PRUFYX_BIN=") || zeroVar.MatchString(l)):
			case example && len(f) >= 3 && f[0] == "chmod" && f[1] == "600" && strings.Contains(l, "*"):
				for _, name := range f[2:] {
					name = strings.Trim(name, `"'`)
					if strings.Contains(name, "..") || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "$`") {
						return fmt.Errorf("chmod %s: not a name inside the folder", name)
					}
					matches, _ := filepath.Glob(filepath.Join(dir, cwd, name))
					for _, m := range matches {
						if err := os.Chmod(m, 0o600); err != nil {
							return err
						}
					}
				}
			case example && shellOnly(l):
				// A line of a script that makes no file: a version test, an if around the build.
			case strings.HasPrefix(l, "export PATH="):
			case strings.HasPrefix(l, "v=v0.") && strings.Contains(l, "/releases/download") && strings.Contains(l, "sha256sum -c"):
				// The install of the released build: the program under check stands for it.
			default:
				if strict {
					return fmt.Errorf("unsupported line before the command: %q", l)
				}
			}
		}
		return nil
	}
	if err := apply(it.earlier, false); err != nil {
		return err
	}
	if err := apply(it.prep, true); err != nil {
		return err
	}
	if cwd != "" {
		return os.WriteFile(filepath.Join(dir, cwdMarker), []byte(cwd), 0o600)
	}
	return nil
}

// shellOnly names the lines of the example scripts that only test, branch or
// build and never make or change a file of the run folder.
func shellOnly(l string) bool {
	switch l {
	case "else", "fi":
		return true
	}
	for _, p := range []string{`repo_root=$(git rev-parse --show-toplevel)`, `cd "$repo_root"`, "test ", "if [ ", "(cd cli && ", "grep ", "jq ", "printf "} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return false
}

// zeroVar is the start of a counter of an example page ("blocked_result=0").
var zeroVar = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=0$`)

// cwdMarker holds the folder the page changed into, relative to the run folder.
const cwdMarker = ".printed-cwd"

// cwdIn is the folder a staged command runs in.
func cwdIn(dir string) string {
	raw, err := os.ReadFile(filepath.Join(dir, cwdMarker))
	if err != nil {
		return dir
	}
	return filepath.Join(dir, string(raw))
}

// copyTree copies the files of src under dst, with owner-only modes.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, path)
		target := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(target, 0o700)
		case d.Type().IsRegular():
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(target, raw, 0o644)
		}
		return nil
	})
}

func inside(dir, name string) (string, error) {
	if name == "" || filepath.IsAbs(name) || strings.Contains(name, "..") || strings.ContainsAny(name, "$`*?") {
		return "", fmt.Errorf("file name %q is not inside the folder", name)
	}
	return filepath.Join(dir, name), nil
}

func putFile(dir, name string, raw []byte, mode os.FileMode) error {
	p, err := inside(dir, name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		return err
	}
	return os.Chmod(p, mode)
}
