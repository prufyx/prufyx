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
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The check: every `prufyx ...` command printed in a page of cli/docs is either
// run with the program built from this tree, in an empty folder of its own and
// with the input the page gives, or is skipped with a reason in words. Both
// are written in printed_commands.list. A printed command that is in neither
// fails, and so does a list line for a command that is no longer printed. A
// run command must exit with the listed code, and its first line of output must
// be the first line the page prints under it.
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
	answer  string   // first line the page prints under the command; empty when none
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
	cli := cliRoot(t)
	docs := filepath.Join(cli, "docs")
	listPath := "printed_commands.list"
	undo := func() {}
	if *setPinned != "" {
		touched, manual, u, err := rewritePinned(docs, listPath, *setPinned)
		if err != nil {
			t.Fatal(err)
		}
		undo = u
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
		t.Logf("new skips written: %d", newSkips)
		if t.Failed() {
			undo()
		}
		return
	}
	raw, err := os.ReadFile(listPath)
	if err != nil {
		t.Fatal(err)
	}
	list := readList(t, listPath)
	failures, _ := checkRuns(cli, build(t, cli), items, list, false)
	if m := runsHeader(string(raw), list); m != "" {
		failures = append(failures, m)
	}
	failures = append(failures, unparsedProblems(docs, items, list)...)
	for _, m := range failures {
		t.Error(m)
	}
	if len(failures) > 0 {
		undo() // a pinned time that does not hold writes nothing
	}
}

// checkAll compares the pages with the list and runs the listed commands.
func checkRuns(cli, program string, items []printed, list map[string]entry, ended bool) ([]string, int) {
	var failures []string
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
		wg.Add(1)
		go func() {
			defer wg.Done()
			gate <- struct{}{}
			defer func() { <-gate }()
			got := execute(cli, program, it)
			if msg := compare(it, e, got, noted(list, it, e)); msg != "" {
				mu.Lock()
				failures = append(failures, msg)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.Strings(failures)
	return failures, 0
}

// endReached tells whether the date has reached the end of the knowledge the
// program carries, from the text of its db status.
func endReached(status string, now time.Time) (bool, string, error) { return false, "", nil }

type outcome struct {
	err   string
	exit  int
	first string
}

// noted reports whether a person wrote a "no first-line check" note for the
// run, on its line or for its page.
func noted(list map[string]entry, it printed, e entry) bool {
	return e.reason != "" || list["note\t"+it.page].verb == "note"
}

func compare(it printed, e entry, got outcome, hasNote bool) string {
	if got.err != "" {
		return fmt.Sprintf("%s:%d cannot run as printed: %s\n  %s", it.page, it.line, got.err, it.command)
	}
	if it.stated >= 0 && it.stated != e.exit {
		return fmt.Sprintf("%s:%d the page states exit %d, the list says %d\n  %s", it.page, it.line, it.stated, e.exit, it.command)
	}
	if got.exit != e.exit {
		return fmt.Sprintf("%s:%d exit %d, the list says %d (first line: %q)\n  %s", it.page, it.line, got.exit, e.exit, got.first, it.command)
	}
	if it.answer == "" && !hasNote {
		return fmt.Sprintf("%s:%d the page prints no answer under this command: the list needs a note written by hand (no first-line check: reason)\n  %s", it.page, it.line, it.command)
	}
	if e.first && it.answer != "" && got.first != it.answer {
		return fmt.Sprintf("%s:%d first line differs.\n  page:    %q\n  program: %q\n  %s", it.page, it.line, it.answer, got.first, it.command)
	}
	return ""
}

func cliRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(dir, "go.mod")); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("go.mod not found in %s", dir)
	}
	return dir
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

func collect(t *testing.T, docs string) []printed {
	t.Helper()
	var pages []string
	err := filepath.WalkDir(docs, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(docs, path)
		if d.IsDir() {
			if rel == "generated" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(rel, ".md") && !strings.HasPrefix(filepath.Base(rel), "release-notes-") {
			pages = append(pages, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(pages)
	var out []printed
	for _, page := range pages {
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
	gap   int // lines of prose between the block before and this one
}

func parsePage(page string, lines []string) []printed {
	var blocks []block
	prevEnd := 0
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimLeft(lines[i], " ")
		if !strings.HasPrefix(trimmed, "```") {
			continue
		}
		tag := strings.TrimSpace(strings.TrimPrefix(trimmed, "```"))
		end := i + 1
		for end < len(lines) && !strings.HasPrefix(strings.TrimLeft(lines[end], " "), "```") {
			end++
		}
		gap := 0
		for _, l := range lines[prevEnd:i] {
			if strings.TrimSpace(l) != "" {
				gap++
			}
		}
		blocks = append(blocks, block{tag: tag, start: i + 1, body: lines[i+1 : min(end, len(lines))], gap: gap})
		i, prevEnd = end, min(end+1, len(lines))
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
			if !programWord.MatchString(strings.TrimSpace(text)) {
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
			it := printed{page: page, stated: stated, line: b.start + start + 1, prep: append([]string(nil), prep...), earlier: append([]string(nil), earlier...)}
			words, why := splitCommand(joined)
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
			it.answer = strings.TrimSpace(printedAnswer(b, li, blocks, bi))
			out = append(out, it)
		}
		earlier = append(earlier, b.body...)
	}
	return out
}

func countCommands(body []string) int {
	n := 0
	for _, l := range body {
		if programWord.MatchString(strings.TrimSpace(l)) {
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

// printedAnswer is the first line the page prints for the command at body line
// li: a line under it in the same block, or the first plain block that follows
// directly (no other block in between).
func printedAnswer(b block, li int, blocks []block, bi int) string {
	if b.tag == "" {
		for _, l := range b.body[li+1:] {
			if strings.TrimSpace(l) != "" && !programWord.MatchString(strings.TrimSpace(l)) {
				return l
			}
			if programWord.MatchString(strings.TrimSpace(l)) {
				return ""
			}
		}
	}
	rest := false
	for _, l := range b.body[li+1:] {
		if programWord.MatchString(strings.TrimSpace(l)) {
			rest = true
		}
	}
	if rest || bi+1 >= len(blocks) {
		return ""
	}
	next := blocks[bi+1]
	if next.tag != "" || next.gap > 1 {
		return ""
	}
	for _, l := range next.body {
		if strings.TrimSpace(l) != "" {
			if programWord.MatchString(strings.TrimSpace(l)) {
				return ""
			}
			return l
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

func readList(t *testing.T, name string) map[string]entry {
	t.Helper()
	raw, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	out, err := parseList(name, string(raw))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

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
		case "note":
			if !strings.HasPrefix(f[1], "no first-line check: ") || f[2] != "" || f[4] != "-" {
				bad("a page note reads: note<TAB>no first-line check: reason<TAB><TAB>page<TAB>-")
			}
			e.reason = f[1]
		case "unparsed":
			count, err := strconv.Atoi(f[1])
			if err != nil || count < 1 || strings.TrimSpace(f[2]) == "" || f[4] != "-" {
				bad("an unparsed line reads: unparsed<TAB>count<TAB>reason<TAB>page<TAB>-")
			}
			e.exit, e.reason = count, f[2]
		default:
			bad("the verb is run, skip, note or unparsed")
		}
		key := e.page + "\t" + e.cmd
		if f[0] == "note" || f[0] == "unparsed" {
			key = f[0] + "\t" + e.page
		}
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
	b.WriteString("# Every `prufyx` command printed in cli/docs, run or skipped.\n")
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
	// Lines a person wrote for a page (notes, unparsed lines) are kept as they are.
	var keep []string
	for key, e := range old {
		switch e.verb {
		case "note":
			keep = append(keep, fmt.Sprintf("note\t%s\t\t%s\t-\n", e.reason, e.page))
		case "unparsed":
			keep = append(keep, fmt.Sprintf("unparsed\t%d\t%s\t%s\t-\n", e.exit, e.reason, e.page))
		}
		_ = key
	}
	sort.Strings(keep)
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
			if msg := compare(it, o, got, noted(old, it, o)); msg != "" {
				problems = append(problems, fmt.Sprintf("%s:%d the page promises exit %d, the program gives %d (first line %q): %s", it.page, it.line, o.exit, got.exit, got.first, msg))
			}
			line("run", strconv.Itoa(o.exit), o.reason)
		case it.stated < 0:
			problems = append(problems, fmt.Sprintf("%s:%d new command, the page states no exit code: write the promised exit code by hand\n  %s", it.page, it.line, it.command))
		case got.exit != it.stated || (it.answer != "" && got.first != it.answer):
			problems = append(problems, fmt.Sprintf("%s:%d the page promises exit %d and %q, the program gives %d and %q\n  %s", it.page, it.line, it.stated, it.answer, got.exit, got.first, it.command))
		default:
			line("run", strconv.Itoa(it.stated), "")
		}
	}
	fmt.Fprintf(&b, "# runs: %d\n", runs)
	b.WriteString(strings.Join(keep, ""))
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

// mention is a line that holds the word prufyx as a command, at the start or
// after a path, sudo, VAR=x, && or a similar prefix. Inline code in a sentence is
// outside any block and is not looked at.
var mention = regexp.MustCompile(`(^|&&|\|\||\||\$\(|\brun:)\s*(\$ )?((sudo|env)\s+|[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*([A-Za-z0-9_./-]*/)?prufyx\s+\S`)

var mentionBare = regexp.MustCompile(`^\s*(\$ )?([A-Za-z0-9_./-]*/)?prufyx\s*$`)

func mentioned(l string) bool { return mention.MatchString(l) || mentionBare.MatchString(l) }

// unparsedProblems counts, per page, the lines inside fenced blocks (``` or ~~~,
// behind spaces or tabs) that hold the word prufyx as a command; each must be
// parsed or declared by hand in the list (unparsed lines).
func unparsedProblems(docs string, items []printed, list map[string]entry) []string {
	parsed := map[string]int{}
	for _, it := range items {
		parsed[it.page]++
	}
	var out []string
	_ = filepath.WalkDir(docs, func(p string, d fs.DirEntry, e error) error {
		rel, _ := filepath.Rel(docs, p)
		if e != nil {
			return nil
		}
		if d.IsDir() {
			if rel == "generated" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".md") || strings.HasPrefix(d.Name(), "release-notes-") {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		inside, seen := false, 0
		var odd []string // the mentions the parser does not read as a command
		for _, l := range strings.Split(string(raw), "\n") {
			t := strings.TrimLeft(l, " \t")
			if strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
				inside = !inside
			} else if inside && mentioned(l) {
				seen++
				if !programWord.MatchString(strings.TrimSpace(l)) {
					odd = append(odd, clip(strings.TrimSpace(l)))
				}
			}
		}
		if declared := list["unparsed\t"+rel].exit; seen != parsed[rel]+declared {
			out = append(out, fmt.Sprintf("%s: %d lines inside fenced blocks hold prufyx as a command, %d are parsed and %d are declared as unparsed in the list: a form the parser does not read (~~~ fence, tab, sudo, VAR=x, a path before the name, cd x && ...) needs a line in the list\n  not parsed: %q", rel, seen, parsed[rel], declared, odd))
		}
		return nil
	})
	return out
}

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
	files := []string{listPath}
	_ = filepath.WalkDir(docs, func(p string, d fs.DirEntry, e error) error {
		rel, _ := filepath.Rel(docs, p)
		if e == nil && d.IsDir() && rel == "generated" {
			return filepath.SkipDir
		}
		if e == nil && !d.IsDir() && strings.HasSuffix(p, ".md") && !strings.HasPrefix(d.Name(), "release-notes-") {
			files = append(files, p)
		}
		return nil
	})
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
		switch {
		case clusterWord.MatchString(a) || flag == "--kubeconfig" || flag == "--context" || strings.HasSuffix(flag, "exec-risk"):
			return "talks to a cluster or reads a kubeconfig, which this check never does"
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
		if _, err := os.Stat(filepath.Join(dir, path)); err != nil {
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
	cmd.Dir = dir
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
	return outcome{exit: code, first: firstLine(stdout.String(), stderr.String())}
}

func firstLine(streams ...string) string {
	for _, s := range streams {
		for _, l := range strings.Split(s, "\n") {
			if strings.TrimSpace(l) != "" {
				return strings.TrimSpace(l)
			}
		}
	}
	return ""
}

// prepare creates the files the page gives, in dir: heredoc files of the
// earlier blocks and of the lines before the command, copies of repository
// examples, and the modes the page sets. Any other line is refused.
func prepare(cli, dir string, it printed) error {
	umask := os.FileMode(0o022)
	apply := func(lines []string, strict bool) error {
		for i := 0; i < len(lines); i++ {
			l := strings.TrimSpace(lines[i])
			f := strings.Fields(l)
			switch {
			case l == "" || strings.HasPrefix(l, "#"):
			case strings.HasPrefix(l, "cat > ") && strings.Contains(l, " <<'"):
				rest := strings.TrimPrefix(l, "cat > ")
				name, tag, _ := strings.Cut(rest, " <<'")
				tag = strings.TrimSuffix(tag, "'")
				var body []string
				i++
				for ; i < len(lines) && strings.TrimSpace(lines[i]) != tag && lines[i] != tag; i++ {
					body = append(body, lines[i])
				}
				if i >= len(lines) {
					return fmt.Errorf("heredoc %s is not closed", name)
				}
				if err := putFile(dir, name, []byte(strings.Join(body, "\n")+"\n"), 0o666&^umask); err != nil {
					return err
				}
			case len(f) == 2 && f[0] == "umask":
				v, err := strconv.ParseUint(f[1], 8, 32)
				if err != nil {
					return err
				}
				umask = os.FileMode(v)
			case len(f) >= 3 && f[0] == "chmod" && f[1] == "600":
				for _, name := range f[2:] {
					p, err := inside(dir, name)
					if err != nil {
						return err
					}
					if err := os.Chmod(p, 0o600); err != nil && strict {
						return fmt.Errorf("chmod %s: the page does not create that file with a heredoc", name)
					}
				}
			case len(f) == 3 && f[0] == "cp":
				src := strings.TrimPrefix(f[1], "cli/")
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
				if err := putFile(dir, f[2], raw, 0o666&^umask); err != nil {
					return err
				}
			case len(f) >= 2 && (f[0] == "cd" || (f[0] == "mkdir" && f[1] == "-p")) && strings.HasPrefix(f[len(f)-1], "/tmp/prufyx-quickstart"):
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
	return apply(it.prep, true)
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
