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

var update = flag.Bool("update-printed-list", false, "rewrite printed_commands.list from the pages and the program")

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
	items := collect(t, filepath.Join(cli, "docs"))
	listPath := "printed_commands.list"
	if *update {
		writeList(t, cli, listPath, items)
		return
	}
	list := readList(t, listPath)

	seen := map[string]bool{}
	for _, it := range items {
		seen[it.key] = true
		if _, ok := list[it.key]; !ok {
			t.Errorf("%s:%d prints a command that is neither run nor skipped in %s:\n  %s", it.page, it.line, listPath, it.command)
		}
	}
	for key, e := range list {
		if !seen[key] {
			t.Errorf("%s lists a command no page prints any more (%s): %s", listPath, e.page, e.cmd)
		}
	}
	var runs []printed
	for _, it := range items {
		if list[it.key].verb == "run" {
			runs = append(runs, it)
		}
	}
	listed := 0
	for _, e := range list {
		if e.verb == "run" {
			listed++
		}
	}
	if listed < 20 {
		t.Fatalf("only %d commands are run; the list must keep the examples that can be run", listed)
	}
	program := build(t, cli)
	gate := make(chan struct{}, max(2, runtime.NumCPU()))
	var wg sync.WaitGroup
	var mu sync.Mutex
	var failures []string
	for _, it := range runs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			gate <- struct{}{}
			defer func() { <-gate }()
			e := list[it.key]
			got := execute(t, cli, program, it)
			if msg := compare(it, e, got); msg != "" {
				mu.Lock()
				failures = append(failures, msg)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sort.Strings(failures)
	for _, f := range failures {
		t.Error(f)
	}
}

type outcome struct {
	err   string
	exit  int
	first string
}

func compare(it printed, e entry, got outcome) string {
	if got.err != "" {
		return fmt.Sprintf("%s:%d cannot run as printed: %s\n  %s", it.page, it.line, got.err, it.command)
	}
	if got.exit != e.exit {
		return fmt.Sprintf("%s:%d exit %d, the list says %d (first line: %q)\n  %s", it.page, it.line, got.exit, e.exit, got.first, it.command)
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
}

func parsePage(page string, lines []string) []printed {
	var blocks []block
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
		blocks = append(blocks, block{tag: tag, start: i + 1, body: lines[i+1 : min(end, len(lines))]})
		i = end
	}
	var out []printed
	var earlier []string
	for bi, b := range blocks {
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
			it := printed{page: page, line: b.start + start + 1, prep: append([]string(nil), prep...), earlier: append([]string(nil), earlier...)}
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
	if next.tag != "" {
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
	out := map[string]entry{}
	for n, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		bad := func(why string) { t.Fatalf("%s:%d: %s", name, n+1, why) }
		if len(f) != 5 {
			bad("want 5 tab-separated fields: verb, exit or reason, note, page, command")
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
	return out
}

func writeList(t *testing.T, cli, name string, items []printed) {
	t.Helper()
	program := build(t, cli)
	var b strings.Builder
	b.WriteString("# Every `prufyx` command printed in cli/docs, run or skipped.\n")
	b.WriteString("# Fields (tab separated): run<TAB>promised exit code<TAB>empty or \"no first-line check: reason\"<TAB>page<TAB>command\n")
	b.WriteString("#                         skip<TAB>reason in words<TAB>empty<TAB>page<TAB>command\n")
	old := map[string]entry{}
	if _, err := os.Stat(name); err == nil {
		old = readList(t, name)
	}
	done := map[string]bool{}
	for _, it := range items {
		if done[it.key] {
			continue
		}
		done[it.key] = true
		// A skip written by hand ("by hand: reason") is kept.
		if o, ok := old[it.key]; ok && o.verb == "skip" && strings.HasPrefix(o.reason, "by hand: ") {
			fmt.Fprintf(&b, "skip\t%s\t\t%s\t%s\n", o.reason, it.page, it.command)
			continue
		}
		if why := cannotRun(it); why != "" {
			fmt.Fprintf(&b, "skip\t%s\t\t%s\t%s\n", why, it.page, it.command)
			continue
		}
		got := execute(t, cli, program, it)
		switch {
		case got.err != "":
			fmt.Fprintf(&b, "skip\t%s\t\t%s\t%s\n", got.err, it.page, it.command)
		case it.answer != "" && got.first != it.answer:
			fmt.Fprintf(&b, "run\t%d\tno first-line check: the page prints %q, the program prints %q\t%s\t%s\n", got.exit, clip(it.answer), clip(got.first), it.page, it.command)
		default:
			fmt.Fprintf(&b, "run\t%d\t\t%s\t%s\n", got.exit, it.page, it.command)
		}
	}
	if err := os.WriteFile(name, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func clip(s string) string {
	if len(s) > 70 {
		return s[:70] + "..."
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
		if strings.HasPrefix(a, "/") || strings.Contains(a, "..") || strings.Contains(a, "=/") {
			return "names a path outside its own folder"
		}
	}
	return ""
}

// ---- running ----

func execute(t *testing.T, cli, program string, it printed) outcome {
	t.Helper()
	if why := cannotRun(it); why != "" {
		return outcome{err: "refused to run: " + why}
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		return outcome{err: err.Error()}
	}
	if err := prepare(cli, dir, it); err != nil {
		return outcome{err: "the page does not give the input in a form the check can create: " + err.Error()}
	}
	for _, a := range it.args {
		if fileLike.MatchString(a) {
			if _, err := os.Stat(filepath.Join(dir, a)); err != nil {
				return outcome{err: "the page does not give the input file " + a}
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, it.args...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "TZ=UTC", "LC_ALL=C", "TMPDIR=" + dir}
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
