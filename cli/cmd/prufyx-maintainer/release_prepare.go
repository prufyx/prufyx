// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
	"github.com/prufyx/prufyx/cli/internal/maintainer/releasedocs"
	"github.com/prufyx/prufyx/cli/internal/maintainer/releasenotes"
)

const releasePrepareUsage = "release-prepare: usage: prufyx-maintainer release-prepare --repo DIR --version vX.Y.Z[-PRE] --previous vX.Y.Z[-PRE] --date YYYY-MM-DD"

const (
	prepareChangelog  = "CHANGELOG.md"
	prepareFragments  = "changelog.d"
	prepareAssembler  = "scripts/changelog-assemble.sh"
	prepareUnreleased = "## [Unreleased]"
	prepareMaxFile    = 16 << 20
)

var prepareVersion = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z][0-9A-Za-z-]*(\.[0-9A-Za-z-]+)*)?$`)

// releasePrepare is one run: the validated options and the tree.
type releasePrepare struct {
	root, version, previous, date string
	notes                         string // repository path of the notes file
}

func refusePrepare(format string, args ...any) error {
	return &commandError{code: 2, message: "release-prepare: " + fmt.Sprintf(format, args...)}
}

// runReleasePrepare writes everything of a release cut that a machine can
// write: the release notes file, the generated blocks, the assembled and
// renamed CHANGELOG entry. It creates no commit, tag or signature, reads no
// network and writes inside the repository only. It refuses on doubt, and a
// run that fails leaves the tree as it found it.
func runReleasePrepare(args []string, stdout io.Writer) (err error) {
	flags := flag.NewFlagSet("release-prepare", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	repo := flags.String("repo", "", "repository root (the top level of a clean git work tree with its tags)")
	version := flags.String("version", "", "tag to be released")
	previous := flags.String("previous", "", "tag of the previous release")
	date := flags.String("date", "", "release date, YYYY-MM-DD")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || *repo == "" {
		return refusePrepare("bad options\n%s", releasePrepareUsage)
	}
	if !prepareVersion.MatchString(*version) || !prepareVersion.MatchString(*previous) || *version == *previous {
		return refusePrepare("--version and --previous must be two different v-prefixed semantic versions\n%s", releasePrepareUsage)
	}
	if _, err := time.Parse("2006-01-02", *date); err != nil {
		return refusePrepare("--date must be a date, YYYY-MM-DD\n%s", releasePrepareUsage)
	}
	abs, err := filepath.Abs(*repo)
	if err == nil {
		abs, err = filepath.EvalSymlinks(abs)
	}
	if err != nil {
		return refusePrepare("--repo is unusable: %v", err)
	}
	restoreEnv, err := hardenGitEnv()
	if err != nil {
		return refusePrepare("cannot clean the git environment: %v", err)
	}
	defer restoreEnv()

	p := &releasePrepare{root: abs, version: *version, previous: *previous, date: *date, notes: "cli/docs/release-notes-" + *version + ".md"}
	changelog, previousSha, err := p.preconditions()
	if err != nil {
		return err
	}

	saved, err := p.snapshot()
	if err != nil {
		return refusePrepare("%v", err)
	}
	done := false
	defer func() {
		if done {
			return
		}
		if rerr := saved.restore(); rerr != nil {
			err = errors.Join(err, rerr)
			var ce *commandError
			if errors.As(err, &ce) {
				ce.message += "\nrelease-prepare: " + rerr.Error()
			}
		}
	}()

	if err := p.write(changelog, stdout); err != nil {
		return err
	}
	done = true

	fmt.Fprintf(stdout, "release-prepare: prepared %s after %s\n", p.version, p.previous)
	for _, rel := range saved.changed() {
		fmt.Fprintf(stdout, "  changed %s\n", rel)
	}
	fmt.Fprintf(stdout, "previous counts sha256 (--previous-counts-sha256): %s\n", previousSha)
	fmt.Fprintf(stdout, `left to do by hand:
  1. write the text above the markers of %s
  2. name %s in the README.md status line (the release and cut checks require it)
  3. check the rules.json revision labels and run release-freshness
  4. review the diff, commit and open the cut pull request
  5. after the merge: the checks, the tag and the approval of cli/docs/releasing.md
`, p.notes, p.version)
	return nil
}

func (p *releasePrepare) path(rel string) string {
	return filepath.Join(p.root, filepath.FromSlash(rel))
}

// git runs one local git command in the tree; the environment is hardened by
// the caller.
func (p *releasePrepare) git(args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", p.root}, args...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %v: %s", args[0], err, strings.TrimSpace(errb.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

// read returns a regular file that no symbolic link leads to.
func (p *releasePrepare) read(rel string) ([]byte, os.FileMode, error) {
	path := p.path(rel)
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", rel, err)
	}
	st, err := os.Lstat(path)
	if err != nil {
		return nil, 0, fmt.Errorf("%s: %w", rel, err)
	}
	if dir != filepath.Dir(path) || !st.Mode().IsRegular() || st.Size() > prepareMaxFile {
		return nil, 0, fmt.Errorf("%s is not a regular file of bounded size in the tree", rel)
	}
	data, err := os.ReadFile(path)
	return data, st.Mode().Perm(), err
}

// absent reports whether rel does not exist. Its directory must be in the tree
// with no symbolic link on the way, so that creating the file stays inside.
func (p *releasePrepare) absent(rel string) (bool, error) {
	path := p.path(rel)
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil || dir != filepath.Dir(path) {
		return false, fmt.Errorf("%s: its directory is missing or is reached through a symbolic link", rel)
	}
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return true, nil
	} else if err != nil {
		return false, fmt.Errorf("%s: %w", rel, err)
	}
	return false, nil
}

// preconditions refuses every doubtful state before anything is written. It
// returns the CHANGELOG as it is and the sha256 of the previous counts file.
func (p *releasePrepare) preconditions() (changelog, previousSha string, err error) {
	top, err := p.git("rev-parse", "--show-toplevel")
	if err == nil {
		top, err = filepath.EvalSymlinks(top)
	}
	if err != nil || top != p.root {
		return "", "", refusePrepare("--repo is not the top level of a git work tree")
	}
	tags, err := p.git("for-each-ref", "--format=%(refname:strip=2)", "refs/tags")
	if err != nil {
		return "", "", refusePrepare("cannot list the tags: %v", err)
	}
	have := strings.Split(tags, "\n")
	if slices.Contains(have, p.version) {
		return "", "", refusePrepare("%s is already tagged", p.version)
	}
	if !slices.Contains(have, p.previous) {
		return "", "", refusePrepare("the previous tag %s is not in this repository (git fetch --tags)", p.previous)
	}
	if absent, err := p.absent(p.notes); err != nil {
		return "", "", refusePrepare("%v", err)
	} else if !absent {
		return "", "", refusePrepare("%s already exists; this release was prepared or started by hand", p.notes)
	}
	raw, _, err := p.read(prepareChangelog)
	if err != nil {
		return "", "", refusePrepare("%v", err)
	}
	changelog = string(raw)
	if err := p.checkChangelog(changelog); err != nil {
		return "", "", err
	}
	counts, err := releasenotes.GitTree{Repo: p.root, Rev: "refs/tags/" + p.previous}.Read(releasenotes.CountsPath)
	if err != nil {
		return "", "", refusePrepare("the previous tag %s has no readable counts file %s: %v", p.previous, releasenotes.CountsPath, err)
	}
	status, err := p.git("status", "--porcelain", "--untracked-files=all")
	if err != nil || status != "" {
		return "", "", refusePrepare("the work tree is not clean; commit or remove the changes first")
	}
	if _, _, err := p.read(prepareAssembler); err != nil {
		return "", "", refusePrepare("%v", err)
	}
	if out, err := p.assemble("", "--check"); err != nil {
		return "", "", refusePrepare("changelog.d is not valid: %s", out)
	}
	return changelog, releasenotes.Sum256Hex(counts), nil
}

// checkChangelog requires [Unreleased] to be the first entry, with one empty
// marker pair, directly followed by the entry of the previous release.
func (p *releasePrepare) checkChangelog(doc string) error {
	if strings.Contains(doc, "\r") {
		return refusePrepare("CHANGELOG.md has carriage returns")
	}
	version, previous := strings.TrimPrefix(p.version, "v"), strings.TrimPrefix(p.previous, "v")
	var headings []int
	lines := strings.Split(doc, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "## ") {
			headings = append(headings, i)
		}
		if strings.HasPrefix(l, "## ["+version+"]") {
			return refusePrepare("CHANGELOG.md already has a [%s] heading", version)
		}
	}
	if len(headings) < 2 || lines[headings[0]] != prepareUnreleased {
		return refusePrepare("CHANGELOG.md must start its entries with %q, followed by the previous release", prepareUnreleased)
	}
	if !strings.HasPrefix(lines[headings[1]], "## ["+previous+"] - ") {
		return refusePrepare("the last released entry of CHANGELOG.md is %q, not [%s]", lines[headings[1]], previous)
	}
	begin, end, marks := -1, -1, 0
	for i := headings[0]; i < headings[1]; i++ {
		switch strings.TrimRight(lines[i], " ") {
		case releasenotes.MarkerBegin:
			if lines[i] == releasenotes.MarkerBegin {
				begin = i
			}
			marks++
		case releasenotes.MarkerEnd:
			if lines[i] == releasenotes.MarkerEnd {
				end = i
			}
			marks++
		}
	}
	if marks != 2 || begin < 0 || end < begin || strings.TrimSpace(strings.Join(lines[begin+1:end], "")) != "" {
		return refusePrepare("CHANGELOG.md [Unreleased] must hold exactly one empty release-notes marker pair")
	}
	return nil
}

// assemble runs the repository's own changelog script. tmp, when set, is the
// temporary directory of the script, so that it writes inside the tree.
func (p *releasePrepare) assemble(tmp string, args ...string) (string, error) {
	cmd := exec.Command("sh", append([]string{p.path(prepareAssembler)}, args...)...)
	cmd.Dir = p.root
	cmd.Env = os.Environ()
	if tmp != "" {
		cmd.Env = append(cmd.Env, "TMPDIR="+tmp)
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// write does the four steps; the caller restores the tree when it fails.
func (p *releasePrepare) write(before string, stdout io.Writer) error {
	_, mode, err := p.read(prepareChangelog)
	if err != nil {
		return refusePrepare("%v", err)
	}
	tmp, err := os.MkdirTemp(p.root, ".release-prepare-*")
	if err != nil {
		return refusePrepare("%v", err)
	}
	out, err := p.assemble(tmp)
	if rerr := os.RemoveAll(tmp); rerr != nil {
		return refusePrepare("%v", rerr)
	}
	if err != nil {
		return refusePrepare("%s failed: %s", prepareAssembler, out)
	}
	assembled, _, err := p.read(prepareChangelog)
	if err != nil {
		return refusePrepare("%v", err)
	}
	// The assembler must not have touched a released entry.
	released := before[strings.Index(before, "\n## ["+strings.TrimPrefix(p.previous, "v")+"]"):]
	if !strings.HasSuffix(string(assembled), released) {
		return refusePrepare("%s changed a released entry", prepareAssembler)
	}
	renamed, err := renameUnreleased(strings.TrimSuffix(string(assembled), released), strings.TrimPrefix(p.version, "v"), p.date)
	if err != nil {
		return refusePrepare("CHANGELOG.md: %v", err)
	}
	if err := writePrepared(p.path(prepareChangelog), []byte(renamed+released), mode); err != nil {
		return refusePrepare("%v", err)
	}
	if err := writePrepared(p.path(p.notes), []byte(p.skeleton()), 0o644); err != nil {
		return refusePrepare("%v", err)
	}

	_, err = releasedocs.Regen(releasedocs.RegenOptions{Root: p.root, Mode: releasedocs.ModeUnreleased, ReleaseBlocks: true})
	var refused *releasedocs.RegenError
	if errors.As(err, &refused) {
		return &commandError{code: refused.Code, message: fmt.Sprintf("release-prepare: [%d] %v", refused.Code, err), err: err}
	}
	if err != nil {
		return refusePrepare("%v", err)
	}
	res, err := releasedocs.Check(releasedocs.Options{Root: p.root, Mode: releasedocs.ModeUnreleased})
	if err != nil {
		return refusePrepare("%v", err)
	}
	for _, n := range res.Notices {
		fmt.Fprintln(stdout, n)
	}
	if code := res.ExitCode(); code != 0 {
		var b strings.Builder
		b.WriteString("release-prepare: the prepared tree fails release-docs check; nothing is kept")
		for _, f := range res.Findings {
			fmt.Fprintf(&b, "\nrelease-prepare: [%d] %s", f.Code, f.Msg)
		}
		return &commandError{code: code, message: b.String()}
	}
	return nil
}

// skeleton is the notes file before regeneration. The "Changes from" line only
// tells the generator which previous tag to compare with; it replaces it.
func (p *releasePrepare) skeleton() string {
	kind := "release"
	if strings.Contains(p.version, "-") {
		kind = "prerelease"
	}
	return fmt.Sprintf(`# Prufyx Community %s

This %s is for testing. A passing
claim covers only the rules and declared inputs evaluated; it does not establish
that a whole upgrade is safe.

## Changes

- To be written before the cut pull request.

## Known limitations

- To be written before the cut pull request.

%s

Changes from `+"`%s`"+` to `+"`%s`"+`, computed by `+"`prufyx-maintainer release-notes`"+`.

%s
`, p.version, kind, releasenotes.MarkerBegin, p.previous, p.version, releasenotes.MarkerEnd)
}

// renameUnreleased turns head, the CHANGELOG up to the previous release, into
// an empty [Unreleased] entry followed by the entry of the version.
func renameUnreleased(head, version, date string) (string, error) {
	intro, body, found := strings.Cut(head, "\n"+prepareUnreleased+"\n")
	if !found {
		return "", errors.New("the [Unreleased] heading is gone")
	}
	block, text, found := strings.Cut(body, releasenotes.MarkerEnd+"\n")
	if !found {
		return "", errors.New("the release-notes end marker is gone")
	}
	merged, err := mergeHeadings(text)
	if err != nil {
		return "", err
	}
	empty := releasenotes.MarkerBegin + "\n\n" + releasenotes.MarkerEnd + "\n"
	return intro + "\n" + prepareUnreleased + "\n\n" + empty + "\n## [" + version + "] - " + date + "\n" +
		block + releasenotes.MarkerEnd + "\n" + merged, nil
}

// mergeHeadings joins the text of equal "### " headings of one entry, in the
// order of their first appearance. Text without a repeated heading is kept
// byte for byte.
func mergeHeadings(text string) (string, error) {
	type section struct {
		heading string
		parts   []string
	}
	var preamble, current []string
	var sections []*section
	var open *section
	repeated, fence := false, ""
	flush := func() {
		if open != nil {
			if s := strings.Trim(strings.Join(current, "\n"), "\n"); s != "" {
				open.parts = append(open.parts, s)
			}
		}
		current = nil
	}
	for _, l := range strings.Split(text, "\n") {
		fence = nextFence(fence, l)
		if fence == "" && strings.HasPrefix(l, "### ") {
			flush()
			heading := strings.TrimRight(l, " ")
			i := slices.IndexFunc(sections, func(s *section) bool { return s.heading == heading })
			if i < 0 {
				sections = append(sections, &section{heading: heading})
				i = len(sections) - 1
			} else {
				repeated = true
			}
			open = sections[i]
			continue
		}
		if open == nil {
			preamble = append(preamble, l)
		} else {
			current = append(current, l)
		}
	}
	flush()
	if fence != "" {
		return "", errors.New("a code fence is not closed")
	}
	if !repeated {
		return text, nil
	}
	var b strings.Builder
	if s := strings.Trim(strings.Join(preamble, "\n"), "\n"); s != "" {
		b.WriteString("\n" + s + "\n")
	}
	for _, s := range sections {
		b.WriteString("\n" + s.heading + "\n\n")
		for i, part := range s.parts {
			if i > 0 {
				b.WriteString("\n")
				if !strings.HasPrefix(part, "- ") {
					b.WriteString("\n")
				}
			}
			b.WriteString(part)
		}
		b.WriteString("\n")
	}
	return b.String(), nil
}

// nextFence returns the code fence that is open after line, given the one open
// before it ("" for none). A fence is three or more backticks or tildes; only
// a run of the same character, at least as long and alone on its line, closes
// it.
func nextFence(open, line string) string {
	t := strings.TrimLeft(line, " ")
	if t == "" || (t[0] != '`' && t[0] != '~') {
		return open
	}
	rest := strings.TrimLeft(t, t[:1])
	run := t[:len(t)-len(rest)]
	switch {
	case open == "":
		// A backtick after the run makes it inline code, not a fence.
		if len(run) < 3 || (t[0] == '`' && strings.Contains(rest, "`")) {
			return ""
		}
		return run
	case strings.HasPrefix(run, open) && strings.TrimSpace(rest) == "":
		return ""
	}
	return open
}

func releasePrepareBlockPaths() []string {
	var out []string
	for _, g := range knowledgegate.DefaultLayout().GeneratedBlocks {
		out = append(out, g.Path)
	}
	return out
}

// preparedFiles remembers every file a run may write or delete.
type preparedFiles struct {
	p     *releasePrepare
	files map[string]*preparedFile
}

type preparedFile struct {
	data   []byte
	mode   os.FileMode
	exists bool
}

func (p *releasePrepare) snapshot() (*preparedFiles, error) {
	rels := append(releasePrepareBlockPaths(), releasenotes.CountsPath, prepareChangelog, p.notes)
	entries, err := os.ReadDir(p.path(prepareFragments))
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".md") && e.Name() != "README.md" {
			rels = append(rels, prepareFragments+"/"+e.Name())
		}
	}
	s := &preparedFiles{p: p, files: map[string]*preparedFile{}}
	for _, rel := range rels {
		absent, err := p.absent(rel)
		if err != nil {
			return nil, err
		}
		if absent {
			s.files[rel] = &preparedFile{}
			continue
		}
		data, mode, err := p.read(rel)
		if err != nil {
			return nil, err
		}
		s.files[rel] = &preparedFile{data: data, mode: mode, exists: true}
	}
	return s, nil
}

func (s *preparedFiles) differs(rel string) bool {
	f := s.files[rel]
	if absent, err := s.p.absent(rel); err != nil {
		return true
	} else if absent {
		return f.exists
	}
	data, mode, err := s.p.read(rel)
	return err != nil || !f.exists || mode != f.mode || !bytes.Equal(data, f.data)
}

func (s *preparedFiles) changed() []string {
	var out []string
	for rel := range s.files {
		if s.differs(rel) {
			out = append(out, rel)
		}
	}
	slices.Sort(out)
	return out
}

// restore puts every changed file back and names those it could not.
func (s *preparedFiles) restore() error {
	var failed []string
	for _, rel := range s.changed() {
		f := s.files[rel]
		// Nothing is written through a directory that became a link.
		_, err := s.p.absent(rel)
		if err != nil {
		} else if f.exists {
			err = writePrepared(s.p.path(rel), f.data, f.mode)
		} else {
			err = os.Remove(s.p.path(rel))
		}
		if err != nil {
			failed = append(failed, rel+" ("+err.Error()+")")
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("restore failed, these files are NOT restored: %s", strings.Join(failed, ", "))
	}
	return nil
}

// writePrepared replaces path through a temporary file and a rename.
func writePrepared(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".release-prepare-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(data)
	err = errors.Join(err, f.Close())
	if err == nil {
		err = os.Chmod(tmp, mode)
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}
