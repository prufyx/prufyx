// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Confirming a batch signature beforehand. "approval sign --onboarding" and
// "--batch" ask the owner to type the batch id on the terminal. An owner who
// has already said yes to one commit may give the id and that commit on the
// command line instead. The answer is then bound to the head: the head
// directory must be a git checkout of exactly that commit and hold exactly its
// files. Anything else refuses; it never falls back to the question.

const (
	confirmIDFlag   = "confirm-batch-id"
	confirmHeadFlag = "confirm-head"
)

var (
	errConfirmPair  = errors.New("--confirm-batch-id and --confirm-head are given together: both or neither")
	errConfirmOwner = errors.New("--confirm-batch-id and --confirm-head are for owner identities only")
)

type confirmFlags struct{ batchID, head string }

func (c *confirmFlags) register(f *flag.FlagSet) {
	f.StringVar(&c.batchID, confirmIDFlag, "", "confirm beforehand: the batch id (with --confirm-head)")
	f.StringVar(&c.head, confirmHeadFlag, "", "confirm beforehand: the commit --head is checked out at (with --confirm-batch-id)")
}

// given reports whether the command line confirms beforehand. An empty value
// counts as given, so it is refused and not read as absent.
func (c *confirmFlags) given(f *flag.FlagSet) (bool, error) {
	set := map[string]bool{}
	f.Visit(func(v *flag.Flag) { set[v.Name] = true })
	if set[confirmIDFlag] != set[confirmHeadFlag] {
		return false, errConfirmPair
	}
	return set[confirmIDFlag], nil
}

// check refuses a confirmation that is not an owner's, names another batch or
// does not match the head checkout. It reads no key and writes nothing.
func (c *confirmFlags) check(keys ApprovalKeys, identity, batchID, headDir string) error {
	if keys.isBot(identity) || !keys.isOwner(identity) {
		return errConfirmOwner
	}
	if c.batchID != batchID {
		return errors.New("--confirm-batch-id is not the batch id being signed")
	}
	return checkoutHolds(headDir, c.head)
}

// line is the statement printed in place of the question.
func (c *confirmFlags) line() string { return "confirmed beforehand for head " + c.head }

// checkoutHolds refuses dir unless it is the top of a git checkout whose HEAD
// is commit and whose index and files are exactly that commit's. The files are
// compared byte for byte with the commit's blobs, not through "git status":
// ignore rules, index flags, attributes and the repository's own configuration
// cannot hide a difference. Empty directories are not files and are not seen.
func checkoutHolds(dir, commit string) error {
	if !shaRE.MatchString(commit) {
		return errors.New("--confirm-head must be a full 40-hex commit id in lower case")
	}
	notCheckout := errors.New("--head is not a git checkout; --confirm-head needs one")
	root, err := os.Lstat(dir)
	if err != nil || !root.IsDir() {
		return notCheckout
	}
	if _, err := os.Lstat(filepath.Join(dir, ".git")); err != nil {
		return notCheckout
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	top, err := checkoutGit(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return notCheckout
	}
	topInfo, err := os.Stat(strings.TrimSuffix(string(top), "\n"))
	if err != nil || !os.SameFile(topInfo, root) {
		return notCheckout
	}
	head, err := checkoutGit(ctx, dir, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return notCheckout
	}
	if got := strings.TrimSuffix(string(head), "\n"); got != commit {
		return fmt.Errorf("the HEAD of --head is %s, not --confirm-head", logSafe(got))
	}
	if _, err := checkoutGit(ctx, dir, "diff-index", "--cached", "--quiet", commit, "--"); err != nil {
		return errors.New("--head is not clean: the index differs from --confirm-head")
	}
	listing, err := checkoutGit(ctx, dir, "ls-tree", "-r", "-z", "-l", "--full-tree", commit)
	if err != nil {
		return fmt.Errorf("--head: the commit cannot be listed: %w", err)
	}
	entries, err := parseLsTree(listing)
	if err != nil {
		return fmt.Errorf("--head: %w", err)
	}
	return filesMatch(dir, entries)
}

// filesMatch refuses dir unless its files, but for the top-level .git, are
// exactly the entries: none added, none missing, the same bytes and modes.
func filesMatch(dir string, entries []treeEntry) error {
	want := make(map[string]treeEntry, len(entries))
	for _, e := range entries {
		want[e.path] = e
	}
	seen := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == ".git" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		differs := fmt.Errorf("--head is not clean: %s differs from --confirm-head", logSafe(rel))
		e, ok := want[rel]
		if !ok {
			return differs
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		var raw []byte
		switch {
		case info.Mode().IsRegular():
			mode := "100644"
			if info.Mode().Perm()&0o100 != 0 {
				mode = "100755"
			}
			if e.mode != mode || info.Size() != e.size {
				return differs
			}
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			raw, err = io.ReadAll(io.LimitReader(f, e.size+1))
			f.Close()
			if err != nil {
				return err
			}
		case info.Mode()&os.ModeSymlink != 0 && e.mode == "120000":
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			raw = []byte(target)
		default:
			return differs
		}
		if gitBlobID(raw) != e.object {
			return differs
		}
		seen++
		return nil
	})
	if err != nil {
		return err
	}
	if seen != len(want) {
		return fmt.Errorf("--head is not clean: %d files of --confirm-head are missing", len(want)-seen)
	}
	return nil
}

// checkoutGit runs git on a checkout with no system or global configuration,
// no inherited git variables, no hooks, no monitor and no network.
func checkoutGit(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{
		"-C", dir, "--no-replace-objects", "--no-optional-locks",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "protocol.allow=never",
	}, args...)...)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + os.TempDir(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_TERMINAL_PROMPT=0",
		"LC_ALL=C",
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git: %v: %s", err, logSafe(stderr.String()))
	}
	return out, nil
}
