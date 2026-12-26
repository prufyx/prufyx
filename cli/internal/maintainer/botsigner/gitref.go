// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// The real RefSource. Every Fetch makes one fresh bare object store in a
// directory made for that request; IsAncestor and PinnedEqual read that store
// and nothing else. Git runs with a fixed environment and no configuration
// of the host, the user or the caller's repository.

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// RepositoryURL is the public repository the signer fetches from.
const RepositoryURL = "https://github.com/prufyx/prufyx.git"

const (
	gitTimeout   = 2 * time.Minute
	maxGitOutput = 4 << 20
	maxKeysBlob  = 1 << 20
	// maxTreeListing bounds the listing of every file of one commit.
	maxTreeListing = 32 << 20

	// DefaultFetchLimit bounds one whole Fetch: the store, the fetch and every
	// read after it.
	DefaultFetchLimit = 180 * time.Second
)

var (
	errGit       = errors.New("git source")
	gitSegmentRE = regexp.MustCompile(`^[A-Za-z0-9._][A-Za-z0-9._-]*$`)
)

// GitRefConfig configures the real RefSource.
type GitRefConfig struct {
	URL           string        // RepositoryURL in production; a local repository path in tests
	Git           string        // git executable
	SpoolRoot     string        // root-owned directory that holds the per-request stores
	KeysPath      string        // path of the approval key file in the tree
	OnboardingDir string        // directory of the batch files in the tree
	FetchLimit    time.Duration // zero: DefaultFetchLimit
	DropUID       bool
	Uid, Gid      uint32
}

// GitRefSource is the real RefSource: one fresh bare store per Fetch.
type GitRefSource struct {
	cfg  GitRefConfig
	mu   sync.Mutex
	root string // the directory of the current request, "" when there is no store
	// fetchCtx bounds the commands of a running Fetch; it is nil otherwise.
	fetchCtx context.Context
}

// NewGitRefSource returns the source; nothing is fetched yet.
func NewGitRefSource(cfg GitRefConfig) *GitRefSource { return &GitRefSource{cfg: cfg} }

// GitDir is the object store of the last Fetch ("" before the first, after a
// failed one and after Close).
func (g *GitRefSource) GitDir() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.root == "" {
		return ""
	}
	return filepath.Join(g.root, "git")
}

// Close removes the store.
func (g *GitRefSource) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.removeLocked()
}

func (g *GitRefSource) removeLocked() error {
	if g.root == "" {
		return nil
	}
	if err := os.RemoveAll(g.root); err != nil {
		return errGit
	}
	g.root = ""
	return nil
}

// literalPath accepts only a plain relative path of safe segments: no empty
// segment, no "." or "..", nothing git could take as an option, a pattern or
// a revision.
func literalPath(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == ".git" || !gitSegmentRE.MatchString(seg) {
			return false
		}
	}
	return true
}

func (g *GitRefSource) configOK() bool {
	c := g.cfg
	urlOK := c.URL != "" && !strings.HasPrefix(c.URL, "-") && !strings.ContainsAny(c.URL, " \t\r\n\x00") &&
		(strings.HasPrefix(c.URL, "https://") || filepath.IsAbs(c.URL))
	return urlOK && c.Git != "" && filepath.IsAbs(c.SpoolRoot) && literalPath(c.KeysPath) && literalPath(c.OnboardingDir)
}

// capBuf keeps at most limit bytes; more output is dropped and flagged.
type capBuf struct {
	b     bytes.Buffer
	limit int
	over  bool
}

func (c *capBuf) Write(p []byte) (int, error) {
	if c.b.Len()+len(p) > c.limit {
		c.over = true
		return len(p), nil
	}
	return c.b.Write(p)
}

// git runs one git command inside the request directory.
func (g *GitRefSource) git(root string, limit int, args ...string) ([]byte, error) {
	home := filepath.Join(root, "home")
	proto := "file"
	if strings.HasPrefix(g.cfg.URL, "https://") {
		proto = "https"
	}
	full := []string{
		"-c", "core.hooksPath=/dev/null",
		"-c", "credential.helper=",
		"-c", "core.fsmonitor=false",
		"-c", "http.followRedirects=false",
		"-c", "transfer.fsckObjects=true",
		"-c", "gc.auto=0",
		"-c", "protocol.allow=never",
		"-c", "protocol." + proto + ".allow=always",
	}
	full = append(full, args...)
	ctx := g.fetchCtx
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), gitTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, g.cfg.Git, full...)
	cmd.WaitDelay = 2 * time.Second
	cmd.Dir = home
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin",
		"HOME=" + home, "XDG_CONFIG_HOME=" + home, "TMPDIR=" + home,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=/bin/false", "GIT_ALLOW_PROTOCOL=" + proto,
		"GIT_OPTIONAL_LOCKS=0", "GIT_NO_REPLACE_OBJECTS=1", "LC_ALL=C",
	}
	out := &capBuf{limit: limit}
	cmd.Stdout = out
	if g.cfg.DropUID {
		if err := setCredentials(cmd, g.cfg.Uid, g.cfg.Gid); err != nil {
			return nil, errGit
		}
	}
	err := cmd.Run()
	if out.over {
		return nil, errGit
	}
	return out.b.Bytes(), err
}

// store runs a git command against the request's object store.
func (g *GitRefSource) store(root string, limit int, args ...string) ([]byte, error) {
	return g.git(root, limit, append([]string{"--git-dir=" + filepath.Join(root, "git")}, args...)...)
}

// commitOf resolves a ref or a full revision to the commit id it names.
func (g *GitRefSource) commitOf(root, name string) (string, error) {
	out, err := g.store(root, 128, "rev-parse", "--verify", "--quiet", "--end-of-options", name+"^{commit}")
	id := strings.TrimSpace(string(out))
	if err != nil || !hash40RE.MatchString(id) {
		return "", errGit
	}
	return id, nil
}

// entries lists a tree path: one "mode type sha" and the name per record.
func (g *GitRefSource) entries(root, rev, path string) ([][4]string, error) {
	out, err := g.store(root, maxGitOutput, "ls-tree", "-z", "--full-tree", rev, "--", path)
	if err != nil {
		return nil, errGit
	}
	var recs [][4]string
	for _, rec := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		if rec == "" {
			continue
		}
		meta, name, ok := strings.Cut(rec, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 3 || !hash40RE.MatchString(f[2]) {
			return nil, errGit
		}
		recs = append(recs, [4]string{f[0], f[1], f[2], name})
	}
	return recs, nil
}

// regularBlob returns "mode sha" of a pinned path: exactly one entry, a
// regular file. A path that is missing, a tree or a link is an error.
func (g *GitRefSource) regularBlob(root, rev, path string) (string, error) {
	recs, err := g.entries(root, rev, path)
	if err != nil || len(recs) != 1 {
		return "", errGit
	}
	e := recs[0]
	if e[3] != path || e[1] != "blob" || (e[0] != "100644" && e[0] != "100755") {
		return "", errGit
	}
	return e[0] + " " + e[2], nil
}

func (g *GitRefSource) batchNames(root, rev string) ([]string, error) {
	prefix := g.cfg.OnboardingDir + "/"
	recs, err := g.entries(root, rev, prefix)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, e := range recs {
		n := strings.TrimPrefix(e[3], prefix)
		if n == e[3] || !gitSegmentRE.MatchString(n) {
			return nil, errGit
		}
		names = append(names, n)
	}
	return names, nil
}

// lchown is the ownership change of a hand-over; it never follows a link.
var lchown = os.Lchown

// handOver gives the request directory and its home to the dropped uid. The
// inner directory goes first: while root is still owned by the caller, no
// process of the dropped uid can swap a link in below it.
func handOver(root, home string, uid, gid int) error {
	for _, d := range []string{home, root} {
		if err := lchown(d, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

func (g *GitRefSource) fetchInto(root, branch string) (Fetched, error) {
	home, store := filepath.Join(root, "home"), filepath.Join(root, "git")
	if err := os.Mkdir(home, 0o700); err != nil {
		return Fetched{}, errGit
	}
	if g.cfg.DropUID {
		if handOver(root, home, int(g.cfg.Uid), int(g.cfg.Gid)) != nil {
			return Fetched{}, errGit
		}
	}
	if _, err := g.git(root, 1<<16, "init", "--bare", "--quiet", "--template=", store); err != nil {
		return Fetched{}, errGit
	}
	// Only the main branch and the one batch branch are fetched, into fixed
	// refs; no pull request ref is ever asked for.
	if _, err := g.store(root, 1<<16, "fetch", "--quiet", "--no-tags", "--no-recurse-submodules", "--no-write-fetch-head", "--",
		g.cfg.URL, "refs/heads/main:refs/admission/base", "refs/heads/"+branch+":refs/admission/head"); err != nil {
		return Fetched{}, errGit
	}
	var f Fetched
	var err error
	if f.Base, err = g.commitOf(root, "refs/admission/base"); err != nil {
		return Fetched{}, err
	}
	if f.Head, err = g.commitOf(root, "refs/admission/head"); err != nil {
		return Fetched{}, err
	}
	keys, err := g.regularBlob(root, f.Base, g.cfg.KeysPath)
	if err != nil {
		return Fetched{}, err
	}
	_, sha, _ := strings.Cut(keys, " ")
	if f.KeysFile, err = g.store(root, maxKeysBlob, "cat-file", "blob", sha); err != nil {
		return Fetched{}, errGit
	}
	if f.BaseBatchFiles, err = g.batchNames(root, f.Base); err != nil {
		return Fetched{}, err
	}
	if f.HeadBatchFiles, err = g.batchNames(root, f.Head); err != nil {
		return Fetched{}, err
	}
	return f, nil
}

// Fetch removes the previous store, makes a fresh one and fills it from the
// main branch and the named batch branch. A failure leaves no store.
func (g *GitRefSource) Fetch(branch string) (Fetched, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.removeLocked(); err != nil {
		return Fetched{}, err
	}
	if !branchRE.MatchString(branch) || !g.configOK() {
		return Fetched{}, errGit
	}
	root, err := os.MkdirTemp(g.cfg.SpoolRoot, "req-")
	if err != nil {
		return Fetched{}, errGit
	}
	limit := g.cfg.FetchLimit
	if limit <= 0 {
		limit = DefaultFetchLimit
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	g.fetchCtx = ctx
	defer func() { g.fetchCtx = nil }()
	f, err := g.fetchInto(root, branch)
	if err != nil {
		os.RemoveAll(root)
		return Fetched{}, errGit
	}
	g.root = root
	return f, nil
}

// IsAncestor reports whether commit rev is an ancestor of commit of, in the
// store of the last Fetch. Both must be full lowercase revisions.
func (g *GitRefSource) IsAncestor(rev, of string) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.root == "" || !hash40RE.MatchString(rev) || !hash40RE.MatchString(of) {
		return false, errGit
	}
	for _, r := range []string{rev, of} {
		if id, err := g.commitOf(g.root, r); err != nil || id != r {
			return false, errGit
		}
	}
	_, err := g.store(g.root, 1<<10, "merge-base", "--is-ancestor", rev, of)
	var ee *exec.ExitError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &ee) && ee.ExitCode() == 1:
		return false, nil
	}
	return false, errGit
}

// pinnedFiles is every pinned file of a commit, "mode sha" by path, read from
// the listing of the whole tree. A pinned entry that is not a regular file, a
// listing over its bound and a missing required file are errors.
func (g *GitRefSource) pinnedFiles(root, rev string) (map[string]string, error) {
	out, err := g.store(root, maxTreeListing, "ls-tree", "-r", "-z", "--full-tree", rev)
	if err != nil {
		return nil, errGit
	}
	files := map[string]string{}
	for _, rec := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		meta, name, ok := strings.Cut(rec, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 3 || !hash40RE.MatchString(f[2]) {
			return nil, errGit
		}
		if !Pinned(name) {
			continue
		}
		if f[1] != "blob" || (f[0] != "100644" && f[0] != "100755") {
			return nil, errGit
		}
		files[name] = f[0] + " " + f[2]
	}
	for _, p := range pinnedRequired {
		if _, ok := files[p]; !ok {
			return nil, errGit
		}
	}
	return files, nil
}

// PinnedEqual reports whether both commits hold the same set of pinned files,
// each with the same mode and content.
func (g *GitRefSource) PinnedEqual(revA, revB string) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.root == "" || !hash40RE.MatchString(revA) || !hash40RE.MatchString(revB) {
		return false, errGit
	}
	var files [2]map[string]string
	for i, r := range []string{revA, revB} {
		if id, err := g.commitOf(g.root, r); err != nil || id != r {
			return false, errGit
		}
		var err error
		if files[i], err = g.pinnedFiles(g.root, r); err != nil {
			return false, err
		}
	}
	return maps.Equal(files[0], files[1]), nil
}
