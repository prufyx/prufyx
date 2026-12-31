// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// The real sides of the seams: the GitHub REST API read with the job's token,
// the job's checkout and the artifact of the admit job. Nothing is retried; an
// answer that is not the expected one is an error.

import (
	"crypto/sha1" // git names a blob by it; used only to hold an answer to its name
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	apiHost     = "https://api.github.com"
	apiTimeout  = 30 * time.Second
	maxAPIBytes = 8 << 20
)

var errAPI = errors.New("repository read")

// GitHub is the API over HTTPS.
type GitHub struct {
	base, token string
	client      *http.Client
}

// NewGitHub returns the client of api.github.com. It follows no redirect.
func NewGitHub(token string) *GitHub {
	return &GitHub{base: apiHost, token: token, client: &http.Client{
		Timeout:       apiTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (g *GitHub) get(path string, v any) error {
	if g.token == "" {
		return errAPI
	}
	req, err := http.NewRequest(http.MethodGet, g.base+"/repos/"+Repository+"/"+path, nil)
	if err != nil {
		return errAPI
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+g.token)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := g.client.Do(req)
	if err != nil {
		return errAPI
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIBytes+1))
	if err != nil || resp.StatusCode != http.StatusOK || len(raw) > maxAPIBytes || json.Unmarshal(raw, v) != nil {
		return errAPI
	}
	return nil
}

// BranchCommit is the commit of exactly this branch.
func (g *GitHub) BranchCommit(branch string) (string, error) {
	var ref struct {
		Ref    string `json:"ref"`
		Object struct {
			Type string `json:"type"`
			SHA  string `json:"sha"`
		} `json:"object"`
	}
	if err := g.get("git/ref/heads/"+branch, &ref); err != nil {
		return "", err
	}
	if ref.Ref != "refs/heads/"+branch || ref.Object.Type != "commit" || !hash40RE.MatchString(ref.Object.SHA) {
		return "", errAPI
	}
	return ref.Object.SHA, nil
}

// CommitTree is the tree of a commit.
func (g *GitHub) CommitTree(commit string) (string, error) {
	var c struct {
		SHA  string `json:"sha"`
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if !hash40RE.MatchString(commit) {
		return "", errAPI
	}
	if err := g.get("git/commits/"+commit, &c); err != nil {
		return "", err
	}
	if c.SHA != commit || !hash40RE.MatchString(c.Tree.SHA) {
		return "", errAPI
	}
	return c.Tree.SHA, nil
}

// Tree lists one tree; a truncated listing is refused.
func (g *GitHub) Tree(tree string) ([]TreeEntry, error) {
	var t struct {
		SHA       string `json:"sha"`
		Truncated *bool  `json:"truncated"`
		Tree      []struct {
			Path string `json:"path"`
			Mode string `json:"mode"`
			Type string `json:"type"`
			SHA  string `json:"sha"`
			Size int64  `json:"size"`
		} `json:"tree"`
	}
	if !hash40RE.MatchString(tree) {
		return nil, errAPI
	}
	if err := g.get("git/trees/"+tree, &t); err != nil {
		return nil, err
	}
	if t.SHA != tree || t.Truncated == nil || *t.Truncated {
		return nil, errAPI
	}
	out := make([]TreeEntry, 0, len(t.Tree))
	for _, e := range t.Tree {
		out = append(out, TreeEntry{Path: e.Path, Mode: e.Mode, Type: e.Type, SHA: e.SHA, Size: e.Size})
	}
	return out, nil
}

// Blob is the content of a blob of at most max bytes, held to its name.
func (g *GitHub) Blob(blob string, max int64) ([]byte, error) {
	var b struct {
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
	}
	if !hash40RE.MatchString(blob) {
		return nil, errAPI
	}
	if err := g.get("git/blobs/"+blob, &b); err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(b.Content, "\n", ""))
	if b.Encoding != "base64" || err != nil || int64(len(raw)) > max {
		return nil, errAPI
	}
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(raw))
	h.Write(raw)
	if hex.EncodeToString(h.Sum(nil)) != blob {
		return nil, errAPI
	}
	return raw, nil
}

// OpenPullRequests lists the open pull requests of a branch of this
// repository. Two are asked for, which is enough to see that there is not one.
func (g *GitHub) OpenPullRequests(headBranch string) ([]PullRequest, error) {
	type end struct {
		Ref  string `json:"ref"`
		SHA  string `json:"sha"`
		Repo *struct {
			FullName string `json:"full_name"`
		} `json:"repo"`
	}
	var pulls []struct {
		Number int    `json:"number"`
		State  string `json:"state"`
		Base   end    `json:"base"`
		Head   end    `json:"head"`
	}
	owner, _, _ := strings.Cut(Repository, "/")
	query := url.Values{"state": {"open"}, "head": {owner + ":" + headBranch}, "per_page": {"2"}}
	if err := g.get("pulls?"+query.Encode(), &pulls); err != nil {
		return nil, err
	}
	if pulls == nil {
		return nil, errAPI
	}
	name := func(e end) string {
		if e.Repo == nil {
			return ""
		}
		return e.Repo.FullName
	}
	out := make([]PullRequest, 0, len(pulls))
	for _, p := range pulls {
		out = append(out, PullRequest{Number: p.Number, State: p.State, BaseRef: p.Base.Ref, BaseRepo: name(p.Base),
			HeadRef: p.Head.Ref, HeadRepo: name(p.Head), HeadSHA: p.Head.SHA})
	}
	return out, nil
}

// DirCheckout reads a checkout directory. No link is followed out of it, and
// the file itself may not be one.
type DirCheckout string

func (d DirCheckout) ReadFile(rel string, max int64) ([]byte, error) {
	root, err := os.OpenRoot(string(d))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(rel)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file of the checkout")
	}
	file, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return bounded(file, max)
}

// ReadFrameDir reads the artifact directory: exactly one regular file.
func ReadFrameDir(dir string) ([]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if len(entries) != 1 || !entries[0].Type().IsRegular() {
		return nil, errors.New("the artifact is not exactly one file")
	}
	file, err := os.Open(filepath.Join(dir, entries[0].Name()))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return bounded(file, MaxFrameBytes)
}

func bounded(r io.Reader, max int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil || int64(len(raw)) > max {
		return nil, errors.New("file unreadable or over its bound")
	}
	return raw, nil
}
