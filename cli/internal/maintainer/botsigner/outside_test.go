// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const apiPrefix = "/repos/prufyx/prufyx/"

func blobID(b []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

func server(t *testing.T, status int, body string) (*GitHub, *[]*http.Request) {
	t.Helper()
	var seen []*http.Request
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r)
		if status == http.StatusFound {
			if r.URL.Path == "/elsewhere" {
				fmt.Fprint(w, body)
				return
			}
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(s.Close)
	g := NewGitHub("test-token")
	g.base = s.URL
	return g, &seen
}

func TestGitHubReads(t *testing.T) {
	g, seen := server(t, 200, `{"ref":"refs/heads/factory/onboarding-request/x","object":{"type":"commit","sha":"`+tipSHA+`"}}`)
	got, err := g.BranchCommit("factory/onboarding-request/x")
	if err != nil || got != tipSHA {
		t.Fatalf("%q %v", got, err)
	}
	r := (*seen)[0]
	if r.Method != "GET" || r.URL.Path != apiPrefix+"git/ref/heads/factory/onboarding-request/x" || r.Header.Get("Authorization") != "Bearer test-token" {
		t.Fatalf("request %s %s", r.Method, r.URL)
	}

	g, _ = server(t, 200, `{"sha":"`+headSHA+`","tree":{"sha":"`+headTreeSHA+`"}}`)
	if got, err := g.CommitTree(headSHA); err != nil || got != headTreeSHA {
		t.Fatalf("%q %v", got, err)
	}

	g, _ = server(t, 200, `{"sha":"`+reqTreeSHA+`","truncated":false,"tree":[{"path":"draft.json","mode":"100644","type":"blob","sha":"`+draftBlob+`","size":3}]}`)
	entries, err := g.Tree(reqTreeSHA)
	if err != nil || len(entries) != 1 || entries[0] != (TreeEntry{Path: "draft.json", Mode: "100644", Type: "blob", SHA: draftBlob, Size: 3}) {
		t.Fatalf("%v %v", entries, err)
	}

	content := []byte("hello")
	enc := base64.StdEncoding.EncodeToString(content)
	g, _ = server(t, 200, `{"encoding":"base64","content":"`+enc[:4]+`\n`+enc[4:]+`\n"}`)
	if got, err := g.Blob(blobID(content), 5); err != nil || string(got) != "hello" {
		t.Fatalf("%q %v", got, err)
	}

	g, seen = server(t, 200, `[{"number":7,"state":"open","base":{"ref":"main","repo":{"full_name":"prufyx/prufyx"}},"head":{"ref":"factory/onboarding/x","sha":"`+headSHA+`","repo":null}}]`)
	pulls, err := g.OpenPullRequests("factory/onboarding/x")
	want := PullRequest{Number: 7, State: "open", BaseRef: "main", BaseRepo: "prufyx/prufyx", HeadRef: "factory/onboarding/x", HeadSHA: headSHA}
	if err != nil || len(pulls) != 1 || pulls[0] != want {
		t.Fatalf("%v %v", pulls, err)
	}
	q := (*seen)[0].URL.Query()
	if (*seen)[0].URL.Path != apiPrefix+"pulls" || q.Get("state") != "open" || q.Get("head") != "prufyx:factory/onboarding/x" {
		t.Fatalf("query %s", (*seen)[0].URL)
	}
}

func TestGitHubRefuses(t *testing.T) {
	ref := `{"ref":"refs/heads/main","object":{"type":"commit","sha":"` + tipSHA + `"}}`
	branch := func(g *GitHub) error { _, err := g.BranchCommit("main"); return err }
	commit := func(g *GitHub) error { _, err := g.CommitTree(headSHA); return err }
	tree := func(g *GitHub) error { _, err := g.Tree(reqTreeSHA); return err }
	blob := func(g *GitHub) error { _, err := g.Blob(blobID([]byte("hello")), 5); return err }
	pulls := func(g *GitHub) error { _, err := g.OpenPullRequests("x"); return err }
	for name, c := range map[string]struct {
		status int
		body   string
		call   func(*GitHub) error
	}{
		"not found":             {404, ref, branch},
		"rate limit":            {403, ref, branch},
		"redirect":              {302, ref, branch},
		"not json":              {200, "<html>", branch},
		"oversized":             {200, ref + strings.Repeat(" ", maxAPIBytes), branch},
		"another ref":           {200, strings.Replace(ref, "heads/main", "heads/main-2", 1), branch},
		"a list of refs":        {200, "[" + ref + "]", branch},
		"a tag object":          {200, strings.Replace(ref, "commit", "tag", 1), branch},
		"no commit id":          {200, strings.Replace(ref, tipSHA, "x", 1), branch},
		"another commit":        {200, `{"sha":"` + tipSHA + `","tree":{"sha":"` + headTreeSHA + `"}}`, commit},
		"commit without tree":   {200, `{"sha":"` + headSHA + `"}`, commit},
		"truncated tree":        {200, `{"sha":"` + reqTreeSHA + `","truncated":true,"tree":[]}`, tree},
		"another tree":          {200, `{"sha":"` + headTreeSHA + `","tree":[]}`, tree},
		"blob of other bytes":   {200, `{"encoding":"base64","content":"aGVsbG8h"}`, blob},
		"blob not base64":       {200, `{"encoding":"utf-8","content":"hello"}`, blob},
		"blob over the bound":   {200, `{"encoding":"base64","content":"aGVsbG8gd29ybGQ="}`, blob},
		"pulls not a list":      {200, `{}`, pulls},
		"pulls null":            {200, `null`, pulls},
	} {
		t.Run(name, func(t *testing.T) {
			g, seen := server(t, c.status, c.body)
			if c.call(g) == nil {
				t.Fatal("accepted")
			}
			if len(*seen) != 1 {
				t.Fatalf("%d requests", len(*seen))
			}
		})
	}
	t.Run("no token", func(t *testing.T) {
		g, seen := server(t, 200, ref)
		g.token = ""
		if branch(g) == nil || len(*seen) != 0 {
			t.Fatal("accepted")
		}
	})
}

func TestNewGitHubIsTheRealHost(t *testing.T) {
	if g := NewGitHub("t"); g.base != "https://api.github.com" || g.client.Timeout <= 0 || g.client.CheckRedirect == nil {
		t.Fatalf("%+v", g)
	}
}

func TestDirCheckout(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "o")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(dir, "a"), 0o700))
	must(os.WriteFile(filepath.Join(dir, "a", "f"), []byte("abc"), 0o600))
	must(os.WriteFile(outside, []byte("abc"), 0o600))
	must(os.Symlink(outside, filepath.Join(dir, "out")))
	must(os.Symlink("a/f", filepath.Join(dir, "in")))
	c := DirCheckout(dir)
	if got, err := c.ReadFile("a/f", 3); err != nil || string(got) != "abc" {
		t.Fatalf("%q %v", got, err)
	}
	for _, rel := range []string{"out", "in", "a", "missing", "../o", outside} {
		if _, err := c.ReadFile(rel, 1<<10); err == nil {
			t.Errorf("%s accepted", rel)
		}
	}
	if _, err := c.ReadFile("a/f", 2); err == nil {
		t.Error("over the bound accepted")
	}
}

func TestReadFrameDir(t *testing.T) {
	write := func(dir, name string, size int) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(strings.Repeat("a", size)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	good := t.TempDir()
	write(good, "frame", 3)
	if got, err := ReadFrameDir(good); err != nil || string(got) != "aaa" {
		t.Fatalf("%q %v", got, err)
	}
	two, big, sub, link := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	write(two, "a", 1)
	write(two, "b", 1)
	write(big, "frame", MaxFrameBytes+1)
	if err := os.Mkdir(filepath.Join(sub, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(good, "frame"), filepath.Join(link, "frame")); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{"empty": t.TempDir(), "two files": two, "too large": big, "a directory": sub, "a link": link, "missing": filepath.Join(good, "none")} {
		if _, err := ReadFrameDir(dir); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
