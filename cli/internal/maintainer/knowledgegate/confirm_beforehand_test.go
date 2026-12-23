// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// commitCheckout makes dir a git checkout with everything in it committed and
// returns the commit id.
func commitCheckout(t *testing.T, dir string) string {
	t.Helper()
	const date = "2026-10-01T00:00:00Z"
	gitRun(t, dir, date, "init", "-q")
	gitRun(t, dir, date, "add", "-A", "-f")
	gitRun(t, dir, date, "commit", "-q", "-m", "head")
	return gitRun(t, dir, date, "rev-parse", "HEAD")
}

// confirmCase is one signing command that must run without the question.
type confirmCase struct {
	id         string // the batch id of the draft
	headDir    string
	sha        string
	args       []string // without the confirm flags
	output     string
	summaryOut string
	env        approvalEnv
	asked      *bool
	keyRead    *bool
	random     *countingReader
}

func (c *confirmCase) flags(id, sha string) []string {
	return append(append([]string{}, c.args...), "--confirm-batch-id", id, "--confirm-head", sha)
}

func (c *confirmCase) run(args []string) approvalRun {
	var out, errOut bytes.Buffer
	code := approvalMain(args, c.env, DefaultLayout(), &out, &errOut)
	return approvalRun{code, out.String(), errOut.String()}
}

// requireRefused checks that a refusal signed and wrote nothing, asked
// nothing, read no key and drew no nonce.
func (c *confirmCase) requireRefused(t *testing.T, r approvalRun, want string) {
	t.Helper()
	requireRun(t, r, 2, want)
	c.requireNothing(t)
	if *c.keyRead || c.random.n != 0 {
		t.Fatalf("key read %v, nonce bytes drawn %d", *c.keyRead, c.random.n)
	}
}

func (c *confirmCase) requireNothing(t *testing.T) {
	t.Helper()
	if *c.asked {
		t.Fatal("the question was asked")
	}
	for _, p := range []string{c.output, c.summaryOut} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("%s was written", p)
		}
	}
}

func (c *confirmCase) wire(key []byte, now time.Time) {
	c.asked, c.keyRead, c.random = new(bool), new(bool), &countingReader{}
	asked, keyRead := c.asked, c.keyRead
	c.env = approvalEnv{
		stdin: bytes.NewReader(key), now: func() time.Time { return now },
		checkStdin: func(io.Reader) error { *keyRead = true; return nil },
		random:     c.random,
		confirm:    func(string) (string, error) { *asked = true; return "", errors.New("no terminal") },
	}
}

func batchConfirmCase(t *testing.T, prepare func(f batchFixture)) *confirmCase {
	t.Helper()
	f := newBatchFixture(t, 3)
	if prepare != nil {
		prepare(f)
	}
	c := &confirmCase{id: testBatchID, headDir: f.head.Root, summaryOut: filepath.Join(t.TempDir(), "summary.md")}
	c.sha = commitCheckout(t, f.head.Root)
	c.args = f.signBatchArgs(t, "--summary-out", c.summaryOut)
	c.output = batchFilePath(f.head, testBatchID+".json")
	c.wire(f.key.pemKey(t), signNow)
	return c
}

func onboardingConfirmCase(t *testing.T, prepare func(f *onboardingFixture)) *confirmCase {
	t.Helper()
	f := newOnboardingFixture(t)
	if prepare != nil {
		prepare(f)
	}
	dir := t.TempDir()
	draft, err := json.Marshal(f.draft)
	if err != nil {
		t.Fatal(err)
	}
	draftPath := filepath.Join(dir, "draft.json")
	writeFile(t, draftPath, draft)
	keysPath := filepath.Join(f.base.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath))
	keysRaw := mustRead(t, keysPath)
	c := &confirmCase{id: f.draft.BatchID, headDir: f.head.Root, summaryOut: filepath.Join(dir, "summary.md")}
	c.sha = commitCheckout(t, f.head.Root)
	c.args = []string{"sign", "--onboarding", draftPath, "--base", f.base.Root, "--head", f.head.Root, "--keys", keysPath, "--keys-digest", pinnedDigest(keysRaw), "--identity", obOwner, "--key-stdin", "--summary-out", c.summaryOut}
	c.output = filepath.Join(f.head.Root, filepath.FromSlash(DefaultLayout().Onboarding.Dir), f.draft.BatchID+".json")
	c.wire(f.key.pemKey(t), f.signedAt)
	return c
}

var confirmForms = map[string]func(t *testing.T) *confirmCase{
	"batch":      func(t *testing.T) *confirmCase { return batchConfirmCase(t, nil) },
	"onboarding": func(t *testing.T) *confirmCase { return onboardingConfirmCase(t, nil) },
}

func TestConfirmBeforehandSignsWithoutAsking(t *testing.T) {
	t.Parallel()
	for name, build := range confirmForms {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := build(t)
			c.env.random = rand.Reader
			r := c.run(c.flags(c.id, c.sha))
			requireRun(t, r, 0, "written")
			if *c.asked {
				t.Fatal("the question was asked")
			}
			if n := strings.Count(r.stdout, "confirmed beforehand for head "+c.sha); n != 1 {
				t.Fatalf("%d confirmation lines:\n%s", n, r.stdout)
			}
			summary := mustRead(t, c.summaryOut)
			if !strings.Contains(r.stdout, string(summary)) {
				t.Fatalf("the summary is not printed:\n%s", r.stdout)
			}
			if !strings.Contains(string(mustRead(t, c.output)), CandidateDigest(summary)) {
				t.Fatal("the signed file does not bind the summary")
			}
		})
	}
}

func TestConfirmBeforehandAbsentStillAsks(t *testing.T) {
	t.Parallel()
	for name, build := range confirmForms {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := build(t)
			c.env.random = rand.Reader
			r := c.run(c.args)
			requireRun(t, r, 2, "no terminal")
			if !*c.asked || strings.Contains(r.stdout, "confirmed beforehand") {
				t.Fatalf("asked %v:\n%s", *c.asked, r.stdout)
			}
			if _, err := os.Lstat(c.output); err == nil {
				t.Fatal("a file was written")
			}
		})
	}
}

func TestConfirmBeforehandRefusals(t *testing.T) {
	t.Parallel()
	const date = "2026-10-01T00:00:00Z"
	// tracked is a file both forms hold in their head checkout.
	tracked := func(c *confirmCase) string { return filepath.Join(c.headDir, filepath.FromSlash(cncfRulesPath)) }
	appendTo := func(t *testing.T, path string) {
		t.Helper()
		writeFile(t, path, append(mustRead(t, path), '\n'))
	}
	type refusal struct {
		args func(t *testing.T, c *confirmCase) []string
		want string
	}
	good := func(c *confirmCase) []string { return c.flags(c.id, c.sha) }
	dirty := func(edit func(t *testing.T, c *confirmCase), want string) refusal {
		return refusal{func(t *testing.T, c *confirmCase) []string { edit(t, c); return good(c) }, want}
	}
	cases := map[string]refusal{
		"id flag alone": {func(t *testing.T, c *confirmCase) []string {
			return append(append([]string{}, c.args...), "--confirm-batch-id", c.id)
		}, "both or neither"},
		"head flag alone": {func(t *testing.T, c *confirmCase) []string {
			return append(append([]string{}, c.args...), "--confirm-head", c.sha)
		}, "both or neither"},
		"wrong id":        {func(t *testing.T, c *confirmCase) []string { return c.flags(c.id+"1", c.sha) }, "--confirm-batch-id is not the batch id"},
		"empty id":        {func(t *testing.T, c *confirmCase) []string { return c.flags("", c.sha) }, "--confirm-batch-id is not the batch id"},
		"id with a space": {func(t *testing.T, c *confirmCase) []string { return c.flags(c.id+" ", c.sha) }, "--confirm-batch-id is not the batch id"},
		"wrong head":      {func(t *testing.T, c *confirmCase) []string { return c.flags(c.id, strings.Repeat("0", 40)) }, "not --confirm-head"},
		"short head":      {func(t *testing.T, c *confirmCase) []string { return c.flags(c.id, c.sha[:12]) }, "full 40-hex"},
		"upper-case head": {func(t *testing.T, c *confirmCase) []string { return c.flags(c.id, strings.ToUpper(c.sha)) }, "full 40-hex"},
		"empty head":      {func(t *testing.T, c *confirmCase) []string { return c.flags(c.id, "") }, "full 40-hex"},
		"modified file":   dirty(func(t *testing.T, c *confirmCase) { appendTo(t, tracked(c)) }, "not clean"),
		"untracked file": dirty(func(t *testing.T, c *confirmCase) {
			writeFile(t, filepath.Join(c.headDir, "stray.txt"), []byte("x\n"))
		}, "not clean"),
		"ignored file": dirty(func(t *testing.T, c *confirmCase) {
			writeFile(t, filepath.Join(c.headDir, ".git", "info", "exclude"), []byte("stray.txt\n"))
			writeFile(t, filepath.Join(c.headDir, "stray.txt"), []byte("x\n"))
		}, "not clean"),
		"deleted file": dirty(func(t *testing.T, c *confirmCase) {
			if err := os.Remove(tracked(c)); err != nil {
				t.Fatal(err)
			}
		}, ""),
		"staged only": dirty(func(t *testing.T, c *confirmCase) {
			before := mustRead(t, tracked(c))
			appendTo(t, tracked(c))
			gitRun(t, c.headDir, date, "add", "-A")
			writeFile(t, tracked(c), before)
		}, "not clean"),
		"hidden from status": dirty(func(t *testing.T, c *confirmCase) {
			gitRun(t, c.headDir, date, "update-index", "--assume-unchanged", cncfRulesPath)
			appendTo(t, tracked(c))
		}, "not clean"),
		"mode change": dirty(func(t *testing.T, c *confirmCase) {
			gitRun(t, c.headDir, date, "config", "core.filemode", "false")
			if err := os.Chmod(tracked(c), 0o755); err != nil {
				t.Fatal(err)
			}
		}, "not clean"),
		"not a git checkout": dirty(func(t *testing.T, c *confirmCase) {
			if err := os.RemoveAll(filepath.Join(c.headDir, ".git")); err != nil {
				t.Fatal(err)
			}
		}, "not a git checkout"),
		"broken git directory": dirty(func(t *testing.T, c *confirmCase) {
			if err := os.Remove(filepath.Join(c.headDir, ".git", "HEAD")); err != nil {
				t.Fatal(err)
			}
		}, "not a git checkout"),
	}
	for form, build := range confirmForms {
		for name, tc := range cases {
			t.Run(form+"/"+name, func(t *testing.T) {
				t.Parallel()
				c := build(t)
				args := tc.args(t, c)
				r := c.run(args)
				if name == "deleted file" {
					// The pack is read first: any refusal will do.
					requireRun(t, r, 2, "approval:")
					c.requireNothing(t)
					return
				}
				c.requireRefused(t, r, tc.want)
			})
		}
	}
}

func TestConfirmBeforehandOwnerOnly(t *testing.T) {
	t.Parallel()
	asBot := func(c *confirmCase) []string {
		args := c.flags(c.id, c.sha)
		for i := range args {
			if args[i] == "--identity" {
				args[i+1] = botLogin
			}
		}
		return args
	}
	const want = "owner identities only"
	t.Run("batch bot identity", func(t *testing.T) {
		t.Parallel()
		c := batchConfirmCase(t, func(f batchFixture) {
			pinKeys(t, tieredKeys(f.key, newApprovalKey(t), "2027-01-01T00:00:00Z"), f.base, f.head)
		})
		c.requireRefused(t, c.run(asBot(c)), want)
	})
	t.Run("onboarding bot identity", func(t *testing.T) {
		t.Parallel()
		c := onboardingConfirmCase(t, func(f *onboardingFixture) { f.pinBot(t, "2027-01-01T00:00:00Z") })
		c.requireRefused(t, c.run(asBot(c)), want)
	})
	for name, flags := range map[string][]string{
		"supervised, both":       {"--confirm-batch-id", "ob-20261003-1", "--confirm-head", strings.Repeat("a", 40)},
		"supervised, id alone":   {"--confirm-batch-id", "ob-20261003-1"},
		"supervised, head alone": {"--confirm-head", strings.Repeat("a", 40)},
	} {
		t.Run(name, func(t *testing.T) {
			c := onboardingConfirmCase(t, nil)
			env := c.env
			env.supervised = &supervisedInputs{}
			var out bytes.Buffer
			code, err := cmdOnboardingSign(append(append([]string{}, c.args[1:]...), flags...), env, DefaultLayout(), &out)
			if code != 2 || err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("code %d, %v", code, err)
			}
			c.requireNothing(t)
			if *c.keyRead || c.random.n != 0 {
				t.Fatal("key read or nonce drawn")
			}
		})
	}
	t.Run("content-bound schema", func(t *testing.T) {
		t.Parallel()
		c := onboardingConfirmCase(t, nil)
		c.requireRefused(t, c.run(append(c.flags(c.id, c.sha), "--schema", ContentSchemaFlag)), "content-bound approvals take no confirm flag")
	})
}

// A head that moves after the first check is refused before anything is
// written.
func TestConfirmBeforehandHeadMovedWhileSigning(t *testing.T) {
	t.Parallel()
	for name, build := range confirmForms {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := build(t)
			c.env.random = readerFunc(func(p []byte) (int, error) {
				gitRun(t, c.headDir, "2026-10-01T00:00:00Z", "commit", "-q", "--allow-empty", "-m", "later")
				return rand.Read(p)
			})
			requireRun(t, c.run(c.flags(c.id, c.sha)), 2, "not --confirm-head")
			c.requireNothing(t)
		})
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }
