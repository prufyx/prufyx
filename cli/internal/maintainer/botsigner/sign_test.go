// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

var testNow = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

const testBatch = "ob-20261231-1"

func h40(c string) string      { return strings.Repeat(c, 40) }
func dig(s string) string      { return knowledgegate.CandidateDigest([]byte(s)) }
func stamp(t time.Time) string { return t.UTC().Format(timeLayout) }

var (
	tipSHA      = h40("1")
	baseTreeSHA = h40("2")
	headSHA     = h40("3")
	headTreeSHA = h40("4")
	reqSHA      = h40("5")
	reqTreeSHA  = h40("6")
	draftBlob   = h40("7")
	exportBlob  = h40("8")
)

type fakeAPI struct {
	branches map[string][]string // successive answers; the last one repeats
	trees    map[string]string
	entries  []TreeEntry
	blobs    map[string][]byte
	pulls    [][]PullRequest // successive answers; the last one repeats
	fail     map[string]error
	log      *[]string
}

func next[T any](s *[]T) (T, bool) {
	var zero T
	if len(*s) == 0 {
		return zero, false
	}
	v := (*s)[0]
	if len(*s) > 1 {
		*s = (*s)[1:]
	}
	return v, true
}

func (a *fakeAPI) call(name string) error {
	*a.log = append(*a.log, name)
	return a.fail[name]
}

func (a *fakeAPI) BranchCommit(b string) (string, error) {
	if err := a.call("branch " + b); err != nil {
		return "", err
	}
	s := a.branches[b]
	v, ok := next(&s)
	a.branches[b] = s
	if !ok {
		return "", errors.New("no such branch")
	}
	return v, nil
}

func (a *fakeAPI) CommitTree(c string) (string, error) {
	if err := a.call("commit " + c); err != nil {
		return "", err
	}
	v, ok := a.trees[c]
	if !ok {
		return "", errors.New("no such commit")
	}
	return v, nil
}

func (a *fakeAPI) Tree(t string) ([]TreeEntry, error) {
	if err := a.call("tree " + t); err != nil {
		return nil, err
	}
	if t != reqTreeSHA {
		return nil, errors.New("no such tree")
	}
	return a.entries, nil
}

func (a *fakeAPI) Blob(b string, max int64) ([]byte, error) {
	if err := a.call("blob " + b); err != nil {
		return nil, err
	}
	v, ok := a.blobs[b]
	if !ok || int64(len(v)) > max {
		return nil, errors.New("no such blob")
	}
	return v, nil
}

func (a *fakeAPI) OpenPullRequests(b string) ([]PullRequest, error) {
	if err := a.call("pulls " + b); err != nil {
		return nil, err
	}
	v, _ := next(&a.pulls)
	return v, nil
}

type fakeCheckout struct {
	files map[string][]byte
	log   *[]string
}

func (c fakeCheckout) ReadFile(rel string, max int64) ([]byte, error) {
	*c.log = append(*c.log, "checkout "+rel)
	v, ok := c.files[rel]
	if !ok || int64(len(v)) > max {
		return nil, errors.New("no such file")
	}
	return v, nil
}

// fakeStdin counts the reads and keeps the buffers it filled.
type fakeStdin struct {
	data  []byte
	off   int
	reads int
	bufs  [][]byte
	err   error
	log   *[]string
}

func (s *fakeStdin) Read(p []byte) (int, error) {
	s.reads++
	if s.reads == 1 {
		*s.log = append(*s.log, "stdin")
	}
	if s.err != nil {
		return 0, s.err
	}
	if s.off == len(s.data) {
		return 0, io.EOF
	}
	n := copy(p, s.data[s.off:])
	s.off += n
	s.bufs = append(s.bufs, p[:n])
	return n, nil
}

type fixture struct {
	t        *testing.T
	botPEM   []byte
	botID    string
	botPub   ed25519.PublicKey
	owner    ed25519.PublicKey
	keys     knowledgegate.ApprovalKeys
	keysPath string
	draft    []byte
	export   knowledgegate.OnboardingExportBinding
	frame    knowledgegate.OnboardingReadiness

	api      *fakeAPI
	checkout fakeCheckout
	stdin    *fakeStdin
	in       Inputs
	log      []string
	frameRaw []byte
}

func pemKey(t *testing.T, key ed25519.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, key
}

func entry(pub ed25519.PublicKey, tier string, until time.Time) knowledgegate.ApprovalKey {
	return knowledgegate.ApprovalKey{KeyID: knowledgegate.ApprovalKeyID(pub), PublicKey: hex.EncodeToString(pub), NotAfter: stamp(until), Tier: tier}
}

func projectJSON(i int) string {
	return fmt.Sprintf(`{"artifacts":[{"digest":%q,"path":"cli/knowledge/proj-%02d/a.json"}],"catalog":"community","facts":["component.proj%02d.custom_resource_versions_set"],"groups":["example.com"],"kind":"new","proof":{"claims":{"confirmed":0,"ledger":%q,"refuted":0,"undetermined":0},"pair":{"fromCommit":%q,"fromTag":"v1.0.0","toCommit":%q,"toTag":"v1.1.0"},"scan":[]},"slug":"proj-%02d"}`,
		dig("artifact"), i, i, dig("ledger"), h40("e"), h40("f"), i)
}

func (f *fixture) setProjects(n int) {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = projectJSON(i + 1)
	}
	list := "[" + strings.Join(parts, ",") + "]"
	f.draft = []byte(`{"batchId":"` + testBatch + `","candidateId":"pr-1200","projects":` + list + `}` + "\n")
	var projects []knowledgegate.OnboardingProject
	if err := json.Unmarshal([]byte(list), &projects); err != nil {
		f.t.Fatal(err)
	}
	f.export.DraftDigest = knowledgegate.CandidateDigest(f.draft)
	f.frame.Request.Projects = projects
	f.frame.Request.AdmissionBinding.Export = f.export
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, keysPath: knowledgegate.DefaultLayout().ApprovalKeysPath}
	botPub, botKey := newKey(t)
	ownerPub, _ := newKey(t)
	f.botPub, f.owner, f.botPEM, f.botID = botPub, ownerPub, pemKey(t, botKey), knowledgegate.ApprovalKeyID(botPub)
	f.keys = knowledgegate.ApprovalKeys{
		Schema: knowledgegate.ApprovalKeysSchema, Role: knowledgegate.ApprovalKeyRole,
		Owners: []string{"the-owner"}, Bots: []string{"the-bot"},
		Keys: []knowledgegate.ApprovalKey{
			entry(ownerPub, "", testNow.Add(300*24*time.Hour)),
			entry(botPub, knowledgegate.ApprovalTierOnboardingBot, testNow.Add(60*24*time.Hour)),
		},
	}
	f.export = knowledgegate.OnboardingExportBinding{
		PlanDigest: dig("plan"), ManifestDigest: dig("manifest"), FactsDigest: dig("facts"), BundleDigest: dig("bundle"),
		ExportLineHash: h40("a"), PublicLineHash: h40("b"),
	}
	decided := testNow.Add(-10 * time.Minute)
	state := knowledgegate.OnboardingState{PackRevision: "cncf.1", RegistryDigest: dig("registry"), TableDigest: dig("table"), TargetsDigest: dig("targets")}
	f.frame = knowledgegate.OnboardingReadiness{Schema: knowledgegate.OnboardingReadySchema, KeyID: f.botID}
	f.frame.Request.OnboardingRecord = knowledgegate.OnboardingRecord{
		Base: state, Head: state, BatchID: testBatch, CandidateID: "pr-1200", ChangeSetDigest: dig("changes"),
		DecidedAt: stamp(decided), Decision: knowledgegate.ApprovalDecisionApprove, Identity: "the-bot",
		Nonce: strings.Repeat("0a", 16), NotAfter: stamp(decided.Add(knowledgegate.MaxOnboardingValidity)), SummaryDigest: dig("summary"),
	}
	b := &f.frame.Request.AdmissionBinding
	b.UnsignedCommit, b.UnsignedTree, b.ObservedAt, b.HistoryDigest = headSHA, headTreeSHA, stamp(decided), dig("history")
	b.DailyCommits = []knowledgegate.DailyCommit{}
	b.Changes = []knowledgegate.OnboardingGitChange{{Path: "cli/knowledge/proj-01/a.json", Status: "A",
		Head: knowledgegate.OnboardingBlobSide{Mode: "100644", Blob: h40("c"), Digest: dig("artifact")}}}
	f.setProjects(2)

	f.api = &fakeAPI{
		branches: map[string][]string{"main": {tipSHA}, "factory/onboarding-request/" + testBatch: {reqSHA}},
		trees:    map[string]string{tipSHA: baseTreeSHA, headSHA: headTreeSHA, reqSHA: reqTreeSHA},
		blobs:    map[string][]byte{},
		fail:     map[string]error{},
		log:      &f.log,
	}
	f.api.entries = []TreeEntry{
		{Path: "draft.json", Mode: "100644", Type: "blob", SHA: draftBlob, Size: 1},
		{Path: "export.json", Mode: "100644", Type: "blob", SHA: exportBlob, Size: 1},
	}
	f.api.pulls = [][]PullRequest{{goodPull()}}
	f.checkout = fakeCheckout{files: map[string][]byte{}, log: &f.log}
	f.stdin = &fakeStdin{data: f.botPEM, log: &f.log}
	f.in = Inputs{Batch: testBatch, Ref: "refs/heads/main", SHA: tipSHA, Paused: "false", BuildRevision: tipSHA}
	return f
}

func goodPull() PullRequest {
	return PullRequest{Number: 1200, State: "open", BaseRef: "main", BaseRepo: "prufyx/prufyx",
		HeadRef: "factory/onboarding/" + testBatch, HeadRepo: "prufyx/prufyx", HeadSHA: headSHA}
}

type edits struct {
	setup  func(f *fixture)                           // before the files and the frame are built
	frame  func(r *knowledgegate.OnboardingReadiness) // before the sample and the request digest
	sealed func(r *knowledgegate.OnboardingReadiness) // after them
	built  func(f *fixture)                           // after everything is built
}

// build lays the key file, the request files and the frame into the fakes. The
// frame is made as an admission would make it from f's values: its profile,
// sample and request digest are computed by the gate's code.
func (f *fixture) build(e edits) {
	f.t.Helper()
	if e.setup != nil {
		e.setup(f)
	}
	keysRaw, err := json.Marshal(f.keys)
	if err != nil {
		f.t.Fatal(err)
	}
	f.checkout.files[f.keysPath] = keysRaw
	if f.in.KeysDigest == "" {
		f.in.KeysDigest = knowledgegate.ApprovalKeysDigest(keysRaw)
	}
	exportRaw, err := json.Marshal(f.export)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, ok := f.api.blobs[draftBlob]; !ok {
		f.api.blobs[draftBlob] = f.draft
	}
	if _, ok := f.api.blobs[exportBlob]; !ok {
		f.api.blobs[exportBlob] = exportRaw
	}
	fr := f.frame
	// A fixture with a key file the gate refuses still gets a frame: the
	// refusal under test comes first.
	if parsed, perr := knowledgegate.ParseApprovalKeysAt(keysRaw, testNow); perr == nil {
		if p, perr := knowledgegate.ExpectedProfile(parsed, knowledgegate.ApprovalKeysDigest(keysRaw), "the-bot", f.botID, tipSHA, baseTreeSHA, testNow); perr == nil {
			fr.Request.AdmissionBinding.Profile = p
		}
	}
	if e.frame != nil {
		e.frame(&fr)
	}
	if s, serr := knowledgegate.AdmissionSample(fr.Request); serr == nil {
		fr.Request.Sample = s
	}
	if msg, merr := knowledgegate.SignedOnboardingV2Bytes(fr.Request); merr == nil {
		fr.RequestDigest = knowledgegate.CandidateDigest(msg)
	}
	if e.sealed != nil {
		e.sealed(&fr)
	}
	raw, err := json.Marshal(fr)
	if err != nil {
		f.t.Fatal(err)
	}
	f.frame = fr
	f.frameRaw = append(raw, '\n')
	f.in.FrameDigest = knowledgegate.CandidateDigest(f.frameRaw)
	if e.built != nil {
		e.built(f)
	}
}

func (f *fixture) job() *Job {
	return &Job{In: f.in, API: f.api, Checkout: f.checkout,
		Frame: func() ([]byte, error) { f.log = append(f.log, "frame"); return f.frameRaw, nil },
		Now:   func() time.Time { return testNow }, Key: f.stdin}
}

// refused runs the job and requires exactly this refusal, no output and not one
// byte read from standard input.
func refused(t *testing.T, want string, e edits) *fixture {
	t.Helper()
	f := newFixture(t)
	f.build(e)
	out, err := f.job().Sign()
	if out != nil {
		t.Fatalf("signed although %q was expected", want)
	}
	var r Refusal
	if !errors.As(err, &r) || string(r) != want {
		t.Fatalf("got %v, want refusal %q", err, want)
	}
	if f.stdin.reads != 0 {
		t.Fatalf("standard input was read %d times before refusal %q", f.stdin.reads, want)
	}
	return f
}

type refusalCase struct {
	name, want string
	e          edits
}

func runRefusals(t *testing.T, cases []refusalCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { refused(t, c.want, c.e) })
	}
}

func setup(fn func(f *fixture)) edits                             { return edits{setup: fn} }
func built(fn func(f *fixture)) edits                             { return edits{built: fn} }
func inFrame(fn func(r *knowledgegate.OnboardingReadiness)) edits { return edits{frame: fn} }

func TestSignSignsAndOnlyThenReadsTheKey(t *testing.T) {
	f := newFixture(t)
	f.build(edits{})
	j := f.job()
	var held ed25519.PrivateKey
	j.parseKey = func(raw []byte) (ed25519.PrivateKey, error) {
		k, err := knowledgegate.ParseApprovalPrivateKey(raw)
		held = k
		return k, err
	}
	out, err := j.Sign()
	if err != nil {
		t.Fatal(err)
	}
	var env knowledgegate.OnboardingEnvelopeV2
	if err := json.Unmarshal(out, &env); err != nil {
		t.Fatal(err)
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := knowledgegate.SignedOnboardingV2Bytes(env.Record)
	if err != nil || !ed25519.Verify(f.botPub, msg, sig) || env.KeyID != f.botID || env.Schema != knowledgegate.OnboardingSchemaV2 {
		t.Fatalf("the signature does not verify: %v", err)
	}
	want, _ := json.Marshal(f.frame.Request)
	got, _ := json.Marshal(env.Record)
	if !bytes.Equal(want, got) {
		t.Fatal("the signed record is not the frame's")
	}

	// The gate's own signature check accepts the file.
	dir := t.TempDir()
	file, keys := filepath.Join(dir, testBatch+".json"), filepath.Join(dir, "keys.json")
	if err := os.WriteFile(file, out, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keys, f.checkout.files[f.keysPath], 0o600); err != nil {
		t.Fatal(err)
	}
	var so, se bytes.Buffer
	if code := knowledgegate.ApprovalMain([]string{"verify", "--onboarding-signature", file, "--keys", keys, "--keys-digest", f.in.KeysDigest, "--now", stamp(testNow)}, strings.NewReader(""), &so, &se); code != 0 {
		t.Fatalf("gate verify: %d %s %s", code, so.String(), se.String())
	}

	// The request branch is resolved once; the key is read after the last
	// look at the tip and at the pull request.
	count := 0
	for _, l := range f.log {
		if l == "branch factory/onboarding-request/"+testBatch {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("request branch resolved %d times", count)
	}
	tail := []string{"branch main", "pulls factory/onboarding/" + testBatch, "stdin"}
	if len(f.log) < 3 || !slices.Equal(f.log[len(f.log)-3:], tail) {
		t.Fatalf("order: %q", f.log)
	}

	for _, b := range f.stdin.bufs {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatal("the key input was not wiped")
		}
	}
	if len(f.stdin.bufs) == 0 || held == nil || !bytes.Equal(held, make([]byte, len(held))) {
		t.Fatal("the private key was not wiped")
	}
}

func TestSignAcceptsTheLimits(t *testing.T) {
	cases := map[string]edits{
		"other kinds paused":    setup(func(f *fixture) { f.in.PausedKinds = "rule,gatePaths" }),
		"five projects":         setup(func(f *fixture) { f.setProjects(5) }),
		"age exactly the limit": inFrame(func(r *knowledgegate.OnboardingReadiness) { setDecided(r, testNow.Add(-MaxFrameAge)) }),
		"key with a little more than four days": setup(func(f *fixture) {
			f.keys.Keys[1].NotAfter = stamp(testNow.Add(4*24*time.Hour + time.Second))
		}),
		"an expired bot entry beside the active one": setup(func(f *fixture) {
			pub, _ := newKey(f.t)
			f.keys.Keys = append(f.keys.Keys, entry(pub, knowledgegate.ApprovalTierOnboardingBot, testNow.Add(-time.Hour)))
		}),
		"an entry that names its bot among two": setup(func(f *fixture) {
			f.keys.Bots = []string{"other-bot", "the-bot"}
			f.keys.Keys[1].Identity = "the-bot"
		}),
	}
	for name, e := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.build(e)
			if out, err := f.job().Sign(); err != nil || len(out) == 0 {
				t.Fatalf("refused: %v", err)
			}
		})
	}
}

func setDecided(r *knowledgegate.OnboardingReadiness, at time.Time) {
	r.Request.DecidedAt = stamp(at)
	r.Request.AdmissionBinding.ObservedAt = stamp(at)
	r.Request.NotAfter = stamp(at.Add(knowledgegate.MaxOnboardingValidity))
}

func TestSignRefusesAnIncompleteJob(t *testing.T) {
	for name, drop := range map[string]func(*Job){
		"api": func(j *Job) { j.API = nil }, "checkout": func(j *Job) { j.Checkout = nil },
		"frame": func(j *Job) { j.Frame = nil }, "clock": func(j *Job) { j.Now = nil }, "key": func(j *Job) { j.Key = nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.build(edits{})
			j := f.job()
			drop(j)
			out, err := j.Sign()
			if out != nil || !errors.Is(err, Refusal("incomplete job")) || f.stdin.reads != 0 {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// Line 1: the request's shape.
func TestSignRefusesRequestShape(t *testing.T) {
	runRefusals(t, []refusalCase{
		{"batch id", "batch id", setup(func(f *fixture) { f.in.Batch = "ob-20261231-0" })},
		{"batch id with a path", "batch id", setup(func(f *fixture) { f.in.Batch = testBatch + "/.." })},
		{"another ref", "ref", setup(func(f *fixture) { f.in.Ref = "refs/heads/other" })},
		{"a tag", "ref", setup(func(f *fixture) { f.in.Ref = "refs/tags/main" })},
		{"a short sha", "commit", setup(func(f *fixture) { f.in.SHA, f.in.BuildRevision = "1111111", "1111111" })},
		{"no build stamp", "build revision", setup(func(f *fixture) { f.in.BuildRevision = "" })},
		{"built from another commit", "build revision", setup(func(f *fixture) { f.in.BuildRevision = h40("9") })},
		{"built from a changed tree", "build revision", setup(func(f *fixture) { f.in.BuildModified = true })},
		{"sha is not the tip", "tip", setup(func(f *fixture) { f.api.branches["main"] = []string{h40("9")} })},
		{"tip unreadable", "tip", setup(func(f *fixture) { f.api.fail["branch main"] = errors.New("x") })},
	})
}

// Line 2: the pause.
func TestSignRefusesWhenPaused(t *testing.T) {
	var cases []refusalCase
	for _, v := range []string{"", "true", "False", "false ", "0"} {
		cases = append(cases, refusalCase{"switch " + v, "paused", setup(func(f *fixture) { f.in.Paused = v })})
	}
	for _, v := range []string{"onboarding", "rule,onboarding", "nonsense", "rule,", " rule", "Rule"} {
		cases = append(cases, refusalCase{"kinds " + v, "paused", setup(func(f *fixture) { f.in.PausedKinds = v })})
	}
	runRefusals(t, cases)
}

// Line 3: the request branch and the pull request.
func TestSignRefusesRequest(t *testing.T) {
	pull := func(fn func(p *PullRequest)) edits {
		return setup(func(f *fixture) {
			p := goodPull()
			fn(&p)
			f.api.pulls = [][]PullRequest{{p}}
		})
	}
	tree := func(fn func(e []TreeEntry) []TreeEntry) edits {
		return setup(func(f *fixture) { f.api.entries = fn(f.api.entries) })
	}
	fail := func(call string) edits {
		return setup(func(f *fixture) { f.api.fail[call] = errors.New("x") })
	}
	runRefusals(t, []refusalCase{
		{"no request branch", "request branch", setup(func(f *fixture) { delete(f.api.branches, "factory/onboarding-request/"+testBatch) })},
		{"branch is no commit id", "request branch", setup(func(f *fixture) { f.api.branches["factory/onboarding-request/"+testBatch] = []string{"main"} })},
		{"commit unreadable", "request files", fail("commit " + reqSHA)},
		{"tree unreadable", "request files", fail("tree " + reqTreeSHA)},
		{"one file", "request files", tree(func(e []TreeEntry) []TreeEntry { return e[:1] })},
		{"three files", "request files", tree(func(e []TreeEntry) []TreeEntry {
			return append(e, TreeEntry{Path: "x", Mode: "100644", Type: "blob", SHA: draftBlob, Size: 1})
		})},
		{"other name", "request files", tree(func(e []TreeEntry) []TreeEntry { e[1].Path = "other.json"; return e })},
		{"draft twice", "request files", tree(func(e []TreeEntry) []TreeEntry { e[1] = e[0]; return e })},
		{"executable", "request files", tree(func(e []TreeEntry) []TreeEntry { e[0].Mode = "100755"; return e })},
		{"symlink", "request files", tree(func(e []TreeEntry) []TreeEntry { e[0].Mode = "120000"; return e })},
		{"directory", "request files", tree(func(e []TreeEntry) []TreeEntry { e[0].Type, e[0].Mode = "tree", "040000"; return e })},
		{"draft too large", "request files", tree(func(e []TreeEntry) []TreeEntry { e[0].Size = MaxDraftBytes + 1; return e })},
		{"export too large", "request files", tree(func(e []TreeEntry) []TreeEntry { e[1].Size = MaxExportBytes + 1; return e })},
		{"empty draft", "request files", tree(func(e []TreeEntry) []TreeEntry { e[0].Size = 0; return e })},
		{"empty blob", "request files", setup(func(f *fixture) { f.api.blobs[draftBlob] = []byte{} })},
		{"draft unreadable", "request files", fail("blob " + draftBlob)},
		{"export unreadable", "request files", fail("blob " + exportBlob)},
		{"draft not json", "draft", setup(func(f *fixture) { f.api.blobs[draftBlob] = []byte("{") })},
		{"draft with an unknown member", "draft", setup(func(f *fixture) {
			f.api.blobs[draftBlob] = []byte(strings.Replace(string(f.draft), `{"batchId"`, `{"x":1,"batchId"`, 1))
		})},
		{"draft with a member twice", "draft", setup(func(f *fixture) {
			f.api.blobs[draftBlob] = []byte(strings.Replace(string(f.draft), `{"batchId"`, `{"batchId":"x","batchId"`, 1))
		})},
		{"draft of another batch", "draft", setup(func(f *fixture) {
			f.api.blobs[draftBlob] = []byte(strings.Replace(string(f.draft), testBatch, "ob-20261231-2", 1))
		})},
		{"draft of another candidate", "draft", setup(func(f *fixture) {
			f.api.blobs[draftBlob] = []byte(strings.Replace(string(f.draft), "pr-1200", "pr-1201", 1))
		})},
		{"export with an unknown member", "export", setup(func(f *fixture) { f.api.blobs[exportBlob] = []byte(`{"x":1}`) })},
		{"export of another draft", "draft digest", setup(func(f *fixture) { f.export.DraftDigest = dig("another") })},
		{"no pull request", "pull request", setup(func(f *fixture) { f.api.pulls = [][]PullRequest{{}} })},
		{"two pull requests", "pull request", setup(func(f *fixture) { f.api.pulls = [][]PullRequest{{goodPull(), goodPull()}} })},
		{"pull requests unreadable", "pull request", fail("pulls factory/onboarding/" + testBatch)},
		{"closed", "pull request", pull(func(p *PullRequest) { p.State = "closed" })},
		{"not on main", "pull request", pull(func(p *PullRequest) { p.BaseRef = "release" })},
		{"base elsewhere", "pull request", pull(func(p *PullRequest) { p.BaseRepo = "someone/prufyx" })},
		{"from a fork", "pull request", pull(func(p *PullRequest) { p.HeadRepo = "someone/prufyx" })},
		{"from a deleted fork", "pull request", pull(func(p *PullRequest) { p.HeadRepo = "" })},
		{"another branch", "pull request", pull(func(p *PullRequest) { p.HeadRef = "factory/onboarding/ob-20261231-2" })},
		{"no head", "pull request", pull(func(p *PullRequest) { p.HeadSHA = "" })},
		{"no number", "pull request", pull(func(p *PullRequest) { p.Number = 0 })},
	})
}

// Line 4: the key file of the base.
func TestSignRefusesKeyEntry(t *testing.T) {
	second := func(f *fixture) {
		pub, _ := newKey(f.t)
		f.keys.Keys = append(f.keys.Keys, entry(pub, knowledgegate.ApprovalTierOnboardingBot, testNow.Add(30*24*time.Hour)))
	}
	runRefusals(t, []refusalCase{
		{"no key file", "keys file", built(func(f *fixture) { delete(f.checkout.files, f.keysPath) })},
		{"no digest variable", "keys digest", built(func(f *fixture) { f.in.KeysDigest = "" })},
		{"another digest", "keys digest", setup(func(f *fixture) { f.in.KeysDigest = dig("other") })},
		{"changed file", "keys digest", built(func(f *fixture) { f.checkout.files[f.keysPath] = append(f.checkout.files[f.keysPath], ' ') })},
		{"unreadable file", "keys", built(func(f *fixture) {
			f.checkout.files[f.keysPath] = []byte("{}")
			f.in.KeysDigest = knowledgegate.ApprovalKeysDigest([]byte("{}"))
		})},
		{"bot key valid too long", "keys", setup(func(f *fixture) { f.keys.Keys[1].NotAfter = stamp(testNow.Add(91 * 24 * time.Hour)) })},
		{"no bot entry", "key entry", setup(func(f *fixture) { f.keys.Keys = f.keys.Keys[:1] })},
		{"expired", "key entry", setup(func(f *fixture) { f.keys.Keys[1].NotAfter = stamp(testNow.Add(-time.Second)) })},
		{"two active", "key entry", setup(second)},
		{"four days left", "key entry", setup(func(f *fixture) { f.keys.Keys[1].NotAfter = stamp(testNow.Add(4 * 24 * time.Hour)) })},
		{"two bots and no name", "key entry", setup(func(f *fixture) { f.keys.Bots = []string{"other-bot", "the-bot"} })},
		{"no bot listed", "key entry", setup(func(f *fixture) { f.keys.Bots = nil })},
		{"base tree unreadable", "base tree", setup(func(f *fixture) { f.api.fail["commit "+tipSHA] = errors.New("x") })},
	})
}

// Line 7: the frame, field by field. Each case leaves the rest of the frame as
// an admission would have made it.
func TestSignRefusesFrameField(t *testing.T) {
	type R = knowledgegate.OnboardingReadiness
	sealed := func(fn func(r *R)) edits { return edits{sealed: fn} }
	raw := func(fn func(b []byte) []byte) edits {
		return built(func(f *fixture) {
			f.frameRaw = fn(f.frameRaw)
			f.in.FrameDigest = knowledgegate.CandidateDigest(f.frameRaw)
		})
	}
	runRefusals(t, []refusalCase{
		{"digest of another frame", "frame: digest", built(func(f *fixture) { f.in.FrameDigest = dig("other") })},
		{"no digest", "frame: digest", built(func(f *fixture) { f.in.FrameDigest = "" })},
		{"empty", "frame: encoding", raw(func([]byte) []byte { return nil })},
		{"no newline", "frame: encoding", raw(func(b []byte) []byte { return b[:len(b)-1] })},
		{"two lines", "frame: encoding", raw(func(b []byte) []byte { return append(append([]byte{}, b...), b...) })},
		{"spaced", "frame: encoding", raw(func(b []byte) []byte { return append([]byte(" "), b...) })},
		{"unknown member", "frame: encoding", raw(func(b []byte) []byte { return append([]byte(`{"x":1,`), b[1:]...) })},
		{"too large", "frame: encoding", raw(func([]byte) []byte { return append(bytes.Repeat([]byte("a"), MaxFrameBytes), '\n') })},
		{"schema", "frame: schema", inFrame(func(r *R) { r.Schema += "x" })},
		{"record out of range", "frame: record", sealed(func(r *R) { r.Request.Nonce = "x" })},
		{"observed at differs from decided at", "frame: record", sealed(func(r *R) { r.Request.AdmissionBinding.ObservedAt = stamp(testNow) })},
		{"empty decision time", "frame: record", inFrame(func(r *R) { r.Request.DecidedAt, r.Request.AdmissionBinding.ObservedAt = "", "" })},
		{"request digest", "frame: request digest", sealed(func(r *R) { r.RequestDigest = dig("other") })},
		{"key id", "frame: key id", inFrame(func(r *R) { r.KeyID = dig("other") })},
		{"export plan", "frame: export", inFrame(func(r *R) { r.Request.AdmissionBinding.Export.PlanDigest = dig("x") })},
		{"export manifest", "frame: export", inFrame(func(r *R) { r.Request.AdmissionBinding.Export.ManifestDigest = dig("x") })},
		{"export draft", "frame: export", inFrame(func(r *R) { r.Request.AdmissionBinding.Export.DraftDigest = dig("x") })},
		{"export facts", "frame: export", inFrame(func(r *R) { r.Request.AdmissionBinding.Export.FactsDigest = dig("x") })},
		{"export bundle", "frame: export", inFrame(func(r *R) { r.Request.AdmissionBinding.Export.BundleDigest = dig("x") })},
		{"export line", "frame: export", inFrame(func(r *R) { r.Request.AdmissionBinding.Export.ExportLineHash = h40("9") })},
		{"public line", "frame: export", inFrame(func(r *R) { r.Request.AdmissionBinding.Export.PublicLineHash = h40("9") })},
		{"unsigned commit", "frame: unsigned commit", inFrame(func(r *R) { r.Request.AdmissionBinding.UnsignedCommit = h40("9") })},
		{"unsigned tree", "frame: unsigned tree", inFrame(func(r *R) { r.Request.AdmissionBinding.UnsignedTree = h40("9") })},
		{"head tree unreadable", "frame: unsigned tree", setup(func(f *fixture) { f.api.fail["commit "+headSHA] = errors.New("x") })},
		{"batch id", "frame: batch id", inFrame(func(r *R) { r.Request.BatchID = "ob-20261231-2" })},
		{"candidate id", "frame: candidate id", inFrame(func(r *R) { r.Request.CandidateID = "pr-1201" })},
		{"identity", "frame: identity", inFrame(func(r *R) { r.Request.Identity = "the-owner" })},
		{"decision", "frame: decision", inFrame(func(r *R) { r.Request.Decision = "reject" })},
		{"valid for longer", "frame: validity", inFrame(func(r *R) { r.Request.NotAfter = stamp(testNow.Add(73 * time.Hour)) })},
		{"valid for shorter", "frame: validity", inFrame(func(r *R) { r.Request.NotAfter = stamp(testNow.Add(time.Hour)) })},
		{"unreadable end", "frame: validity", inFrame(func(r *R) { r.Request.NotAfter = "2026-13-40T00:00:00Z" })},
		{"unreadable decision time", "frame: record", inFrame(func(r *R) {
			r.Request.DecidedAt, r.Request.AdmissionBinding.ObservedAt = "2026-13-40T00:00:00Z", "2026-13-40T00:00:00Z"
		})},
		{"six projects", "frame: project limit", setup(func(f *fixture) { f.setProjects(6) })},
		{"a project fewer", "frame: projects", inFrame(func(r *R) { r.Request.Projects = r.Request.Projects[:1] })},
		{"a project changed", "frame: projects", inFrame(func(r *R) {
			p := append([]knowledgegate.OnboardingProject{}, r.Request.Projects...)
			p[1].Groups = []string{"other.example.com"}
			r.Request.Projects = p
		})},
		{"sample", "frame: sample", edits{setup: func(f *fixture) { f.setProjects(5) }, sealed: func(r *R) {
			// Another draw of the right size, with the request digest made
			// again so that only the sample is wrong.
			r.Request.Sample = otherSample(r.Request.Sample, len(r.Request.Projects))
			msg, err := knowledgegate.SignedOnboardingV2Bytes(r.Request)
			if err == nil {
				r.RequestDigest = knowledgegate.CandidateDigest(msg)
			}
		}}},
	})
}

// otherSample is a different set of the same size, if there is one.
func otherSample(s []int, n int) []int {
	out := append([]int{}, s...)
	for i := len(out) - 1; i >= 0; i-- {
		limit := n
		if i+1 < len(out) {
			limit = out[i+1]
		}
		if out[i]+1 < limit {
			out[i]++
			return out
		}
		if (i == 0 && out[i] > 0) || (i > 0 && out[i]-1 > out[i-1]) {
			out[i]--
			return out
		}
	}
	return out
}

func TestSignRefusesAnUnreadableFrame(t *testing.T) {
	f := newFixture(t)
	f.build(edits{})
	j := f.job()
	j.Frame = func() ([]byte, error) { return f.frameRaw, errors.New("x") }
	out, err := j.Sign()
	if out != nil || !errors.Is(err, Refusal("frame: unreadable")) || f.stdin.reads != 0 {
		t.Fatalf("got %v", err)
	}
}

// Kind other than new, with a draft that agrees.
func TestSignRefusesAProjectThatIsNotNew(t *testing.T) {
	refused(t, "frame: projects", setup(func(f *fixture) {
		f.draft = []byte(strings.Replace(string(f.draft), `"kind":"new"`, `"kind":"attest"`, 1))
		f.frame.Request.Projects[0].Kind = "attest"
		f.export.DraftDigest = knowledgegate.CandidateDigest(f.draft)
		f.frame.Request.AdmissionBinding.Export = f.export
	}))
}

// The whole published profile is compared: every member of it.
func TestSignRefusesEveryProfileField(t *testing.T) {
	typ := reflect.TypeFor[knowledgegate.PublishedGateProfile]()
	for i := range typ.NumField() {
		field := typ.Field(i)
		t.Run(field.Name, func(t *testing.T) {
			changed := false
			refused(t, "frame: profile", inFrame(func(r *knowledgegate.OnboardingReadiness) {
				v := reflect.ValueOf(&r.Request.AdmissionBinding.Profile).Elem().Field(i)
				switch v.Kind() {
				case reflect.String:
					s := v.String()
					// A commit stays a commit, so the record stays in range.
					if len(s) == 40 {
						v.SetString(h40("9"))
					} else {
						v.SetString(s + "x")
					}
				case reflect.Int, reflect.Int64:
					v.SetInt(v.Int() + 1)
				case reflect.Bool:
					v.SetBool(!v.Bool())
				default:
					t.Fatalf("no change for %s", v.Kind())
				}
				changed = true
			}))
			if !changed {
				t.Fatal("not changed")
			}
		})
	}
}

// Line 8: directly before the key.
func TestSignRefusesStaleFrameOrMovedState(t *testing.T) {
	later := func(fn func(p *PullRequest)) edits {
		return setup(func(f *fixture) {
			p := goodPull()
			fn(&p)
			f.api.pulls = [][]PullRequest{{goodPull()}, {p}}
		})
	}
	runRefusals(t, []refusalCase{
		{"tip moved", "tip moved", setup(func(f *fixture) { f.api.branches["main"] = []string{tipSHA, h40("9")} })},
		{"head moved", "request head moved", later(func(p *PullRequest) { p.HeadSHA = h40("9") })},
		{"another pull request", "request head moved", later(func(p *PullRequest) { p.Number = 1201 })},
		{"closed meanwhile", "pull request", later(func(p *PullRequest) { p.State = "closed" })},
		{"gone meanwhile", "pull request", setup(func(f *fixture) { f.api.pulls = [][]PullRequest{{goodPull()}, {}} })},
		{"too old", "frame age", inFrame(func(r *knowledgegate.OnboardingReadiness) { setDecided(r, testNow.Add(-MaxFrameAge-time.Second)) })},
		{"from the future", "frame age", inFrame(func(r *knowledgegate.OnboardingReadiness) { setDecided(r, testNow.Add(time.Second)) })},
	})
}

// Line 9: the key.
func TestSignRefusesKey(t *testing.T) {
	_, other := newKey(t)
	for name, c := range map[string]struct {
		data []byte
		err  error
	}{
		"nothing":      {},
		"not a key":    {data: []byte("hello\n")},
		"too long":     {data: bytes.Repeat([]byte("a"), knowledgegate.MaxApprovalKeyBytes+1)},
		"another key":  {data: pemKey(t, other)},
		"read failure": {err: errors.New("x")},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.build(edits{})
			f.stdin.data, f.stdin.err = c.data, c.err
			out, err := f.job().Sign()
			if out != nil || !errors.Is(err, Refusal("key")) {
				t.Fatalf("got %v", err)
			}
			for _, b := range f.stdin.bufs {
				if !bytes.Equal(b, make([]byte, len(b))) {
					t.Fatal("the key input was not wiped")
				}
			}
		})
	}
}

// The order of the lines: with two things wrong, the earlier line speaks.
func TestSignOrder(t *testing.T) {
	stale := func(r *knowledgegate.OnboardingReadiness) { setDecided(r, testNow.Add(-time.Hour)) }
	runRefusals(t, []refusalCase{
		{"1 before 2", "tip", setup(func(f *fixture) { f.api.branches["main"] = []string{h40("9")}; f.in.Paused = "true" })},
		{"2 before 3", "paused", setup(func(f *fixture) { f.in.Paused = "true"; f.api.pulls = [][]PullRequest{{}} })},
		{"3 before 4", "pull request", setup(func(f *fixture) { f.api.pulls = [][]PullRequest{{}}; f.in.KeysDigest = dig("x") })},
		{"4 before 7", "keys digest", edits{setup: func(f *fixture) { f.in.KeysDigest = dig("x") }, built: func(f *fixture) { f.in.FrameDigest = "" }}},
		{"7 before 8", "frame: identity", inFrame(func(r *knowledgegate.OnboardingReadiness) { stale(r); r.Request.Identity = "the-owner" })},
	})
}

// A paused job asks the repository for the tip and nothing else.
func TestSignStopsAtThePause(t *testing.T) {
	f := refused(t, "paused", setup(func(f *fixture) { f.in.Paused = "true" }))
	if !slices.Equal(f.log, []string{"branch main"}) {
		t.Fatalf("log %q", f.log)
	}
}
