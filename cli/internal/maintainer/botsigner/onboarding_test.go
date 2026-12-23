// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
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
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

const (
	onbBranch = "factory/onboarding/ob-20261220-2"
	onbBatch  = "ob-20261220-2"
	onbPR     = 1035
	idOB      = "prufyx-onboarder"
	onbBuild  = "3333333333333333333333333333333333333333"
	onbExec   = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
)

var (
	onbBase = strings.Repeat("1", 40)
	onbHead = strings.Repeat("2", 40)
)

func hex40(c byte) string { return strings.Repeat(string(c), 40) }

// onbKey is a throwaway key derived in the test from a fixed seed. It is not a
// real key and protects nothing.
func onbKey() ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("bot signer onboarding test: throwaway key, protects nothing"))
	return ed25519.NewKeyFromSeed(seed[:])
}

type onbDraft struct {
	BatchID     string                            `json:"batchId"`
	CandidateID string                            `json:"candidateId"`
	Projects    []knowledgegate.OnboardingProject `json:"projects"`
}

func onbProject(i int) knowledgegate.OnboardingProject {
	slug := fmt.Sprintf("proj-%02d", i)
	return knowledgegate.OnboardingProject{
		Artifacts: []knowledgegate.OnboardingArtifact{{Digest: digestOf([]byte(slug)), Path: "cli/knowledge/" + slug + "/a.json"}},
		Catalog:   "community",
		Facts:     []string{fmt.Sprintf("component.proj%02d.custom_resource_versions_set", i)},
		Groups:    []string{"example.com"},
		Kind:      knowledgegate.OnboardingKindNew,
		Proof: knowledgegate.OnboardingProof{
			Claims: knowledgegate.OnboardingClaims{Ledger: digestOf([]byte("ledger " + slug))},
			Pair:   knowledgegate.OnboardingPair{FromCommit: hex40('e'), FromTag: "v1.0.0", ToCommit: hex40('f'), ToTag: "v1.1.0"},
			Scan:   []knowledgegate.OnboardingFinding{},
		},
		Slug: slug,
	}
}

func onbDraftFile(n int) onbDraft {
	d := onbDraft{BatchID: onbBatch, CandidateID: fmt.Sprintf("pr-%d", onbPR)}
	for i := 1; i <= n; i++ {
		d.Projects = append(d.Projects, onbProject(i))
	}
	return d
}

func marshalDraft(d onbDraft) []byte {
	raw, _ := json.MarshalIndent(d, "", "  ")
	return append(raw, '\n')
}

// ---- fakes ----

type fakeGit struct {
	f         Fetched
	fetchErr  error
	fetches   []string
	anc       bool
	ancErr    error
	ancCalls  [][2]string
	eq        bool
	eqErr     error
	blobCalls [][]string
	blobRevs  [][2]string
	onFetch   func()
}

func (g *fakeGit) Fetch(branch string) (Fetched, error) {
	g.fetches = append(g.fetches, branch)
	if g.onFetch != nil {
		g.onFetch()
	}
	return g.f, g.fetchErr
}

func (g *fakeGit) IsAncestor(rev, of string) (bool, error) {
	g.ancCalls = append(g.ancCalls, [2]string{rev, of})
	return g.anc, g.ancErr
}

func (g *fakeGit) BlobsEqual(a, b string, paths []string) (bool, error) {
	g.blobRevs = append(g.blobRevs, [2]string{a, b})
	g.blobCalls = append(g.blobCalls, append([]string(nil), paths...))
	return g.eq, g.eqErr
}

type fakeSup struct {
	out   []byte
	err   error
	calls int
	in    SupervisorInput
}

func (s *fakeSup) Run(in SupervisorInput) ([]byte, error) {
	s.calls++
	s.in = in
	return s.out, s.err
}

// ---- fixture ----

type ofx struct {
	*fx
	ocfg     OnboardingConfig
	git      *fakeGit
	sup      *fakeSup
	deps     OnboardingDeps
	draft    []byte
	busy     bool
	locks    int
	releases int
	keysRaw  []byte
}

func newOfx(t *testing.T) *ofx {
	t.Helper()
	f := newFx(t)
	o := &ofx{fx: f, git: &fakeGit{anc: true, eq: true}, sup: &fakeSup{}}
	o.draft = marshalDraft(onbDraftFile(4))
	dir := filepath.Join(f.root, "onboarding")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o700)
	priv := onbKey()
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, "bot"), pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	f.secrets = append(f.secrets, hex.EncodeToString(priv.Seed()), string(pemBytes), strings.Split(string(pemBytes), "\n")[1])
	pub := priv.Public().(ed25519.PublicKey)
	o.writePub(func(pe *pubEntry) {
		*pe = pubEntry{KeyID: knowledgegate.ApprovalKeyID(pub), PublicKey: hex.EncodeToString(pub), NotAfter: testNow.Add(30 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"), Tier: knowledgegate.ApprovalTierOnboardingBot, Kinds: []string{"onboarding"}, Identity: idOB}
	})
	o.write("audit.log", "", 0o600)
	o.ocfg = OnboardingConfig{OnboardingKeyDir: dir, ApprovalKeyDir: f.cfg.ApprovalKeyDir, GatePathsKeyDir: f.cfg.GatePathsKeyDir, PauseKindsFile: f.cfg.PauseKindsFile, AuditLog: f.cfg.AuditLog, Identity: idOB}
	o.setKeys(nil)
	o.git.f = Fetched{Base: onbBase, Head: onbHead, KeysFile: o.keysRaw, BaseBatchFiles: []string{"ob-20261219-1.json"}, HeadBatchFiles: []string{"ob-20261219-1.json"}}
	o.sup.out = goldenResponse(o.keysRaw)
	o.deps = OnboardingDeps{
		Git: o.git, Sup: o.sup,
		Sweep: func() error { return nil },
		Build: BuildInfo{Stamped: true, Revision: onbBuild, ExecSHA256: onbExec},
		TryLock: func() (func(), bool) {
			if o.busy {
				return nil, false
			}
			o.locks++
			return func() { o.releases++ }, true
		},
	}
	return o
}

func (o *ofx) writePub(edit func(*pubEntry)) {
	o.t.Helper()
	p := filepath.Join(o.root, "onboarding", "bot.pub.json")
	var pe pubEntry
	if raw, err := os.ReadFile(p); err == nil {
		json.Unmarshal(raw, &pe)
	}
	edit(&pe)
	raw, _ := json.Marshal(pe)
	if err := os.WriteFile(p, append(raw, '\n'), 0o600); err != nil {
		o.t.Fatal(err)
	}
	os.Chmod(p, 0o600)
}

func onbKeysFile(edit func(*knowledgegate.ApprovalKeys)) []byte {
	pub := onbKey().Public().(ed25519.PublicKey)
	k := knowledgegate.ApprovalKeys{
		Schema: knowledgegate.ApprovalKeysSchema, Role: knowledgegate.ApprovalKeyRole,
		Owners: []string{"prufyx-owner"}, Bots: []string{idOB},
		Keys: []knowledgegate.ApprovalKey{{KeyID: knowledgegate.ApprovalKeyID(pub), PublicKey: hex.EncodeToString(pub), NotAfter: testNow.Add(30 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"), Tier: knowledgegate.ApprovalTierOnboardingBot}},
	}
	if edit != nil {
		edit(&k)
	}
	raw, _ := json.MarshalIndent(k, "", "  ")
	return append(raw, '\n')
}

// setKeys rebuilds the fetched key file and keeps the root pin equal to it.
func (o *ofx) setKeys(edit func(*knowledgegate.ApprovalKeys)) {
	o.keysRaw = onbKeysFile(edit)
	o.ocfg.KeysPin = knowledgegate.ApprovalKeysDigest(o.keysRaw)
	o.git.f.KeysFile = o.keysRaw
}

func otherBotKey(notAfter time.Time) knowledgegate.ApprovalKey {
	seed := sha256.Sum256([]byte("bot signer onboarding test: second throwaway key"))
	pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	return knowledgegate.ApprovalKey{KeyID: knowledgegate.ApprovalKeyID(pub), PublicKey: hex.EncodeToString(pub), NotAfter: notAfter.Format("2006-01-02T15:04:05Z"), Tier: knowledgegate.ApprovalTierOnboardingBot}
}

func (o *ofx) request(mut func(*OnboardingRequest)) []byte {
	r := OnboardingRequest{
		Kind: "onboarding", PR: onbPR, Branch: onbBranch, Base: onbBase, Head: onbHead,
		Draft: base64.StdEncoding.EncodeToString(o.draft),
		Export: OnboardingExport{
			PlanDigest: digestOf([]byte("plan")), ManifestDigest: digestOf([]byte("manifest")), DraftDigest: digestOf(o.draft),
			FactsDigest: digestOf([]byte("facts")), BundleDigest: digestOf([]byte("bundle")),
			ExportLineHash: hex40('5'), PublicLineHash: hex40('6'),
		},
		Daily: []OnboardingDaily{},
	}
	if mut != nil {
		mut(&r)
	}
	return marshalRequest(r)
}

func marshalRequest(r OnboardingRequest) []byte {
	raw, _ := json.MarshalIndent(r, "", "  ")
	return append(raw, '\n')
}

// withDraft puts draft bytes into the request and keeps the digest equal.
func withDraft(r *OnboardingRequest, d []byte) {
	r.Draft = base64.StdEncoding.EncodeToString(d)
	r.Export.DraftDigest = digestOf(d)
}

func (o *ofx) run(raw []byte) OnboardingResult {
	return o.env.SignOnboarding(o.ocfg, o.deps, raw)
}

func (o *ofx) auditBytes() []byte {
	raw, _ := os.ReadFile(o.ocfg.AuditLog)
	return raw
}

func (o *ofx) seedAudit(lines ...string) {
	o.t.Helper()
	o.write("audit.log", strings.Join(lines, "\n")+"\n", 0o600)
}

func auditAt(at time.Time, kind, result, batch string, projects int) string {
	return fmt.Sprintf(`{"time":%q,"kind":%q,"result":%q,"batchId":%q,"projects":%d}`, at.Format("2006-01-02T15:04:05Z"), kind, result, batch, projects)
}

// refuse runs the request and requires exactly one closed refusal, no output,
// no new audit line, no supervisor call and a released lock.
func (o *ofx) refuse(name string, raw []byte, code int, line string) OnboardingResult {
	o.t.Helper()
	before := o.auditBytes()
	res := o.run(raw)
	if res.Code != code || res.Line != line || len(res.Out) != 0 {
		o.t.Fatalf("%s: got code %d line %q (%d output bytes), want code %d line %q and no output", name, res.Code, res.Line, len(res.Out), code, line)
	}
	o.noLeak(res.Line)
	if !bytes.Equal(before, o.auditBytes()) {
		o.t.Fatalf("%s: the refusal changed the audit log", name)
	}
	if o.sup.calls != 0 {
		o.t.Fatalf("%s: the supervisor was called", name)
	}
	if o.locks != o.releases {
		o.t.Fatalf("%s: the lock was not released", name)
	}
	return res
}

func (o *ofx) mustSign(name string, raw []byte) OnboardingResult {
	o.t.Helper()
	res := o.run(raw)
	if res.Code != ExitSigned || res.Line != "" || len(res.Out) == 0 {
		o.t.Fatalf("%s: got code %d line %q, want signed", name, res.Code, res.Line)
	}
	return res
}

// ---- golden response ----

func goldenResponse(keysRaw []byte) []byte {
	priv := onbKey()
	pub := priv.Public().(ed25519.PublicKey)
	kid := knowledgegate.ApprovalKeyID(pub)
	at := testNow.Format("2006-01-02T15:04:05Z")
	after := testNow.Add(72 * time.Hour).Format("2006-01-02T15:04:05Z")
	st := knowledgegate.OnboardingState{PackRevision: "pack.1", RegistryDigest: digestOf([]byte("r")), TableDigest: digestOf([]byte("t")), TargetsDigest: digestOf([]byte("g"))}
	d := onbDraftFile(4)
	rec := knowledgegate.OnboardingRecordV2{
		AdmissionBinding: knowledgegate.OnboardingAdmissionBinding{
			Profile: knowledgegate.PublishedGateProfile{
				Schema: "prufyx.io/published-gate-admission-profile/v1", Repository: "prufyx/prufyx", BaseCommit: onbBase, BaseTree: hex40('b'),
				KeysDigest: knowledgegate.ApprovalKeysDigest(keysRaw), Identity: idOB, KeyID: kid, KeyNotAfter: testNow.Add(30 * 24 * time.Hour).Format("2006-01-02T15:04:05Z"),
				Tier: knowledgegate.ApprovalTierOnboardingBot, Kind: knowledgegate.OnboardingKindNew,
				MaxProjects: knowledgegate.MaxBotOnboardingProjects, MaxBatchesWindow: knowledgegate.MaxBotBatchesWeek, MaxProjectsWindow: knowledgegate.MaxBotProjectsWeek,
				WindowSeconds: 7 * 24 * 3600, MaxValiditySeconds: 72 * 3600, KeyMarginSeconds: 4 * 24 * 3600, PauseRequiredFalse: true,
			},
			Export: knowledgegate.OnboardingExportBinding{
				PlanDigest: digestOf([]byte("plan")), ManifestDigest: digestOf([]byte("manifest")), DraftDigest: digestOf(marshalDraft(d)),
				FactsDigest: digestOf([]byte("facts")), BundleDigest: digestOf([]byte("bundle")), ExportLineHash: hex40('5'), PublicLineHash: hex40('6'),
			},
			UnsignedCommit: onbHead, UnsignedTree: hex40('c'),
			Changes:    []knowledgegate.OnboardingGitChange{{Path: "cli/knowledge/proj-01/a.json", Status: "A", Head: knowledgegate.OnboardingBlobSide{Mode: "100644", Blob: hex40('d'), Digest: digestOf([]byte("a"))}}},
			ObservedAt: at, DailyCommits: []knowledgegate.DailyCommit{}, HistoryDigest: digestOf([]byte("history")),
		},
		OnboardingRecord: knowledgegate.OnboardingRecord{
			Base: st, Head: st, BatchID: onbBatch, CandidateID: fmt.Sprintf("pr-%d", onbPR), ChangeSetDigest: digestOf([]byte("changes")),
			DecidedAt: at, Decision: knowledgegate.ApprovalDecisionApprove, Identity: idOB, Nonce: strings.Repeat("ab", 16), NotAfter: after,
			Projects: d.Projects, Sample: []int{0, 1, 2}, SummaryDigest: digestOf([]byte("summary")),
		},
	}
	msg, err := knowledgegate.SignedOnboardingV2Bytes(rec)
	if err != nil {
		panic(err.Error())
	}
	env := knowledgegate.OnboardingEnvelopeV2{Schema: knowledgegate.OnboardingSchemaV2, Record: rec, KeyID: kid, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))}
	out, _ := json.MarshalIndent(env, "", "  ")
	return append(out, '\n')
}

func goldenPaths() (string, string) {
	return filepath.Join("testdata", "onboarding-request.golden.json"), filepath.Join("testdata", "onboarding-response.golden.json")
}

func TestOnboardingGoldenFiles(t *testing.T) {
	o := newOfx(t)
	reqPath, respPath := goldenPaths()
	req, resp := o.request(nil), goldenResponse(o.keysRaw)
	if os.Getenv("PRUFYX_WRITE_GOLDEN") == "1" {
		os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(reqPath, req, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(respPath, resp, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gotReq, err := os.ReadFile(reqPath)
	if err != nil || !bytes.Equal(gotReq, req) {
		t.Fatalf("golden request missing or not equal to the fixture request (%v)", err)
	}
	gotResp, err := os.ReadFile(respPath)
	if err != nil || !bytes.Equal(gotResp, resp) {
		t.Fatalf("golden response missing or not equal to the fixture response (%v)", err)
	}
	var env knowledgegate.OnboardingEnvelopeV2
	if err := json.Unmarshal(gotResp, &env); err != nil {
		t.Fatal(err)
	}
	msg, err := knowledgegate.SignedOnboardingV2Bytes(env.Record)
	if err != nil {
		t.Fatalf("golden response record is not a valid v2 record: %v", err)
	}
	sig, _ := base64.StdEncoding.Strict().DecodeString(env.Signature)
	if !ed25519.Verify(onbKey().Public().(ed25519.PublicKey), msg, sig) || !bytes.HasSuffix(gotResp, []byte("}\n")) {
		t.Fatal("golden response does not verify under the throwaway key or lacks the final newline")
	}
	// The golden request is above the old 4 KiB cap and parses as the kind.
	if len(gotReq) <= MaxRequestBytes {
		t.Fatalf("golden request is %d bytes, want more than the old cap %d", len(gotReq), MaxRequestBytes)
	}
	if r, err := ParseOnboardingRequest(gotReq); err != nil || r.Branch != onbBranch || r.PR != onbPR || r.Kind != "onboarding" {
		t.Fatalf("golden request does not parse as the kind: %v", err)
	}
	if res := o.run(gotReq); res.Code != ExitSigned || !bytes.Equal(res.Out, gotResp) {
		t.Fatalf("golden request: code %d line %q, want the golden response bytes", res.Code, res.Line)
	}
}

// ---- request shape (exit 12, refused: request) ----

func TestOnboardingRequestShapeRefused(t *testing.T) {
	o := newOfx(t)
	valid := string(o.request(nil))
	members := func() map[string]json.RawMessage {
		m := map[string]json.RawMessage{}
		if err := json.Unmarshal([]byte(valid), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	without := func(name string) string {
		m := members()
		delete(m, name)
		raw, _ := json.Marshal(m)
		return string(raw)
	}
	exportWith := func(edit func(map[string]json.RawMessage)) string {
		m := members()
		e := map[string]json.RawMessage{}
		json.Unmarshal(m["export"], &e)
		edit(e)
		m["export"], _ = json.Marshal(e)
		raw, _ := json.Marshal(m)
		return string(raw)
	}
	cases := map[string]string{
		"gitDir member":         strings.Replace(valid, `"kind"`, `"gitDir": "/x", "kind"`, 1),
		"keysDigest member":     strings.Replace(valid, `"kind"`, `"keysDigest": "sha256:00", "kind"`, 1),
		"time member":           strings.Replace(valid, `"kind"`, `"now": "2026-12-20T10:00:00Z", "kind"`, 1),
		"identity member":       strings.Replace(valid, `"kind"`, `"identity": "x", "kind"`, 1),
		"duplicate member":      strings.Replace(valid, `"kind"`, `"pr": 1, "kind"`, 1),
		"case variant member":   strings.Replace(valid, `"kind"`, `"Kind"`, 1),
		"trailing data":         valid + "x",
		"two documents":         valid + valid,
		"null":                  "null",
		"array":                 "[]",
		"empty":                 "",
		"wrong kind":            strings.Replace(valid, `"onboarding"`, `"batch"`, 1),
		"approval kind":         strings.Replace(valid, `"onboarding"`, `"rule"`, 1),
		"pr zero":               strings.Replace(valid, `"pr": 1035`, `"pr": 0`, 1),
		"pr as string":          strings.Replace(valid, `"pr": 1035`, `"pr": "1035"`, 1),
		"base short":            strings.Replace(valid, onbBase, onbBase[:39], 1),
		"head upper case":       strings.Replace(valid, onbHead, strings.ToUpper(strings.Repeat("a", 40)), 1),
		"draft not base64":      strings.Replace(valid, `"draft": "`, `"draft": "!!`, 1),
		"daily null":            strings.Replace(valid, `"daily": []`, `"daily": null`, 1),
		"daily entry extra":     strings.Replace(valid, `"daily": []`, fmt.Sprintf(`"daily": [{"sha": %q, "parent": null, "author": null, "x": 1}]`, hex40('7')), 1),
		"daily entry bad sha":   strings.Replace(valid, `"daily": []`, `"daily": [{"sha": "zz", "parent": null, "author": null}]`, 1),
		"daily entry no author": strings.Replace(valid, `"daily": []`, fmt.Sprintf(`"daily": [{"sha": %q, "parent": null}]`, hex40('7')), 1),
		"daily over 300":        strings.Replace(valid, `"daily": []`, `"daily": [`+strings.TrimSuffix(strings.Repeat(fmt.Sprintf(`{"sha": %q, "parent": null, "author": null},`, hex40('7')), 301), ",")+`]`, 1),
		"export extra member":   exportWith(func(e map[string]json.RawMessage) { e["extra"] = json.RawMessage(`"x"`) }),
		"export plan short":     exportWith(func(e map[string]json.RawMessage) { e["planDigest"] = json.RawMessage(`"sha256:abc"`) }),
		"export plan upper": exportWith(func(e map[string]json.RawMessage) {
			e["planDigest"] = json.RawMessage(`"sha256:` + strings.Repeat("A", 64) + `"`)
		}),
		"export line hash 39": exportWith(func(e map[string]json.RawMessage) { e["publicLineHash"] = json.RawMessage(`"` + hex40('6')[:39] + `"`) }),
		"export line hash sha": exportWith(func(e map[string]json.RawMessage) {
			e["exportLineHash"] = json.RawMessage(`"sha256:` + strings.Repeat("a", 64) + `"`)
		}),
	}
	for _, name := range []string{"kind", "pr", "branch", "base", "head", "draft", "export", "daily"} {
		cases["missing "+name] = without(name)
	}
	for _, name := range []string{"planDigest", "manifestDigest", "draftDigest", "factsDigest", "bundleDigest", "exportLineHash", "publicLineHash"} {
		name := name
		cases["export missing "+name] = exportWith(func(e map[string]json.RawMessage) { delete(e, name) })
	}
	for name, raw := range cases {
		o.refuse(name, []byte(raw), ExitPolicy, LineRequest)
	}
}

func TestOnboardingRequestSizeCapForThisKindOnly(t *testing.T) {
	o := newOfx(t)
	big := bytes.Repeat([]byte(" "), MaxOnboardingRequestBytes+1)
	o.refuse("request over 2 MiB", append(o.request(nil), big...), ExitPolicy, LineRequest)
	// The old cap is unchanged for every other kind.
	if MaxRequestBytes != 4<<10 {
		t.Fatalf("MaxRequestBytes = %d, want 4096", MaxRequestBytes)
	}
	out, err := o.env.Sign(o.fx.cfg, bytes.Repeat([]byte(" "), MaxRequestBytes+1))
	if err == nil || len(out) != 0 {
		t.Fatal("old kinds accept a request over the old cap")
	}
}

func TestOnboardingKindIsNotSignedByApprovalPath(t *testing.T) {
	f := newFx(t)
	for _, kind := range []string{"onboarding", "batch"} {
		raw, _ := json.Marshal(Request{Kind: kind, Head: head1, PR: 7, Pack: "p", RuleID: "r", BaseDigest: knowledgegate.ApprovalBaseAbsent, CandidateDigest: digestOf(candidate)})
		out, err := f.env.Sign(f.cfg, raw)
		f.refused("old path "+kind, "kind is not allowed for any key", out, err)
	}
	if contains(approvalKeyKinds, "onboarding") || contains(gatePathsKeyKinds, "onboarding") {
		t.Fatal("onboarding is in a key kind list of the old path")
	}
	// An approval key directory whose entry names onboarding is refused by the old path.
	f.rewritePub("approval", "approver", func(pe *pubEntry) { pe.Kinds = append(pe.Kinds, "onboarding") })
	out, err := f.sign(ruleReq(head1))
	f.refused("approval key naming onboarding", "names a kind this helper does not sign", out, err)
}

// ---- policy checks on caller bytes ----

func TestOnboardingBranchPattern(t *testing.T) {
	o := newOfx(t)
	for _, b := range []string{
		"", "main", "factory/onboarding/ob-20261220-2\n", "factory/onboarding/ob-20261220-2/x", "xfactory/onboarding/ob-20261220-2",
		"refs/heads/factory/onboarding/ob-20261220-2", "factory/onboarding/ob-2026122-2", "factory/onboarding/ob-202612201-2",
		"factory/onboarding/ob-20261220-0", "factory/onboarding/ob-20261220-02", "factory/onboarding/ob-20261220-1000",
		"factory/onboarding/OB-20261220-2", "factory/onboarding/ob-20261220-", "factory/onboarding/ob-2026122a-2",
		"factory/onboard/ob-20261220-2", "factory/onboarding/../ob-20261220-2", "pr/1035",
	} {
		b := b
		o.refuse("branch "+b, o.request(func(r *OnboardingRequest) { r.Branch = b }), ExitPolicy, LineBranch)
	}
	if len(o.git.fetches) != 0 {
		t.Fatal("git was reached before the branch pattern was checked")
	}
}

func TestOnboardingBatchAndCandidateIDs(t *testing.T) {
	o := newOfx(t)
	// The branch is well formed but names another batch than the draft.
	o.refuse("branch suffix differs from draft batch id", o.request(func(r *OnboardingRequest) { r.Branch = "factory/onboarding/ob-20261220-3" }), ExitPolicy, LineBatchID)
	d := onbDraftFile(4)
	d.BatchID = "ob-bad"
	o.refuse("draft batch id bad", o.request(func(r *OnboardingRequest) { withDraft(r, marshalDraft(d)) }), ExitPolicy, LineBatchID)
	d = onbDraftFile(4)
	d.CandidateID = "pr-1036"
	o.refuse("candidate id of another pr", o.request(func(r *OnboardingRequest) { withDraft(r, marshalDraft(d)) }), ExitPolicy, LineCandidate)
	d.CandidateID = fmt.Sprintf("pr-%d-x", onbPR)
	o.refuse("candidate id with suffix", o.request(func(r *OnboardingRequest) { withDraft(r, marshalDraft(d)) }), ExitPolicy, LineCandidate)
	d.CandidateID = ""
	o.refuse("candidate id empty", o.request(func(r *OnboardingRequest) { withDraft(r, marshalDraft(d)) }), ExitPolicy, LineCandidate)
}

func TestOnboardingDraftDigest(t *testing.T) {
	o := newOfx(t)
	o.refuse("digest of other bytes", o.request(func(r *OnboardingRequest) { r.Export.DraftDigest = digestOf([]byte("other")) }), ExitPolicy, LineDraftDigest)
	o.refuse("one byte appended after digest", o.request(func(r *OnboardingRequest) {
		r.Draft = base64.StdEncoding.EncodeToString(append(append([]byte(nil), o.draft...), ' '))
	}), ExitPolicy, LineDraftDigest)
	if len(o.git.fetches) != 0 {
		t.Fatal("git was reached before the draft digest was checked")
	}
}

func TestOnboardingProjectLimits(t *testing.T) {
	o := newOfx(t)
	over := marshalDraft(onbDraftFile(16))
	o.refuse("16 projects", o.request(func(r *OnboardingRequest) { withDraft(r, over) }), ExitPolicy, LineProjects)
	o.refuse("no projects", o.request(func(r *OnboardingRequest) { withDraft(r, marshalDraft(onbDraftFile(0))) }), ExitPolicy, LineProjects)
	d := onbDraftFile(3)
	d.Projects[1].Kind = knowledgegate.OnboardingKindAttest
	o.refuse("one attest project", o.request(func(r *OnboardingRequest) { withDraft(r, marshalDraft(d)) }), ExitPolicy, LineProjects)
	d = onbDraftFile(3)
	d.Projects[2].Kind = ""
	o.refuse("project without kind", o.request(func(r *OnboardingRequest) { withDraft(r, marshalDraft(d)) }), ExitPolicy, LineProjects)
	o.refuse("draft is not JSON", o.request(func(r *OnboardingRequest) { withDraft(r, []byte("not json\n")) }), ExitPolicy, LineRequest)
	// Exactly 15 projects, all new, is the boundary and signs.
	o.mustSign("15 projects", o.request(func(r *OnboardingRequest) { withDraft(r, marshalDraft(onbDraftFile(15))) }))
}

func TestOnboardingBatchIDReused(t *testing.T) {
	o := newOfx(t)
	f := o.git.f
	o.git.f.BaseBatchFiles = append(append([]string(nil), f.BaseBatchFiles...), onbBatch+".json")
	o.refuse("id file at base", o.request(nil), ExitPolicy, LineBatchReused)
	o.git.f = f
	o.git.f.HeadBatchFiles = append(append([]string(nil), f.HeadBatchFiles...), onbBatch+".json")
	o.refuse("id file at head", o.request(nil), ExitPolicy, LineBatchReused)
	o.git.f = f
	// An id in the audit log is reused even when its line is older than the window and not signed.
	o.seedAudit(auditAt(testNow.Add(-30*24*time.Hour), "onboarding", "signed", onbBatch, 2))
	o.refuse("id in audit log", o.request(nil), ExitPolicy, LineBatchReused)
	o.seedAudit(auditAt(testNow.Add(-time.Hour), "onboarding", "refused", onbBatch, 2))
	o.refuse("id in audit log, refused line", o.request(nil), ExitPolicy, LineBatchReused)
}

// ---- refs, keys pin, key tier, pause, build ----

func TestOnboardingRefsMovedAndFetchFailure(t *testing.T) {
	o := newOfx(t)
	f := o.git.f
	o.git.f.Base = strings.Repeat("9", 40)
	o.refuse("base moved", o.request(nil), ExitPolicy, LineRefMoved)
	o.git.f = f
	o.git.f.Head = strings.Repeat("9", 40)
	o.refuse("head moved", o.request(nil), ExitPolicy, LineRefMoved)
	o.git.f = f
	o.git.fetchErr = errors.New("network down")
	o.refuse("fetch fails", o.request(nil), ExitInternal, LineFetch)
	o.git.fetchErr = nil
	o.mustSign("refs equal", o.request(nil))
	if got := o.git.fetches[len(o.git.fetches)-1]; got != onbBranch {
		t.Fatalf("fetched %q, want the request branch only", got)
	}
}

func TestOnboardingKeysPin(t *testing.T) {
	o := newOfx(t)
	o.ocfg.KeysPin = knowledgegate.ApprovalKeysDigest([]byte("another file\n"))
	o.refuse("pin differs from fetched file", o.request(nil), ExitPolicy, LineKeysPin)
	o.ocfg.KeysPin = ""
	o.refuse("no pin configured", o.request(nil), ExitPolicy, LineKeysPin)
	o.setKeys(nil)
	o.git.f.KeysFile = append(append([]byte(nil), o.keysRaw...), ' ', '\n')
	o.refuse("fetched file differs by whitespace", o.request(nil), ExitPolicy, LineKeysPin)
}

func TestOnboardingKeyChecks(t *testing.T) {
	soon := testNow.Add(4 * 24 * time.Hour)
	cases := []struct {
		name string
		do   func(o *ofx)
	}{
		{"no bot key in the key file", func(o *ofx) {
			o.setKeys(func(k *knowledgegate.ApprovalKeys) { k.Keys[0].Tier = ""; k.Keys[0].Identity = "" })
		}},
		{"two active bot keys", func(o *ofx) {
			o.setKeys(func(k *knowledgegate.ApprovalKeys) {
				k.Keys = append(k.Keys, otherBotKey(testNow.Add(30*24*time.Hour)))
			})
		}},
		{"bot key with exactly 4 days left", func(o *ofx) {
			o.setKeys(func(k *knowledgegate.ApprovalKeys) { k.Keys[0].NotAfter = soon.Format("2006-01-02T15:04:05Z") })
		}},
		{"bot key expired", func(o *ofx) {
			o.setKeys(func(k *knowledgegate.ApprovalKeys) {
				k.Keys[0].NotAfter = testNow.Add(-time.Second).Format("2006-01-02T15:04:05Z")
			})
		}},
		{"key file names another key", func(o *ofx) {
			o.setKeys(func(k *knowledgegate.ApprovalKeys) { k.Keys[0] = otherBotKey(testNow.Add(30 * 24 * time.Hour)) })
		}},
		{"identity not listed in bots", func(o *ofx) { o.ocfg.Identity = "someone-else" }},
		{"bots list without the identity", func(o *ofx) { o.setKeys(func(k *knowledgegate.ApprovalKeys) { k.Bots = []string{"another-bot"} }) }},
		{"pinned entry carries kinds", func(o *ofx) {
			o.setKeys(func(k *knowledgegate.ApprovalKeys) { k.Keys[0].Kinds = []string{"onboarding"} })
		}},
		{"key dir is the approval key dir", func(o *ofx) { o.ocfg.OnboardingKeyDir = o.ocfg.ApprovalKeyDir }},
		{"local entry of tier approval-bot", func(o *ofx) { o.writePub(func(pe *pubEntry) { pe.Tier = tierBot }) }},
		{"local entry without the onboarding kind", func(o *ofx) { o.writePub(func(pe *pubEntry) { pe.Kinds = []string{"rule"} }) }},
		{"local entry with an approval kind besides", func(o *ofx) { o.writePub(func(pe *pubEntry) { pe.Kinds = []string{"onboarding", "rule"} }) }},
		{"local entry of another key", func(o *ofx) {
			o.writePub(func(pe *pubEntry) {
				k := otherBotKey(testNow.Add(30 * 24 * time.Hour))
				pe.KeyID, pe.PublicKey = k.KeyID, k.PublicKey
			})
		}},
		{"local entry expired", func(o *ofx) {
			o.writePub(func(pe *pubEntry) { pe.NotAfter = testNow.Add(-time.Hour).Format("2006-01-02T15:04:05Z") })
		}},
		{"key file mode 0644", func(o *ofx) { os.Chmod(filepath.Join(o.root, "onboarding", "bot"), 0o644) }},
		{"key file not owned by root", func(o *ofx) { o.badOwner["bot"] = true }},
		{"key dir not 0700", func(o *ofx) { os.Chmod(filepath.Join(o.root, "onboarding"), 0o750) }},
		{"key dir missing", func(o *ofx) { os.RemoveAll(filepath.Join(o.root, "onboarding")) }},
	}
	for _, c := range cases {
		o := newOfx(t)
		c.do(o)
		o.refuse(c.name, o.request(nil), ExitPolicy, LineKey)
	}
	// Boundaries and tolerated shapes sign.
	o := newOfx(t)
	o.setKeys(func(k *knowledgegate.ApprovalKeys) {
		k.Keys[0].NotAfter = soon.Add(time.Second).Format("2006-01-02T15:04:05Z")
	})
	o.mustSign("4 days and one second left", o.request(nil))
	o = newOfx(t)
	o.setKeys(func(k *knowledgegate.ApprovalKeys) { k.Keys = append(k.Keys, otherBotKey(testNow.Add(-time.Hour))) })
	o.mustSign("a second bot key that is expired", o.request(nil))
}

func TestOnboardingPause(t *testing.T) {
	o := newOfx(t)
	for name, content := range map[string]string{"onboarding listed": "onboarding\n", "among others": "rule,onboarding\n", "unknown token": "nonsense\n", "trailing comma": "rule,\n", "blank token": ",\n"} {
		o.write("pause", content, 0o600)
		o.refuse("pause "+name, o.request(nil), ExitPolicy, LinePaused)
	}
	o.write("pause", "onboarding\n", 0o666)
	o.refuse("pause file writable by others", o.request(nil), ExitPolicy, LinePaused)
	os.Remove(o.ocfg.PauseKindsFile)
	o.refuse("pause file missing", o.request(nil), ExitPolicy, LinePaused)
	o.badOwner["pause"] = true
	o.write("pause", "", 0o600)
	o.refuse("pause file not owned by root", o.request(nil), ExitPolicy, LinePaused)
	o.badOwner["pause"] = false
	// Pausing another kind does not pause this one.
	o.write("pause", "rule,member\n", 0o600)
	o.mustSign("other kinds paused", o.request(nil))
}

func TestOnboardingBuildRevision(t *testing.T) {
	o := newOfx(t)
	o.deps.Build = BuildInfo{Stamped: false, ExecSHA256: onbExec}
	o.refuse("no revision stamp", o.request(nil), ExitPolicy, LineBuild)
	o.deps.Build = BuildInfo{Stamped: true, Modified: true, Revision: onbBuild, ExecSHA256: onbExec}
	o.refuse("modified build", o.request(nil), ExitPolicy, LineBuild)
	o.deps.Build = BuildInfo{Stamped: true, Revision: "", ExecSHA256: onbExec}
	o.refuse("empty revision", o.request(nil), ExitPolicy, LineBuild)
	o.deps.Build = BuildInfo{Stamped: true, Revision: onbBuild, ExecSHA256: onbExec}
	o.git.anc = false
	o.refuse("revision not an ancestor of base", o.request(nil), ExitPolicy, LineBuild)
	o.git.anc, o.git.ancErr = true, errors.New("git failed")
	o.refuse("ancestor check fails", o.request(nil), ExitPolicy, LineBuild)
	o.git.ancErr = nil
	o.git.eq = false
	o.refuse("a pinned blob differs", o.request(nil), ExitPolicy, LineBuild)
	o.git.eq, o.git.eqErr = true, errors.New("git failed")
	o.refuse("blob check fails", o.request(nil), ExitPolicy, LineBuild)
	o.git.eqErr = nil
	o.git.ancCalls, o.git.blobCalls, o.git.blobRevs = nil, nil, nil
	o.mustSign("build agrees with base", o.request(nil))
	if len(o.git.ancCalls) != 1 || o.git.ancCalls[0] != [2]string{onbBuild, onbBase} {
		t.Fatalf("ancestor check calls %v, want build revision against fetched base", o.git.ancCalls)
	}
	if len(o.git.blobCalls) != 1 || strings.Join(o.git.blobCalls[0], "\n") != strings.Join(PinnedGateBlobs, "\n") || o.git.blobRevs[0] != [2]string{onbBuild, onbBase} {
		t.Fatalf("blob check %v %v, want every pinned file at build revision and base", o.git.blobRevs, o.git.blobCalls)
	}
}

// ---- local counter and audit log ----

func TestOnboardingLocalCounter(t *testing.T) {
	week := 7 * 24 * time.Hour
	signed := func(i int, at time.Time, projects int) string {
		return auditAt(at, "onboarding", "signed", fmt.Sprintf("ob-20261201-%d", i+1), projects)
	}
	fill := func(n int, at time.Time, projects int) []string {
		var l []string
		for i := 0; i < n; i++ {
			l = append(l, signed(i, at, projects))
		}
		return l
	}
	recent := testNow.Add(-time.Hour)
	o := newOfx(t)
	o.seedAudit(fill(14, recent, 1)...)
	o.refuse("14 signed batches in 7 days", o.request(nil), ExitPolicy, LineLocalCap)
	if len(o.git.fetches) != 0 {
		t.Fatal("git was reached before the local counter was checked")
	}
	o.seedAudit(fill(13, recent, 1)...)
	o.mustSign("13 signed batches", o.request(nil))

	o = newOfx(t)
	o.seedAudit(signed(0, recent, 200))
	o.refuse("200 + 11 projects", o.request(func(r *OnboardingRequest) { withDraft(r, marshalDraft(onbDraftFile(11))) }), ExitPolicy, LineLocalCap)
	o.mustSign("200 + 10 projects", o.request(func(r *OnboardingRequest) { withDraft(r, marshalDraft(onbDraftFile(10))) }))

	// Time basis: signing time, older than 7 x 24 h is not counted, later is.
	o = newOfx(t)
	o.seedAudit(fill(14, testNow.Add(-week), 1)...)
	o.mustSign("14 lines exactly 7 days old", o.request(nil))
	o = newOfx(t)
	o.seedAudit(fill(14, testNow.Add(-week+time.Second), 1)...)
	o.refuse("14 lines one second inside the window", o.request(nil), ExitPolicy, LineLocalCap)
	// Lines of other results or kinds are not counted.
	o = newOfx(t)
	lines := []string{}
	for i := 0; i < 14; i++ {
		lines = append(lines, auditAt(recent, "onboarding", "refused", fmt.Sprintf("ob-20261201-%d", i+1), 1), auditAt(recent, "rule", "signed", "", 1))
	}
	o.seedAudit(lines...)
	o.mustSign("14 refused onboarding lines and 14 rule lines", o.request(nil))
	// A re-signed batch (same draft, new id) counts like any other.
	o = newOfx(t)
	o.seedAudit(fill(13, recent, 1)...)
	o.mustSign("14th batch", o.request(nil))
	o.git.f.HeadBatchFiles = []string{"ob-20261219-1.json"}
	o.sup.calls = 0
	o.refuse("15th batch with the next id", o.request(func(r *OnboardingRequest) {
		r.Branch = "factory/onboarding/ob-20261220-3"
		d := onbDraftFile(4)
		d.BatchID = "ob-20261220-3"
		o.draft = marshalDraft(d)
		withDraft(r, o.draft)
	}), ExitPolicy, LineLocalCap)
}

func TestOnboardingAuditFailsClosed(t *testing.T) {
	recent := testNow.Add(-time.Hour)
	good := auditAt(recent, "onboarding", "signed", "ob-20261201-1", 1)
	cases := []struct {
		name string
		do   func(o *ofx)
	}{
		{"log missing", func(o *ofx) { os.Remove(o.ocfg.AuditLog) }},
		{"log mode 0644", func(o *ofx) { o.write("audit.log", good+"\n", 0o644) }},
		{"log not owned by root", func(o *ofx) { o.badOwner["audit.log"] = true }},
		{"log is a directory", func(o *ofx) { os.Remove(o.ocfg.AuditLog); os.Mkdir(o.ocfg.AuditLog, 0o700) }},
		{"log is a link", func(o *ofx) {
			real := o.write("real.log", good+"\n", 0o600)
			os.Remove(o.ocfg.AuditLog)
			os.Symlink(real, o.ocfg.AuditLog)
		}},
		{"log over 16 MiB", func(o *ofx) { o.write("audit.log", strings.Repeat("\n", 16<<20+1), 0o600) }},
		{"line is not JSON", func(o *ofx) { o.seedAudit(good, "garbage") }},
		{"line is not an object", func(o *ofx) { o.seedAudit(good, "[]") }},
		{"line without time", func(o *ofx) {
			o.seedAudit(good, `{"kind":"onboarding","result":"signed","batchId":"ob-20261201-2","projects":1}`)
		}},
		{"line time in the future", func(o *ofx) {
			o.seedAudit(good, auditAt(testNow.Add(time.Second), "onboarding", "signed", "ob-20261201-2", 1))
		}},
		{"onboarding line without projects", func(o *ofx) {
			o.seedAudit(good, fmt.Sprintf(`{"time":%q,"kind":"onboarding","result":"signed","batchId":"ob-20261201-2"}`, recent.Format("2006-01-02T15:04:05Z")))
		}},
		{"line with duplicate member", func(o *ofx) {
			o.seedAudit(good, fmt.Sprintf(`{"time":%q,"time":%q,"kind":"onboarding","result":"signed","batchId":"ob-20261201-2","projects":1}`, recent.Format("2006-01-02T15:04:05Z"), recent.Format("2006-01-02T15:04:05Z")))
		}},
	}
	for _, c := range cases {
		o := newOfx(t)
		c.do(o)
		o.refuse(c.name, o.request(nil), ExitInternal, LineAudit)
		if len(o.git.fetches) != 0 {
			t.Fatalf("%s: git was reached before the audit log was read", c.name)
		}
	}
	// The refusal must not create the missing log.
	o := newOfx(t)
	os.Remove(o.ocfg.AuditLog)
	o.refuse("log missing", o.request(nil), ExitInternal, LineAudit)
	if _, err := os.Lstat(o.ocfg.AuditLog); err == nil {
		t.Fatal("a refused run created the audit log")
	}
}

func TestOnboardingAuditWriteFailureReleasesNothing(t *testing.T) {
	failing := map[string]func(w io.Writer, b []byte) (int, error){
		"write error":   func(w io.Writer, b []byte) (int, error) { return 0, errors.New("disk full") },
		"short write":   func(w io.Writer, b []byte) (int, error) { return w.Write(b[:len(b)/2]) },
		"error written": func(w io.Writer, b []byte) (int, error) { n, _ := w.Write(b); return n, errors.New("late") },
	}
	for name, w := range failing {
		o := newOfx(t)
		o.env.WriteAudit = w
		res := o.run(o.request(nil))
		if res.Code != ExitInternal || res.Line != LineAudit || len(res.Out) != 0 {
			t.Fatalf("%s: code %d line %q out %d bytes, want 13 %q and no output", name, res.Code, res.Line, len(res.Out), LineAudit)
		}
		if o.locks != o.releases {
			t.Fatalf("%s: lock not released", name)
		}
	}
}

// ---- lock, supervisor outcomes, nil seams ----

func TestOnboardingBusyIsNotWaitedFor(t *testing.T) {
	o := newOfx(t)
	o.busy = true
	o.refuse("lock held", o.request(nil), ExitBusy, LineBusy)
	if len(o.git.fetches) != 0 {
		t.Fatal("git was reached while the lock was held by another request")
	}
}

func TestOnboardingSupervisorOutcomes(t *testing.T) {
	cases := []struct {
		err  error
		code int
		line string
	}{
		{ErrSupStale, ExitStale, LineStale},
		{ErrSupAdmission, ExitAdmission, LineAdmission},
		{ErrSupChild, ExitInternal, LineChild},
		{ErrSupFrame, ExitInternal, LineFrame},
		{ErrSupTimeout, ExitInternal, LineTimeout},
		{errors.New("anything else, with key material 0123"), ExitInternal, LineInternal},
		{fmt.Errorf("wrapped: %w", ErrSupAdmission), ExitAdmission, LineAdmission},
	}
	for _, c := range cases {
		o := newOfx(t)
		o.sup.err = c.err
		o.sup.out = []byte("must not be released\n")
		before := o.auditBytes()
		res := o.run(o.request(nil))
		if res.Code != c.code || res.Line != c.line || len(res.Out) != 0 {
			t.Fatalf("%v: code %d line %q out %d bytes, want %d %q and no output", c.err, res.Code, res.Line, len(res.Out), c.code, c.line)
		}
		if !bytes.Equal(before, o.auditBytes()) || o.locks != o.releases {
			t.Fatalf("%v: audit changed or lock leaked", c.err)
		}
	}
	// No output from a supervisor that returns nothing and no error.
	o := newOfx(t)
	o.sup.out = nil
	if res := o.run(o.request(nil)); res.Code != ExitInternal || res.Line != LineInternal || len(res.Out) != 0 {
		t.Fatalf("empty supervisor output: code %d line %q", res.Code, res.Line)
	}
}

func TestOnboardingMissingSeamsFailClosed(t *testing.T) {
	for name, edit := range map[string]func(d *OnboardingDeps){
		"no git":   func(d *OnboardingDeps) { d.Git = nil },
		"no sup":   func(d *OnboardingDeps) { d.Sup = nil },
		"no lock":  func(d *OnboardingDeps) { d.TryLock = nil },
		"no sweep": func(d *OnboardingDeps) { d.Sweep = nil },
	} {
		o := newOfx(t)
		edit(&o.deps)
		o.refuse(name, o.request(nil), ExitInternal, LineInternal)
	}
	o := newOfx(t)
	o.env.Now = nil
	if res := o.run(o.request(nil)); res.Code != ExitInternal || len(res.Out) != 0 {
		t.Fatalf("no clock: code %d", res.Code)
	}
}

// ---- the signing path up to the supervisor ----

func TestOnboardingSignedPathAuditAndSupervisorInput(t *testing.T) {
	o := newOfx(t)
	raw := o.request(nil)
	res := o.mustSign("valid request", raw)
	if !bytes.Equal(res.Out, o.sup.out) || o.locks != 1 || o.releases != 1 {
		t.Fatal("output is not exactly the supervisor's bytes, or the lock was not taken and released once")
	}
	o.noLeak(string(res.Out))
	in := o.sup.in
	if in.Request.Branch != onbBranch || !bytes.Equal(in.Draft, o.draft) || !bytes.Equal(in.Fetched.KeysFile, o.keysRaw) ||
		in.Pin != o.ocfg.KeysPin || in.Identity != idOB || in.KeyDir != o.ocfg.OnboardingKeyDir ||
		in.BuildRevision != onbBuild || in.ExecSHA256 != onbExec || in.KeyID != knowledgegate.ApprovalKeyID(onbKey().Public().(ed25519.PublicKey)) {
		t.Fatalf("supervisor input does not carry the request, the fetched bytes and the root configuration: %+v", in)
	}
	lines := o.auditLines()
	if len(lines) != 1 {
		t.Fatalf("%d audit lines, want 1", len(lines))
	}
	var l map[string]any
	dec := json.NewDecoder(strings.NewReader(lines[0]))
	dec.UseNumber()
	if err := dec.Decode(&l); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	want := map[string]string{
		"time": testNow.Format("2006-01-02T15:04:05Z"), "kind": "onboarding", "result": "signed", "batchId": onbBatch,
		"pr": fmt.Sprint(onbPR), "base": onbBase, "head": onbHead, "draftDigest": digestOf(o.draft),
		"requestDigest": "sha256:" + hex.EncodeToString(sum[:]), "projects": "4",
		"keyId": knowledgegate.ApprovalKeyID(onbKey().Public().(ed25519.PublicKey)), "buildRevision": onbBuild, "executableSha256": onbExec,
		"outputDigest": digestOf(o.sup.out),
	}
	for k, v := range want {
		if fmt.Sprint(l[k]) != v {
			t.Fatalf("audit member %s = %v, want %s", k, l[k], v)
		}
	}
	if len(l) != len(want) {
		t.Fatalf("audit line has %d members, want %d", len(l), len(want))
	}
	o.noLeak(lines[0])
	// The same batch id cannot be signed twice.
	o.sup.calls = 0
	o.refuse("second request with the same id", raw, ExitPolicy, LineBatchReused)
}
