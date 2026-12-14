// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
	"github.com/prufyx/prufyx/cli/internal/maintainer/repinbaselines"
)

const (
	head1 = "0123456789abcdef0123456789abcdef01234567"
	head2 = "0123456789abcdef0123456789abcdef01234568"
	idAp  = "prufyx-signer"
	idGP  = "prufyx-gate-signer"
)

var testNow = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)

type fx struct {
	t        *testing.T
	root     string
	cfg      Config
	env      Env
	keys     map[string]ed25519.PrivateKey // by key dir base name
	secrets  []string                      // strings that must never appear in an error
	badOwner map[string]bool               // file names the fake owner check reports as not root
}

func newFx(t *testing.T) *fx {
	t.Helper()
	root := t.TempDir()
	f := &fx{t: t, root: root, keys: map[string]ed25519.PrivateKey{}, badOwner: map[string]bool{}}
	f.cfg = Config{
		ApprovalKeyDir:  filepath.Join(root, "approval"),
		GatePathsKeyDir: filepath.Join(root, "gatepaths"),
		PauseKindsFile:  filepath.Join(root, "pause"),
		AuditLog:        filepath.Join(root, "audit.log"),
	}
	f.env = Env{
		Now: func() time.Time { return testNow },
		OwnerOf: func(fi fs.FileInfo) (uint32, bool) {
			if f.badOwner[fi.Name()] {
				return 1000, true
			}
			return 0, true
		},
	}
	f.writeKey("approval", "approver", idAp, approvalKeyKinds, "2027-02-01T00:00:00Z")
	f.writeKey("gatepaths", "gater", idGP, gatePathsKeyKinds, "2027-02-01T00:00:00Z")
	f.write("pause", "", 0o600)
	return f
}

func (f *fx) write(name, content string, mode os.FileMode) string {
	f.t.Helper()
	p := filepath.Join(f.root, name)
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// writeKey makes a key directory with a fresh key and its public entry.
func (f *fx) writeKey(dirName, name, identity string, kinds []string, notAfter string) {
	f.t.Helper()
	dir := filepath.Join(f.root, dirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		f.t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		f.t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		f.t.Fatal(err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(filepath.Join(dir, name), pemBytes, 0o600); err != nil {
		f.t.Fatal(err)
	}
	pub := priv.Public().(ed25519.PublicKey)
	pe := pubEntry{KeyID: knowledgegate.ApprovalKeyID(pub), PublicKey: hex.EncodeToString(pub), NotAfter: notAfter, Tier: tierBot, Kinds: kinds, Identity: identity}
	raw, _ := json.Marshal(pe)
	if err := os.WriteFile(filepath.Join(dir, name+".pub.json"), append(raw, '\n'), 0o600); err != nil {
		f.t.Fatal(err)
	}
	f.keys[dirName] = priv
	f.secrets = append(f.secrets, hex.EncodeToString(priv.Seed()), string(pemBytes), strings.Split(string(pemBytes), "\n")[1])
}

// rewritePub replaces the public entry of a key directory.
func (f *fx) rewritePub(dirName, name string, edit func(*pubEntry)) {
	f.t.Helper()
	p := filepath.Join(f.root, dirName, name+".pub.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		f.t.Fatal(err)
	}
	var pe pubEntry
	if err := json.Unmarshal(raw, &pe); err != nil {
		f.t.Fatal(err)
	}
	edit(&pe)
	raw, _ = json.Marshal(pe)
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func digestOf(b []byte) string { return knowledgegate.CandidateDigest(b) }

var candidate = []byte("candidate entry\n")

func ruleReq(head string) Request {
	return Request{Kind: "rule", Head: head, PR: 7, Pack: "pack-x", RuleID: "rule.one", BaseDigest: knowledgegate.ApprovalBaseAbsent, CandidateDigest: digestOf(candidate)}
}

func (f *fx) sign(r Request) ([]byte, error) {
	f.t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.env.Sign(f.cfg, raw)
}

func (f *fx) auditLines() []string {
	raw, err := os.ReadFile(f.cfg.AuditLog)
	if err != nil || len(raw) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
}

// noLeak fails when an error text holds any key material.
func (f *fx) noLeak(err error) {
	f.t.Helper()
	if err == nil {
		return
	}
	for _, s := range f.secrets {
		if s != "" && strings.Contains(err.Error(), s) {
			f.t.Fatalf("error text holds key material")
		}
	}
}

// refused asserts a refusal: no output, no audit line, no leak.
func (f *fx) refused(name string, out []byte, err error) {
	f.t.Helper()
	if err == nil || out != nil {
		f.t.Fatalf("%s: signed, want refusal", name)
	}
	f.noLeak(err)
	if n := len(f.auditLines()); n != 0 {
		f.t.Fatalf("%s: refusal wrote %d audit lines", name, n)
	}
}

func gateKeys(f *fx) knowledgegate.ApprovalKeys {
	keys := knowledgegate.ApprovalKeys{Schema: knowledgegate.ApprovalKeysSchema, Role: knowledgegate.ApprovalKeyRole, Owners: []string{idAp, idGP}}
	for _, dir := range []string{"approval", "gatepaths"} {
		pub := f.keys[dir].Public().(ed25519.PublicKey)
		keys.Keys = append(keys.Keys, knowledgegate.ApprovalKey{KeyID: knowledgegate.ApprovalKeyID(pub), PublicKey: hex.EncodeToString(pub), NotAfter: "2027-02-01T00:00:00Z"})
	}
	return keys
}

type kindCase struct {
	name   string
	req    Request
	verify func(raw []byte, k knowledgegate.ApprovalKeys, now time.Time) error
}

func kindCases() []kindCase {
	abs := knowledgegate.ApprovalBaseAbsent
	d := digestOf(candidate)
	scope := "pkg:golang/example.com/x a-family 1.2"
	return []kindCase{
		{"rule", Request{Kind: "rule", Head: head1, PR: 7, Pack: "pack-x", RuleID: "rule.one", BaseDigest: abs, CandidateDigest: d},
			func(raw []byte, k knowledgegate.ApprovalKeys, now time.Time) error {
				return knowledgegate.VerifyApproval(raw, k, "pack-x", "rule.one", nil, candidate, now)
			}},
		{"lineAttestation", Request{Kind: "lineAttestation", Head: head1, PR: 7, Pack: "pack-x", RuleID: "rec.one", Scope: scope, BaseDigest: abs, CandidateDigest: d},
			func(raw []byte, k knowledgegate.ApprovalKeys, now time.Time) error {
				return knowledgegate.VerifyRecordApproval(raw, k, "pack-x", knowledgegate.ApprovalSubjectLineAttestation, "rec.one", scope, nil, candidate, now)
			}},
		{"member", Request{Kind: "member", Subject: knowledgegate.ApprovalSubjectServed, Head: head1, PR: 7, Pack: "pack-x", RuleID: knowledgegate.ServedApprovalID, Scope: knowledgegate.ServedApprovalScope, BaseDigest: abs, CandidateDigest: d},
			func(raw []byte, k knowledgegate.ApprovalKeys, now time.Time) error {
				return knowledgegate.VerifyRecordApproval(raw, k, "pack-x", knowledgegate.ApprovalSubjectServed, knowledgegate.ServedApprovalID, knowledgegate.ServedApprovalScope, nil, candidate, now)
			}},
		{"repinBaseline", Request{Kind: "repinBaseline", Head: head1, PR: 7, Pack: repinbaselines.ApprovalPack, RuleID: "owner--repo", Scope: "owner/repo", BaseDigest: abs, CandidateDigest: d},
			func(raw []byte, k knowledgegate.ApprovalKeys, now time.Time) error {
				return knowledgegate.VerifyBaselineApproval(raw, k, "owner--repo", "owner/repo", nil, candidate, now)
			}},
		{"gatePaths", Request{Kind: "gatePaths", Head: head1, PR: 7, Pack: knowledgegate.GatePathsPack, RuleID: "pr-7", Scope: knowledgegate.GatePathsScope, BaseDigest: abs, CandidateDigest: d},
			func(raw []byte, k knowledgegate.ApprovalKeys, now time.Time) error {
				return knowledgegate.VerifyRecordApproval(raw, k, knowledgegate.GatePathsPack, knowledgegate.ApprovalSubjectGatePaths, "pr-7", knowledgegate.GatePathsScope, nil, candidate, now)
			}},
	}
}

func TestSignatureVerifiesWithGateVerify(t *testing.T) {
	for _, c := range kindCases() {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			out, err := f.sign(c.req)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.verify(out, gateKeys(f), testNow); err != nil {
				t.Fatalf("the gate's verify refuses the signature: %v", err)
			}
			// The gate's age bound and clock hold for what was produced.
			if err := c.verify(out, gateKeys(f), testNow.Add(-time.Hour)); err == nil {
				t.Error("an approval decided in the future verified")
			}
			if err := c.verify(out, gateKeys(f), testNow.Add(15*24*time.Hour)); err == nil {
				t.Error("an approval older than the gate's age bound verified")
			}
		})
	}
}

// The approval file is committed byte for byte; stdout of the command is that
// file and nothing else.
func TestMainPrintsOnlyTheApprovalFile(t *testing.T) {
	f := newFx(t)
	req := kindCases()[0].req
	raw, _ := json.Marshal(req)
	reqPath := f.write("req.json", string(raw), 0o600)
	args := []string{"--approval-key-dir", f.cfg.ApprovalKeyDir, "--gatepaths-key-dir", f.cfg.GatePathsKeyDir, "--pause-kinds-file", f.cfg.PauseKindsFile, "--audit-log", f.cfg.AuditLog, "--request", reqPath}
	var out, errb bytes.Buffer
	if code := Main(args, nil, &out, &errb, f.env); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if errb.Len() != 0 {
		t.Errorf("stderr on success: %q", errb.String())
	}
	var env knowledgegate.ApprovalEnvelope
	dec := json.NewDecoder(bytes.NewReader(out.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil || env.Schema != knowledgegate.ApprovalSchema || !bytes.HasSuffix(out.Bytes(), []byte("}\n")) {
		t.Fatalf("stdout is not the approval file: %v", err)
	}
	for _, s := range f.secrets {
		if strings.Contains(out.String(), s) {
			t.Fatal("stdout holds key material")
		}
	}
	// stdin form gives the same bytes at the same time.
	var out2 bytes.Buffer
	args2 := append(append([]string{}, args[:8]...), "--request", "-")
	if code := Main(args2, bytes.NewReader(raw), &out2, &errb, f.env); code != 0 {
		t.Fatalf("stdin run exit %d", code)
	}
	if !bytes.Equal(out.Bytes(), out2.Bytes()) {
		t.Error("file and stdin requests gave different approvals")
	}
}

func TestSignatureIsBoundToTheHead(t *testing.T) {
	for _, c := range kindCases() {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			a, err := f.sign(c.req)
			if err != nil {
				t.Fatal(err)
			}
			other := c.req
			other.Head = head2
			b, err := f.sign(other)
			if err != nil {
				t.Fatal(err)
			}
			var ea, eb knowledgegate.ApprovalEnvelope
			if json.Unmarshal(a, &ea) != nil || json.Unmarshal(b, &eb) != nil {
				t.Fatal("decode")
			}
			headInRecord := c.req.Kind == "rule" || c.req.Kind == "lineAttestation" || c.req.Kind == "member"
			if headInRecord {
				// The head is part of the candidate id the signature covers.
				if ea.Signature == eb.Signature || !strings.HasSuffix(ea.Record.CandidateID, head1) || !strings.HasSuffix(eb.Record.CandidateID, head2) {
					t.Fatal("two heads gave the same signature")
				}
				// One hex character of the head changed in the file: the gate refuses.
				mut := ea
				mut.Record.CandidateID = strings.TrimSuffix(mut.Record.CandidateID, "7") + "8"
				raw, _ := json.MarshalIndent(mut, "", "  ")
				if err := c.verify(append(raw, '\n'), gateKeys(f), testNow); err == nil || !strings.Contains(err.Error(), "signature") {
					t.Fatalf("the gate accepted a changed head: %v", err)
				}
			} else if ea.Signature != eb.Signature {
				// The gate's gatePaths and baseline records name no head; their
				// binding is the digest of the bytes at the head and the fixed
				// candidate id. Pinned so a change here is noticed.
				t.Fatal("record of this kind unexpectedly depends on the head")
			}
			// One hex character of the bound digest changed: the gate refuses.
			mut := ea
			mut.Record.CandidateDigest = mut.Record.CandidateDigest[:len(mut.Record.CandidateDigest)-1] + "0"
			if mut.Record.CandidateDigest == ea.Record.CandidateDigest {
				mut.Record.CandidateDigest = mut.Record.CandidateDigest[:len(mut.Record.CandidateDigest)-1] + "1"
			}
			raw, _ := json.MarshalIndent(mut, "", "  ")
			if err := c.verify(append(raw, '\n'), gateKeys(f), testNow); err == nil {
				t.Fatal("the gate accepted a changed digest")
			}
		})
	}
}

func TestKindRules(t *testing.T) {
	f := newFx(t)
	for _, kind := range []string{"pathPolicy", "batch", "onboarding", "automation", "", "Rule", "everything"} {
		r := ruleReq(head1)
		r.Kind = kind
		out, err := f.sign(r)
		f.refused("kind "+kind, out, err)
	}

	// A gatePaths request needs the gatePaths key: the approval key does not
	// sign it, whatever its entry says, and the other way round.
	gp := kindCases()[4].req
	f.rewritePub("gatepaths", "gater", func(p *pubEntry) { p.Kinds = []string{"rule"} })
	out, err := f.sign(gp)
	f.refused("gatePaths key registered for rule", out, err)
	f.rewritePub("gatepaths", "gater", func(p *pubEntry) { p.Kinds = []string{"gatePaths", "rule"} })
	out, err = f.sign(gp)
	f.refused("gatePaths key sharing a kind", out, err)

	f = newFx(t)
	f.rewritePub("approval", "approver", func(p *pubEntry) { p.Kinds = []string{"gatePaths"} })
	out, err = f.sign(ruleReq(head1))
	f.refused("approval key registered for gatePaths only", out, err)
	f.rewritePub("approval", "approver", func(p *pubEntry) { p.Kinds = append(append([]string{}, approvalKeyKinds...), "gatePaths") })
	out, err = f.sign(ruleReq(head1))
	f.refused("approval key also naming gatePaths", out, err)
	f.rewritePub("approval", "approver", func(p *pubEntry) { p.Kinds = append(append([]string{}, approvalKeyKinds...), "pathPolicy") })
	out, err = f.sign(ruleReq(head1))
	f.refused("approval key also naming pathPolicy", out, err)
	f.rewritePub("approval", "approver", func(p *pubEntry) { p.Kinds = []string{"lineAttestation"} })
	out, err = f.sign(ruleReq(head1))
	f.refused("kind not among the key's kinds", out, err)

	// Subjects and packs.
	f = newFx(t)
	for name, mod := range map[string]func(*Request){
		"rule with a subject":         func(r *Request) { r.Subject = "lineAttestation" },
		"rule in the gate-paths pack": func(r *Request) { r.Pack = "gate-paths" },
		"member without subject":      func(r *Request) { r.Kind = "member"; r.Scope = "servedAPIs" },
		"member of another subject":   func(r *Request) { r.Kind = "member"; r.Subject = "gatePaths" },
		"rule with a scope":           func(r *Request) { r.Scope = "x" },
		"bad base digest":             func(r *Request) { r.BaseDigest = "sha256:zz" },
		"bad candidate digest":        func(r *Request) { r.CandidateDigest = "sha256:" + strings.Repeat("A", 64) },
		"bad rule id":                 func(r *Request) { r.RuleID = "../x" },
	} {
		r := ruleReq(head1)
		mod(&r)
		out, err := f.sign(r)
		f.refused(name, out, err)
	}
	g := kindCases()[4].req
	g.RuleID = "pr-8"
	out, err = f.sign(g)
	f.refused("gatePaths rule id of another pull request", out, err)
	g = kindCases()[4].req
	g.BaseDigest = digestOf(candidate)
	out, err = f.sign(g)
	f.refused("gatePaths with a base digest", out, err)
}

func TestBadHeadAndPR(t *testing.T) {
	f := newFx(t)
	for _, h := range []string{"", "ABCDEF0123456789abcdef0123456789abcdef01", head1[:39], head1 + "0", strings.Repeat("g", 40), " " + head1[1:], head1[:39] + "\n"} {
		out, err := f.sign(ruleReq(h))
		f.refused("head "+h, out, err)
	}
	for _, pr := range []int{0, -1, 1000000000} {
		r := ruleReq(head1)
		r.PR = pr
		out, err := f.sign(r)
		f.refused("pr", out, err)
	}
}

func TestPause(t *testing.T) {
	cases := []struct {
		name, list string
		missing    bool
		badOwner   bool
		mode       os.FileMode
		wantSigned bool
	}{
		{"empty list", "", false, false, 0o600, true},
		{"empty list with newline", "\n", false, false, 0o600, true},
		{"other kind paused", "member,gatePaths", false, false, 0o600, true},
		{"kind paused", "rule", false, false, 0o600, false},
		{"kind paused among others", "member,rule,batch", false, false, 0o600, false},
		{"unknown token pauses all", "member,everything", false, false, 0o600, false},
		{"empty token pauses all", "member,,batch", false, false, 0o600, false},
		{"spaces pause all", "member, batch", false, false, 0o600, false},
		{"case differs pauses all", "Member", false, false, 0o600, false},
		{"unreadable (missing)", "", true, false, 0o600, false},
		{"group writable", "", false, false, 0o660, false},
		{"not owned by root", "", false, true, 0o600, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			if c.missing {
				if err := os.Remove(f.cfg.PauseKindsFile); err != nil {
					t.Fatal(err)
				}
			} else {
				f.write("pause", c.list, c.mode)
				f.badOwner["pause"] = c.badOwner
			}
			out, err := f.sign(ruleReq(head1))
			if c.wantSigned {
				if err != nil || out == nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			f.refused(c.name, out, err)
		})
	}
	t.Run("pause list is a directory", func(t *testing.T) {
		f := newFx(t)
		os.Remove(f.cfg.PauseKindsFile)
		if err := os.Mkdir(f.cfg.PauseKindsFile, 0o700); err != nil {
			t.Fatal(err)
		}
		out, err := f.sign(ruleReq(head1))
		f.refused("dir", out, err)
	})
	t.Run("pause list is a link", func(t *testing.T) {
		f := newFx(t)
		real := f.write("real-pause", "", 0o600)
		os.Remove(f.cfg.PauseKindsFile)
		if err := os.Symlink(real, f.cfg.PauseKindsFile); err != nil {
			t.Fatal(err)
		}
		out, err := f.sign(ruleReq(head1))
		f.refused("link", out, err)
	})
	t.Run("oversized list", func(t *testing.T) {
		f := newFx(t)
		f.write("pause", strings.Repeat("rule,", 400), 0o600)
		out, err := f.sign(ruleReq(head1))
		f.refused("big", out, err)
	})
	t.Run("gatePaths paused, rule not", func(t *testing.T) {
		f := newFx(t)
		f.write("pause", "gatePaths", 0o600)
		if out, err := f.sign(ruleReq(head1)); err != nil || out == nil {
			t.Fatalf("rule refused: %v", err)
		}
		out, err := f.sign(kindCases()[4].req)
		if err == nil || out != nil {
			t.Fatal("gatePaths signed while paused")
		}
	})
}

func TestKeyDirectoryAndFileChecks(t *testing.T) {
	mutate := map[string]func(f *fx){
		"dir mode 0755":         func(f *fx) { os.Chmod(f.cfg.ApprovalKeyDir, 0o755) },
		"dir mode 0750":         func(f *fx) { os.Chmod(f.cfg.ApprovalKeyDir, 0o750) },
		"dir mode 0500":         func(f *fx) { os.Chmod(f.cfg.ApprovalKeyDir, 0o500) },
		"dir not root":          func(f *fx) { f.badOwner["approval"] = true },
		"key mode 0640":         func(f *fx) { os.Chmod(filepath.Join(f.cfg.ApprovalKeyDir, "approver"), 0o640) },
		"key mode 0644":         func(f *fx) { os.Chmod(filepath.Join(f.cfg.ApprovalKeyDir, "approver"), 0o644) },
		"key mode 0400":         func(f *fx) { os.Chmod(filepath.Join(f.cfg.ApprovalKeyDir, "approver"), 0o400) },
		"key mode 0660":         func(f *fx) { os.Chmod(filepath.Join(f.cfg.ApprovalKeyDir, "approver"), 0o660) },
		"key not root":          func(f *fx) { f.badOwner["approver"] = true },
		"public entry not root": func(f *fx) { f.badOwner["approver.pub.json"] = true },
		"public entry group writable": func(f *fx) {
			os.Chmod(filepath.Join(f.cfg.ApprovalKeyDir, "approver.pub.json"), 0o660)
		},
		"key is a link": func(f *fx) {
			p := filepath.Join(f.cfg.ApprovalKeyDir, "approver")
			os.Rename(p, filepath.Join(f.root, "moved"))
			os.Symlink(filepath.Join(f.root, "moved"), p)
		},
		"dir is a link": func(f *fx) {
			os.Rename(f.cfg.ApprovalKeyDir, filepath.Join(f.root, "moved-dir"))
			os.Symlink(filepath.Join(f.root, "moved-dir"), f.cfg.ApprovalKeyDir)
		},
		"key missing":     func(f *fx) { os.Remove(filepath.Join(f.cfg.ApprovalKeyDir, "approver")) },
		"no public entry": func(f *fx) { os.Remove(filepath.Join(f.cfg.ApprovalKeyDir, "approver.pub.json")) },
		"two public entries": func(f *fx) {
			os.WriteFile(filepath.Join(f.cfg.ApprovalKeyDir, "second.pub.json"), []byte("{}"), 0o600)
		},
		"key file is not a key": func(f *fx) {
			os.WriteFile(filepath.Join(f.cfg.ApprovalKeyDir, "approver"), []byte("not a key\n"), 0o600)
		},
		"key file has trailing data": func(f *fx) {
			p := filepath.Join(f.cfg.ApprovalKeyDir, "approver")
			raw, _ := os.ReadFile(p)
			os.WriteFile(p, append(raw, []byte("extra\n")...), 0o600)
		},
		"another key's entry": func(f *fx) {
			other := f.keys["gatepaths"].Public().(ed25519.PublicKey)
			f.rewritePub("approval", "approver", func(p *pubEntry) {
				p.KeyID, p.PublicKey = knowledgegate.ApprovalKeyID(other), hex.EncodeToString(other)
			})
		},
		"entry key id differs": func(f *fx) {
			f.rewritePub("approval", "approver", func(p *pubEntry) { p.KeyID = "sha256:" + strings.Repeat("0", 64) })
		},
		"entry of another tier":  func(f *fx) { f.rewritePub("approval", "approver", func(p *pubEntry) { p.Tier = "onboarding-bot" }) },
		"entry without tier":     func(f *fx) { f.rewritePub("approval", "approver", func(p *pubEntry) { p.Tier = "" }) },
		"entry bad identity":     func(f *fx) { f.rewritePub("approval", "approver", func(p *pubEntry) { p.Identity = "bad name" }) },
		"entry without identity": func(f *fx) { f.rewritePub("approval", "approver", func(p *pubEntry) { p.Identity = "" }) },
		"key expired": func(f *fx) {
			f.rewritePub("approval", "approver", func(p *pubEntry) { p.NotAfter = "2026-12-20T10:00:00Z" })
		},
		"expiry unreadable": func(f *fx) { f.rewritePub("approval", "approver", func(p *pubEntry) { p.NotAfter = "soon" }) },
		"entry has unknown field": func(f *fx) {
			os.WriteFile(filepath.Join(f.cfg.ApprovalKeyDir, "approver.pub.json"), []byte(`{"extra":1}`), 0o600)
		},
	}
	for name, m := range mutate {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			t.Cleanup(func() { os.Chmod(f.cfg.ApprovalKeyDir, 0o700) })
			m(f)
			out, err := f.sign(ruleReq(head1))
			f.refused(name, out, err)
		})
	}
	// The gatePaths directory is checked the same way for its kind.
	t.Run("gatePaths dir mode", func(t *testing.T) {
		f := newFx(t)
		os.Chmod(f.cfg.GatePathsKeyDir, 0o755)
		out, err := f.sign(kindCases()[4].req)
		f.refused("gp dir", out, err)
	})
	t.Run("gatePaths key mode", func(t *testing.T) {
		f := newFx(t)
		os.Chmod(filepath.Join(f.cfg.GatePathsKeyDir, "gater"), 0o644)
		out, err := f.sign(kindCases()[4].req)
		f.refused("gp key", out, err)
	})
	// A broken gatePaths directory does not stop the approval key, and the
	// reverse: only the directory a request needs is read.
	t.Run("other directory unused", func(t *testing.T) {
		f := newFx(t)
		os.Chmod(f.cfg.GatePathsKeyDir, 0o755)
		if _, err := f.sign(ruleReq(head1)); err != nil {
			t.Fatal(err)
		}
	})
}

// The production owner check refuses a file of an unprivileged user.
func TestProductionOwnerCheckRefusesNonRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	f := newFx(t)
	f.env = ProductionEnv()
	f.env.Now = func() time.Time { return testNow }
	out, err := f.sign(ruleReq(head1))
	f.refused("non-root owner", out, err)
}

func TestRequestRules(t *testing.T) {
	f := newFx(t)
	good, _ := json.Marshal(ruleReq(head1))
	cases := map[string][]byte{
		"oversized":      append(append([]byte(`{"kind":"rule","pad":"`), bytes.Repeat([]byte("a"), MaxRequestBytes)...), []byte(`"}`)...),
		"unknown field":  []byte(strings.Replace(string(good), `"kind"`, `"extra":1,"kind"`, 1)),
		"duplicate key":  []byte(strings.Replace(string(good), `"kind":"rule"`, `"kind":"rule","kind":"rule"`, 1)),
		"trailing data":  append(append([]byte{}, good...), []byte(` {}`)...),
		"not json":       []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
		"empty":          nil,
		"array":          []byte(`[]`),
		"decidedAt sent": []byte(strings.Replace(string(good), `"kind"`, `"decidedAt":"2020-01-01T00:00:00Z","kind"`, 1)),
	}
	for name, raw := range cases {
		out, err := f.env.Sign(f.cfg, raw)
		f.refused(name, out, err)
	}
	// Exactly the cap is accepted as a size (it still has to be a request).
	pad := bytes.Repeat([]byte(" "), MaxRequestBytes-len(good))
	if _, err := f.env.Sign(f.cfg, append(append([]byte{}, good...), pad...)); err != nil {
		t.Fatalf("a request at the size cap was refused: %v", err)
	}
	over := append(append([]byte{}, good...), bytes.Repeat([]byte(" "), MaxRequestBytes-len(good)+1)...)
	if _, err := f.env.Sign(f.cfg, over); err == nil {
		t.Fatal("a request over the size cap was signed")
	}
}

func TestMainRefusals(t *testing.T) {
	f := newFx(t)
	raw, _ := json.Marshal(ruleReq(head1))
	reqPath := f.write("req.json", string(raw), 0o600)
	big := f.write("big.json", strings.Repeat("x", MaxRequestBytes+1), 0o600)
	link := filepath.Join(f.root, "req-link.json")
	os.Symlink(reqPath, link)
	full := func(extra ...string) []string {
		return append([]string{"--approval-key-dir", f.cfg.ApprovalKeyDir, "--gatepaths-key-dir", f.cfg.GatePathsKeyDir, "--pause-kinds-file", f.cfg.PauseKindsFile, "--audit-log", f.cfg.AuditLog}, extra...)
	}
	run := func(args []string, stdin string) (int, string, string) {
		var out, errb bytes.Buffer
		code := Main(args, strings.NewReader(stdin), &out, &errb, f.env)
		return code, out.String(), errb.String()
	}
	cases := []struct {
		name string
		args []string
		in   string
		want int
	}{
		{"no flags", nil, "", 2},
		{"no request", full(), "", 2},
		{"no approval dir", []string{"--gatepaths-key-dir", f.cfg.GatePathsKeyDir, "--pause-kinds-file", f.cfg.PauseKindsFile, "--audit-log", f.cfg.AuditLog, "--request", reqPath}, "", 2},
		{"no gatepaths dir", []string{"--approval-key-dir", f.cfg.ApprovalKeyDir, "--pause-kinds-file", f.cfg.PauseKindsFile, "--audit-log", f.cfg.AuditLog, "--request", reqPath}, "", 2},
		{"no pause file", []string{"--approval-key-dir", f.cfg.ApprovalKeyDir, "--gatepaths-key-dir", f.cfg.GatePathsKeyDir, "--audit-log", f.cfg.AuditLog, "--request", reqPath}, "", 2},
		{"no audit log", []string{"--approval-key-dir", f.cfg.ApprovalKeyDir, "--gatepaths-key-dir", f.cfg.GatePathsKeyDir, "--pause-kinds-file", f.cfg.PauseKindsFile, "--request", reqPath}, "", 2},
		{"relative dir", append([]string{"--approval-key-dir", "approval", "--gatepaths-key-dir", f.cfg.GatePathsKeyDir, "--pause-kinds-file", f.cfg.PauseKindsFile, "--audit-log", f.cfg.AuditLog}, "--request", reqPath), "", 2},
		{"relative request", full("--request", "req.json"), "", 2},
		{"unclean path", append([]string{"--approval-key-dir", f.cfg.ApprovalKeyDir + "/../approval", "--gatepaths-key-dir", f.cfg.GatePathsKeyDir, "--pause-kinds-file", f.cfg.PauseKindsFile, "--audit-log", f.cfg.AuditLog}, "--request", reqPath), "", 2},
		{"unknown flag", full("--request", reqPath, "--key", "x"), "", 2},
		{"extra argument", full("--request", reqPath, "extra"), "", 2},
		{"same directory", []string{"--approval-key-dir", f.cfg.ApprovalKeyDir, "--gatepaths-key-dir", f.cfg.ApprovalKeyDir, "--pause-kinds-file", f.cfg.PauseKindsFile, "--audit-log", f.cfg.AuditLog, "--request", reqPath}, "", 1},
		{"oversized request file", full("--request", big), "", 1},
		{"oversized stdin", full("--request", "-"), strings.Repeat("x", MaxRequestBytes+1), 1},
		{"request is a link", full("--request", link), "", 1},
		{"request is a directory", full("--request", f.root), "", 1},
		{"request missing", full("--request", filepath.Join(f.root, "nope")), "", 1},
	}
	for _, c := range cases {
		code, out, errText := run(c.args, c.in)
		if code != c.want || out != "" {
			t.Errorf("%s: exit %d (want %d), stdout %q", c.name, code, c.want, out)
		}
		for _, s := range f.secrets {
			if strings.Contains(errText, s) {
				t.Errorf("%s: stderr holds key material", c.name)
			}
		}
	}
	if n := len(f.auditLines()); n != 0 {
		t.Fatalf("refusals wrote %d audit lines", n)
	}
	// A request that names the key file as its input leaks nothing.
	keyPath := filepath.Join(f.cfg.ApprovalKeyDir, "approver")
	code, out, errText := run(full("--request", keyPath), "")
	if code != 1 || out != "" {
		t.Fatalf("key file as request: exit %d", code)
	}
	for _, s := range f.secrets {
		if strings.Contains(errText, s) {
			t.Fatal("stderr holds key material")
		}
	}
}

func TestAuditLog(t *testing.T) {
	t.Run("one line per signature, appended, no key bytes", func(t *testing.T) {
		f := newFx(t)
		f.write("audit.log", "earlier line\n", 0o600)
		raw, _ := json.Marshal(ruleReq(head1))
		if _, err := f.env.Sign(f.cfg, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := f.sign(ruleReq(head2)); err != nil {
			t.Fatal(err)
		}
		lines := f.auditLines()
		if len(lines) != 3 || lines[0] != "earlier line" {
			t.Fatalf("audit log: %q", lines)
		}
		var l auditLine
		dec := json.NewDecoder(strings.NewReader(lines[1]))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&l); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		pub := f.keys["approval"].Public().(ed25519.PublicKey)
		if l.Kind != "rule" || l.Head != head1 || l.RequestDigest != "sha256:"+hex.EncodeToString(sum[:]) || l.KeyID != knowledgegate.ApprovalKeyID(pub) || l.Time != "2026-12-20T10:00:00Z" {
			t.Fatalf("audit line: %+v", l)
		}
		all, _ := os.ReadFile(f.cfg.AuditLog)
		for _, s := range f.secrets {
			if strings.Contains(string(all), s) {
				t.Fatal("audit log holds key material")
			}
		}
		fi, err := os.Stat(f.cfg.AuditLog)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("audit log mode: %v %v", fi, err)
		}
	})
	t.Run("created 0600 when missing", func(t *testing.T) {
		f := newFx(t)
		if _, err := f.sign(ruleReq(head1)); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(f.cfg.AuditLog)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("audit log mode: %v %v", fi, err)
		}
	})
	for name, mut := range map[string]func(f *fx){
		"mode 0644":      func(f *fx) { f.write("audit.log", "", 0o644) },
		"mode 0660":      func(f *fx) { f.write("audit.log", "", 0o660) },
		"mode 0400":      func(f *fx) { f.write("audit.log", "", 0o400) },
		"not root":       func(f *fx) { f.write("audit.log", "", 0o600); f.badOwner["audit.log"] = true },
		"is a link":      func(f *fx) { real := f.write("real.log", "", 0o600); os.Symlink(real, f.cfg.AuditLog) },
		"is a directory": func(f *fx) { os.Mkdir(f.cfg.AuditLog, 0o700) },
		"parent missing": func(f *fx) { f.cfg.AuditLog = filepath.Join(f.root, "no-such-dir", "audit.log") },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			mut(f)
			out, err := f.sign(ruleReq(head1))
			if err == nil || out != nil {
				t.Fatal("signed although the audit log is not usable")
			}
			f.noLeak(err)
		})
	}
}
