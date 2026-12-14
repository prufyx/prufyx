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
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	// The directory is made with the process umask; the ancestor check wants it
	// closed to group and others.
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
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
		AncestorTop: root,
	}
	f.writeKey("approval", "approver", idAp, approvalKeyKinds, "2027-02-01T00:00:00Z")
	f.writeKey("gatepaths", "gater", idGP, gatePathsKeyKinds, "2027-02-01T00:00:00Z")
	f.write("pause", "", 0o600)
	t.Cleanup(func() { os.Chmod(root, 0o700) })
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

// noLeak fails when a text holds any key material.
func (f *fx) noLeak(s string) {
	f.t.Helper()
	for _, secret := range f.secrets {
		if secret != "" && strings.Contains(s, secret) {
			f.t.Fatalf("text holds key material")
		}
	}
}

// refused asserts a refusal with the expected reason: no output, an error that
// holds want, no key material in it, and no audit line.
func (f *fx) refused(name, want string, out []byte, err error) {
	f.t.Helper()
	if want == "" {
		f.t.Fatalf("%s: no expected refusal text given", name)
	}
	if err == nil || len(out) != 0 {
		f.t.Fatalf("%s: signed, want refusal %q", name, want)
	}
	if !strings.Contains(err.Error(), want) {
		f.t.Fatalf("%s: refused with %q, want text %q", name, err.Error(), want)
	}
	f.noLeak(err.Error())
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

func (f *fx) mainArgs(request string) []string {
	return []string{"--approval-key-dir", f.cfg.ApprovalKeyDir, "--gatepaths-key-dir", f.cfg.GatePathsKeyDir, "--pause-kinds-file", f.cfg.PauseKindsFile, "--audit-log", f.cfg.AuditLog, "--request", request}
}

// The approval file is committed byte for byte; stdout of the command is that
// file and nothing else.
func TestMainPrintsOnlyTheApprovalFile(t *testing.T) {
	f := newFx(t)
	raw, _ := json.Marshal(kindCases()[0].req)
	var out, errb bytes.Buffer
	if code := Main(f.mainArgs("-"), bytes.NewReader(raw), &out, &errb, f.env); code != 0 {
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
	f.noLeak(out.String())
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
	const notAllowed = "kind is not allowed"
	for _, kind := range []string{
		"pathPolicy", "batch", "onboarding", "automation", "", "Rule", "RULE", "everything",
		"rule\x00", "rule\x00x", "\x00", "rulé", "ru​le", " rule", "rule ", "rule\n", "gatepaths", "GatePaths", "ﬁle",
	} {
		r := ruleReq(head1)
		r.Kind = kind
		out, err := f.sign(r)
		f.refused(fmt.Sprintf("kind %q", kind), notAllowed, out, err)
	}

	// A gatePaths request needs the gatePaths key: the approval key does not
	// sign it, whatever its entry says, and the other way round.
	gp := kindCases()[4].req
	f.rewritePub("gatepaths", "gater", func(p *pubEntry) { p.Kinds = []string{"rule"} })
	out, err := f.sign(gp)
	f.refused("gatePaths key registered for rule", "kind not registered", out, err)
	f.rewritePub("gatepaths", "gater", func(p *pubEntry) { p.Kinds = []string{"gatePaths", "rule"} })
	out, err = f.sign(gp)
	f.refused("gatePaths key sharing a kind", "names a kind this helper does not sign", out, err)

	f = newFx(t)
	f.rewritePub("approval", "approver", func(p *pubEntry) { p.Kinds = []string{"gatePaths"} })
	out, err = f.sign(ruleReq(head1))
	f.refused("approval key registered for gatePaths only", "kind not registered", out, err)
	f.rewritePub("approval", "approver", func(p *pubEntry) { p.Kinds = append(append([]string{}, approvalKeyKinds...), "gatePaths") })
	out, err = f.sign(ruleReq(head1))
	f.refused("approval key also naming gatePaths", "names a kind this helper does not sign", out, err)
	f.rewritePub("approval", "approver", func(p *pubEntry) { p.Kinds = append(append([]string{}, approvalKeyKinds...), "pathPolicy") })
	out, err = f.sign(ruleReq(head1))
	f.refused("approval key also naming pathPolicy", "names a kind this helper does not sign", out, err)
	f.rewritePub("approval", "approver", func(p *pubEntry) { p.Kinds = []string{"lineAttestation"} })
	out, err = f.sign(ruleReq(head1))
	f.refused("kind not among the key's kinds", "kind not registered", out, err)

	// Subjects and packs.
	f = newFx(t)
	for _, c := range []struct {
		name, want string
		mod        func(*Request)
	}{
		{"rule with a subject", "subject does not belong", func(r *Request) { r.Subject = "lineAttestation" }},
		{"rule in the gate-paths pack", "pack is reserved", func(r *Request) { r.Pack = "gate-paths" }},
		{"member without subject", "subject does not belong", func(r *Request) { r.Kind = "member"; r.Scope = "servedAPIs" }},
		{"member of another subject", "subject does not belong", func(r *Request) { r.Kind = "member"; r.Subject = "gatePaths" }},
		{"rule with a scope", "out of range for the approval record", func(r *Request) { r.Scope = "x" }},
		{"bad base digest", "out of range for the approval record", func(r *Request) { r.BaseDigest = "sha256:zz" }},
		{"bad candidate digest", "out of range for the approval record", func(r *Request) { r.CandidateDigest = "sha256:" + strings.Repeat("A", 64) }},
		{"bad rule id", "out of range for the approval record", func(r *Request) { r.RuleID = "../x" }},
	} {
		r := ruleReq(head1)
		c.mod(&r)
		out, err := f.sign(r)
		f.refused(c.name, c.want, out, err)
	}
	g := kindCases()[4].req
	g.RuleID = "pr-8"
	out, err = f.sign(g)
	f.refused("gatePaths rule id of another pull request", "gatePaths rule id", out, err)
	g = kindCases()[4].req
	g.BaseDigest = digestOf(candidate)
	out, err = f.sign(g)
	f.refused("gatePaths with a base digest", "out of range for the approval record", out, err)
}

func TestBadHeadAndPR(t *testing.T) {
	f := newFx(t)
	for _, h := range []string{"", "ABCDEF0123456789abcdef0123456789abcdef01", head1[:39], head1 + "0", strings.Repeat("g", 40), " " + head1[1:], head1[:39] + "\n"} {
		out, err := f.sign(ruleReq(h))
		f.refused("head "+h, "head is not 40", out, err)
	}
	for _, pr := range []int{0, -1, 1000000000} {
		r := ruleReq(head1)
		r.PR = pr
		out, err := f.sign(r)
		f.refused("pr", "pull request number", out, err)
	}
}

func TestPause(t *testing.T) {
	cases := []struct {
		name, list string
		missing    bool
		badOwner   bool
		mode       os.FileMode
		wantSigned bool
		want       string
	}{
		{"empty list", "", false, false, 0o600, true, ""},
		{"empty list with newline", "\n", false, false, 0o600, true, ""},
		{"other kind paused", "member,gatePaths", false, false, 0o600, true, ""},
		{"kind paused", "rule", false, false, 0o600, false, "signing is paused"},
		{"kind paused among others", "member,rule,batch", false, false, 0o600, false, "signing is paused"},
		{"unknown token pauses all", "member,everything", false, false, 0o600, false, "signing is paused"},
		{"empty token pauses all", "member,,batch", false, false, 0o600, false, "signing is paused"},
		{"spaces pause all", "member, batch", false, false, 0o600, false, "signing is paused"},
		{"case differs pauses all", "Member", false, false, 0o600, false, "signing is paused"},
		{"unreadable (missing)", "", true, false, 0o600, false, "pause list: cannot be opened"},
		{"group writable", "", false, false, 0o660, false, "pause list: wrong mode"},
		{"not owned by root", "", false, true, 0o600, false, "pause list: not owned by root"},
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
			f.refused(c.name, c.want, out, err)
		})
	}
	t.Run("pause list is a directory", func(t *testing.T) {
		f := newFx(t)
		os.Remove(f.cfg.PauseKindsFile)
		if err := os.Mkdir(f.cfg.PauseKindsFile, 0o700); err != nil {
			t.Fatal(err)
		}
		out, err := f.sign(ruleReq(head1))
		f.refused("dir", "pause list: not a plain file", out, err)
	})
	t.Run("pause list is a link", func(t *testing.T) {
		f := newFx(t)
		real := f.write("real-pause", "", 0o600)
		os.Remove(f.cfg.PauseKindsFile)
		if err := os.Symlink(real, f.cfg.PauseKindsFile); err != nil {
			t.Fatal(err)
		}
		out, err := f.sign(ruleReq(head1))
		f.refused("link", "pause list: cannot be opened", out, err)
	})
	t.Run("oversized list", func(t *testing.T) {
		f := newFx(t)
		f.write("pause", strings.Repeat("rule,", 400), 0o600)
		out, err := f.sign(ruleReq(head1))
		f.refused("big", "pause list: unreadable or too large", out, err)
	})
	t.Run("gatePaths paused, rule not", func(t *testing.T) {
		f := newFx(t)
		f.write("pause", "gatePaths", 0o600)
		if out, err := f.sign(ruleReq(head1)); err != nil || out == nil {
			t.Fatalf("rule refused: %v", err)
		}
		os.Remove(f.cfg.AuditLog)
		out, err := f.sign(kindCases()[4].req)
		f.refused("gatePaths paused", "signing is paused", out, err)
	})
}

func TestKeyDirectoryAndFileChecks(t *testing.T) {
	type tc struct {
		want string
		mut  func(f *fx)
	}
	appr := func(f *fx, n string) string { return filepath.Join(f.cfg.ApprovalKeyDir, n) }
	mutate := map[string]tc{
		"dir mode 0755":               {"key directory: wrong mode", func(f *fx) { os.Chmod(f.cfg.ApprovalKeyDir, 0o755) }},
		"dir mode 0750":               {"key directory: wrong mode", func(f *fx) { os.Chmod(f.cfg.ApprovalKeyDir, 0o750) }},
		"dir mode 0500":               {"key directory: wrong mode", func(f *fx) { os.Chmod(f.cfg.ApprovalKeyDir, 0o500) }},
		"dir not root":                {"key directory: not owned by root", func(f *fx) { f.badOwner["approval"] = true }},
		"key mode 0640":               {"key file: wrong mode", func(f *fx) { os.Chmod(appr(f, "approver"), 0o640) }},
		"key mode 0644":               {"key file: wrong mode", func(f *fx) { os.Chmod(appr(f, "approver"), 0o644) }},
		"key mode 0400":               {"key file: wrong mode", func(f *fx) { os.Chmod(appr(f, "approver"), 0o400) }},
		"key mode 0660":               {"key file: wrong mode", func(f *fx) { os.Chmod(appr(f, "approver"), 0o660) }},
		"key not root":                {"key file: not owned by root", func(f *fx) { f.badOwner["approver"] = true }},
		"public entry not root":       {"public entry: not owned by root", func(f *fx) { f.badOwner["approver.pub.json"] = true }},
		"public entry group writable": {"public entry: wrong mode", func(f *fx) { os.Chmod(appr(f, "approver.pub.json"), 0o660) }},
		"key is a link": {"key file: cannot be opened", func(f *fx) {
			p := appr(f, "approver")
			os.Rename(p, filepath.Join(f.root, "moved"))
			os.Symlink(filepath.Join(f.root, "moved"), p)
		}},
		"dir is a link": {"key directory: not a plain directory", func(f *fx) {
			os.Rename(f.cfg.ApprovalKeyDir, filepath.Join(f.root, "moved-dir"))
			os.Symlink(filepath.Join(f.root, "moved-dir"), f.cfg.ApprovalKeyDir)
		}},
		"key missing":     {"key file: cannot be opened", func(f *fx) { os.Remove(appr(f, "approver")) }},
		"no public entry": {"no valid public entry", func(f *fx) { os.Remove(appr(f, "approver.pub.json")) }},
		"two public entries": {"more than one public entry", func(f *fx) {
			os.WriteFile(appr(f, "second.pub.json"), []byte("{}"), 0o600)
		}},
		"key file is not a key": {"key file: not one Ed25519", func(f *fx) {
			os.WriteFile(appr(f, "approver"), []byte("not a key\n"), 0o600)
		}},
		"key file has trailing data": {"key file: not one Ed25519", func(f *fx) {
			raw, _ := os.ReadFile(appr(f, "approver"))
			os.WriteFile(appr(f, "approver"), append(raw, []byte("extra\n")...), 0o600)
		}},
		"another key's entry": {"does not belong to the key", func(f *fx) {
			other := f.keys["gatepaths"].Public().(ed25519.PublicKey)
			f.rewritePub("approval", "approver", func(p *pubEntry) {
				p.KeyID, p.PublicKey = knowledgegate.ApprovalKeyID(other), hex.EncodeToString(other)
			})
		}},
		"entry key id differs": {"does not belong to the key", func(f *fx) {
			f.rewritePub("approval", "approver", func(p *pubEntry) { p.KeyID = "sha256:" + strings.Repeat("0", 64) })
		}},
		"entry of another tier":  {"not an approval-bot entry", func(f *fx) { f.rewritePub("approval", "approver", func(p *pubEntry) { p.Tier = "onboarding-bot" }) }},
		"entry without tier":     {"not an approval-bot entry", func(f *fx) { f.rewritePub("approval", "approver", func(p *pubEntry) { p.Tier = "" }) }},
		"entry bad identity":     {"bad identity", func(f *fx) { f.rewritePub("approval", "approver", func(p *pubEntry) { p.Identity = "bad name" }) }},
		"entry without identity": {"bad identity", func(f *fx) { f.rewritePub("approval", "approver", func(p *pubEntry) { p.Identity = "" }) }},
		"key expired": {"key expired", func(f *fx) {
			f.rewritePub("approval", "approver", func(p *pubEntry) { p.NotAfter = "2026-12-20T10:00:00Z" })
		}},
		"expiry unreadable": {"key expired", func(f *fx) { f.rewritePub("approval", "approver", func(p *pubEntry) { p.NotAfter = "soon" }) }},
		"entry has unknown field": {"public entry: not valid", func(f *fx) {
			os.WriteFile(appr(f, "approver.pub.json"), []byte(`{"extra":1}`), 0o600)
		}},
	}
	for name, c := range mutate {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			t.Cleanup(func() { os.Chmod(f.cfg.ApprovalKeyDir, 0o700) })
			c.mut(f)
			out, err := f.sign(ruleReq(head1))
			f.refused(name, c.want, out, err)
		})
	}
	// The gatePaths directory is checked the same way for its kind.
	t.Run("gatePaths dir mode", func(t *testing.T) {
		f := newFx(t)
		os.Chmod(f.cfg.GatePathsKeyDir, 0o755)
		out, err := f.sign(kindCases()[4].req)
		f.refused("gp dir", "key directory: wrong mode", out, err)
	})
	t.Run("gatePaths key mode", func(t *testing.T) {
		f := newFx(t)
		os.Chmod(filepath.Join(f.cfg.GatePathsKeyDir, "gater"), 0o644)
		out, err := f.sign(kindCases()[4].req)
		f.refused("gp key", "key file: wrong mode", out, err)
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

// Every directory above a key directory, the pause file and the audit log must
// be root-owned, a real directory and not writable by group or others.
func TestAncestorChecks(t *testing.T) {
	type place struct {
		name string
		set  func(f *fx, outer string)
		want string
	}
	places := []place{
		{"audit log", func(f *fx, outer string) { f.cfg.AuditLog = filepath.Join(outer, "audit.log") }, "audit log: a parent"},
		{"pause file", func(f *fx, outer string) {
			os.Rename(f.cfg.PauseKindsFile, filepath.Join(outer, "pause"))
			f.cfg.PauseKindsFile = filepath.Join(outer, "pause")
		}, "pause list: a parent"},
		{"key directory", func(f *fx, outer string) {
			os.Rename(f.cfg.ApprovalKeyDir, filepath.Join(outer, "approval"))
			f.cfg.ApprovalKeyDir = filepath.Join(outer, "approval")
		}, "key directory: a parent"},
	}
	breaks := []struct {
		name, want string
		do         func(f *fx, outer string)
	}{
		{"group writable", "writable by group or others", func(f *fx, outer string) { os.Chmod(outer, 0o770) }},
		{"other writable", "writable by group or others", func(f *fx, outer string) { os.Chmod(outer, 0o707) }},
		{"world writable sticky", "writable by group or others", func(f *fx, outer string) { os.Chmod(outer, 0o1777) }},
		{"not owned by root", "not owned by root", func(f *fx, outer string) { f.badOwner["outer"] = true }},
	}
	for _, p := range places {
		for _, b := range breaks {
			t.Run(p.name+" "+b.name, func(t *testing.T) {
				f := newFx(t)
				outer := filepath.Join(f.root, "outer")
				if err := os.Mkdir(outer, 0o700); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.Chmod(outer, 0o700) })
				p.set(f, outer)
				b.do(f, outer)
				out, err := f.sign(ruleReq(head1))
				f.refused(p.name+" "+b.name, p.want, out, err)
				if !strings.Contains(err.Error(), b.want) {
					t.Fatalf("refused with %q, want %q", err, b.want)
				}
			})
		}
	}
	t.Run("a link among the parents", func(t *testing.T) {
		f := newFx(t)
		real := filepath.Join(f.root, "real")
		if err := os.Mkdir(real, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(real, filepath.Join(f.root, "link")); err != nil {
			t.Fatal(err)
		}
		f.cfg.AuditLog = filepath.Join(f.root, "link", "audit.log")
		out, err := f.sign(ruleReq(head1))
		f.refused("link", "audit log: a parent is not a plain directory", out, err)
	})
	t.Run("the checked root itself is checked", func(t *testing.T) {
		f := newFx(t)
		os.Chmod(f.root, 0o770)
		out, err := f.sign(ruleReq(head1))
		f.refused("root", "a parent is writable", out, err)
	})
	t.Run("a path outside the checked root", func(t *testing.T) {
		f := newFx(t)
		f.cfg.AuditLog = filepath.Join(t.TempDir(), "audit.log")
		out, err := f.sign(ruleReq(head1))
		f.refused("outside", "audit log: path is not under the checked root", out, err)
	})
	t.Run("root-owned parents pass", func(t *testing.T) {
		f := newFx(t)
		outer := filepath.Join(f.root, "outer", "inner")
		if err := os.MkdirAll(outer, 0o755); err != nil {
			t.Fatal(err)
		}
		f.cfg.AuditLog = filepath.Join(outer, "audit.log")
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
	f.refused("non-root owner", "pause list:", out, err)
}

func TestRequestRules(t *testing.T) {
	f := newFx(t)
	good, _ := json.Marshal(ruleReq(head1))
	const bad = "request is not a valid request"
	cases := []struct {
		name, want string
		raw        []byte
	}{
		{"oversized", "larger than the size cap", append(append([]byte(`{"kind":"rule","pad":"`), bytes.Repeat([]byte("a"), MaxRequestBytes)...), []byte(`"}`)...)},
		{"unknown field", bad, []byte(strings.Replace(string(good), `"kind"`, `"extra":1,"kind"`, 1))},
		{"duplicate key", bad, []byte(strings.Replace(string(good), `"kind":"rule"`, `"kind":"rule","kind":"rule"`, 1))},
		{"member name casing KIND", bad, []byte(strings.Replace(string(good), `"kind"`, `"KIND"`, 1))},
		{"member name casing Head", bad, []byte(strings.Replace(string(good), `"head"`, `"Head"`, 1))},
		{"member name casing ruleID", bad, []byte(strings.Replace(string(good), `"ruleId"`, `"ruleID"`, 1))},
		{"trailing data", bad, append(append([]byte{}, good...), []byte(` {}`)...)},
		{"not json", bad, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")},
		{"empty", bad, nil},
		{"array", bad, []byte(`[]`)},
		{"null", bad, []byte(`null`)},
		{"decidedAt sent", bad, []byte(strings.Replace(string(good), `"kind"`, `"decidedAt":"2020-01-01T00:00:00Z","kind"`, 1))},
		{"invalid utf-8", bad, []byte(strings.Replace(string(good), `"rule.one"`, "\"rule\xff\"", 1))},
	}
	for _, c := range cases {
		out, err := f.env.Sign(f.cfg, c.raw)
		f.refused(c.name, c.want, out, err)
	}
	// Exactly the cap is accepted as a size (it still has to be a request).
	pad := bytes.Repeat([]byte(" "), MaxRequestBytes-len(good))
	if _, err := f.env.Sign(f.cfg, append(append([]byte{}, good...), pad...)); err != nil {
		t.Fatalf("a request at the size cap was refused: %v", err)
	}
	over := append(append([]byte{}, good...), bytes.Repeat([]byte(" "), MaxRequestBytes-len(good)+1)...)
	if _, err := f.env.Sign(f.cfg, over); err == nil || !strings.Contains(err.Error(), "larger than the size cap") {
		t.Fatalf("a request over the size cap: %v", err)
	}
}

func TestMainRefusals(t *testing.T) {
	f := newFx(t)
	good, _ := json.Marshal(ruleReq(head1))
	reqFile := f.write("req.json", string(good), 0o600)
	full := f.mainArgs("-")
	without := func(flag string) []string {
		var out []string
		for i := 0; i < len(full); i += 2 {
			if full[i] != flag {
				out = append(out, full[i], full[i+1])
			}
		}
		return out
	}
	cases := []struct {
		name string
		args []string
		in   string
		want int
		text string
	}{
		{"no flags", nil, "", 2, "usage"},
		{"no request flag", without("--request"), "", 2, "usage"},
		{"no approval dir", without("--approval-key-dir"), "", 2, "usage"},
		{"no gatepaths dir", without("--gatepaths-key-dir"), "", 2, "usage"},
		{"no pause file", without("--pause-kinds-file"), "", 2, "usage"},
		{"no audit log", without("--audit-log"), "", 2, "usage"},
		{"request is a file, not stdin", f.mainArgs(reqFile), string(good), 2, "usage"},
		{"request is relative", f.mainArgs("req.json"), string(good), 2, "usage"},
		{"request empty value", f.mainArgs(""), string(good), 2, "usage"},
		{"relative dir", append([]string{"--approval-key-dir", "approval"}, full[2:]...), "", 2, "usage"},
		{"unclean path", append([]string{"--approval-key-dir", f.cfg.ApprovalKeyDir + "/../approval"}, full[2:]...), "", 2, "usage"},
		{"unknown flag", append(append([]string{}, full...), "--key", "x"), "", 2, "usage"},
		{"extra argument", append(append([]string{}, full...), "extra"), "", 2, "usage"},
		{"same directory", append(append([]string{}, full[:2]...), append([]string{"--gatepaths-key-dir", f.cfg.ApprovalKeyDir}, full[4:]...)...), string(good), 1, "the two key directories are the same"},
		{"oversized stdin", full, strings.Repeat("x", MaxRequestBytes+1), 1, "larger than the size cap"},
		{"stdin not a request", full, "not json", 1, "request is not a valid request"},
		{"stdin empty", full, "", 1, "request is not a valid request"},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		code := Main(c.args, strings.NewReader(c.in), &out, &errb, f.env)
		if code != c.want || out.Len() != 0 || !strings.Contains(errb.String(), c.text) {
			t.Errorf("%s: exit %d (want %d), stdout %q, stderr %q", c.name, code, c.want, out.String(), errb.String())
		}
		f.noLeak(errb.String())
	}
	if n := len(f.auditLines()); n != 0 {
		t.Fatalf("refusals wrote %d audit lines", n)
	}
	// A key file piped in as the request leaks nothing.
	keyRaw, err := os.ReadFile(filepath.Join(f.cfg.ApprovalKeyDir, "approver"))
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := Main(full, bytes.NewReader(keyRaw), &out, &errb, f.env); code != 1 || out.Len() != 0 {
		t.Fatalf("key file as request: exit %d", code)
	}
	f.noLeak(errb.String())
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
		want := auditLine{
			Time: "2026-12-20T10:00:00Z", Kind: "rule", Head: head1, PR: 7, Pack: "pack-x", RuleID: "rule.one", Subject: "",
			BaseDigest: knowledgegate.ApprovalBaseAbsent, CandidateDigest: digestOf(candidate),
			RequestDigest: "sha256:" + hex.EncodeToString(sum[:]), KeyID: knowledgegate.ApprovalKeyID(pub),
		}
		if l != want {
			t.Fatalf("audit line: %+v\nwant %+v", l, want)
		}
		all, _ := os.ReadFile(f.cfg.AuditLog)
		f.noLeak(string(all))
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
	t.Run("a member line names its subject", func(t *testing.T) {
		f := newFx(t)
		if _, err := f.sign(kindCases()[2].req); err != nil {
			t.Fatal(err)
		}
		var l auditLine
		if err := json.Unmarshal([]byte(f.auditLines()[0]), &l); err != nil || l.Subject != knowledgegate.ApprovalSubjectServed {
			t.Fatalf("audit line: %+v %v", l, err)
		}
	})
	for name, c := range map[string]struct {
		want string
		mut  func(f *fx)
	}{
		"mode 0644":      {"audit log: not a plain root-owned 0600", func(f *fx) { f.write("audit.log", "", 0o644) }},
		"mode 0660":      {"audit log: not a plain root-owned 0600", func(f *fx) { f.write("audit.log", "", 0o660) }},
		"mode 0400":      {"audit log:", func(f *fx) { f.write("audit.log", "", 0o400) }},
		"not root":       {"audit log: not a plain root-owned 0600", func(f *fx) { f.write("audit.log", "", 0o600); f.badOwner["audit.log"] = true }},
		"is a link":      {"audit log: cannot be opened", func(f *fx) { real := f.write("real.log", "", 0o600); os.Symlink(real, f.cfg.AuditLog) }},
		"is a directory": {"audit log: cannot be opened", func(f *fx) { os.Mkdir(f.cfg.AuditLog, 0o700) }},
		"parent missing": {"audit log: a parent is not a plain directory", func(f *fx) { f.cfg.AuditLog = filepath.Join(f.root, "no-such-dir", "audit.log") }},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			c.mut(f)
			out, err := f.sign(ruleReq(head1))
			if err == nil || len(out) != 0 || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want refusal %q, no output", err, c.want)
			}
			f.noLeak(err.Error())
		})
	}
}

// An audit line that cannot be written releases no signature.
func TestAuditWriteFailureReleasesNoSignature(t *testing.T) {
	for name, w := range map[string]func(io.Writer, []byte) (int, error){
		"write error": func(io.Writer, []byte) (int, error) { return 0, errors.New("disk full") },
		"short write": func(w io.Writer, b []byte) (int, error) { return w.Write(b[:len(b)/2]) },
		"no bytes":    func(io.Writer, []byte) (int, error) { return 0, nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFx(t)
			f.env.WriteAudit = w
			raw, _ := json.Marshal(kindCases()[0].req)
			var out, errb bytes.Buffer
			code := Main(f.mainArgs("-"), bytes.NewReader(raw), &out, &errb, f.env)
			if code != 1 || out.Len() != 0 || !strings.Contains(errb.String(), "audit log: cannot be written") {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, out.String(), errb.String())
			}
			f.noLeak(errb.String())
			signed, err := f.sign(ruleReq(head1))
			if err == nil || len(signed) != 0 {
				t.Fatal("a signature was released although the audit line failed")
			}
		})
	}
}

// Concurrent signers append whole lines: none lost, none torn.
func TestConcurrentAppends(t *testing.T) {
	f := newFx(t)
	const n = 24
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := ruleReq(fmt.Sprintf("%038x%02x", 0, i))
			r.PR = i + 1
			raw, _ := json.Marshal(r)
			if _, err := f.env.Sign(f.cfg, raw); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, line := range f.auditLines() {
		var l auditLine
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&l); err != nil || l.Kind != "rule" || seen[l.Head] {
			t.Fatalf("torn or repeated audit line %q: %v", line, err)
		}
		seen[l.Head] = true
	}
	if len(seen) != n {
		t.Fatalf("%d audit lines, want %d", len(seen), n)
	}
}
