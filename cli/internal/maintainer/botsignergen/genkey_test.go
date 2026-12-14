// SPDX-License-Identifier: AGPL-3.0-only

//go:build approvalbot

// Package botsignergen holds the Go-side check of tools/bot-signer/gen-key.sh:
// what the script prints must be accepted by the gate's own key file parser,
// and the digest it prints must be the digest the gate computes. It compiles
// only with -tags approvalbot, because the approval-bot tier it checks against
// is part of the gate only once that change is on the base branch; run it with
// that tag then.
package botsignergen

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

func scriptPath(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "tools", "bot-signer", "gen-key.sh")
}

func tempDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "gen-key-test.")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// fixtureKeys writes a key file with one owner key and one bot login.
func fixtureKeys(t *testing.T, dir string) string {
	t.Helper()
	seed := sha256.Sum256([]byte("gen-key test owner"))
	pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	keys := knowledgegate.ApprovalKeys{
		Schema: knowledgegate.ApprovalKeysSchema,
		Role:   knowledgegate.ApprovalKeyRole,
		Owners: []string{"airstand"},
		Bots:   []string{"prufyx-bot"},
		Keys: []knowledgegate.ApprovalKey{{
			KeyID:     knowledgegate.ApprovalKeyID(pub),
			PublicKey: hex.EncodeToString(pub),
			NotAfter:  "2099-01-01T00:00:00Z",
		}},
	}
	raw, err := json.MarshalIndent(keys, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "current.json")
	if err := os.WriteFile(p, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runScript(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(scriptPath(t), append([]string{"--test-no-root"}, args...)...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		t.Logf("stderr: %s", errb.String())
	}
	return out.String(), err
}

func TestGenKeyEntryAcceptedByGateParser(t *testing.T) {
	root := tempDir(t)
	current := fixtureKeys(t, root)
	out := filepath.Join(root, "out")
	stdout, err := runScript(t, "--dir", out, "--name", "approver", "--kinds", "rule,lineAttestation", "--identity", "prufyx-signer", "--days", "90", "--current-keys", current)
	if err != nil {
		t.Fatalf("script: %v", err)
	}

	mergedRaw, err := os.ReadFile(filepath.Join(out, "approver.web-approval-keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	keys, err := knowledgegate.ParseApprovalKeysAt(mergedRaw, now)
	if err != nil {
		t.Fatalf("the gate parser refuses the merged key file: %v", err)
	}
	if len(keys.Keys) != 2 {
		t.Fatalf("keys = %d", len(keys.Keys))
	}
	got := keys.Keys[1]
	if got.Tier != knowledgegate.ApprovalTierApprovalBot || got.Identity != "prufyx-signer" || strings.Join(got.Kinds, ",") != "rule,lineAttestation" {
		t.Fatalf("entry fields: %+v", got)
	}
	pub, err := hex.DecodeString(got.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		t.Fatalf("public key: %v", err)
	}
	if got.KeyID != knowledgegate.ApprovalKeyID(pub) {
		t.Fatalf("keyId %s is not the gate's derivation", got.KeyID)
	}

	// The printed entry (section 1) is the merged member, and strict-decodes.
	start := strings.Index(stdout, "\n{")
	end := strings.Index(stdout, "\n}\n")
	if start < 0 || end < start {
		t.Fatalf("no entry in stdout: %q", stdout)
	}
	dec := json.NewDecoder(strings.NewReader(stdout[start : end+2]))
	dec.DisallowUnknownFields()
	var printed knowledgegate.ApprovalKey
	if err := dec.Decode(&printed); err != nil {
		t.Fatalf("printed entry: %v", err)
	}
	if printed.KeyID != got.KeyID || printed.PublicKey != got.PublicKey || printed.NotAfter != got.NotAfter || printed.Tier != got.Tier || printed.Identity != got.Identity || strings.Join(printed.Kinds, ",") != strings.Join(got.Kinds, ",") {
		t.Fatalf("printed entry differs from the merged one: %+v vs %+v", printed, got)
	}

	// The private key matches the entry: sign with it, verify under the entry.
	privPEM, err := os.ReadFile(filepath.Join(out, "approver"))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(privPEM)
	if block == nil {
		t.Fatal("key file is not PEM")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		t.Fatalf("key type %T, want ed25519", parsed)
	}
	msg := []byte(knowledgegate.ApprovalDomain + "probe")
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, ed25519.Sign(priv, msg)) {
		t.Fatal("the private key does not match the registered public key")
	}
	if strings.Count(stdout, "BEGIN PRIVATE KEY") != 1 {
		t.Fatal("the private key must be printed exactly once")
	}

	// The printed digest is the gate's digest of the merged file.
	want := "WEB_APPROVAL_KEYS_DIGEST: " + knowledgegate.ApprovalKeysDigest(mergedRaw)
	found := false
	for _, l := range strings.Split(stdout, "\n") {
		if l == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("stdout lacks %q", want)
	}
}

// The gate's 90 day lifetime limit holds for the notAfter the script chooses:
// it is accepted now, and refused by a clock a day earlier than the key.
func TestGenKeyLifetimeBoundIsTheGates(t *testing.T) {
	root := tempDir(t)
	current := fixtureKeys(t, root)
	out := filepath.Join(root, "out")
	if _, err := runScript(t, "--dir", out, "--name", "k", "--kinds", "member", "--identity", "prufyx-signer", "--days", "90", "--current-keys", current); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "k.web-approval-keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := knowledgegate.ParseApprovalKeysAt(raw, time.Now().UTC()); err != nil {
		t.Fatalf("90 day key refused at generation time: %v", err)
	}
	if _, err := knowledgegate.ParseApprovalKeysAt(raw, time.Now().UTC().Add(-24*time.Hour)); err == nil {
		t.Fatal("a key that outlives the gate's limit was accepted")
	}
}

// Negative: the gate refuses an approval-bot key whose identity is not in the
// bots list, so the merged file must list it; and the script refuses what the
// gate would refuse before it creates a key.
func TestGenKeyRefusalsMatchTheGate(t *testing.T) {
	root := tempDir(t)
	current := fixtureKeys(t, root)
	out := filepath.Join(root, "out")
	if _, err := runScript(t, "--dir", out, "--name", "k", "--kinds", "rule", "--identity", "prufyx-signer", "--current-keys", current); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "k.web-approval-keys.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	f["bots"] = []string{"prufyx-bot"}
	stripped, _ := json.Marshal(f)
	if _, err := knowledgegate.ParseApprovalKeysAt(stripped, time.Now().UTC()); err == nil {
		t.Fatal("the gate accepted an approval-bot key whose identity is not in bots")
	}

	// --dir is required: no default dir exists.
	if _, err := runScript(t, "--name", "k", "--kinds", "rule", "--identity", "prufyx-signer", "--current-keys", current); err == nil {
		t.Error("the script accepted a run without --dir")
	}

	for name, args := range map[string][]string{
		"days over 90":     {"--kinds", "rule", "--identity", "prufyx-signer", "--days", "91"},
		"owner identity":   {"--kinds", "rule", "--identity", "airstand"},
		"gatePaths shared": {"--kinds", "gatePaths,rule", "--identity", "prufyx-signer"},
		"unknown kind":     {"--kinds", "everything", "--identity", "prufyx-signer"},
	} {
		dir := filepath.Join(root, "refused-"+strings.ReplaceAll(name, " ", "-"))
		full := append([]string{"--dir", dir, "--name", "k", "--current-keys", current}, args...)
		if _, err := runScript(t, full...); err == nil {
			t.Errorf("%s: the script accepted it", name)
		}
		if _, err := os.Stat(dir); err == nil {
			t.Errorf("%s: a refused run created %s", name, dir)
		}
	}
}
