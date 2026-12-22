// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

// Test of tools/bot-signer/gen-onboarding-key.sh: its output is read by the
// helper's own key loader and by the gate's key file parser. Every key here is
// a throwaway made in a temporary directory. Needs bash, openssl and jq.

package botsigner

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

const genScript = "../../../../tools/bot-signer/gen-onboarding-key.sh"

type genFx struct {
	t    *testing.T
	root string
	keys string // current approval key file
}

// genOwnerKey is a throwaway owner entry of the current key file.
func genOwnerKey() knowledgegate.ApprovalKey {
	seed := sha256.Sum256([]byte("gen-onboarding-key test: throwaway owner key"))
	pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	return knowledgegate.ApprovalKey{KeyID: knowledgegate.ApprovalKeyID(pub), PublicKey: hex.EncodeToString(pub), NotAfter: time.Now().Add(200 * 24 * time.Hour).UTC().Format("2006-01-02T15:04:05Z")}
}

// genBotKey is an earlier onboarding-bot entry with the given time left.
func genBotKey(left time.Duration) knowledgegate.ApprovalKey {
	return otherBotKey(time.Now().Add(left).UTC().Truncate(time.Second))
}

func newGenFx(t *testing.T, edit func(*knowledgegate.ApprovalKeys)) *genFx {
	t.Helper()
	root, err := os.MkdirTemp("", "gen-key-test.*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	if root, err = filepath.EvalSymlinks(root); err != nil {
		t.Fatal(err)
	}
	g := &genFx{t: t, root: root, keys: filepath.Join(root, "current.json")}
	k := knowledgegate.ApprovalKeys{
		Schema: knowledgegate.ApprovalKeysSchema, Role: knowledgegate.ApprovalKeyRole,
		Owners: []string{"prufyx-owner"}, Bots: []string{idOB}, Keys: []knowledgegate.ApprovalKey{genOwnerKey()},
	}
	if edit != nil {
		edit(&k)
	}
	raw, _ := json.MarshalIndent(k, "", "  ")
	if err := os.WriteFile(g.keys, append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	return g
}

func (g *genFx) digest() string {
	raw, err := os.ReadFile(g.keys)
	if err != nil {
		g.t.Fatal(err)
	}
	return knowledgegate.ApprovalKeysDigest(raw)
}

// run runs the script in test mode; extra flags replace the defaults.
func (g *genFx) run(flags map[string]string) (string, error) {
	g.t.Helper()
	v := map[string]string{"--dir": filepath.Join(g.root, "onboarding"), "--name": "bot", "--identity": idOB, "--current-keys": g.keys, "--current-digest": g.digest()}
	for k, x := range flags {
		v[k] = x
	}
	args := []string{genScript, "--test-no-root"}
	for k, x := range v {
		args = append(args, k, x)
	}
	out, err := exec.Command("bash", args...).CombinedOutput()
	return string(out), err
}

// env is the real loader with the running user standing in for root.
func (g *genFx) env() Env {
	me := uint32(os.Getuid())
	return Env{Now: time.Now, AncestorTop: g.root, OwnerOf: func(fi fs.FileInfo) (uint32, bool) {
		uid, ok := fileOwner(fi)
		if ok && uid == me {
			return rootUID, true
		}
		return 1, ok
	}}
}

func (g *genFx) load() (string, error) {
	dir := filepath.Join(g.root, "onboarding")
	cfg := OnboardingConfig{OnboardingKeyDir: dir, Identity: idOB}
	key, kid, err := g.env().keyLoader(cfg)(dir)
	wipe(key)
	return kid, err
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

var genDigestRE = regexp.MustCompile(`WEB_APPROVAL_KEYS_DIGEST: (sha256:[0-9a-f]{64})`)

// check loads everything a run wrote with the real code.
func (g *genFx) check(out string, days int) {
	g.t.Helper()
	dir := filepath.Join(g.root, "onboarding")
	kid, err := g.load()
	if err != nil {
		g.t.Fatalf("the helper's loader refuses the key: %v", err)
	}
	if m := mode(g.t, dir); m != 0o700 {
		g.t.Fatalf("dir mode %o", m)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		g.t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
		if m := mode(g.t, filepath.Join(dir, e.Name())); m != 0o600 {
			g.t.Fatalf("%s mode %o", e.Name(), m)
		}
	}
	if strings.Join(names, " ") != "bot bot.pub.json bot.web-approval-keys.json" {
		g.t.Fatalf("files: %v", names)
	}
	priv, err := os.ReadFile(filepath.Join(dir, "bot"))
	if err != nil {
		g.t.Fatal(err)
	}
	body := strings.Split(string(priv), "\n")[1]
	if strings.Contains(out, body) || strings.Contains(out, "PRIVATE KEY") {
		g.t.Fatal("the private key reached the output")
	}
	merged, err := os.ReadFile(filepath.Join(dir, "bot.web-approval-keys.json"))
	if err != nil {
		g.t.Fatal(err)
	}
	if strings.Contains(string(merged), body) {
		g.t.Fatal("the private key reached the merged file")
	}
	m := genDigestRE.FindStringSubmatch(out)
	if m == nil {
		g.t.Fatalf("no digest in: %s", out)
	}
	if _, err := knowledgegate.LoadApprovalKeys(merged, m[1]); err != nil {
		g.t.Fatalf("LoadApprovalKeys: %v", err)
	}
	keys, err := knowledgegate.ParseApprovalKeysAt(merged, time.Now())
	if err != nil {
		g.t.Fatalf("ParseApprovalKeysAt: %v", err)
	}
	if !checkPinnedKey(merged, OnboardingConfig{Identity: idOB}, kid, time.Now()) {
		g.t.Fatal("the helper's pinned key check refuses the merged file")
	}
	found := false
	for _, k := range keys.Keys {
		if k.KeyID != kid {
			continue
		}
		found = true
		until, _ := time.Parse(time.RFC3339, k.NotAfter)
		want := time.Duration(days) * 24 * time.Hour
		if d := time.Until(until); d > want || d < want-time.Minute {
			g.t.Fatalf("lifetime %v, want %v", d, want)
		}
		if k.Tier != knowledgegate.ApprovalTierOnboardingBot || k.Kinds != nil || k.Identity != idOB {
			g.t.Fatalf("pinned entry: %+v", k)
		}
	}
	if !found {
		g.t.Fatal("new key is not in the merged file")
	}
}

func TestGenOnboardingKeyLoads(t *testing.T) {
	for days, flags := range map[int]map[string]string{89: nil, 90: {"--days": "90"}, 5: {"--days": "5"}} {
		t.Run(strconv.Itoa(days), func(t *testing.T) {
			g := newGenFx(t, nil)
			out, err := g.run(flags)
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			g.check(out, days)
		})
	}
}

// The loader refuses what the script did not write: a directory opened after
// the run.
func TestGenOnboardingKeyWrongDirModeRefusedByLoader(t *testing.T) {
	g := newGenFx(t, nil)
	if out, err := g.run(nil); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if err := os.Chmod(filepath.Join(g.root, "onboarding"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := g.load(); err == nil {
		t.Fatal("loader accepted a 0750 key directory")
	}
}

func TestGenOnboardingKeyNeverOverwrites(t *testing.T) {
	g := newGenFx(t, nil)
	if out, err := g.run(nil); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	p := filepath.Join(g.root, "onboarding", "bot")
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bot", "bot2"} {
		out, err := g.run(map[string]string{"--name": name})
		if err == nil || !strings.Contains(out, "already exists") {
			t.Fatalf("%s: not refused: %s", name, out)
		}
	}
	after, err := os.ReadFile(p)
	if err != nil || string(after) != string(before) {
		t.Fatal("the key changed")
	}
}

// Every refusal leaves no output directory behind.
func TestGenOnboardingKeyRefusals(t *testing.T) {
	active := genBotKey(30 * 24 * time.Hour)
	withActive := func(k *knowledgegate.ApprovalKeys) { k.Keys = append(k.Keys, active) }
	cases := []struct {
		name  string
		edit  func(*knowledgegate.ApprovalKeys)
		flags map[string]string
		setup func(g *genFx)
		want  string
	}{
		{name: "91 days", flags: map[string]string{"--days": "91"}, want: "--days"},
		{name: "4 days", flags: map[string]string{"--days": "4"}, want: "--days"},
		{name: "leading zero", flags: map[string]string{"--days": "090"}, want: "--days"},
		{name: "parent group writable", setup: func(g *genFx) { os.Chmod(g.root, 0o770) }, want: "writable"},
		{name: "relative dir", flags: map[string]string{"--dir": "onboarding"}, want: "--dir"},
		{name: "dir outside the test root", flags: map[string]string{"--dir": "/var/lib/gen-key-none"}, want: "--test-no-root"},
		{name: "ancestor is a link", setup: func(g *genFx) {
			os.Mkdir(filepath.Join(g.root, "real"), 0o700)
			os.Symlink("real", filepath.Join(g.root, "link"))
		}, flags: map[string]string{"--dir": "LINK"}, want: "--dir"},
		{name: "bad name", flags: map[string]string{"--name": "../bot"}, want: "--name"},
		{name: "public name", flags: map[string]string{"--name": "bot.pub.json"}, want: "--name"},
		{name: "identity not a bot", flags: map[string]string{"--identity": "someone"}, want: "not a bot"},
		{name: "digest differs", flags: map[string]string{"--current-digest": "sha256:" + strings.Repeat("0", 64)}, want: "digest"},
		{name: "active bot key", edit: withActive, want: "--replace-keyid"},
		{name: "wrong replaced key", edit: withActive, flags: map[string]string{"--replace-keyid": "sha256:" + strings.Repeat("0", 64)}, want: "--replace-keyid"},
		{name: "two active bot keys", edit: func(k *knowledgegate.ApprovalKeys) {
			second := genOwnerKey()
			second.Tier = knowledgegate.ApprovalTierOnboardingBot
			k.Keys[0] = genBotKey(20 * 24 * time.Hour)
			k.Keys = append(k.Keys, second)
		}, flags: map[string]string{"--replace-keyid": active.KeyID + " " + genOwnerKey().KeyID}, want: "more than one"},
		{name: "nothing to replace", flags: map[string]string{"--replace-keyid": "sha256:" + strings.Repeat("0", 64)}, want: "--replace-keyid"},
		{name: "unknown argument", flags: map[string]string{"--kinds": "onboarding"}, want: "unknown argument"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := newGenFx(t, c.edit)
			if c.setup != nil {
				c.setup(g)
			}
			if c.flags["--dir"] == "LINK" {
				c.flags["--dir"] = filepath.Join(g.root, "link", "onboarding")
			}
			out, err := g.run(c.flags)
			if err == nil || !strings.Contains(out, c.want) {
				t.Fatalf("want a refusal with %q: %v: %s", c.want, err, out)
			}
			for _, p := range []string{"onboarding", "real/onboarding"} {
				if _, err := os.Lstat(filepath.Join(g.root, p)); !os.IsNotExist(err) {
					t.Fatalf("%s was left behind", p)
				}
			}
		})
	}
}

func TestGenOnboardingKeyNeedsRoot(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root")
	}
	out, err := exec.Command("bash", genScript, "--dir", "/var/lib/gen-key-none", "--name", "bot", "--identity", idOB, "--current-keys", "/dev/null", "--current-digest", "x").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "root") {
		t.Fatalf("not refused: %s", out)
	}
}

// Rotation: the named active key leaves the merged file, an expired one stays.
func TestGenOnboardingKeyReplace(t *testing.T) {
	old := genBotKey(30 * 24 * time.Hour)
	g := newGenFx(t, func(k *knowledgegate.ApprovalKeys) { k.Keys = append(k.Keys, old) })
	out, err := g.run(map[string]string{"--replace-keyid": old.KeyID})
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	g.check(out, 89)
	merged, _ := os.ReadFile(filepath.Join(g.root, "onboarding", "bot.web-approval-keys.json"))
	if strings.Contains(string(merged), old.KeyID) {
		t.Fatal("the replaced key is still pinned")
	}

	expired := genBotKey(-time.Hour)
	g = newGenFx(t, func(k *knowledgegate.ApprovalKeys) { k.Keys = append(k.Keys, expired) })
	if out, err = g.run(nil); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	g.check(out, 89)
	merged, _ = os.ReadFile(filepath.Join(g.root, "onboarding", "bot.web-approval-keys.json"))
	if !strings.Contains(string(merged), expired.KeyID) {
		t.Fatal("an expired entry was removed")
	}
}
