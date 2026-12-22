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
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

const genScript = "../../../../tools/bot-signer/gen-onboarding-key.sh"

type genFx struct {
	t    *testing.T
	root string
	keys string // current approval key file
	copy string // the copy of the script that run executes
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
	g.copy = g.script("gen-onboarding-key.sh", 0o755, nil)
	return g
}

// script puts a copy of the script, after edit, into the fixture: the script is
// only ever run as an installed copy.
func (g *genFx) script(name string, perm os.FileMode, edit func(string) string) string {
	g.t.Helper()
	raw, err := os.ReadFile(genScript)
	if err != nil {
		g.t.Fatal(err)
	}
	body := string(raw)
	if edit != nil {
		body = edit(body)
	}
	p := filepath.Join(g.root, name)
	if err := os.WriteFile(p, []byte(body), perm); err != nil {
		g.t.Fatal(err)
	}
	if err := os.Chmod(p, perm); err != nil {
		g.t.Fatal(err)
	}
	return p
}

func (g *genFx) digest() string {
	raw, err := os.ReadFile(g.keys)
	if err != nil {
		g.t.Fatal(err)
	}
	return knowledgegate.ApprovalKeysDigest(raw)
}

// args are the test mode arguments; extra flags replace the defaults.
func (g *genFx) args(flags map[string]string) []string {
	g.t.Helper()
	v := map[string]string{"--dir": filepath.Join(g.root, "onboarding"), "--name": "bot", "--identity": idOB, "--current-keys": g.keys, "--current-digest": g.digest()}
	for k, x := range flags {
		v[k] = x
	}
	args := []string{"--test-no-root"}
	for k, x := range v {
		args = append(args, k, x)
	}
	return args
}

// run runs the installed copy in test mode. As root the script refuses that
// mode, so these tests skip.
func (g *genFx) run(flags map[string]string) (string, error) {
	g.t.Helper()
	if os.Getuid() == 0 {
		g.t.Skip("running as root: --test-no-root is refused")
	}
	out, err := exec.Command("/bin/bash", append([]string{"-p", g.copy}, g.args(flags)...)...).CombinedOutput()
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
	if low := strings.ToLower(out); strings.Contains(low, "password") || strings.Contains(low, "store a copy") {
		g.t.Fatalf("the output asks to take the private key off the host: %s", out)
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

// genKey is one more throwaway entry, distinct per label.
func genKey(label, tier string, left time.Duration) knowledgegate.ApprovalKey {
	seed := sha256.Sum256([]byte("gen-onboarding-key test: " + label))
	pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	return knowledgegate.ApprovalKey{KeyID: knowledgegate.ApprovalKeyID(pub), PublicKey: hex.EncodeToString(pub), NotAfter: time.Now().Add(left).UTC().Format("2006-01-02T15:04:05Z"), Tier: tier}
}

func readJSON(t *testing.T, p string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// The merged file is the current file, minus the replaced key, plus the new one.
func TestGenOnboardingKeyKeepsEverythingElse(t *testing.T) {
	old := genBotKey(30 * 24 * time.Hour)
	expired := genKey("expired bot", knowledgegate.ApprovalTierOnboardingBot, -time.Hour)
	for name, replaced := range map[string]string{"first key": "", "rotation": old.KeyID} {
		t.Run(name, func(t *testing.T) {
			g := newGenFx(t, func(k *knowledgegate.ApprovalKeys) {
				k.Owners = append(k.Owners, "second-owner")
				k.Bots = append(k.Bots, "other-bot")
				k.Keys = append(k.Keys, expired, genKey("second owner", "", time.Hour))
				if replaced != "" {
					k.Keys = append(k.Keys, old)
				}
			})
			flags := map[string]string{}
			if replaced != "" {
				flags["--replace-keyid"] = replaced
			}
			if out, err := g.run(flags); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			want := readJSON(t, g.keys)
			got := readJSON(t, filepath.Join(g.root, "onboarding", "bot.web-approval-keys.json"))
			entry := readJSON(t, filepath.Join(g.root, "onboarding", "bot.pub.json"))
			delete(entry, "kinds")
			var keys []any
			for _, k := range want["keys"].([]any) {
				if replaced == "" || k.(map[string]any)["keyId"] != replaced {
					keys = append(keys, k)
				}
			}
			want["keys"] = append(keys, entry)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("merged file:\n%v\nwant:\n%v", got, want)
			}
		})
	}
}

// gone wants a refusal with the given text and no output directory.
func (g *genFx) gone(out string, err error, want string) {
	g.t.Helper()
	if err == nil || !strings.Contains(out, want) {
		g.t.Fatalf("want a refusal with %q: %v: %s", want, err, out)
	}
	if _, e := os.Lstat(filepath.Join(g.root, "onboarding")); !os.IsNotExist(e) {
		g.t.Fatal("the output directory was left behind")
	}
}

// A failure after the key exists removes everything the run made: here the
// merged file is larger than the limit.
func TestGenOnboardingKeyCleanupAfterKeyExists(t *testing.T) {
	const limit = 65536
	size := func(g *genFx) int {
		fi, err := os.Stat(g.keys)
		if err != nil {
			t.Fatal(err)
		}
		return int(fi.Size())
	}
	pad := limit - 64 - size(newGenFx(t, nil)) - 16
	g := newGenFx(t, func(k *knowledgegate.ApprovalKeys) { k.Owners = append(k.Owners, strings.Repeat("o", pad)) })
	if n := size(g); n > limit || n < limit-200 {
		t.Fatalf("current file size %d", n)
	}
	out, err := g.run(nil)
	g.gone(out, err, "merged key file is too large")
}

// withTool makes run use a copy whose PATH has a stand-in for one tool first.
func (g *genFx) withTool(tool, body string) {
	g.t.Helper()
	bin := filepath.Join(g.root, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		g.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		g.t.Fatal(err)
	}
	const line = "\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\n"
	g.copy = g.script("with-tool.sh", 0o755, func(s string) string {
		if strings.Count(s, line) != 1 {
			g.t.Fatal("the PATH line of the script changed")
		}
		return strings.Replace(s, line, "\nPATH="+bin+":/usr/sbin:/usr/bin:/sbin:/bin\n", 1)
	})
}

// A file that cannot be read gives no digest, and a failed sync no success.
func TestGenOnboardingKeyFailedTools(t *testing.T) {
	cases := []struct{ name, tool, body, want string }{
		{"current file unreadable", "cat", "case \"$*\" in *current.json) exit 1 ;; esac\nexec /bin/cat \"$@\"\n", "cannot read --current-keys"},
		{"merged file unreadable", "cat", "case \"$*\" in *.web-approval-keys.json) exit 1 ;; esac\nexec /bin/cat \"$@\"\n", "cannot digest"},
		{"sync fails", "sync", "exit 1\n", "sync failed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := newGenFx(t, nil)
			g.withTool(c.tool, c.body)
			out, err := g.run(nil)
			g.gone(out, err, c.want)
			if strings.Contains(out, "WEB_APPROVAL_KEYS_DIGEST") {
				t.Fatalf("a digest was printed: %s", out)
			}
		})
	}
}

// Success is reported only after the files and their directories are synced.
func TestGenOnboardingKeySyncs(t *testing.T) {
	g := newGenFx(t, nil)
	log := filepath.Join(g.root, "sync.log")
	g.withTool("sync", "printf '%s\\n' \"$@\" >>'"+log+"'\nexec /bin/sync \"$@\"\n")
	if out, err := g.run(nil); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal("sync was not called")
	}
	dir := filepath.Join(g.root, "onboarding")
	for _, p := range []string{filepath.Join(dir, "bot"), filepath.Join(dir, "bot.pub.json"), filepath.Join(dir, "bot.web-approval-keys.json"), dir, g.root} {
		if !strings.Contains("\n"+string(raw), "\n"+p+"\n") {
			t.Fatalf("%s was not synced: %s", p, raw)
		}
	}
}

// No core dump can hold the key.
func TestGenOnboardingKeyNoCoreDump(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root: --test-no-root is refused")
	}
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &lim); err != nil {
		t.Fatal(err)
	}
	if lim.Max == 0 {
		t.Skip("the hard core limit is already 0")
	}
	g := newGenFx(t, nil)
	log := filepath.Join(g.root, "core.log")
	g.withTool("openssl", "echo \"$(ulimit -S -c) $(ulimit -H -c)\" >>'"+log+"'\nexec /usr/bin/openssl \"$@\"\n")
	args := append([]string{"-c", `ulimit -S -c "$(ulimit -H -c)" && exec /bin/bash -p "$@"`, "bash", g.copy}, g.args(nil)...)
	if out, err := exec.Command("/bin/bash", args...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if l != "0 0" {
			t.Fatalf("core limit while the key is used: %q", l)
		}
	}
}

// The test mode is refused as root. Without root, a user namespace stands in.
func TestGenOnboardingKeyTestFlagRefusedAsRoot(t *testing.T) {
	g := newGenFx(t, nil)
	argv := append([]string{"/bin/bash", "-p", g.copy}, g.args(nil)...)
	if os.Getuid() != 0 {
		ns := []string{"unshare", "--user", "--map-root-user"}
		if out, err := exec.Command(ns[0], append(ns[1:], "true")...).CombinedOutput(); err != nil {
			t.Skipf("no user namespace here: %v: %s", err, out)
		}
		argv = append([]string{"unshare", "--user", "--map-root-user"}, argv...)
	}
	out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
	g.gone(string(out), err, "--test-no-root is refused as root")
}

// The script runs only as a copy closed to others, started by its own first
// line or by bash -p.
func TestGenOnboardingKeyRunsOnlyAsItsOwnClosedCopy(t *testing.T) {
	cases := map[string]func(g *genFx) []string{
		"without -p":      func(g *genFx) []string { return []string{g.copy} },
		"group writable":  func(g *genFx) []string { return []string{"-p", g.script("g.sh", 0o775, nil)} },
		"others writable": func(g *genFx) []string { return []string{"-p", g.script("o.sh", 0o757, nil)} },
		"a link": func(g *genFx) []string {
			p := filepath.Join(g.root, "l.sh")
			if err := os.Symlink(g.copy, p); err != nil {
				g.t.Fatal(err)
			}
			return []string{"-p", p}
		},
	}
	for name, start := range cases {
		t.Run(name, func(t *testing.T) {
			if os.Getuid() == 0 {
				t.Skip("running as root: --test-no-root is refused")
			}
			g := newGenFx(t, nil)
			out, err := exec.Command("/bin/bash", append(start(g), g.args(nil)...)...).CombinedOutput()
			g.gone(string(out), err, "installed copy")
		})
	}
}

// Started by its first line, the script reads no startup file and imports no
// function from the environment.
func TestGenOnboardingKeyIgnoresBashStartup(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root")
	}
	dir := t.TempDir()
	mark, rc := filepath.Join(dir, "ran"), filepath.Join(dir, "rc")
	if err := os.WriteFile(rc, []byte(": >'"+mark+"'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(genScript, "--dir", "/var/lib/gen-key-none", "--name", "bot", "--identity", idOB, "--current-keys", "/dev/null", "--current-digest", "x")
	cmd.Env = append(os.Environ(), "BASH_ENV="+rc, "BASH_FUNC_id%%=() { echo 0; }")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "must run as root") {
		t.Fatalf("not refused as a plain user: %v: %s", err, out)
	}
	if _, err := os.Lstat(mark); !os.IsNotExist(err) {
		t.Fatal("the BASH_ENV file ran")
	}
}
