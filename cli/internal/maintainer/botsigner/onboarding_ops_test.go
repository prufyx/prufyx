// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// Tests of the small production pieces that need no other uid: the key checks
// and the key loader of the supervisor, the pause reader, the root values read
// from files and the build information.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

func onbKeyID() string { return knowledgegate.ApprovalKeyID(onbKey().Public().(ed25519.PublicKey)) }

func TestEntryCheckerAndKeyLoaderUseTheConfiguredDirectoryOnly(t *testing.T) {
	o := newOfx(t)
	check, load := o.env.entryChecker(o.ocfg), o.env.keyLoader(o.ocfg)
	kid := onbKeyID()
	if err := check(o.ocfg.OnboardingKeyDir, kid); err != nil {
		t.Fatalf("good entry: %v", err)
	}
	key, id, err := load(o.ocfg.OnboardingKeyDir)
	if err != nil || id != kid || len(key) == 0 {
		t.Fatalf("good key: id %q err %v", id, err)
	}
	wipe(key)
	for name, run := range map[string]func() error{
		"wrong key id":             func() error { return check(o.ocfg.OnboardingKeyDir, "sha256:"+strings.Repeat("0", 64)) },
		"approval directory":       func() error { return check(o.ocfg.ApprovalKeyDir, kid) },
		"other directory":          func() error { return check(filepath.Join(o.root, "other"), kid) },
		"empty directory":          func() error { return check("", kid) },
		"load from approval dir":   func() error { k, _, err := load(o.ocfg.ApprovalKeyDir); wipe(k); return err },
		"load from another dir":    func() error { k, _, err := load(filepath.Join(o.root, "other")); wipe(k); return err },
		"load from the empty path": func() error { k, _, err := load(""); wipe(k); return err },
	} {
		if err := run(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEntryCheckerRefusesEachBadEntryWithoutKeyText(t *testing.T) {
	for name, edit := range map[string]func(*pubEntry){
		"other identity": func(p *pubEntry) { p.Identity = "someone-else" },
		"expired":        func(p *pubEntry) { p.NotAfter = testNow.Add(-time.Hour).Format(timeLayout) },
		"other tier":     func(p *pubEntry) { p.Tier = tierBot },
		"no kind":        func(p *pubEntry) { p.Kinds = nil },
		"other kind":     func(p *pubEntry) { p.Kinds = []string{"rule"} },
		"extra kind":     func(p *pubEntry) { p.Kinds = []string{"onboarding", "rule"} },
	} {
		o := newOfx(t)
		o.writePub(edit)
		check, load := o.env.entryChecker(o.ocfg), o.env.keyLoader(o.ocfg)
		err := check(o.ocfg.OnboardingKeyDir, onbKeyID())
		if err == nil {
			t.Errorf("%s: the entry check accepted", name)
		} else {
			o.noLeak(err.Error())
		}
		if k, _, lerr := load(o.ocfg.OnboardingKeyDir); lerr == nil {
			wipe(k)
			t.Errorf("%s: the loader accepted", name)
		} else {
			o.noLeak(lerr.Error())
		}
	}
	// The entry check reads the public entry only; a missing private key is
	// the loader's refusal.
	o := newOfx(t)
	os.Remove(filepath.Join(o.ocfg.OnboardingKeyDir, "bot"))
	if err := o.env.entryChecker(o.ocfg)(o.ocfg.OnboardingKeyDir, onbKeyID()); err != nil {
		t.Errorf("the entry check needed the private key: %v", err)
	}
	if k, _, err := o.env.keyLoader(o.ocfg)(o.ocfg.OnboardingKeyDir); err == nil {
		wipe(k)
		t.Error("a missing key was loaded")
	}
}

func TestPauseReaderReadsTheOnboardingKindFresh(t *testing.T) {
	o := newOfx(t)
	pause := o.env.pauseReader(o.ocfg)
	for _, c := range []struct {
		name, content string
		want          bool
	}{
		{"empty", "", false},
		{"other kind", "rule\n", false},
		{"the kind", "rule,onboarding\n", true},
		{"unknown token", "nonsense\n", true},
		{"empty token", "rule,,batch\n", true},
	} {
		o.write("pause", c.content, 0o600)
		if p, err := pause(); (p || err != nil) != c.want {
			t.Errorf("%s: paused %v err %v, want %v", c.name, p, err, c.want)
		}
	}
	os.Remove(o.ocfg.PauseKindsFile)
	if p, err := pause(); !p && err == nil {
		t.Error("a missing pause file is not a pause")
	}
	o.write("pause", "", 0o666)
	if p, err := pause(); !p && err == nil {
		t.Error("a pause file writable by others was read")
	}
}

func TestRootPinFileHoldsOneDigest(t *testing.T) {
	f := newFx(t)
	good := "sha256:" + strings.Repeat("a", 64)
	for name, c := range map[string]struct {
		content string
		mode    os.FileMode
		ok      bool
	}{
		"digest and newline": {good + "\n", 0o644, true},
		"digest only":        {good, 0o600, true},
		"two lines":          {good + "\n" + good + "\n", 0o644, false},
		"no prefix":          {strings.Repeat("a", 64) + "\n", 0o644, false},
		"upper case":         {"sha256:" + strings.Repeat("A", 64) + "\n", 0o644, false},
		"short":              {"sha256:abc\n", 0o644, false},
		"empty":              {"", 0o644, false},
		"padded":             {" " + good + "\n", 0o644, false},
		"group writable":     {good + "\n", 0o664, false},
	} {
		p := f.write("pin", c.content, c.mode)
		got, err := f.env.readKeysPin(p)
		if (err == nil) != c.ok || (c.ok && got != good) {
			t.Errorf("%s: got %q err %v", name, got, err)
		}
	}
	if _, err := f.env.readKeysPin(filepath.Join(f.root, "none")); err == nil {
		t.Error("a missing pin file was accepted")
	}
}

func TestTokenFileIsRootOnlyAndPlain(t *testing.T) {
	f := newFx(t)
	const tok = "ghp_ThrowawayTestTokenNotReal1234"
	for name, c := range map[string]struct {
		content string
		mode    os.FileMode
		ok      bool
	}{
		"token and newline": {tok + "\n", 0o600, true},
		"token only":        {tok, 0o600, true},
		"mode 0644":         {tok + "\n", 0o644, false},
		"empty":             {"\n", 0o600, false},
		"inner space":       {"a b", 0o600, false},
		"inner newline":     {"a\nb\n", 0o600, false},
		"control character": {"a\x01b", 0o600, false},
		"non ascii":         {"toké", 0o600, false},
		"too long":          {strings.Repeat("t", 2000), 0o600, false},
	} {
		p := f.write("token", c.content, c.mode)
		got, err := f.env.readToken(p)
		if (err == nil) != c.ok || (c.ok && got != tok) {
			t.Errorf("%s: got %q err %v", name, got, err)
		}
		if err != nil && strings.Contains(err.Error(), "ThrowawayTestToken") {
			t.Errorf("%s: the error holds the token", name)
		}
	}
}

func TestBuildInfoFromTheBuildStamp(t *testing.T) {
	image := []byte("image bytes")
	sum := sha256.Sum256(image)
	wantExec := "sha256:" + hex.EncodeToString(sum[:])
	rev := strings.Repeat("a", 40)
	mk := func(settings ...debug.BuildSetting) *debug.BuildInfo { return &debug.BuildInfo{Settings: settings} }
	for _, c := range []struct {
		name                string
		bi                  *debug.BuildInfo
		ok                  bool
		stamped, modifiedIs bool
	}{
		{"clean build", mk(debug.BuildSetting{Key: "vcs.revision", Value: rev}, debug.BuildSetting{Key: "vcs.modified", Value: "false"}), true, true, false},
		{"modified build", mk(debug.BuildSetting{Key: "vcs.revision", Value: rev}, debug.BuildSetting{Key: "vcs.modified", Value: "true"}), true, true, true},
		{"missing modified flag", mk(debug.BuildSetting{Key: "vcs.revision", Value: rev}), true, true, true},
		{"odd modified flag", mk(debug.BuildSetting{Key: "vcs.revision", Value: rev}, debug.BuildSetting{Key: "vcs.modified", Value: "False"}), true, true, true},
		{"no revision", mk(debug.BuildSetting{Key: "vcs.modified", Value: "false"}), true, false, true},
		{"empty revision", mk(debug.BuildSetting{Key: "vcs.revision", Value: ""}, debug.BuildSetting{Key: "vcs.modified", Value: "false"}), true, false, true},
		{"no build info", nil, false, false, true},
		{"build info not available", mk(debug.BuildSetting{Key: "vcs.revision", Value: rev}, debug.BuildSetting{Key: "vcs.modified", Value: "false"}), false, false, true},
		{"revision twice", mk(debug.BuildSetting{Key: "vcs.revision", Value: rev}, debug.BuildSetting{Key: "vcs.revision", Value: rev}, debug.BuildSetting{Key: "vcs.modified", Value: "false"}), true, false, true},
	} {
		got := buildInfoFrom(c.bi, c.ok, image)
		if got.Stamped != c.stamped || got.Modified != c.modifiedIs || got.ExecSHA256 != wantExec {
			t.Errorf("%s: %+v, want stamped %v modified %v exec %s", c.name, got, c.stamped, c.modifiedIs, wantExec)
		}
		if c.stamped && got.Revision != rev {
			t.Errorf("%s: revision %q", c.name, got.Revision)
		}
	}
	if got := buildInfoFrom(nil, false, nil); got.ExecSHA256 != "" {
		t.Errorf("no image still gave a digest: %q", got.ExecSHA256)
	}
	if got := buildInfoFrom(nil, false, image); got.Stamped || !got.Modified || got.Revision != "" {
		t.Errorf("no build info: %+v", got)
	}
}
