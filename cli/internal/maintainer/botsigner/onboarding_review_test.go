// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

const tsLayout = "2006-01-02T15:04:05Z"

// Each check of checkPinnedKey fires on its own. parses says whether the
// shared parser accepts the file; where it does not, the parser is the layer
// that refuses.
func TestCheckPinnedKeyEachCheckFiresAlone(t *testing.T) {
	kid := knowledgegate.ApprovalKeyID(onbKey().Public().(ed25519.PublicKey))
	cfg := OnboardingConfig{Identity: idOB}
	soon := testNow.Add(4 * 24 * time.Hour)
	far := testNow.Add(30 * 24 * time.Hour)
	cases := []struct {
		name   string
		edit   func(k *knowledgegate.ApprovalKeys)
		cfg    OnboardingConfig
		keyID  string
		parses bool
		want   bool
	}{
		{"positive", nil, cfg, kid, true, true},
		{"positive with the identity on the entry", func(k *knowledgegate.ApprovalKeys) { k.Keys[0].Identity = idOB }, cfg, kid, true, true},
		{"identity not in bots", nil, OnboardingConfig{Identity: "someone-else"}, kid, true, false},
		{"bots list without the identity", func(k *knowledgegate.ApprovalKeys) { k.Bots = []string{"another-bot"} }, cfg, kid, true, false},
		{"no bot key", func(k *knowledgegate.ApprovalKeys) { k.Keys[0].Tier = "" }, cfg, kid, true, false},
		{"two active bot keys", func(k *knowledgegate.ApprovalKeys) { k.Keys = append(k.Keys, otherBotKey(far)) }, cfg, kid, true, false},
		{"one active key, id differs from local id", func(k *knowledgegate.ApprovalKeys) { k.Keys[0] = otherBotKey(far) }, cfg, kid, true, false},
		{"local id differs from the entry", nil, cfg, knowledgegate.ApprovalKeyID(ed25519.PublicKey(bytes.Repeat([]byte{7}, 32))), true, false},
		{"exactly 4 days left", func(k *knowledgegate.ApprovalKeys) { k.Keys[0].NotAfter = soon.Format(tsLayout) }, cfg, kid, true, false},
		{"4 days and one second left", func(k *knowledgegate.ApprovalKeys) { k.Keys[0].NotAfter = soon.Add(time.Second).Format(tsLayout) }, cfg, kid, true, true},
		{"only key expired", func(k *knowledgegate.ApprovalKeys) { k.Keys[0].NotAfter = testNow.Add(-time.Second).Format(tsLayout) }, cfg, kid, true, false},
		{"only key expires at now", func(k *knowledgegate.ApprovalKeys) { k.Keys[0].NotAfter = testNow.Format(tsLayout) }, cfg, kid, true, false},
		{"second key expired is ignored", func(k *knowledgegate.ApprovalKeys) { k.Keys = append(k.Keys, otherBotKey(testNow.Add(-time.Hour))) }, cfg, kid, true, true},
		{"entry names another listed bot", func(k *knowledgegate.ApprovalKeys) {
			k.Bots = []string{idOB, "second-bot"}
			k.Keys[0].Identity = "second-bot"
		}, cfg, kid, true, false},
		{"entry carries kinds (parser refuses)", func(k *knowledgegate.ApprovalKeys) { k.Keys[0].Kinds = []string{"onboarding"} }, cfg, kid, false, false},
		{"same key id, different public key (parser refuses)", func(k *knowledgegate.ApprovalKeys) { k.Keys[0].PublicKey = otherBotKey(far).PublicKey }, cfg, kid, false, false},
		{"bot key valid over 90 days (parser refuses)", func(k *knowledgegate.ApprovalKeys) {
			k.Keys[0].NotAfter = testNow.Add(91 * 24 * time.Hour).Format(tsLayout)
		}, cfg, kid, false, false},
	}
	for _, c := range cases {
		file := onbKeysFile(c.edit)
		_, perr := knowledgegate.ParseApprovalKeysAt(file, testNow)
		if (perr == nil) != c.parses {
			t.Fatalf("%s: parser accepts = %v, want %v", c.name, perr == nil, c.parses)
		}
		if got := checkPinnedKey(file, c.cfg, c.keyID, testNow); got != c.want {
			t.Fatalf("%s: checkPinnedKey = %v, want %v", c.name, got, c.want)
		}
	}
	if checkPinnedKey(nil, cfg, kid, testNow) || checkPinnedKey([]byte("{}"), cfg, kid, testNow) {
		t.Fatal("an empty or unreadable file passes")
	}
	if checkPinnedKey(onbKeysFile(nil), cfg, kid, time.Time{}) {
		t.Fatal("a missing clock passes")
	}
}

func TestOnboardingAuditProjectsBounded(t *testing.T) {
	recent := testNow.Add(-time.Hour).Format(tsLayout)
	for name, c := range map[string]struct {
		n    string
		code int
		line string
	}{
		"max int":      {"9223372036854775807", ExitPolicy, LineLocalCap},
		"beyond int64": {"9223372036854775808", ExitInternal, LineAudit},
		"negative":     {"-1", ExitInternal, LineAudit},
	} {
		o := newOfx(t)
		o.seedAudit(
			fmt.Sprintf(`{"time":%q,"kind":"onboarding","result":"signed","batchId":"ob-20261201-1","projects":%s}`, recent, c.n),
			fmt.Sprintf(`{"time":%q,"kind":"onboarding","result":"signed","batchId":"ob-20261201-2","projects":%s}`, recent, c.n),
		)
		o.refuse("projects "+name, o.request(nil), c.code, c.line)
		if len(o.git.fetches) != 0 {
			t.Fatalf("%s: git reached", name)
		}
	}
	o := newOfx(t)
	o.seedAudit(auditAt(testNow.Add(-time.Hour), "onboarding", "signed", "ob-20261201-1", 15))
	o.mustSign("a line with 15 projects", o.request(nil))
}

func TestOnboardingDraftOverOneMiBRefused(t *testing.T) {
	o := newOfx(t)
	base := marshalDraft(onbDraftFile(4))
	big := append(append([]byte(nil), base[:len(base)-1]...), bytes.Repeat([]byte(" "), maxOnboardingDraft)...)
	big = append(big, '\n')
	if len(big) <= maxOnboardingDraft {
		t.Fatalf("test draft size %d", len(big))
	}
	o.refuse("draft over 1 MiB", o.request(func(r *OnboardingRequest) { withDraft(r, big) }), ExitPolicy, LineRequest)
	if len(o.git.fetches) != 0 {
		t.Fatal("git reached")
	}
	ok := append(append([]byte(nil), base[:len(base)-1]...), bytes.Repeat([]byte(" "), maxOnboardingDraft-len(base)+1)...)
	if len(ok) != maxOnboardingDraft {
		t.Fatalf("size %d", len(ok))
	}
	o.mustSign("draft of exactly 1 MiB", o.request(func(r *OnboardingRequest) { withDraft(r, ok) }))
}

func TestOnboardingNonEmptyDaily(t *testing.T) {
	o := newOfx(t)
	parent := hex40('7')
	author := "factory-bot[bot]"
	o.mustSign("daily with a bot author and a null parent", o.request(func(r *OnboardingRequest) {
		r.Daily = []OnboardingDaily{{SHA: hex40('8'), Parent: nil, Author: &author}, {SHA: hex40('9'), Parent: &parent, Author: nil}}
	}))
	bad, short := "not a login!", "abc"
	for name, d := range map[string][]OnboardingDaily{
		"bad author": {{SHA: hex40('8'), Author: &bad}},
		"bad sha":    {{SHA: "xyz"}},
		"bad parent": {{SHA: hex40('8'), Parent: &short}},
		"over 300":   make([]OnboardingDaily, 301),
	} {
		d := d
		o2 := newOfx(t)
		o2.refuse("daily "+name, o2.request(func(r *OnboardingRequest) { r.Daily = d }), ExitPolicy, LineRequest)
	}
}

func TestOnboardingAuditOpenedBeforeSupervisor(t *testing.T) {
	o := newOfx(t)
	o.git.onFetch = func() { os.Chmod(o.ocfg.AuditLog, 0o644) }
	o.refuse("audit log cannot be opened after the fetch", o.request(nil), ExitInternal, LineAudit)
	if o.sup.calls != 0 {
		t.Fatal("the supervisor ran although the audit log could not be opened")
	}
}

func TestOnboardingPauseReadBeforeFetchAndBeforeSupervisor(t *testing.T) {
	o := newOfx(t)
	o.write("pause", "onboarding\n", 0o600)
	o.refuse("paused before the fetch", o.request(nil), ExitPolicy, LinePaused)
	if len(o.git.fetches) != 0 {
		t.Fatal("a paused kind reached the network")
	}
	o = newOfx(t)
	o.git.onFetch = func() { o.write("pause", "onboarding\n", 0o600) }
	o.refuse("paused while the fetch ran", o.request(nil), ExitPolicy, LinePaused)
	if len(o.git.fetches) != 1 || o.sup.calls != 0 {
		t.Fatalf("fetches %d, supervisor calls %d", len(o.git.fetches), o.sup.calls)
	}
}
