// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A bot approval of an attesting target has its own switch, off unless the run
// says otherwise, and its own cap, beside every control of a core change.

// attestRun is a bot approval, complete in every core control, of a change
// that turns attestation on for the projects (acme when none is named);
// withCore keeps the workflow change of the fixture beside it.
func attestRun(t *testing.T, withCore bool, slugs ...string) *coreRun {
	t.Helper()
	if len(slugs) == 0 {
		slugs = []string{"acme"}
	}
	return newCoreRun(t, func(base, head Tree) {
		if !withCore {
			writeFile(t, filepath.Join(head.Root, filepath.FromSlash(coreFile)), []byte("name: old\n"))
		}
		for _, s := range slugs {
			rel := filepath.FromSlash(attestTargetPath(s))
			writeFile(t, filepath.Join(base.Root, rel), []byte(attestTarget(s, "")))
			writeFile(t, filepath.Join(head.Root, rel), []byte(attestTarget(s, attestOn)))
		}
		// The published blocks follow the targets, as a real change carries them.
		regenerateBlocks(t, base)
		regenerateBlocks(t, head)
	})
}

func switchedOn(o *Options) { o.BotAttest = true }

// No bot approval admits an attesting target, and nothing can switch that: not
// the workflow, not a flag of the command.
func TestBotApprovalNeverAdmitsAnAttestingTarget(t *testing.T) {
	t.Parallel()
	for name, withCore := range map[string]bool{"the target alone": false, "beside a core file": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			attestRun(t, withCore).refused(t, "never admits an attesting target", nil)
		})
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", ".github", "workflows", "knowledge-gate.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"BOT_ATTEST", "--bot-attest"} {
		if strings.Contains(string(raw), s) {
			t.Errorf("the workflow still carries %s", s)
		}
	}
	var out strings.Builder
	if _, err := cmdVerify([]string{"--bot-attest", "on"}, DefaultLayout(), os.Getenv, &out); err == nil || !strings.Contains(err.Error(), "not defined") {
		t.Errorf("the command still knows --bot-attest: %v", err)
	}
}

// Without the switch no bot approval admits an attesting target, alone or
// beside a core file.
func TestBotApprovalOfAnAttestingTargetIsOffByDefault(t *testing.T) {
	t.Parallel()
	for name, withCore := range map[string]bool{"the target alone": false, "beside a core file": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			attestRun(t, withCore).refused(t, "KNOWLEDGE_BOT_ATTEST", nil)
		})
	}
}

func TestBotAttestApprovalAdmitted(t *testing.T) {
	t.Parallel()
	c := attestRun(t, false)
	chk, r := c.run(t, switchedOn)
	requirePass(t, r)
	if !strings.Contains(chk.Detail, "bot approval of core files verified") {
		t.Fatalf("detail %q", chk.Detail)
	}
	if !strings.Contains(r.CoreAnnouncement, attestTargetPath("acme")) {
		t.Fatalf("the announcement does not name the target: %q", r.CoreAnnouncement)
	}
}

func TestBotAttestApprovalRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, want string
		slugs      []string
		break_     func(c *coreRun)
		opts       func(o *Options)
	}{
		{name: "switched off", want: "KNOWLEDGE_BOT_ATTEST", opts: func(o *Options) { o.BotAttest = false }},
		{name: "the gate kind is paused", want: "paused", opts: func(o *Options) { o.BotSignerPausedKinds = "gatePaths" }},
		{name: "the bot signer is paused", want: "paused", opts: func(o *Options) { o.BotSignerPaused = true }},
		{name: "inside the waiting time", want: "has stood for 12h0m0s", break_: func(c *coreRun) {
			c.evidence.Comments[0] = c.announcementAt(gateNow.Add(-11 * time.Hour))
		}},
		{name: "no announcement", want: "announce", break_: func(c *coreRun) { c.evidence.Comments = c.evidence.Comments[1:] }},
		{name: "one reading", want: "reading", break_: func(c *coreRun) { c.evidence.Comments = c.evidence.Comments[:2] }},
		{name: "a merge queue run", want: "pull_request_target", opts: func(o *Options) { o.EventName = "merge_group" }},
		{name: "over the attest cap", want: "at most 5", slugs: []string{"a1", "a2", "a3", "a4", "a5", "a6"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := attestRun(t, false, tc.slugs...)
			if tc.break_ != nil {
				tc.break_(c)
			}
			c.refused(t, tc.want, func(o *Options) {
				switchedOn(o)
				if tc.opts != nil {
					tc.opts(o)
				}
			})
		})
	}
}

func TestBotAttestCapIsInclusive(t *testing.T) {
	t.Parallel()
	_, r := attestRun(t, false, "a1", "a2", "a3", "a4", "a5").run(t, switchedOn)
	requirePass(t, r)
}

// The switch does not loosen a core change that attests nothing, and only the
// word "on" turns it on.
func TestBotAttestSwitch(t *testing.T) {
	t.Parallel()
	_, r := newCoreRun(t).run(t, nil)
	requirePass(t, r)
	for value, want := range map[string]bool{"on": true, "": false, "ON": false, "true": false, "1": false, " on": false, "off": false} {
		if got := botAttestOn(value); got != want {
			t.Errorf("botAttestOn(%q) = %v", value, got)
		}
	}
}
