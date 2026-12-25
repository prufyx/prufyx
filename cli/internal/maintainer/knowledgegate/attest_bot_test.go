// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// A bot approval of an attesting target is always refused, whatever else the
// run has in order.

const attestRefusal = "never admits an attesting target"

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

// No bot approval admits an attesting target, alone or beside a core file, and
// nothing can switch that: not the workflow, not a flag of the command.
func TestBotApprovalNeverAdmitsAnAttestingTarget(t *testing.T) {
	t.Parallel()
	for name, withCore := range map[string]bool{"the target alone": false, "beside a core file": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			attestRun(t, withCore).refused(t, attestRefusal, nil)
		})
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", ".github", "workflows", "knowledge-gate.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if found := regexp.MustCompile(`(?i)bot[-_]attest`).Find(raw); found != nil {
		t.Errorf("the workflow still carries %s", found)
	}
	var out strings.Builder
	if _, err := cmdVerify([]string{"--bot-attest", "on"}, DefaultLayout(), os.Getenv, &out); err == nil || !strings.Contains(err.Error(), "not defined") {
		t.Errorf("the command still knows --bot-attest: %v", err)
	}
}

// The run that is complete in every core control is refused all the same, and
// the hosted job still announces the file.
func TestBotAttestApprovalNotAdmitted(t *testing.T) {
	t.Parallel()
	c := attestRun(t, false)
	chk, r := c.run(t, nil)
	if chk.OK || r.Passed() || !strings.Contains(chk.Detail, attestRefusal) || !strings.Contains(chk.Detail, attestTargetPath("acme")) {
		t.Fatalf("gate-paths ok=%v detail %q", chk.OK, chk.Detail)
	}
	if !strings.Contains(r.CoreAnnouncement, attestTargetPath("acme")) {
		t.Fatalf("the announcement does not name the target: %q", r.CoreAnnouncement)
	}
}

// The owner's approval of the same change passes, with the bot path for core
// files switched on.
func TestOwnerApprovalOfAnAttestingTargetPasses(t *testing.T) {
	t.Parallel()
	f := attestChange(t, attestTarget("acme", ""), attestTarget("acme", attestOn))
	f.sign(t, "pr-42")
	r := runGate(t, Options{Base: f.base, Head: f.head, ApprovalKeysDigest: f.keysDigest, CandidateID: "pr-42",
		EventName: "pull_request_target", BotCore: true, BotReaderLogin: testReader})
	if chk := gatePathsCheckOf(t, r); !chk.OK || !strings.Contains(chk.Detail, "owner approval verified") {
		t.Fatalf("gate-paths ok=%v detail %q", chk.OK, chk.Detail)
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
		{name: "nothing else wrong", want: attestRefusal},
		{name: "the gate kind is paused", want: "paused", opts: func(o *Options) { o.BotSignerPausedKinds = "gatePaths" }},
		{name: "the bot signer is paused", want: "paused", opts: func(o *Options) { o.BotSignerPaused = true }},
		{name: "inside the waiting time", want: attestRefusal, break_: func(c *coreRun) {
			c.evidence.Comments[0] = c.announcementAt(gateNow.Add(-11 * time.Hour))
		}},
		{name: "no announcement", want: attestRefusal, break_: func(c *coreRun) { c.evidence.Comments = c.evidence.Comments[1:] }},
		{name: "one reading", want: attestRefusal, break_: func(c *coreRun) { c.evidence.Comments = c.evidence.Comments[:2] }},
		{name: "a merge queue run", want: "pull_request_target", opts: func(o *Options) { o.EventName = "merge_group" }},
		{name: "six targets", want: attestRefusal, slugs: []string{"a1", "a2", "a3", "a4", "a5", "a6"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := attestRun(t, false, tc.slugs...)
			if tc.break_ != nil {
				tc.break_(c)
			}
			c.refused(t, tc.want, tc.opts)
		})
	}
}

// No number of targets is small enough.
func TestBotAttestRefusedForFiveTargets(t *testing.T) {
	t.Parallel()
	attestRun(t, false, "a1", "a2", "a3", "a4", "a5").refused(t, attestRefusal, nil)
}

// The refusal does not touch a core change that attests nothing.
func TestBotCoreWithoutAnAttestingTargetStillAdmitted(t *testing.T) {
	t.Parallel()
	_, r := newCoreRun(t).run(t, nil)
	requirePass(t, r)
}
