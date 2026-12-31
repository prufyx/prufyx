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

// A bot approval of an attesting target is always refused: a target is no
// allow-listed data file, and nothing can switch that.

// attestBotRun is a gate run of a change that turns attestation on for the
// projects, with a gate-paths approval signed by the gate-paths bot key.
func attestBotRun(t *testing.T, slugs ...string) *Report {
	t.Helper()
	off, on := map[string]string{}, map[string]string{}
	for _, s := range slugs {
		off[s], on[s] = attestTarget(s, ""), attestTarget(s, attestOn)
	}
	f := targetsChange(t, off, on)
	l := newBotLab(t)
	l.base, l.head = f.base, f.head
	l.pin()
	subject, _, err := GatePathsApprovalSubject(l.layout, l.base, l.head, "pr-42")
	if err != nil {
		t.Fatal(err)
	}
	l.both(l.head, l.gate, ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: CandidateDigest(subject.Candidate), CandidateID: "pr-42", DecidedAt: rfc(gateNow.Add(-time.Hour)),
		Decision: "approve", Identity: botG, Pack: GatePathsPack, RuleID: "pr-42", Scope: GatePathsScope, Subject: ApprovalSubjectGatePaths})
	return runGate(t, Options{Base: l.base, Head: l.head, CandidateID: "pr-42", BotBaseIsTip: true})
}

func TestBotApprovalNeverAdmitsAnAttestingTarget(t *testing.T) {
	t.Parallel()
	for name, slugs := range map[string][]string{"one target": {"acme"}, "six targets": {"a1", "a2", "a3", "a4", "a5", "a6"}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			requireFail(t, attestBotRun(t, slugs...), "a bot-tier approval may cover allow-listed data files only, not "+attestTargetPath(slugs[0]))
		})
	}
	// Neither the workflow, the command nor the document names a switch.
	for _, p := range []string{filepath.Join("..", "..", "..", "..", ".github", "workflows", "knowledge-gate.yml"), "cli.go", filepath.Join("..", "..", "..", "docs", "knowledge-gate.md")} {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if found := regexp.MustCompile(`(?i)bot[-_](attest|core|reader)`).Find(raw); found != nil {
			t.Errorf("%s still carries %s", p, found)
		}
	}
}

// The owner's approval of the same change passes.
func TestOwnerApprovalOfAnAttestingTargetPasses(t *testing.T) {
	t.Parallel()
	f := attestChange(t, attestTarget("acme", ""), attestTarget("acme", attestOn))
	f.sign(t, "pr-42")
	r := runGate(t, Options{Base: f.base, Head: f.head, ApprovalKeysDigest: f.keysDigest, CandidateID: "pr-42"})
	if chk := gatePathsCheckOf(t, r); !chk.OK || !strings.Contains(chk.Detail, "owner approval verified") {
		t.Fatalf("gate-paths ok=%v detail %q", chk.OK, chk.Detail)
	}
}
