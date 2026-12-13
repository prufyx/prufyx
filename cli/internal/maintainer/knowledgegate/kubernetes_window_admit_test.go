// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/corpusattest"
)

func windowChangeOf(t *testing.T, r *Report) *Change {
	t.Helper()
	var found *Change
	for _, c := range r.Changes {
		if c.Pack == corpusattest.PackKubernetesWindow {
			if found != nil {
				t.Fatalf("more than one window change: %+v %+v", found, c)
			}
			found = c
		}
	}
	if found == nil {
		t.Fatal("no window change in the report")
	}
	return found
}

// A new row is loosening in every state: a row added already withdrawn is a
// new unreviewed row, not a tightening, and needs the owner's proof.
func TestKubernetesWindowNewRowIsLooseningInAnyState(t *testing.T) {
	t.Parallel()
	for _, state := range []string{"active", "withdrawn"} {
		state := state
		t.Run(state, func(t *testing.T) {
			t.Parallel()
			base, head := trees(t)
			component, line := snapshotLine(t, head)
			putWindowPack(t, head, kwRowSpec{component: component, line: line, edit: func(r map[string]any) {
				r["evidence"].(map[string]any)["state"] = state
			}})
			r := runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin})
			c := windowChangeOf(t, r)
			if c.Class != ClassLoosening || len(c.Kinds) != 1 || c.Kinds[0] != KindNew {
				t.Fatalf("a new %s window row must be a loosening new row: %+v", state, c)
			}
			if c.OK || c.Proof == ProofNoneRequired {
				t.Fatalf("a new %s window row must not be admitted without a proof: %+v", state, c)
			}
			if r.Passed() || r.AutoMerge.Eligible {
				t.Fatal("the gate must fail and never merge by itself")
			}
		})
	}
}

// Only the owner's approval admits a new window row.
func TestKubernetesWindowNewRowIsAdmittedByOwnerApproval(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	component, line := snapshotLine(t, head)
	spec := kwRowSpec{component: component, line: line}
	putWindowPack(t, head, spec)
	id := "widget-3-5"
	f := pinFixture(t, base, head, id)
	out := filepath.Join(head.Root, filepath.FromSlash(DefaultLayout().ApprovalDir), corpusattest.PackKubernetesWindow, id+".json")
	args := []string{"sign", "--pack", corpusattest.PackKubernetesWindow, "--rule", id,
		"--base-pack", filepath.Join(base.Root, filepath.FromSlash(kwRulesPath)),
		"--head-pack", filepath.Join(head.Root, filepath.FromSlash(kwRulesPath)),
		"--keys", f.keysPath(), "--keys-digest", f.keysDigest,
		"--identity", "airstand", "--candidate-id", "pr-42", "--output", out, "--key", f.key.keyFile(t, 0o600)}
	requireCode(t, runApproval(t, nil, signNow, args...), 0, "approval written")
	r := runGate(t, Options{Base: base, Head: head, ApprovalKeysDigest: f.keysDigest})
	c := windowChangeOf(t, r)
	if !c.OK || c.Proof != ProofApproval {
		t.Fatalf("an approved new window row must be admitted by the approval: %+v", c)
	}
	if r.AutoMerge.Eligible {
		t.Fatal("a window change is never eligible")
	}
}

// An existing row is never loosened by an edit: the renewal re-read at the
// default-branch tip is not built, so a renewal, a reactivation, a moved
// source and a changed window are all refused, whatever else the change holds.
func TestKubernetesWindowRowIsNeverLoosenedByAnEdit(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		base, head func(map[string]any)
	}{
		"renewal": {nil, func(r map[string]any) {
			e := r["evidence"].(map[string]any)
			e["reviewedAt"], e["validUntil"] = "2026-02-01T00:00:00Z", "2026-04-01T00:00:00Z"
		}},
		"reactivation": {func(r map[string]any) { r["evidence"].(map[string]any)["state"] = "withdrawn" }, nil},
		"moved source": {nil, func(r map[string]any) {
			src := r["evidence"].(map[string]any)["sources"].([]any)[1].(map[string]any)
			src["startLine"], src["endLine"] = 14, 14
		}},
		"wider window": {nil, func(r map[string]any) {
			w := r["window"].(map[string]any)
			w["kMax"] = "1.31"
			w["quote"].(map[string]any)["lines"] = []string{"| " + r["subject"].(map[string]any)["line"].(string) + " | 1.27 - 1.31 |"}
		}},
	}
	for name, tc := range cases {
		tc := tc
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			base, head := trees(t)
			component, line := snapshotLine(t, base)
			putWindowPack(t, base, kwRowSpec{component: component, line: line, edit: tc.base})
			putWindowPack(t, head, kwRowSpec{component: component, line: line, edit: tc.head})
			r := runGate(t, Options{Base: base, Head: head})
			c := windowChangeOf(t, r)
			if c.Class != ClassLoosening || c.OK || !strings.Contains(c.Detail, "never loosened by an edit") {
				t.Fatalf("an edit that loosens a window row must be refused for that reason: %+v", c)
			}
			if r.Passed() {
				t.Fatal("the gate must fail")
			}
		})
	}
}

// The gate itself holds the reviewed-basis boundary, not only the pack loader:
// with the loader's checks replaced by accept-all, a mechanical-basis window
// row is still refused by the gate.
func TestKubernetesWindowGateRefusesANonReviewedBasisItself(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	component, line := snapshotLine(t, head)
	writeFile(t, filepath.Join(head.Root, filepath.FromSlash(kwRulesPath)), kwPackBytes(t, kwRowSpec{component: component, line: line, edit: func(r map[string]any) {
		e := r["evidence"].(map[string]any)
		e["basis"], e["derivedAt"] = "mechanical", "2026-01-01T00:00:00Z"
		e["extractor"] = map[string]any{"id": "widget.window", "version": "1.0.0", "codeDigest": "sha256:" + strings.Repeat("c", 64)}
	}}))
	l := DefaultLayout()
	for i := range l.Packs {
		if l.Packs[i].Name == corpusattest.PackKubernetesWindow {
			l.Packs[i].Admit = func(t Tree) (PackStats, error) {
				return PackStats{Entries: 1, TargetBytes: 1, MaxTargetBytes: 1 << 20, RegistryFacts: 1, MaxRegistryFacts: 64}, nil
			}
			l.Packs[i].View, l.Packs[i].Entry = rawPackView, rawEntryView
		}
	}
	r := runGateExact(t, Options{Base: base, Head: head, Layout: l, Citations: passingCitations{}})
	c := windowChangeOf(t, r)
	if c.OK || !strings.Contains(c.Detail, "reviewed only") {
		t.Fatalf("the gate must refuse a mechanical-basis window row itself: %+v", c)
	}
}

// A role-signed reattestation statement of a window pack admits nothing: the
// statement check itself fails, even for a statement that verifies for any
// other pack.
func TestKubernetesWindowTakesNoReattestationStatement(t *testing.T) {
	t.Parallel()
	f := newReattestFixture(t)
	o := f.opts()
	o.Layout = synthLayout()
	o.Layout.Packs[0].Window = true
	r := runGate(t, o)
	ch, ok := check(r, "reattestation/community")
	if !ok || ch.OK || !strings.Contains(ch.Detail, "takes no reattestation statement") {
		t.Fatalf("a statement of a window pack must be refused: %+v", ch)
	}
	if r.Passed() || r.AutoMerge.Eligible {
		t.Fatal("a window pack must not pass on a statement")
	}
	if c := change(t, r, f.ruleID); c.OK || c.Proof == ProofReattestation {
		t.Fatalf("a statement must admit nothing: %+v", c)
	}
	// The control: the same fixture as an ordinary pack passes by the statement.
	control := newReattestFixture(t)
	requirePass(t, runGate(t, control.opts()))
}

// A quote failure on a tightening change of a window row is an alarm, never a
// failure: a row whose upstream file is gone must still be withdrawable.
func TestKubernetesWindowTighteningQuoteFailureIsAnAlarmNotAFailure(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	component, line := snapshotLine(t, base)
	putWindowPack(t, base, kwRowSpec{component: component, line: line})
	putWindowPack(t, head, kwRowSpec{component: component, line: line, edit: func(r map[string]any) { r["evidence"].(map[string]any)["state"] = "withdrawn" }})
	failing := &windowCitations{pass: false}
	r := runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin, Citations: failing})
	if c, ok := check(r, CheckCitations); !ok || !c.OK {
		t.Fatalf("a failing quote check on a tightening change must not fail the citations check: %+v", c)
	}
	requirePass(t, r)
	if len(failing.items) != 1 || failing.items[0].Window == nil {
		t.Fatalf("the withdrawn row must still be quote-checked: %+v", failing.items)
	}
	var named bool
	for _, k := range r.alarmKinds {
		named = named || k == AlarmWindowQuote
	}
	if !named {
		t.Fatalf("the failure must raise the named alarm %s: %v", AlarmWindowQuote, r.Alarms)
	}
	if r.AutoMerge.Eligible {
		t.Fatal("a window change is never eligible")
	}
	// A verifier that cannot run is an alarm too, never a pass or a failure.
	b2, h2 := trees(t)
	putWindowPack(t, b2, kwRowSpec{component: component, line: line})
	putWindowPack(t, h2, kwRowSpec{component: component, line: line, edit: func(r map[string]any) { r["evidence"].(map[string]any)["state"] = "withdrawn" }})
	r2 := runGateExact(t, Options{Base: b2, Head: h2, Author: DefaultBotLogin})
	named = false
	for _, k := range r2.alarmKinds {
		named = named || k == AlarmWindowQuote
	}
	if !named {
		t.Fatalf("an unconfigured verifier must raise the named alarm: %v", r2.Alarms)
	}
}

// Withdrawing one of a small window pack never trips a breaker, and raises the
// named alarm; the same withdrawal of a plain pack's rule still counts.
func TestKubernetesWindowWithdrawalNeverTripsTheBreaker(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	component, line := snapshotLine(t, base)
	putWindowPack(t, base, kwRowSpec{component: component, line: line})
	putWindowPack(t, head, kwRowSpec{component: component, line: line, edit: func(r map[string]any) { r["evidence"].(map[string]any)["state"] = "withdrawn" }})
	r := runGate(t, Options{Base: base, Head: head, Author: DefaultBotLogin})
	if c, ok := check(r, "breaker/withdrawals/"+corpusattest.PackKubernetesWindow); !ok || !c.OK {
		t.Fatalf("the window pack's withdrawal breaker must not fail: %+v", c)
	}
	if c, ok := check(r, "breaker/withdrawals-project"); !ok || !c.OK {
		t.Fatalf("the project breaker must not fail on a window row: %+v", c)
	}
	var named bool
	for _, k := range r.alarmKinds {
		named = named || k == AlarmWithdrawWindow
	}
	if !named {
		t.Fatalf("the withdrawal must raise the named window alarm: %v", r.Alarms)
	}
	requirePass(t, r)
}

// A review dated after the gate's clock is refused: it would be current before
// it exists.
func TestKubernetesWindowRowReviewedInTheFutureIsRefused(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	component, line := snapshotLine(t, head)
	future := gateNow.Add(48 * time.Hour)
	putWindowPack(t, head, kwRowSpec{component: component, line: line, edit: func(r map[string]any) {
		e := r["evidence"].(map[string]any)
		e["reviewedAt"], e["validUntil"] = future.Format(time.RFC3339), future.Add(30*24*time.Hour).Format(time.RFC3339)
	}})
	r := runGate(t, Options{Base: base, Head: head})
	c, ok := check(r, CheckCoverageFloor)
	if !ok || c.OK || !strings.Contains(c.Detail, "after the gate's clock") {
		t.Fatalf("a post-dated window review must fail the floor check: %+v", c)
	}
	// The control: a review on the clock is not refused for its time.
	b2, h2 := trees(t)
	putWindowPack(t, h2, kwRowSpec{component: component, line: line, edit: func(r map[string]any) {
		e := r["evidence"].(map[string]any)
		e["reviewedAt"], e["validUntil"] = gateNow.Add(-time.Hour).Format(time.RFC3339), gateNow.Add(30*24*time.Hour).Format(time.RFC3339)
	}})
	r2 := runGate(t, Options{Base: b2, Head: h2})
	if c2, ok := check(r2, CheckCoverageFloor); ok && strings.Contains(c2.Detail, "after the gate's clock") {
		t.Fatalf("a review on the clock must not be refused for its time: %+v", c2)
	}
}

// The window pack's loader and its quote verifier are gate paths, so a change
// to either needs the owner's gatePaths signature; so is the trust-root pin
// directory, which no workflow or tool writes.
func TestKubernetesWindowLoaderAndVerifierAreGatePaths(t *testing.T) {
	t.Parallel()
	l := DefaultLayout()
	for _, rel := range []string{
		"cli/internal/kubernetesknowledge/pack.go",
		"cli/internal/maintainer/rulecheck/citeverify_window.go",
		"cli/internal/knowledgepin/pin.go",
		"cli/internal/knowledgepin/root.json",
		"cli/internal/maintainer/knowledgegate/window_admit.go",
	} {
		if !l.gatePath(rel) {
			t.Errorf("%s must be a gate path", rel)
		}
	}
	// The window data and its attestation stay data: judged by the gate itself.
	for _, rel := range []string{kwRulesPath, kwAttestPath} {
		if l.gatePath(rel) {
			t.Errorf("%s must not be a gate path", rel)
		}
	}
	if _, err := os.Stat(filepath.Join("..", "..", "knowledgepin", "root.json")); err != nil {
		t.Fatalf("the pinned root the listed directory holds is missing: %v", err)
	}
}
