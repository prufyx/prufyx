// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// hopCase is one row of the addon-hop decision table: a claim of the
// fixture hop, its ready result, what one change does, and a second result
// on another cluster for the rows that repeat.
type hopCase struct {
	// name of the row.
	name string
	// expect and blocker of the claim.
	expect, blocker string
	// change edits the claim before its results are made.
	change func(*Claim)
	// mutate edits the ready result.
	mutate func(*HopResult)
	// second edits the ready result of a second run, taken half an hour
	// later; nil for one run.
	second func(*HopResult)
	// outcome, reason and observed wanted.
	outcome, reason, observed string
	// finding is the id of the finding the row raises, or "" for none.
	finding string
}

// setStage is a mutation that sets one stage of the result.
func setStage(stage, value string) func(*HopResult) {
	return func(h *HopResult) {
		switch stage {
		case "install":
			h.Stages.Install = value
		case "ready":
			h.Stages.Ready = value
		case "seed":
			h.Stages.Seed = value
		case "upgrade":
			h.Stages.Upgrade = value
		default:
			h.Stages.After = value
		}
	}
}

// withProbe is a change that adds one probe to the claim.
func withProbe(p HopProbe) func(*Claim) {
	return func(c *Claim) {
		c.Subject.Probes = append(c.Subject.Probes, p)
	}
}

// fromOnly is a change that leaves the claim a probe at from only.
func fromOnly(c *Claim) {
	c.Subject.Probes = []HopProbe{{Probe: ProbeCondition, When: WhenFrom, APIVersion: "v1", Kind: "Service", Name: "example", Condition: &HopCondition{Type: "Ready", Status: ConditionTrue, TimeoutSeconds: 60}}}
}

// fromReadable is a readable probe at from, the second probe of a claim
// that adds it to the one at to.
var fromReadable = HopProbe{Probe: ProbeReadable, When: WhenFrom, APIVersion: "v1", Kind: "Service", Name: "example"}

// afterSeed adds an after-seed to the claim.
func afterSeed(c *Claim) {
	c.Subject.Seed = []json.RawMessage{json.RawMessage(`{"apiVersion":"v1","kind":"ConfigMap","after":true,"metadata":{"name":"x"}}`)}
}

// crashLooping makes the release at to crash: not ready, one container
// restarted with one exit code.
func crashLooping(h *HopResult) {
	h.Stages.After = StageNotReady
	skipToProbes(h)
	h.Unready = []UnreadyWorkload{{Workload: "Deployment/example", Container: "example", Reason: "CrashLoopBackOff", ExitCode: 1, Terminations: 3, RestartsAgree: true}}
}

// skipToProbes marks every probe at to skipped.
func skipToProbes(h *HopResult) {
	for i := range h.Probes {
		if h.Probes[i].When == WhenAfter {
			h.Probes[i].Outcome = StageSkipped
		}
	}
}

// notReadyOnce makes the release at to not ready for an unnamed reason.
func notReadyOnce(h *HopResult) {
	h.Stages.After = StageNotReady
	skipToProbes(h)
	h.Unready = []UnreadyWorkload{{Workload: "Deployment/example", Container: "example", Reason: "Slow", ExitCode: 1, Terminations: 1}}
}

// evalHop evaluates one claim on the runs with the controls of every run.
func evalHop(t *testing.T, claim Claim, runs Runs) Results {
	t.Helper()
	res := Evaluate(v4Claims(t, []string{"1.32", "1.33"}, claim), runs, Provenance{}, hopNow)
	checkReasons(t, claim.ID, res)
	return res
}

// oneRun are the runs of one result with the controls as expected.
func oneRun(h HopResult) Runs {
	return hopRuns(append(hopControlResults(), h)...)
}

// twoRuns are the runs of two results half an hour apart, each with the
// controls as expected.
func twoRuns(first, second HopResult) Runs {
	return Runs{Snapshots: map[string]Snapshot{}, Verdicts: map[string]VerdictRun{}, Hops: []HopRun{hopRunOnAt("1.32", "2026-12-05T13:00:00Z", append(hopControlResults(), first)...), hopRunOnAt("1.33", "2026-12-05T13:30:00Z", append(hopControlResults(), second)...)}}
}

// Every path of the addon-hop decision rules, with its outcome, verdict,
// reason, observed value and finding; every reason code of the kind is
// produced.
func TestAddonHopDecisionPaths(t *testing.T) {
	refused := HopRejection{Stage: "upgrade", Reason: "Invalid", Object: "Deployment.example", Deterministic: true}
	transient := HopRejection{Stage: "upgrade", Reason: "Failed", Object: "Deployment.example"}
	cases := []hopCase{
		{"ready", ExpectHopReady, "", nil, nil, nil, OutcomeConfirmed, "", ObservedReady, ""},
		{"no probe at to", ExpectHopReady, "", fromOnly, nil, nil, OutcomeUndetermined, ReasonNoToProbe, "", ""},
		{"blocked as claimed by helm", ExpectHopBlocked, BlockerHelmRejected, nil, setStage("upgrade", StageHelmRejected), nil, OutcomeConfirmed, "", BlockerHelmRejected, ""},
		{"blocked as claimed by the server", ExpectHopBlocked, BlockerApplyRejected, nil, func(h *HopResult) {
			h.Stages.Upgrade = StageApplyRejected
			h.Rejections = []HopRejection{refused}
			skipToProbes(h)
		}, nil, OutcomeConfirmed, "", BlockerApplyRejected, ""},
		{"blocked as claimed by a crash loop", ExpectHopBlocked, BlockerCrashLoop, nil, crashLooping, nil, OutcomeConfirmed, "", BlockerCrashLoop, ""},
		{"blocked as claimed by a refused seed", ExpectHopBlocked, BlockerProbeRejected, afterSeed, func(h *HopResult) {
			h.Probes[0].Outcome = ProbeRejected
			h.Rejections = []HopRejection{{Stage: h.Probes[0].Target, Reason: "Invalid", Object: h.Probes[0].Target, Deterministic: true}}
		}, nil, OutcomeConfirmed, "", BlockerProbeRejected, ""},
		{"helm refused when ready was claimed", ExpectHopReady, "", nil, setStage("upgrade", StageHelmRejected), nil, OutcomeRefuted, BlockerHelmRejected, BlockerHelmRejected, "hop-blocked/example.hop"},
		{"server refused when ready was claimed", ExpectHopReady, "", nil, func(h *HopResult) {
			h.Stages.Upgrade = StageApplyRejected
			h.Rejections = []HopRejection{refused}
		}, nil, OutcomeRefuted, BlockerApplyRejected, BlockerApplyRejected, "hop-blocked/example.hop"},
		{"crash loop when ready was claimed", ExpectHopReady, "", nil, crashLooping, nil, OutcomeRefuted, BlockerCrashLoop, BlockerCrashLoop, "hop-blocked/example.hop"},
		{"refused seed when ready was claimed", ExpectHopReady, "", afterSeed, func(h *HopResult) {
			h.Probes[0].Outcome = ProbeRejected
			h.Rejections = []HopRejection{{Stage: h.Probes[0].Target, Reason: "Invalid", Object: h.Probes[0].Target, Deterministic: true}}
		}, nil, OutcomeRefuted, BlockerProbeRejected, BlockerProbeRejected, "hop-blocked/example.hop"},
		{"claimed blocker did not reproduce", ExpectHopBlocked, BlockerCrashLoop, nil, nil, nil, OutcomeRefuted, ReasonDisagreement, ObservedReady, "hop-not-blocked/example.hop"},
		{"another deterministic blocker", ExpectHopBlocked, BlockerHelmRejected, nil, crashLooping, nil, OutcomeUndetermined, ReasonOtherBlocker, BlockerCrashLoop, "hop-blocked/example.hop"},
		{"transient refusal on one run", ExpectHopReady, "", nil, func(h *HopResult) {
			h.Stages.Upgrade = StageApplyRejected
			h.Rejections = []HopRejection{transient}
			skipToProbes(h)
		}, nil, OutcomeUndetermined, ReasonPossibleTiming, "", ""},
		{"refused seed, transiently", ExpectHopReady, "", afterSeed, func(h *HopResult) {
			h.Probes[0].Outcome = ProbeRejected
			h.Rejections = []HopRejection{{Stage: h.Probes[0].Target, Reason: "Failed", Object: h.Probes[0].Target}}
		}, nil, OutcomeUndetermined, ReasonPossibleTiming, "", ""},
		{"readable probe refused", ExpectHopReady, "", nil, func(h *HopResult) { h.Probes[0].Outcome = ProbeRejected }, nil, OutcomeUndetermined, ReasonPossibleTiming, "", ""},
		{"not ready on one run", ExpectHopReady, "", nil, notReadyOnce, nil, OutcomeUndetermined, ReasonPossibleTiming, "", ""},
		{"crash loop seen twice is needed", ExpectHopReady, "", nil, func(h *HopResult) {
			h.Stages.After = StageNotReady
			skipToProbes(h)
			h.Unready = []UnreadyWorkload{{Workload: "Deployment/example", Container: "example", Reason: "CrashLoopBackOff", ExitCode: 1, Terminations: 1}}
		}, nil, OutcomeUndetermined, ReasonPossibleTiming, "", ""},
		{"probe unmet on one run", ExpectHopReady, "", nil, func(h *HopResult) { h.Probes[0].Outcome = ProbeUnmet }, nil, OutcomeUndetermined, ReasonPossibleTiming, "", ""},
		{"probe at to skipped", ExpectHopReady, "", nil, skipToProbes, nil, OutcomeUndetermined, ReasonPossibleTiming, "", ""},
		{"not ready twice", ExpectHopReady, "", nil, notReadyOnce, notReadyOnce, OutcomeRefuted, ReasonRepeated, ObservedNotReady, "hop-blocked/example.hop"},
		{"transient refusal twice", ExpectHopReady, "", nil, func(h *HopResult) {
			h.Stages.Upgrade = StageApplyRejected
			h.Rejections = []HopRejection{transient}
			skipToProbes(h)
		}, func(h *HopResult) {
			h.Stages.Upgrade = StageApplyRejected
			h.Rejections = []HopRejection{transient}
			skipToProbes(h)
		}, OutcomeRefuted, ReasonRepeated, ObservedRejectedTransient, "hop-blocked/example.hop"},
		{"timing class twice, another blocker claimed", ExpectHopBlocked, BlockerHelmRejected, nil, notReadyOnce, notReadyOnce, OutcomeUndetermined, ReasonOtherBlocker, ObservedNotReady, "hop-blocked/example.hop"},
		{"ready twice, a probe at to each time", ExpectHopReady, "", nil, nil, func(h *HopResult) {}, OutcomeConfirmed, "", ObservedReady, ""},
		{"crd version removed", ExpectHopReady, "", nil, func(h *HopResult) { h.CRDs.Removed = []string{"gadgets.example.io v1beta1"} }, nil, OutcomeConfirmed, "", ObservedReady, "hop-version-removed/example.hop"},
		{"crd leftover", ExpectHopReady, "", nil, func(h *HopResult) { h.CRDs.Leftover = []string{"gadgets.example.io"} }, nil, OutcomeConfirmed, "", ObservedReady, "hop-leftover/example.hop"},
		{"repository private", ExpectHopReady, "", nil, func(h *HopResult) { h.RepositoryCheck = RepositoryPrivate }, nil, OutcomeError, ReasonRepositoryRefused, "", ""},
		{"repository unresolved", ExpectHopReady, "", nil, func(h *HopResult) { h.RepositoryCheck = RepositoryUnresolved }, nil, OutcomeError, ReasonRepositoryRefused, "", ""},
		{"failure tool", ExpectHopReady, "", nil, failure(ReasonToolFailed), nil, OutcomeError, ReasonToolFailed, "", ""},
		{"failure image pull", ExpectHopReady, "", nil, failure(ReasonImagePullFailed), nil, OutcomeError, ReasonImagePullFailed, "", ""},
		{"failure unschedulable", ExpectHopReady, "", nil, failure(ReasonUnschedulable), nil, OutcomeError, ReasonUnschedulable, "", ""},
		{"failure oom killed", ExpectHopReady, "", nil, failure(ReasonOOMKilled), nil, OutcomeError, ReasonOOMKilled, "", ""},
		{"failure unclassified", ExpectHopReady, "", nil, failure(ReasonUnclassifiedFailure), nil, OutcomeError, ReasonUnclassifiedFailure, "", ""},
		{"failure chart digest", ExpectHopReady, "", nil, failure(ReasonChartDigestMismatch), nil, OutcomeError, ReasonChartDigestMismatch, "", ""},
		{"failure chart appversion", ExpectHopReady, "", nil, failure(ReasonChartAppVersionMismatch), nil, OutcomeError, ReasonChartAppVersionMismatch, "", ""},
		{"failure cleanup", ExpectHopReady, "", nil, failure(ReasonCleanupFailed), nil, OutcomeError, ReasonCleanupFailed, "", ""},
		{"stage gave no answer", ExpectHopReady, "", nil, setStage("ready", StageError), nil, OutcomeError, ReasonToolFailed, "", ""},
		{"probe gave no answer", ExpectHopReady, "", nil, func(h *HopResult) { h.Probes[0].Outcome = StageError }, nil, OutcomeError, ReasonToolFailed, "", ""},
		{"from chart without digest", ExpectHopReady, "", nil, func(h *HopResult) { h.FromChart.SHA256 = "" }, nil, OutcomeError, ReasonToolFailed, "", ""},
		{"to chart without digest", ExpectHopReady, "", nil, func(h *HopResult) { h.ToChart.SHA256 = "" }, nil, OutcomeError, ReasonToolFailed, "", ""},
		{"pinned version", ExpectHopReady, "", pinVersion, func(h *HopResult) { h.ToChart.Version = "2.0.1" }, nil, OutcomeError, ReasonChartDigestMismatch, "", ""},
		{"pinned digest", ExpectHopReady, "", pinDigest, func(h *HopResult) { h.ToChart.SHA256 = testDigest("e") }, nil, OutcomeError, ReasonChartDigestMismatch, "", ""},
		{"appVersion differs", ExpectHopReady, "", nil, func(h *HopResult) { h.ToChart.AppVersion = "2.0.1" }, nil, OutcomeError, ReasonChartAppVersionMismatch, "", ""},
		{"appVersion with a v", ExpectHopReady, "", nil, func(h *HopResult) { h.ToChart.AppVersion = "v2.0.0" }, nil, OutcomeConfirmed, "", ObservedReady, ""},
		{"from not installed", ExpectHopReady, "", nil, setStage("install", StageHelmRejected), nil, OutcomeUndetermined, ReasonFromNotInstalled, "", ""},
		{"install skipped", ExpectHopReady, "", nil, setStage("install", StageSkipped), nil, OutcomeUndetermined, ReasonFromNotInstalled, "", ""},
		{"from not ready", ExpectHopReady, "", nil, setStage("ready", StageNotReady), nil, OutcomeUndetermined, ReasonFromNotReady, "", ""},
		{"from seed rejected", ExpectHopReady, "", nil, setStage("seed", StageRejected), nil, OutcomeUndetermined, ReasonFromSeedRejected, "", ""},
		{"from probe rejected", ExpectHopReady, "", withProbe(fromReadable), func(h *HopResult) { h.Probes[1].Outcome = ProbeRejected }, nil, OutcomeUndetermined, ReasonFromProbeFailed, "", ""},
		{"from probe unmet", ExpectHopReady, "", withProbe(fromReadable), func(h *HopResult) { h.Probes[1].Outcome = ProbeUnmet }, nil, OutcomeUndetermined, ReasonFromProbeFailed, "", ""},
		{"from probe skipped", ExpectHopReady, "", withProbe(fromReadable), func(h *HopResult) { h.Probes[1].Outcome = StageSkipped }, nil, OutcomeUndetermined, ReasonFromProbeFailed, "", ""},
		{"clean before unverified", ExpectHopReady, "", nil, func(h *HopResult) { h.CleanBefore = CleanUnverified }, nil, OutcomeUndetermined, ReasonUnverifiedClean, "", ""},
		{"clean before verified decides", ExpectHopReady, "", nil, func(h *HopResult) { h.CleanBefore = CleanVerified }, nil, OutcomeConfirmed, "", ObservedReady, ""},
		{"second run not clean", ExpectHopReady, "", nil, notReadyOnce, func(h *HopResult) {
			notReadyOnce(h)
			h.CleanBefore = CleanUnverified
		}, OutcomeUndetermined, ReasonUnverifiedClean, "", ""},
		{"second run disagrees on the observation", ExpectHopReady, "", nil, notReadyOnce, func(h *HopResult) {
			notReadyOnce(h)
			h.Unready[0].Terminations = 4
		}, OutcomeUndetermined, ReasonPossibleTiming, "", ""},
		{"runs disagree, ready and not ready", ExpectHopReady, "", nil, nil, notReadyOnce, OutcomeUndetermined, ReasonPossibleTiming, "", ""},
		{"other claim digest", ExpectHopReady, "", nil, func(h *HopResult) { h.ClaimDigest = testDigest("e") }, nil, OutcomeError, ReasonClaimMismatch, "", ""},
		{"other values digest", ExpectHopReady, "", nil, func(h *HopResult) { h.ValuesDigest = testDigest("e") }, nil, OutcomeError, ReasonClaimMismatch, "", ""},
		{"other seed digest", ExpectHopReady, "", nil, func(h *HopResult) { h.SeedDigest = testDigest("e") }, nil, OutcomeError, ReasonClaimMismatch, "", ""},
		{"other probes digest", ExpectHopReady, "", nil, func(h *HopResult) { h.ProbesDigest = testDigest("e") }, nil, OutcomeError, ReasonClaimMismatch, "", ""},
		{"other release", ExpectHopReady, "", nil, func(h *HopResult) { h.Release = "other" }, nil, OutcomeError, ReasonClaimMismatch, "", ""},
		{"other namespace", ExpectHopReady, "", nil, func(h *HopResult) { h.Namespace = "other" }, nil, OutcomeError, ReasonClaimMismatch, "", ""},
		{"other profile", ExpectHopReady, "", nil, func(h *HopResult) { h.Profile = "other" }, nil, OutcomeError, ReasonClaimMismatch, "", ""},
		{"chart from elsewhere", ExpectHopReady, "", nil, func(h *HopResult) { h.FromChart.Repository = "https://elsewhere.example.io" }, nil, OutcomeError, ReasonClaimMismatch, "", ""},
		{"no result", ExpectHopReady, "", nil, func(h *HopResult) { h.ID = "other" }, nil, OutcomeUndetermined, ReasonNoRun, "", ""},
	}
	seen := map[string]bool{}
	for _, tc := range cases {
		claim := hopClaim("example.hop", tc.expect, tc.blocker)
		if tc.change != nil {
			tc.change(&claim)
		}
		h := hopReady(claim)
		if tc.mutate != nil {
			tc.mutate(&h)
		}
		runs := oneRun(h)
		if tc.second != nil {
			s := hopReady(claim)
			tc.second(&s)
			runs = twoRuns(h, s)
		}
		res := evalHop(t, claim, runs)
		got := outcomes(res)[claim.ID]
		if got.Outcome != tc.outcome || got.Reason != tc.reason || got.Observed != tc.observed {
			t.Errorf("%s: %s %q observed %q (%s); want %s %q %q", tc.name, got.Outcome, got.Reason, got.Observed, got.Detail, tc.outcome, tc.reason, tc.observed)
		}
		for _, f := range res.Findings {
			if (strings.HasPrefix(f.ID, "hop-") || strings.HasPrefix(f.ID, "canary-failed")) && f.ID != tc.finding {
				t.Errorf("%s: unexpected finding %+v", tc.name, f)
			}
		}
		if tc.finding != "" {
			if _, ok := hasFinding(res, tc.finding); !ok {
				t.Errorf("%s: no finding %s in %+v", tc.name, tc.finding, res.Findings)
			}
		}
		seen[tc.reason] = true
	}
	// The run itself is tested apart: a stale run and a digest that does not
	// match the file (TestHopRunItself).
	seen[ReasonRunStale], seen[ReasonRunDigestMismatch] = true, true
	for reason := range hopReasons {
		if !seen[reason] {
			t.Errorf("no fixture reaches reason %s", reason)
		}
	}
}

// failure is a mutation that sets the failure code of the result.
func failure(code string) func(*HopResult) {
	return func(h *HopResult) {
		h.Failure = code
	}
}

// pinVersion and pinDigest pin the to chart as the ready result reads it.
func pinVersion(c *Claim) {
	setEnd(c, "to", HopChart{Repository: "https://charts.example.io", Name: "example", Version: "2.0.0"}, "2.0.0")
}

func pinDigest(c *Claim) {
	setEnd(c, "to", HopChart{Repository: "https://charts.example.io", Name: "example", SHA256: testDigest("b")}, "2.0.0")
}

// Repetition needs two clusters: the same run twice is one result twice.
func TestRepeatedNeedsTwoClusters(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	first := notReadyResult(claim)
	sameTwice := hopRunOnAt("1.32", "2026-12-05T13:00:00Z", append(hopControlResults(), first, notReadyResult(claim))...)
	if got := outcomes(evalHop(t, claim, Runs{Hops: []HopRun{sameTwice}}))[claim.ID]; got.Reason != ReasonPossibleTiming {
		t.Errorf("one run twice repeated: %+v", got)
	}
	close := Runs{Hops: []HopRun{hopRunOnAt("1.32", "2026-12-05T13:00:00Z", append(hopControlResults(), first)...), hopRunOnAt("1.33", "2026-12-05T13:05:00Z", append(hopControlResults(), notReadyResult(claim))...)}}
	if got := outcomes(evalHop(t, claim, close))[claim.ID]; got.Reason != ReasonPossibleTiming || !strings.Contains(got.Detail, "one cluster") {
		t.Errorf("two runs five minutes apart: %+v", got)
	}
}

// notReadyResult is the result of a release not ready at to for one reason.
func notReadyResult(c Claim) HopResult {
	h := hopReady(c)
	notReadyOnce(&h)
	return h
}

// The run itself: a digest that does not match the file and a run older
// than 30 days are errors; the image of the node must be proven. The claims
// file carries no controls here, so the claim keeps its own reason instead
// of the group's canary-failed.
func TestHopRunItself(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	bare := Claims{Schema: ClaimsSchemaV4, Lines: []string{"1.32", "1.33"}, Claims: []Claim{claim}}
	decide := func(runs Runs) ClaimResult {
		res := Evaluate(bare, runs, Provenance{}, hopNow)
		checkReasons(t, "run itself", res)
		return outcomes(res)[claim.ID]
	}
	edited := hopRuns(hopReady(claim))
	edited.Hops[0].Hops[0].Detail = "changed after sealing"
	if got := decide(edited); got.Outcome != OutcomeError || got.Reason != ReasonRunDigestMismatch || !strings.Contains(got.Detail, "does not match the bytes") {
		t.Errorf("run digest: %+v", got)
	}
	observation := hopRuns(hopReady(claim))
	observation.Hops[0].Hops[len(observation.Hops[0].Hops)-1].ObservationDigest = testDigest("e")
	if got := decide(observation); got.Reason != ReasonRunDigestMismatch {
		t.Errorf("observation digest: %+v", got)
	}
	stale := hopRunOnAt("1.32", "2026-11-01T13:00:00Z", hopReady(claim))
	if got := decide(Runs{Hops: []HopRun{stale}}); got.Outcome != OutcomeError || got.Reason != ReasonRunStale || !strings.Contains(got.Detail, "2026-11-01T13:00:00Z") {
		t.Errorf("stale run: %+v", got)
	}
	boundary := hopRunOnAt("1.32", hopNow.Add(-MaxRunAge).UTC().Format(time.RFC3339), hopReady(claim))
	if got := decide(Runs{Hops: []HopRun{boundary}}); got.Reason == ReasonRunStale {
		t.Errorf("a run exactly 30 days old is refused: %+v", got)
	}
	unproven := hopRunOn("1.32", hopReady(claim))
	unproven.ObservedImageDigests = []string{"kindest/node@sha256:" + strings.Repeat("f", 64)}
	if got := decide(Runs{Hops: []HopRun{unproven}}); got.Outcome != OutcomeError || got.Reason != ReasonImageDigestMismatch || !strings.Contains(got.Detail, "observed node image digest") {
		t.Errorf("unproven node: %+v", got)
	}
	// The image of a second run is proven too, or the claim is no verdict.
	second := hopRunOnAt("1.33", "2026-12-05T13:30:00Z", notReadyResult(claim))
	second.ObservedImageDigests = nil
	runs := Runs{Hops: []HopRun{hopRunOn("1.32", notReadyResult(claim)), second}}
	if got := decide(runs); got.Reason != ReasonImageDigestMismatch || !strings.Contains(got.Detail, "line 1.33") {
		t.Errorf("second run on an unproven node: %+v", got)
	}
	// With the controls in the file, the same unproven node voids the group
	// as before.
	withControls := oneRun(hopReady(claim))
	withControls.Hops[0].ObservedImageDigests = []string{"kindest/node@sha256:" + strings.Repeat("f", 64)}
	res := evalHop(t, claim, withControls)
	if got := outcomes(res)[claim.ID]; got.Reason != ReasonCanaryFailed || !strings.Contains(got.Detail, "was: ") {
		t.Errorf("unproven node with controls: %+v", got)
	}
	if ctl := controlsByID(res)["control.addon-hop.ready"]; ctl.OK || ctl.Reason != ReasonImageDigestMismatch {
		t.Errorf("control %+v", ctl)
	}
}

// The void rule is the existing one: a hop control that does not come out
// as it expects turns every hop claim of its line into an error and drops
// its findings; the other lines are not affected. Eight controls are
// decided per run, and one that expects an undetermined claim wants its
// reason too.
func TestAddonHopControlsVoidTheirLine(t *testing.T) {
	ready := hopClaim("example.ready", ExpectHopReady, "")
	blocked := hopClaim("example.blocked", ExpectHopBlocked, BlockerHelmRejected)
	elsewhere := hopClaim("example.elsewhere", ExpectHopReady, "")
	misfired := hopClaim("example.misfired", ExpectHopReady, "")
	claims := v4Claims(t, []string{"1.32", "1.33"}, ready, blocked, elsewhere, misfired)
	stopped := hopReady(blocked)
	stopped.Stages.Upgrade = StageHelmRejected
	good := hopRunOnAt("1.32", "2026-12-05T13:00:00Z", append(hopControlResults(), hopReady(ready), stopped)...)
	// On 1.33 the not-crash-loop control ends in a crash loop: nothing of
	// that line is evidence.
	misrun := hopControlResults()
	for i := range misrun {
		if misrun[i].ID == "control.addon-hop.not-crash-loop" {
			crashLooping(&misrun[i])
		}
	}
	crashed := hopReady(misfired)
	crashLooping(&crashed)
	bad := hopRunOnAt("1.33", "2026-12-05T13:30:00Z", append(misrun, hopReady(elsewhere), crashed)...)
	res := Evaluate(claims, Runs{Snapshots: map[string]Snapshot{}, Verdicts: map[string]VerdictRun{}, Hops: []HopRun{good, bad}}, Provenance{}, hopNow)
	checkReasons(t, "void", res)
	got := outcomes(res)
	if got["example.ready"].Outcome != OutcomeConfirmed || got["example.blocked"].Outcome != OutcomeConfirmed || got["example.blocked"].Observed != BlockerHelmRejected {
		t.Fatalf("line 1.32 is voided: %+v", res.Claims)
	}
	c := got["example.elsewhere"]
	if c.Outcome != OutcomeError || c.Verdict != VerdictError || c.Reason != ReasonCanaryFailed || c.Observed != "" || !strings.HasPrefix(c.Detail, "canary failed: control.addon-hop.not-crash-loop (expected refuted, got confirmed); was: ") {
		t.Errorf("elsewhere: %+v", c)
	}
	f, ok := hasFinding(res, "canary-failed/addon-hop/1.33")
	if !ok || f.Severity != SeverityHigh || !strings.Contains(f.Message, "findings of the voided claims dropped: MEDIUM hop-blocked/example.misfired") {
		t.Fatalf("finding %+v in %+v", f, res.Findings)
	}
	hopControls := 0
	for _, ctl := range res.Controls {
		if ctl.Kind == KindAddonHop {
			hopControls++
		}
	}
	if hopControls != 16 {
		t.Errorf("%d hop controls for two runs", hopControls)
	}
	if ctl := controlsByID(res)["control.addon-hop.webhook-unavailable"]; !ctl.OK || ctl.Outcome != OutcomeUndetermined || ctl.Reason != ReasonPossibleTiming {
		t.Errorf("webhook control %+v", ctl)
	}
	if s, _ := summaryOf(res, KindAddonHop, "1.32"); s.State != ControlStateOK || s.True != 5 || s.False != 2 {
		t.Errorf("1.32 summary %+v", s)
	}
	if s, _ := summaryOf(res, KindAddonHop, "1.33"); s.State != ControlStateFailed || strings.Join(s.Failed, ",") != "control.addon-hop.not-crash-loop" {
		t.Errorf("1.33 summary %+v", s)
	}
	if text := Summary(res); !strings.Contains(text, "- addon-hop 1.32: ok (5 true, 2 false)\n") || !strings.Contains(text, "- addon-hop 1.33: failed (5 true, 2 false); failed: control.addon-hop.not-crash-loop\n") || !strings.Contains(text, "Add-on hop claims: 2 confirmed, 0 refuted, 0 undetermined, 2 error.\n") {
		t.Errorf("summary:\n%s", text)
	}
	// An undetermined control with another reason is not as expected.
	other := hopControlResults()
	for i := range other {
		if other[i].ID == "control.addon-hop.webhook-unavailable" {
			other[i].CleanBefore = CleanUnverified
		}
	}
	runs := Runs{Hops: []HopRun{hopRunOnAt("1.32", "2026-12-05T13:00:00Z", append(other, hopReady(ready))...)}}
	res = Evaluate(v4Claims(t, []string{"1.32"}, ready), runs, Provenance{}, hopNow)
	if ctl := controlsByID(res)["control.addon-hop.webhook-unavailable"]; ctl.OK {
		t.Errorf("an undetermined control for another reason came out as expected: %+v", ctl)
	}
	if got := outcomes(res)[ready.ID]; got.Reason != ReasonCanaryFailed {
		t.Errorf("claim %+v", got)
	}
}

// A decided hop claim whose group has no control is undetermined; a claim no
// run holds a result of has no group and stays no-run.
func TestAddonHopWithoutControlsIsUndetermined(t *testing.T) {
	ready := hopClaim("example.hop", ExpectHopReady, "")
	claims := Claims{Schema: ClaimsSchemaV4, Lines: []string{"1.32"}, Claims: []Claim{ready}}
	res := Evaluate(claims, hopRuns(hopReady(ready)), Provenance{}, hopNow)
	checkReasons(t, "absent", res)
	c := outcomes(res)[ready.ID]
	if c.Outcome != OutcomeUndetermined || c.Reason != ReasonControlsAbsent || c.Observed != "" || !strings.Contains(c.Detail, "no control of kind addon-hop ran on line 1.32") {
		t.Fatalf("claim %+v", c)
	}
	if s, _ := summaryOf(res, KindAddonHop, "1.32"); s.State != ControlStateAbsent {
		t.Fatalf("summary %+v", res.Totals.Controls)
	}
	res = Evaluate(claims, Runs{}, Provenance{}, hopNow)
	checkReasons(t, "no result", res)
	if c := outcomes(res)[ready.ID]; c.Reason != ReasonNoRun {
		t.Fatalf("claim %+v", c)
	}
	if s, ok := summaryOf(res, KindAddonHop, ""); ok {
		t.Fatalf("a line-less group: %+v", s)
	}
}
