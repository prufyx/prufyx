// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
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
		{"from chart without repository", ExpectHopReady, "", nil, func(h *HopResult) { h.FromChart.Repository = "" }, nil, OutcomeError, ReasonToolFailed, "", ""},
		{"from chart without appVersion", ExpectHopReady, "", nil, func(h *HopResult) { h.FromChart.AppVersion = "" }, nil, OutcomeError, ReasonToolFailed, "", ""},
		{"to chart without a version once the server refused", ExpectHopReady, "", nil, func(h *HopResult) {
			h.Stages.Upgrade = StageApplyRejected
			h.ToChart.Version = ""
		}, nil, OutcomeError, ReasonToolFailed, "", ""},
		{"omits the declared probe at to", ExpectHopReady, "", nil, func(h *HopResult) { h.Probes = nil }, nil, OutcomeError, ReasonClaimMismatch, "", ""},
		{"adds a probe", ExpectHopReady, "", nil, func(h *HopResult) {
			h.Probes = append(h.Probes, HopProbeResult{Kind: ProbeReadable, When: WhenAfter, Target: "v1 Service other", Outcome: ProbeOK})
		}, nil, OutcomeError, ReasonClaimMismatch, "", ""},
		{"adds a seed object", ExpectHopReady, "", nil, func(h *HopResult) {
			h.SeedObjects = append(h.SeedObjects, SeedObjectResult{API: "v1 ConfigMap", Name: "x", Outcome: "created"})
		}, nil, OutcomeError, ReasonClaimMismatch, "", ""},
		{"swaps two probes", ExpectHopReady, "", withProbe(fromReadable), func(h *HopResult) {
			h.Probes[0], h.Probes[1] = h.Probes[1], h.Probes[0]
		}, nil, OutcomeConfirmed, "", ObservedReady, ""},
		{"pinned version", ExpectHopReady, "", pinVersion, func(h *HopResult) { h.ToChart.Version = "2.0.1" }, nil, OutcomeError, ReasonChartDigestMismatch, "", ""},
		{"pinned digest", ExpectHopReady, "", pinDigest, func(h *HopResult) { h.ToChart.SHA256 = testDigest("e") }, nil, OutcomeError, ReasonChartDigestMismatch, "", ""},
		{"appVersion differs", ExpectHopReady, "", nil, func(h *HopResult) { h.ToChart.AppVersion = "2.0.1" }, nil, OutcomeError, ReasonChartAppVersionMismatch, "", ""},
		{"appVersion with a v", ExpectHopReady, "", nil, func(h *HopResult) { h.ToChart.AppVersion = "v2.0.0" }, nil, OutcomeConfirmed, "", ObservedReady, ""},
		{"from not installed", ExpectHopReady, "", nil, setStage("install", StageHelmRejected), nil, OutcomeUndetermined, ReasonFromNotInstalled, "", ""},
		{"install skipped", ExpectHopReady, "", nil, setStage("install", StageSkipped), nil, OutcomeUndetermined, ReasonFromNotInstalled, "", ""},
		{"upgrade skipped, stated at to", ExpectHopReady, "", nil, func(h *HopResult) {
			setStage("upgrade", StageSkipped)(h)
			crashLooping(h)
			h.ToChart = HopChartRef{}
		}, nil, OutcomeError, ReasonToolFailed, "", ""},
		{"upgrade skipped, nothing stated at to", ExpectHopReady, "", nil, func(h *HopResult) {
			h.Stages = HopStages{Install: StageHelmRejected, Ready: StageSkipped, Seed: StageSkipped, Upgrade: StageSkipped, After: StageSkipped}
			skipToProbes(h)
			h.ToChart = HopChartRef{}
		}, nil, OutcomeUndetermined, ReasonFromNotInstalled, "", ""},
		{"upgrade skipped, a to probe answered", ExpectHopReady, "", nil, func(h *HopResult) {
			h.Stages, h.ToChart = HopStages{Install: StageInstalled, Ready: StageReady, Seed: StageAccepted, Upgrade: StageSkipped, After: StageSkipped}, HopChartRef{}
			for i := range h.Probes {
				if h.Probes[i].When != WhenAfter {
					h.Probes[i].Outcome = StageSkipped
				}
			}
		}, nil, OutcomeError, ReasonToolFailed, "", ""},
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
	// match the file (TestHopRunItself), a run taken in the future
	// (TestStaleAndFutureRunsAreDroppedFirst).
	seen[ReasonRunStale], seen[ReasonRunInFuture], seen[ReasonRunDigestMismatch] = true, true, true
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

// A repetition needs two clusters: two run files with one cluster identity,
// however far apart they were taken, are one cluster.
func TestRepetitionNeedsTwoClusterIdentities(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	first := hopRunOnAt("1.32", "2026-12-05T13:00:00Z", append(hopControlResults(), notReadyResult(claim))...)
	second := hopRunOnAt("1.33", "2026-12-05T13:30:00Z", append(hopControlResults(), notReadyResult(claim))...)
	same := second
	same.ClusterUID = first.ClusterUID
	same = sealedRun(same)
	if same.RunDigest == first.RunDigest {
		t.Fatal("the two run files have one digest")
	}
	if got := outcomes(evalHop(t, claim, Runs{Hops: []HopRun{first, same}}))[claim.ID]; got.Reason != ReasonPossibleTiming || !strings.Contains(got.Detail, "one cluster") {
		t.Errorf("one cluster twice repeated: %+v", got)
	}
	if got := outcomes(evalHop(t, claim, Runs{Hops: []HopRun{first, second}}))[claim.ID]; got.Outcome != OutcomeRefuted || got.Reason != ReasonRepeated {
		t.Errorf("two clusters did not repeat: %+v", got)
	}
}

// A stale or a future run is dropped before anything else is read. A fresh
// result decides the claim as if the others did not exist; run-stale or
// run-in-future is returned, as an error, only when no fresh result is left,
// and then the run taken earliest names the reason. A run lies in the future
// beyond a clock skew of 5 minutes. The node image and the digests of a
// dropped run are still checked first: a result that fails them is an error
// at once. With the controls of a v4 file a dropped run contributes nothing
// to them either: they are judged on the fresh runs alone.
func TestStaleAndFutureRunsAreDroppedFirst(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	decide := func(runs Runs) ClaimResult {
		return newEvaluator(runs, Provenance{}, &Results{Schema: ResultsSchemaV4}, []Claim{claim}, hopNow).evaluate(claim)
	}
	on := func(line, takenAt string, h HopResult) HopRun { return hopRunOnAt(line, takenAt, h) }
	fresh := on("1.32", "2026-12-05T13:00:00Z", hopReady(claim))
	stale := on("1.32", "2026-11-01T13:00:00Z", hopReady(claim))
	future := on("1.32", "2026-12-05T15:00:00Z", hopReady(claim))
	// One result alone: stale, then in the future.
	if got := decide(Runs{Hops: []HopRun{stale}}); got.Outcome != OutcomeError || got.Reason != ReasonRunStale || !strings.Contains(got.Detail, "taken at 2026-11-01T13:00:00Z") {
		t.Errorf("stale alone: %+v", got)
	}
	if got := decide(Runs{Hops: []HopRun{future}}); got.Outcome != OutcomeError || got.Reason != ReasonRunInFuture || !strings.Contains(got.Detail, "taken at 2026-12-05T15:00:00Z") {
		t.Errorf("future alone: %+v", got)
	}
	// A stale and a fresh result: the fresh one decides, in either order,
	// whatever the stale one saw.
	for _, runs := range []Runs{{Hops: []HopRun{stale, fresh}}, {Hops: []HopRun{fresh, stale}}} {
		if got := decide(runs); got.Outcome != OutcomeConfirmed || got.Reason != "" || strings.Contains(got.Detail, "2026-11-01") {
			t.Errorf("stale and fresh: %+v", got)
		}
	}
	unready := on("1.32", "2026-12-05T13:00:00Z", notReadyResult(claim))
	for _, runs := range []Runs{{Hops: []HopRun{stale, unready}}, {Hops: []HopRun{unready, stale}}} {
		if got := decide(runs); got.Outcome != OutcomeUndetermined || got.Reason != ReasonPossibleTiming || !strings.Contains(got.Detail, "on line 1.32: not ready at to in the budget on one cluster") {
			t.Errorf("stale and fresh, the fresh one not ready: %+v", got)
		}
	}
	// A future and a fresh result: the fresh one decides.
	for _, runs := range []Runs{{Hops: []HopRun{future, unready}}, {Hops: []HopRun{unready, future}}} {
		if got := decide(runs); got.Outcome != OutcomeUndetermined || got.Reason != ReasonPossibleTiming || !strings.Contains(got.Detail, "one cluster") {
			t.Errorf("future and fresh: %+v", got)
		}
	}
	// A future and a stale one: nothing fresh is left, and the run taken
	// earliest, the stale one, names the reason, in either order.
	for _, runs := range []Runs{{Hops: []HopRun{future, stale}}, {Hops: []HopRun{stale, future}}} {
		if got := decide(runs); got.Outcome != OutcomeError || got.Reason != ReasonRunStale || !strings.Contains(got.Detail, "on line 1.32: the run was taken at 2026-11-01T13:00:00Z") {
			t.Errorf("future and stale: %+v", got)
		}
	}
	later := on("1.33", "2026-12-05T15:30:00Z", hopReady(claim))
	if got := decide(Runs{Hops: []HopRun{later, future}}); got.Reason != ReasonRunInFuture || !strings.Contains(got.Detail, "on line 1.32: the run was taken at 2026-12-05T15:00:00Z") {
		t.Errorf("two future runs: %+v", got)
	}
	// The skew edge: 4 minutes in the future is read, as is exactly 5; 6 is
	// not.
	for _, takenAt := range []string{"2026-12-05T14:04:00Z", "2026-12-05T14:05:00Z"} {
		if got := decide(Runs{Hops: []HopRun{on("1.32", takenAt, hopReady(claim))}}); got.Outcome != OutcomeConfirmed || got.Reason != "" {
			t.Errorf("taken at %s: %+v", takenAt, got)
		}
	}
	if got := decide(Runs{Hops: []HopRun{on("1.32", "2026-12-05T14:06:00Z", hopReady(claim))}}); got.Reason != ReasonRunInFuture {
		t.Errorf("six minutes in the future: %+v", got)
	}
	// The node image and the digests of the run file come before the drop:
	// a stale result on an unproven node, or whose bytes changed, is an
	// error at once, next to a fresh one.
	unproven := stale
	unproven.ObservedImageDigests = []string{"kindest/node@sha256:" + strings.Repeat("f", 64)}
	if got := decide(Runs{Hops: []HopRun{unproven, fresh}}); got.Reason != ReasonImageDigestMismatch {
		t.Errorf("a stale run on an unproven node: %+v", got)
	}
	edited := stale
	edited.Hops[0].Detail = "changed after sealing"
	if got := decide(Runs{Hops: []HopRun{edited, fresh}}); got.Reason != ReasonRunDigestMismatch {
		t.Errorf("a stale result with changed bytes: %+v", got)
	}
	observation := stale
	observation.Hops[0].ObservationDigest = testDigest("e")
	if got := decide(Runs{Hops: []HopRun{fresh, observation}}); got.Reason != ReasonRunDigestMismatch {
		t.Errorf("a stale result with a changed observation: %+v", got)
	}
	// With the controls of a v4 file, a stale or a future run contributes
	// nothing: the controls are judged on the fresh runs alone, the fresh
	// result decides, and the line of the dropped run holds no control of
	// the kind, in either order of the run files.
	staleControls := hopRunOnAt("1.32", "2026-11-01T13:00:00Z", append(hopControlResults(), hopReady(claim))...)
	freshControls := hopRunOnAt("1.33", "2026-12-05T13:00:00Z", append(hopControlResults(), hopReady(claim))...)
	for _, runs := range []Runs{{Hops: []HopRun{staleControls, freshControls}}, {Hops: []HopRun{freshControls, staleControls}}} {
		res := evalHop(t, claim, runs)
		if got := outcomes(res)[claim.ID]; got.Outcome != OutcomeConfirmed || got.Reason != "" || got.Detail != "example from 1.0.0 to 2.0.0 under profile default on line 1.33: ready after the upgrade" {
			t.Errorf("a stale run next to a fresh one, with controls: %+v", got)
		}
		if s, ok := summaryOf(res, KindAddonHop, "1.32"); !ok || s.State != ControlStateAbsent {
			t.Errorf("the line of the stale run holds a control: %+v", s)
		}
		if s, ok := summaryOf(res, KindAddonHop, "1.33"); !ok || s.State != ControlStateOK {
			t.Errorf("the line of the fresh run: %+v", s)
		}
		if _, ok := hasFinding(res, "canary-failed/addon-hop/1.32"); ok {
			t.Error("the line of the stale run is voided")
		}
	}
	// The same line: a stale run file beside a fresh one, a control of the
	// stale one misrun, and still the fresh result decides, on the controls
	// of the fresh run alone.
	misrun := hopControlResults()
	for i := range misrun {
		if misrun[i].ID == "control.addon-hop.not-helm-rejected" {
			misrun[i].Stages.Upgrade = StageHelmRejected
		}
	}
	sameLine := Runs{Hops: []HopRun{
		hopRunOnAt("1.32", "2026-11-01T13:00:00Z", append(misrun, notReadyResult(claim))...),
		hopRunOnAt("1.32", "2026-12-05T13:00:00Z", append(hopControlResults(), hopReady(claim))...),
	}}
	res := evalHop(t, claim, sameLine)
	if got := outcomes(res)[claim.ID]; got.Outcome != OutcomeConfirmed || got.Reason != "" || got.Detail != "example from 1.0.0 to 2.0.0 under profile default on line 1.32: ready after the upgrade" {
		t.Errorf("a stale run beside a fresh one on the same line: %+v", got)
	}
	if s, ok := summaryOf(res, KindAddonHop, "1.32"); !ok || s.State != ControlStateOK {
		t.Errorf("the line of both runs: %+v", s)
	}
	// A claim with only stale or future results keeps its reason: the line
	// holds no control of the kind, and nothing turns the error into
	// canary-failed or controls-absent.
	for _, run := range []HopRun{staleControls, hopRunOnAt("1.32", "2026-12-05T15:00:00Z", append(hopControlResults(), hopReady(claim))...)} {
		res := evalHop(t, claim, Runs{Hops: []HopRun{run}})
		got := outcomes(res)[claim.ID]
		if got.Outcome != OutcomeError || (got.Reason != ReasonRunStale && got.Reason != ReasonRunInFuture) {
			t.Errorf("a claim with only dropped results: %+v", got)
		}
		if s, ok := summaryOf(res, KindAddonHop, "1.32"); !ok || s.State != ControlStateAbsent {
			t.Errorf("%s: the controls of a dropped run: %+v", got.Reason, s)
		}
	}
}

// The void rule covers every line that holds a result of an addon-hop claim:
// one of their groups failed and the claim is an error with canary-failed,
// its findings dropped and no record written, whatever the order of the run
// files; all of them ok and the claim is decided on the results of every
// line, so a repetition is possible; a line that holds a result but no
// control of the kind leaves a decided claim undetermined, controls-absent.
func TestHopVoidRuleCoversEveryLine(t *testing.T) {
	both := hopClaim("example.both", ExpectHopReady, "")
	one := hopClaim("example.one", ExpectHopReady, "")
	claims := v4Claims(t, []string{"1.32", "1.33"}, both, one)
	first := hopRunOnAt("1.32", "2026-12-05T13:00:00Z", append(hopControlResults(), hopReady(both), hopReady(one))...)
	// On the second line the not-helm-rejected control ends at its blocker.
	misrun := hopControlResults()
	for i := range misrun {
		if misrun[i].ID == "control.addon-hop.not-helm-rejected" {
			misrun[i].Stages.Upgrade = StageHelmRejected
		}
	}
	second := hopRunOnAt("1.33", "2026-12-05T13:30:00Z", append(misrun, hopReady(both))...)
	for _, runs := range []Runs{{Hops: []HopRun{first, second}}, {Hops: []HopRun{second, first}}} {
		res := Evaluate(claims, runs, Provenance{}, hopNow)
		checkReasons(t, "every line", res)
		got := outcomes(res)
		if c := got[both.ID]; c.Outcome != OutcomeError || c.Reason != ReasonCanaryFailed || !strings.HasPrefix(c.Detail, "canary failed: control.addon-hop.not-helm-rejected (expected refuted, got confirmed); was: example from 1.0.0 to 2.0.0 under profile default on lines line 1.32 and line 1.33: ready after the upgrade") {
			t.Errorf("a claim with a result on a voided line: %+v", c)
		}
		if c := got[one.ID]; c.Outcome != OutcomeConfirmed || c.Reason != "" || !strings.Contains(c.Detail, "on line 1.32: ready after the upgrade") {
			t.Errorf("a claim of the sound line only: %+v", c)
		}
		if f, ok := hasFinding(res, "canary-failed/addon-hop/1.33"); !ok || f.Severity != SeverityHigh {
			t.Errorf("finding %+v in %+v", f, res.Findings)
		}
		if _, ok := hasFinding(res, "canary-failed/addon-hop/1.32"); ok {
			t.Error("the sound line is voided")
		}
		// No record is written for the voided claim; the claim of the sound
		// line has one.
		dir := filepath.Join(t.TempDir(), "records")
		if err := writeRecords(dir, claims, res, runs, recordProvenance, hopNow); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 || entries[0].Name() != "example.one.json" {
			t.Errorf("records %v, %v", entries, err)
		}
	}
	// Both lines ok: decided on both, so two not-ready results repeat.
	repeated := v4Claims(t, []string{"1.32", "1.33"}, both)
	okFirst := hopRunOnAt("1.32", "2026-12-05T13:00:00Z", append(hopControlResults(), notReadyResult(both))...)
	okSecond := hopRunOnAt("1.33", "2026-12-05T13:30:00Z", append(hopControlResults(), notReadyResult(both))...)
	res := Evaluate(repeated, Runs{Hops: []HopRun{okFirst, okSecond}}, Provenance{}, hopNow)
	checkReasons(t, "both ok", res)
	if c := outcomes(res)[both.ID]; c.Outcome != OutcomeRefuted || c.Reason != ReasonRepeated || !strings.Contains(c.Detail, "on lines line 1.32 and line 1.33: not ready at to in the budget") {
		t.Errorf("two sound lines: %+v", c)
	}
	// A line that holds a result but no control of the kind: a file without
	// the hop controls leaves a decided claim undetermined, on either line.
	without := Claims{Schema: ClaimsSchemaV4, Lines: []string{"1.32", "1.33"}, Claims: []Claim{both}}
	res = Evaluate(without, Runs{Hops: []HopRun{hopRunOnAt("1.32", "2026-12-05T13:00:00Z", hopReady(both)), hopRunOnAt("1.33", "2026-12-05T13:30:00Z", hopReady(both))}}, Provenance{}, hopNow)
	checkReasons(t, "no controls", res)
	if c := outcomes(res)[both.ID]; c.Outcome != OutcomeUndetermined || c.Reason != ReasonControlsAbsent || !strings.Contains(c.Detail, "no control of kind addon-hop ran on line 1.32") || !strings.Contains(c.Detail, "no control of kind addon-hop ran on line 1.33") {
		t.Errorf("lines without controls: %+v", c)
	}
}

// A hop run file under a v1 or v2 runs directory is no evidence for the
// claims of those schemas: the node image problems of hop runs are
// registered for a v4 file only, and turn no earlier claim into an error.
func TestHopRunsDoNotReachEarlierSchemas(t *testing.T) {
	unproven := hopRunOn("1.32", hopReady(hopClaim("example.hop", ExpectHopReady, "")))
	unproven.ObservedImageDigests = nil
	runs := k8sRuns()
	runs.Hops = []HopRun{unproven}
	files := map[string]Claims{"v1": {Schema: ClaimsSchema, Claims: k8sPlainClaims()}}
	files["v2"] = v2Claims(t, lines3132, k8sPlainClaims()...)
	for name, claims := range files {
		res := Evaluate(claims, runs, Provenance{}, time.Unix(0, 0))
		// A v1 file carries neither reasons nor verdicts.
		if claims.Schema != ClaimsSchema {
			checkReasons(t, name, res)
		}
		for id, cr := range outcomes(res) {
			if cr.Reason == ReasonImageDigestMismatch {
				t.Errorf("%s: %s: %+v", name, id, cr)
			}
		}
		if s, ok := summaryOf(res, KindAddonHop, "1.32"); ok {
			t.Errorf("%s: a hop control group in the totals: %+v", name, s)
		}
	}
	// The same runs under a v4 file register them.
	for schema, want := range map[string]int{ResultsSchema: 0, ResultsSchemaV2: 0, ResultsSchemaV4: 1} {
		if ev := newEvaluator(runs, Provenance{}, &Results{Schema: schema}, nil, hopNow); len(ev.imageProblem) != want {
			t.Errorf("%s: %d image problems registered, want %d", schema, len(ev.imageProblem), want)
		}
	}
}

// A chart the run read is recorded whole: repository, name, version,
// appVersion and digest. A result with only a digest where the appVersion is
// missing gives no answer (tool-failed), never a decision. What a chart
// holds is compared with the claim without reserve. A chart helm refused was
// read, like one the run installed or upgraded to.
func TestReadChartIsWhole(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	decide := func(change func(*HopResult)) ClaimResult {
		h := hopReady(claim)
		change(&h)
		return outcomes(evalHop(t, claim, oneRun(h)))[claim.ID]
	}
	if got := decide(func(h *HopResult) { h.FromChart = HopChartRef{SHA256: testDigest("a")} }); got.Reason != ReasonToolFailed || !strings.Contains(got.Detail, "recorded no repository of the from chart it read") {
		t.Errorf("only a digest: %+v", got)
	}
	if got := decide(func(h *HopResult) { h.FromChart.AppVersion = "" }); got.Reason != ReasonToolFailed || !strings.Contains(got.Detail, "recorded no appVersion of the from chart it read") {
		t.Errorf("no appVersion: %+v", got)
	}
	// The from chart once the install failed, the to chart once the release
	// did not become ready at to.
	if got := decide(func(h *HopResult) {
		h.Stages.Install = StageFailed
		h.FromChart.Name = ""
	}); got.Reason != ReasonToolFailed {
		t.Errorf("install failed without a chart name: %+v", got)
	}
	if got := decide(func(h *HopResult) {
		h.Stages.Upgrade, h.Stages.After = StageFailed, StageNotReady
		h.ToChart.Version = ""
	}); got.Reason != ReasonToolFailed {
		t.Errorf("upgrade failed without a chart version: %+v", got)
	}
	// A chart with nothing recorded was not read: nothing of it is compared.
	// So a hop the run never attempted (every stage skipped, every probe at to
	// skipped, a failure the tool names) is that failure, not a claim mismatch.
	if got := decide(func(h *HopResult) {
		h.Stages = HopStages{Install: StageSkipped, Ready: StageSkipped, Seed: StageSkipped, Upgrade: StageSkipped, After: StageSkipped}
		skipToProbes(h)
		h.FromChart, h.ToChart, h.Failure = HopChartRef{}, HopChartRef{}, ReasonToolFailed
	}); got.Reason != ReasonToolFailed || !strings.Contains(got.Detail, "the run failed (tool-failed)") {
		t.Errorf("a hop the run never attempted: %+v", got)
	}
	// A chart helm refused was read: helm refused it once it had the chart.
	// The to chart of an upgrade helm refused, and the from chart of an
	// install helm refused, are recorded whole, or the result is no answer,
	// never a decision on a chart nobody names.
	for name, change := range map[string]func(*HopResult){
		"to chart, upgrade helm refused": func(h *HopResult) {
			h.Stages.Upgrade = StageHelmRejected
			h.ToChart = HopChartRef{}
		},
		"from chart, install helm refused": func(h *HopResult) {
			h.Stages.Install = StageHelmRejected
			h.FromChart = HopChartRef{}
		},
	} {
		if got := decide(change); got.Reason != ReasonToolFailed || !strings.Contains(got.Detail, "recorded no repository of the") || !strings.Contains(got.Detail, "chart it read") {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A chart with any member recorded was read: it is recorded whole, also
	// when helm refused before the install or the upgrade.
	if got := decide(func(h *HopResult) {
		h.Stages.Upgrade = StageHelmRejected
		h.ToChart.AppVersion = ""
	}); got.Reason != ReasonToolFailed || !strings.Contains(got.Detail, "recorded no appVersion of the to chart it read") {
		t.Errorf("a to chart without appVersion: %+v", got)
	}
	if got := decide(func(h *HopResult) {
		h.Stages.Install = StageHelmRejected
		h.FromChart = HopChartRef{SHA256: testDigest("a")}
	}); got.Reason != ReasonToolFailed || !strings.Contains(got.Detail, "recorded no repository of the from chart it read") {
		t.Errorf("a from chart helm refused, with only a digest: %+v", got)
	}
}

// A chart helm refused was read: helm names the chart it refused, so the run
// records it whole or the result is no answer, whatever the claim expects.
// With whole charts a helm-rejected upgrade decides as before, as claimed
// blocked and as claimed ready, and a record is written for each; with a to
// chart nothing is recorded of, the claim is tool-failed and writes none.
func TestHelmRejectedReadsTheChart(t *testing.T) {
	refused := func(c Claim) HopResult {
		h := hopReady(c)
		h.Stages.Upgrade = StageHelmRejected
		return h
	}
	for _, tc := range []struct {
		// claim of the row.
		claim Claim
		// outcome and reason it decides.
		outcome, reason string
	}{{hopClaim("example.ready", ExpectHopReady, ""), OutcomeRefuted, BlockerHelmRejected}, {hopClaim("example.blocked", ExpectHopBlocked, BlockerHelmRejected), OutcomeConfirmed, ""}} {
		claims := v4Claims(t, []string{"1.32"}, tc.claim)
		runs := oneRun(refused(tc.claim))
		res := evalHop(t, tc.claim, runs)
		if got := outcomes(res)[tc.claim.ID]; got.Outcome != tc.outcome || got.Reason != tc.reason || got.Observed != BlockerHelmRejected {
			t.Errorf("%s: %+v", tc.claim.ID, got)
		}
		dir := filepath.Join(t.TempDir(), "records")
		if err := writeRecords(dir, claims, res, runs, recordProvenance, hopNow); err != nil {
			t.Fatal(err)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 || entries[0].Name() != tc.claim.ID+".json" {
			t.Errorf("%s: records %v, %v", tc.claim.ID, entries, err)
		}
	}
	// A to chart nothing is recorded of: no answer, and no record.
	claim := hopClaim("example.ready", ExpectHopReady, "")
	claims := v4Claims(t, []string{"1.32"}, claim)
	unread := refused(claim)
	unread.ToChart = HopChartRef{}
	runs := oneRun(unread)
	res := evalHop(t, claim, runs)
	if got := outcomes(res)[claim.ID]; got.Outcome != OutcomeError || got.Reason != ReasonToolFailed || !strings.Contains(got.Detail, "recorded no repository of the to chart it read") {
		t.Errorf("an unread to chart helm refused: %+v", got)
	}
	dir := filepath.Join(t.TempDir(), "records")
	if err := writeRecords(dir, claims, res, runs, recordProvenance, hopNow); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("records for a result that is no answer: %v, %v", entries, err)
	}
}

// A result holds exactly the entries the claim declares, in any order: one
// seed object per before-seed with the same api and name, one create-after
// probe per after-seed, and one probe per probe of the claim with the
// claim's kind, when and target. One lacking or added is a claim mismatch.
func TestResultCorrespondsToTheClaim(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	claim.Subject.Seed = []json.RawMessage{
		json.RawMessage(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","namespace":"elsewhere"}}`),
		json.RawMessage(`{"apiVersion":"v1","kind":"ConfigMap","after":true,"metadata":{"name":"y"}}`),
	}
	claim.Subject.Probes = append(claim.Subject.Probes, HopProbe{Probe: ProbeWritable, APIVersion: "v1", Kind: "ConfigMap", Name: "x", Namespace: "elsewhere"})
	decide := func(change func(*HopResult)) ClaimResult {
		h := hopReady(claim)
		change(&h)
		return outcomes(evalHop(t, claim, oneRun(h)))[claim.ID]
	}
	if got := decide(func(*HopResult) {}); got.Outcome != OutcomeConfirmed || got.Reason != "" {
		t.Errorf("as declared: %+v", got)
	}
	// The order of the entries does not count: the result lists the
	// create-after probe of the after-seed first, then the two probes of
	// the claim.
	if got := decide(func(h *HopResult) { h.Probes[1], h.Probes[2] = h.Probes[2], h.Probes[1] }); got.Outcome != OutcomeConfirmed {
		t.Errorf("two probes swapped: %+v", got)
	}
	for _, tc := range []struct {
		// name of the case.
		name string
		// change breaks the correspondence.
		change func(*HopResult)
		// want is in the detail.
		want string
	}{
		{"omits a declared probe at to", func(h *HopResult) { h.Probes = append(h.Probes[:1], h.Probes[2:]...) }, "lacks the probe readable after v1 Service example of the claim"},
		{"omits the writable probe", func(h *HopResult) { h.Probes = h.Probes[:2] }, "lacks the probe writable after v1 ConfigMap elsewhere/x of the claim"},
		{"omits the entry of an after-seed", func(h *HopResult) { h.Probes = h.Probes[1:] }, "lacks the probe create-after after v1 ConfigMap y of the claim"},
		{"adds a probe", func(h *HopResult) {
			h.Probes = append(h.Probes, HopProbeResult{Kind: ProbeReadable, When: WhenAfter, Target: "v1 Service other", Outcome: ProbeOK})
		}, "adds a probe the claim does not declare: readable after v1 Service other"},
		{"omits a seed object", func(h *HopResult) { h.SeedObjects = nil }, "lacks the seed object v1 ConfigMap x of the claim"},
		{"names another seed object", func(h *HopResult) { h.SeedObjects[0].Name = "z" }, "lacks the seed object v1 ConfigMap x of the claim"},
		{"adds a seed object", func(h *HopResult) {
			h.SeedObjects = append(h.SeedObjects, SeedObjectResult{API: "v1 ConfigMap", Name: "z", Outcome: "created"})
		}, "adds a seed object the claim does not declare: v1 ConfigMap z"},
	} {
		if got := decide(tc.change); got.Reason != ReasonClaimMismatch || !strings.Contains(got.Detail, tc.want) {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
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
