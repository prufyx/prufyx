// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"strings"
	"time"
)

// claimDigests are what a claim digests to.
type claimDigests struct {
	// claim, values, seed and probes are the digests of the claim.
	claim, values, seed, probes string
}

// observedRef is one result of the claim that passed every check, with what
// it observed.
type observedRef struct {
	// observed is the observed value, or "" when the result decides nothing.
	observed string
	// toProbe reports whether a probe at to ran and was ok.
	toProbe bool
	// ref is the result and its run.
	ref hopRef
}

// addonHop decides an addon-hop claim on the results with its id, in the
// order of the contract: the run must hold, the result must be this claim's
// result, the from side must stand, and only then the observed value
// decides; a timing class decides only by repetition.
func (e *evaluator) addonHop(c Claim, cr *ClaimResult) {
	refs := e.hops[c.ID]
	if len(refs) == 0 {
		cr.Detail, cr.Reason = "no hop result of this claim in any run", ReasonNoRun
		return
	}
	s := c.Subject
	from, _ := hopEnd(s.From)
	to, _ := hopEnd(s.To)
	where := fmt.Sprintf("%s from %s to %s under profile %s", from.Chart.Name, from.AppVersion, to.AppVersion, s.Profile)
	digests := claimDigests{claim: claimDigest(c), values: valuesDigest(s), seed: seedDigest(s), probes: probesDigest(s)}
	var seen []observedRef
	for _, ref := range refs {
		h, run := ref.result, ref.run
		if problem := e.imageProblem[imageDigest(run.Image)]; problem != "" {
			cr.Outcome, cr.Reason = OutcomeError, ReasonImageDigestMismatch
			cr.Detail = where + " on line " + run.Line + ": " + problem
			return
		}
		if cr.NodeImageDigest == "" {
			cr.NodeImageDigest = imageDigest(run.Image)
		}
		if outcome, reason, detail := checkHopResult(c, h, run, digests, e.now); reason != "" {
			cr.Outcome, cr.Reason = outcome, reason
			cr.Detail = where + " on line " + run.Line + ": " + detail
			return
		}
		seen = append(seen, observedRef{observed: observe(h), toProbe: toProbeOK(h), ref: ref})
	}
	e.decideHop(c, cr, where, seen)
}

// checkHopResult applies the checks of the contract that come before the
// observed value is read: the run itself, the claim the result is of, the
// repository, the failures, the pins, the from side and the clean cluster.
// It returns the outcome, the reason and the detail of the first check the
// result fails, or none when the result may be observed.
func checkHopResult(c Claim, h HopResult, run HopRun, digests claimDigests, now time.Time) (outcome, reason, detail string) {
	s := c.Subject
	from, _ := hopEnd(s.From)
	to, _ := hopEnd(s.To)
	if computedRunDigest(run) != run.RunDigest || observationDigest(h) != h.ObservationDigest {
		return OutcomeError, ReasonRunDigestMismatch, "the digest of the run file, or of this observation in it, does not match the bytes"
	}
	taken, err := time.Parse(time.RFC3339, run.TakenAt)
	if err != nil || now.Sub(taken) > MaxRunAge {
		return OutcomeError, ReasonRunStale, fmt.Sprintf("the run was taken at %s", run.TakenAt)
	}
	switch {
	case h.ClaimDigest != digests.claim:
		return OutcomeError, ReasonClaimMismatch, fmt.Sprintf("the run took the claim to be %s; the claim digests to %s", h.ClaimDigest, digests.claim)
	case h.ValuesDigest != digests.values, h.SeedDigest != digests.seed, h.ProbesDigest != digests.probes:
		return OutcomeError, ReasonClaimMismatch, "the run applied other values, seed or probes than the claim's"
	case h.Release != s.ReleaseName:
		return OutcomeError, ReasonClaimMismatch, fmt.Sprintf("the run is of release %q, the claim of %q", h.Release, s.ReleaseName)
	case h.Namespace != s.Namespace:
		return OutcomeError, ReasonClaimMismatch, fmt.Sprintf("the run is in namespace %q, the claim in %q", h.Namespace, s.Namespace)
	case h.Profile != s.Profile:
		return OutcomeError, ReasonClaimMismatch, fmt.Sprintf("the run is under profile %q, the claim under %q", h.Profile, s.Profile)
	}
	if diff := chartOf("from", from.Chart, h.FromChart); diff != "" {
		return OutcomeError, ReasonClaimMismatch, diff
	}
	if diff := chartOf("to", to.Chart, h.ToChart); diff != "" {
		return OutcomeError, ReasonClaimMismatch, diff
	}
	if h.RepositoryCheck != RepositoryPublic {
		return OutcomeError, ReasonRepositoryRefused, "the chart repository did not resolve to public addresses only: " + h.RepositoryCheck
	}
	if h.Failure != "" {
		return OutcomeError, h.Failure, "the run failed (" + h.Failure + ")"
	}
	for _, stage := range hopStages {
		if h.Stages.stage(stage) == StageError {
			return OutcomeError, ReasonToolFailed, "stage " + stage + " gave no answer: " + orNone(h.Error)
		}
	}
	for _, p := range h.Probes {
		if p.Outcome == StageError {
			return OutcomeError, ReasonToolFailed, "probe " + p.Target + " (" + p.When + ") gave no answer: " + orNone(p.Detail)
		}
	}
	used := oneOf(h.Stages.Upgrade, StageUpgraded, StageApplyRejected, StageFailed)
	if (h.Stages.Install == StageInstalled && h.FromChart.SHA256 == "") || (used && h.ToChart.SHA256 == "") {
		return OutcomeError, ReasonToolFailed, "the run recorded no digest of a chart it installed or upgraded to"
	}
	if reason, detail := chartMismatch("from", from, h.FromChart); reason != "" {
		return OutcomeError, reason, detail
	}
	if reason, detail := chartMismatch("to", to, h.ToChart); reason != "" {
		return OutcomeError, reason, detail
	}
	st := h.Stages
	switch {
	case st.Install != StageInstalled:
		return OutcomeUndetermined, ReasonFromNotInstalled, "install of the from chart: " + st.Install
	case st.Ready != StageReady:
		return OutcomeUndetermined, ReasonFromNotReady, "the from release is " + st.Ready
	case st.Seed != StageAccepted:
		return OutcomeUndetermined, ReasonFromSeedRejected, "the before-seeds: " + st.Seed
	}
	if state, detail := probeState(h.Probes, WhenFrom); state != "" {
		return OutcomeUndetermined, ReasonFromProbeFailed, "a probe before the upgrade, " + detail + ", is " + state
	}
	if !oneOf(h.CleanBefore, CleanFresh, CleanVerified) {
		return OutcomeUndetermined, ReasonUnverifiedClean, "the run did not prove the cluster clean: " + h.CleanBefore
	}
	return "", "", ""
}

// chartOf reports a run that read another repository or chart than the
// claim names, when it read one at all.
func chartOf(side string, want HopChart, got HopChartRef) string {
	if got.Repository != "" && got.Repository != want.Repository {
		return fmt.Sprintf("the run read the %s chart from %s; the claim names %s", side, got.Repository, want.Repository)
	}
	if got.Name != "" && got.Name != want.Name {
		return fmt.Sprintf("the run read the %s chart %s; the claim names %s", side, got.Name, want.Name)
	}
	return ""
}

// chartMismatch reports a pinned chart version or digest the run did not
// read, or an appVersion that differs after normalization. The run records
// the chart's own string; a run that read no appVersion compared none.
func chartMismatch(side string, end HopEnd, got HopChartRef) (reason, detail string) {
	if end.Chart.Version != "" && end.Chart.Version != got.Version {
		return ReasonChartDigestMismatch, fmt.Sprintf("the %s chart is version %s in the run; the claim pins %s", side, orNone(got.Version), end.Chart.Version)
	}
	if end.Chart.SHA256 != "" && end.Chart.SHA256 != got.SHA256 {
		return ReasonChartDigestMismatch, fmt.Sprintf("the %s chart has digest %s in the run; the claim pins %s", side, orNone(got.SHA256), end.Chart.SHA256)
	}
	if got.AppVersion != "" && normalizeAppVersion(got.AppVersion) != normalizeAppVersion(end.AppVersion) {
		return ReasonChartAppVersionMismatch, fmt.Sprintf("the %s chart declares appVersion %s in the run; the claim says %s", side, got.AppVersion, end.AppVersion)
	}
	return "", ""
}

// observe is the observed value of one result, by the first match of the
// contract: helm-rejected, apply-rejected, crash-loop, probe-rejected,
// ready, rejected-transient, not-ready, probe-unmet; "" when the result
// decides nothing.
func observe(h HopResult) string {
	st := h.Stages
	notReady := st.After == StageNotReady || st.Upgrade == StageFailed
	switch {
	case st.Upgrade == StageHelmRejected:
		return BlockerHelmRejected
	case st.Upgrade == StageApplyRejected && deterministicRejection(h, "upgrade"):
		return BlockerApplyRejected
	case notReady && restartsAgree(h):
		return BlockerCrashLoop
	case probeRejected(h):
		return BlockerProbeRejected
	case st.Upgrade == StageUpgraded && st.After == StageReady && toProbesOK(h):
		return ObservedReady
	case st.Upgrade == StageApplyRejected || refusedAtTo(h):
		return ObservedRejectedTransient
	case notReady:
		return ObservedNotReady
	case probeUnmet(h):
		return ObservedProbeUnmet
	}
	return ""
}

// deterministicRejection reports whether the server refused the stage for
// one of the four reasons, naming an object.
func deterministicRejection(h HopResult, stage string) bool {
	for _, r := range h.Rejections {
		if r.Stage == stage && r.Deterministic {
			return true
		}
	}
	return false
}

// restartsAgree reports whether a container was restarted with one exit code
// over at least three terminations.
func restartsAgree(h HopResult) bool {
	for _, u := range h.Unready {
		if u.RestartsAgree {
			return true
		}
	}
	return false
}

// probeRejected reports whether a create-after or writable probe at to was
// refused for a deterministic reason that names it.
func probeRejected(h HopResult) bool {
	for _, p := range h.Probes {
		if p.When == WhenAfter && oneOf(p.Kind, ProbeCreateAfter, ProbeWritable) && p.Outcome == ProbeRejected && deterministicRejection(h, p.Target) {
			return true
		}
	}
	return false
}

// refusedAtTo reports whether a probe at to was refused short of a
// deterministic refusal: the server refused and the refusal is transient.
func refusedAtTo(h HopResult) bool {
	for _, p := range h.Probes {
		if p.When == WhenAfter && p.Outcome == ProbeRejected {
			return true
		}
	}
	return false
}

// probeUnmet reports whether a condition probe at to was unmet or a
// readable probe found no object.
func probeUnmet(h HopResult) bool {
	for _, p := range h.Probes {
		if p.When == WhenAfter && oneOf(p.Kind, ProbeCondition, ProbeReadable) && p.Outcome == ProbeUnmet {
			return true
		}
	}
	return false
}

// toProbesOK reports whether every probe at to is ok.
func toProbesOK(h HopResult) bool {
	for _, p := range h.Probes {
		if p.When == WhenAfter && p.Outcome != ProbeOK {
			return false
		}
	}
	return true
}

// toProbeOK reports whether a probe at to ran and was ok.
func toProbeOK(h HopResult) bool {
	for _, p := range h.Probes {
		if p.When == WhenAfter && p.Outcome == ProbeOK {
			return true
		}
	}
	return false
}

// probeState is the worst outcome of the probes that ran at when: error over
// rejected over unmet over skipped; "" when they all passed or none ran.
// detail names the first probe of that outcome.
func probeState(probes []HopProbeResult, when string) (state, detail string) {
	for _, outcome := range []string{StageError, ProbeRejected, ProbeUnmet, StageSkipped} {
		for _, p := range probes {
			if p.When == when && p.Outcome == outcome {
				return outcome, p.Target
			}
		}
	}
	return "", ""
}

// decideHop decides the claim on the results that passed every check: one
// observed value decides when it is a deterministic blocker or a pass; a
// timing class decides only by repetition on two clusters.
func (e *evaluator) decideHop(c Claim, cr *ClaimResult, where string, seen []observedRef) {
	s := c.Subject
	expectBlocked := c.Expect == ExpectHopBlocked
	deciding := make([]hopRef, 0, len(seen))
	distinct := map[string]bool{}
	for _, o := range seen {
		deciding = append(deciding, o.ref)
		distinct[o.observed] = true
	}
	if len(distinct) > 1 {
		cr.Reason = ReasonPossibleTiming
		cr.Detail = where + ": the runs do not agree: " + observedList(seen)
		return
	}
	observed := seen[0].observed
	repeated := false
	switch {
	case observed == "":
		cr.Reason = ReasonPossibleTiming
		cr.Detail = where + " on " + linesOf(deciding) + ": the result decides nothing: " + stagesText(deciding[0].result)
		return
	case hopBlockers[observed], observed == ObservedReady:
	case repeating(seen, &deciding):
		repeated = true
	default:
		cr.Reason = ReasonPossibleTiming
		cr.Detail = where + " on " + linesOf(deciding) + ": " + observedText(observed) + " on one cluster, and a slow, not ready or transiently refused release is never a blocker on one run"
		return
	}
	on := where + " on " + linesOf(deciding) + ": "
	at := where + " on " + linesOf(deciding)
	if observed == ObservedReady {
		// A decision on ready, in either direction, needs a probe at to
		// that ran and was ok.
		for _, o := range seen {
			if !o.toProbe {
				cr.Reason = ReasonNoToProbe
				cr.Detail = on + "ready, but no probe at to ran and was ok"
				return
			}
		}
	}
	from, _ := hopEnd(s.From)
	to, _ := hopEnd(s.To)
	for _, ref := range deciding {
		e.hopCRDFindings(c, ref.result, from.AppVersion, to.AppVersion)
	}
	cr.deciding = deciding
	if e.v4 {
		cr.Observed = observed
	}
	switch {
	case !expectBlocked && observed == ObservedReady:
		cr.Outcome = OutcomeConfirmed
		cr.Detail = on + "ready after the upgrade"
	case !expectBlocked:
		cr.Outcome = OutcomeRefuted
		cr.Reason = observed
		if repeated {
			cr.Reason = ReasonRepeated
		}
		cr.Detail = on + observedText(observed) + diagnosisOf(deciding)
		e.finding(SeverityMedium, "hop-blocked/"+c.ID, "%s: the hop is blocked by %s, and no claim names it", at, observed)
	case observed == s.Blocker:
		cr.Outcome = OutcomeConfirmed
		cr.Detail = on + "blocked by " + observed + " as claimed" + diagnosisOf(deciding)
	case observed == ObservedReady:
		cr.Outcome, cr.Reason = OutcomeRefuted, ReasonDisagreement
		cr.Detail = on + "ready after the upgrade; the claim says " + s.Blocker + " blocks it"
		e.finding(SeverityMedium, "hop-not-blocked/"+c.ID, "%s: the hop is ready, but the claim says it is blocked by %s", at, s.Blocker)
	default:
		cr.Outcome, cr.Reason = OutcomeUndetermined, ReasonOtherBlocker
		cr.Detail = on + "blocked by " + observed + "; the claim names " + s.Blocker + diagnosisOf(deciding)
		e.finding(SeverityMedium, "hop-blocked/"+c.ID, "%s: the hop is blocked by %s, and no claim names it", at, observed)
	}
}

// repeating reports whether two results of the claim come from two clusters
// (different run digests, takenAt at least ten minutes apart) with one
// observation digest, and narrows deciding to that pair.
func repeating(seen []observedRef, deciding *[]hopRef) bool {
	for i, a := range seen {
		for _, b := range seen[i+1:] {
			ta, err1 := time.Parse(time.RFC3339, a.ref.run.TakenAt)
			tb, err2 := time.Parse(time.RFC3339, b.ref.run.TakenAt)
			if err1 != nil || err2 != nil || a.ref.run.RunDigest == b.ref.run.RunDigest {
				continue
			}
			gap := ta.Sub(tb)
			if gap < 0 {
				gap = -gap
			}
			if gap >= MinRepeatGap && observationDigest(a.ref.result) == observationDigest(b.ref.result) {
				*deciding = []hopRef{a.ref, b.ref}
				return true
			}
		}
	}
	return false
}

// observedList names what each result observed, with its line.
func observedList(seen []observedRef) string {
	parts := make([]string, 0, len(seen))
	for _, o := range seen {
		parts = append(parts, orNone(o.observed)+" on line "+o.ref.run.Line)
	}
	return strings.Join(parts, ", ")
}

// linesOf names the lines of the deciding results.
func linesOf(refs []hopRef) string {
	lines := make([]string, 0, len(refs))
	for _, ref := range refs {
		lines = append(lines, "line "+ref.run.Line)
	}
	if len(lines) == 1 {
		return lines[0]
	}
	return "lines " + strings.Join(lines, " and ")
}

// observedText is the observed value in words.
func observedText(observed string) string {
	switch observed {
	case ObservedReady:
		return "ready after the upgrade"
	case ObservedRejectedTransient:
		return "refused by the server for a transient reason"
	case ObservedNotReady:
		return "not ready at to in the budget"
	case ObservedProbeUnmet:
		return "a probe at to unmet"
	}
	return "blocked by " + observed
}

// stagesText is the five stages and the probe outcomes of a result in words.
func stagesText(h HopResult) string {
	parts := make([]string, 0, len(hopStages)+len(h.Probes))
	for _, stage := range hopStages {
		parts = append(parts, stage+" "+h.Stages.stage(stage))
	}
	for _, p := range h.Probes {
		parts = append(parts, "probe "+p.Target+" ("+p.When+") "+p.Outcome)
	}
	return strings.Join(parts, ", ")
}

// diagnosisOf is the bounded diagnosis of the deciding results, each on its
// line, after a semicolon; "" when they carry none.
func diagnosisOf(refs []hopRef) string {
	var parts []string
	for _, ref := range refs {
		if d := diagnosis(ref.result); d != "" {
			if len(refs) > 1 {
				d = "line " + ref.run.Line + ": " + d
			}
			parts = append(parts, d)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "; " + strings.Join(parts, "; ")
}

// hopCRDFindings report the versions and the definitions the to chart no
// longer serves or ships.
func (e *evaluator) hopCRDFindings(c Claim, h HopResult, fromVersion, toVersion string) {
	if len(h.CRDs.Removed) > 0 {
		e.finding(SeverityInfo, "hop-version-removed/"+c.ID, "%s to %s: served at from and not at to: %s", fromVersion, toVersion, strings.Join(h.CRDs.Removed, ", "))
	}
	if len(h.CRDs.Leftover) > 0 {
		e.finding(SeverityInfo, "hop-leftover/"+c.ID, "%s to %s: definitions the from chart installed and the to chart no longer has: %s", fromVersion, toVersion, strings.Join(h.CRDs.Leftover, ", "))
	}
}

// diagnosis is the bounded diagnosis of a hop result: its detail and the
// reasons of the workloads that are not ready.
func diagnosis(h HopResult) string {
	var parts []string
	if d := strings.TrimSpace(h.Detail); d != "" {
		parts = append(parts, d)
	}
	for _, u := range h.Unready {
		parts = append(parts, unreadyLine(u))
	}
	for _, r := range h.Rejections {
		// A refusal of a probe names the probe as its stage: the object is
		// said once when it is the same.
		if r.Object != "" && r.Object != r.Stage {
			parts = append(parts, "server refused "+r.Stage+" "+r.Object+": "+r.Reason)
		} else {
			parts = append(parts, "server refused "+r.Stage+": "+r.Reason)
		}
	}
	return strings.Join(parts, "; ")
}

// unreadyLine is one not-ready workload on one line.
func unreadyLine(u UnreadyWorkload) string {
	line := u.Workload
	if u.Container != "" {
		line += " container " + u.Container
	}
	if u.Reason != "" {
		line += ": " + u.Reason
	}
	if u.Terminations > 0 {
		line += fmt.Sprintf(" (%d terminations)", u.Terminations)
	}
	if u.Message != "" {
		line += " (" + u.Message + ")"
	}
	return line
}
