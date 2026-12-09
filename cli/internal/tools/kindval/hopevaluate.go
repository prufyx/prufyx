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
// order of the contract: the node image must be proven and the run must
// hold; a stale or a future run is dropped before anything else is read; the
// result must be this claim's result, the from side must stand, and only
// then the observed value decides; a timing class decides only by repetition.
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
	var fresh, dropped []hopRef
	for _, ref := range refs {
		h, run := ref.result, ref.run
		if problem := e.imageProblem[imageDigest(run.Image)]; problem != "" {
			cr.Outcome, cr.Reason = OutcomeError, ReasonImageDigestMismatch
			cr.Detail = where + " on line " + run.Line + ": " + problem
			return
		}
		// A result whose digests do not match the bytes is an error at once:
		// it is never dropped, stale or not.
		if outcome, reason, detail := checkRunDigests(h, run); reason != "" {
			cr.Outcome, cr.Reason = outcome, reason
			cr.Detail = where + " on line " + run.Line + ": " + detail
			return
		}
		if reason, _ := runFreshness(run, e.now); reason != "" {
			dropped = append(dropped, ref)
			continue
		}
		// The node image digest reported is the one of the first result that
		// decides; a dropped result decides nothing, so when every result is
		// dropped none is reported.
		if len(fresh) == 0 {
			cr.NodeImageDigest = imageDigest(run.Image)
		}
		if outcome, reason, detail := checkHopResult(c, h, run, digests); reason != "" {
			cr.Outcome, cr.Reason = outcome, reason
			cr.Detail = where + " on line " + run.Line + ": " + detail
			return
		}
		fresh = append(fresh, ref)
		seen = append(seen, observedRef{observed: observe(h), toProbe: toProbeOK(h), ref: ref})
	}
	if len(fresh) == 0 {
		// Every result is of a stale or of a future run, all of them in
		// dropped: the one taken earliest names the reason.
		earliest, taken := refs[0], timeOf(refs[0].run)
		for _, ref := range dropped {
			if t := timeOf(ref.run); t.Before(taken) {
				earliest, taken = ref, t
			}
		}
		reason, detail := runFreshness(earliest.run, e.now)
		cr.Outcome, cr.Reason = OutcomeError, reason
		cr.Detail = where + " on line " + earliest.run.Line + ": " + detail
		return
	}
	e.decideHop(c, cr, where, seen)
}

// checkRunDigests reports a run whose file digest, or whose observation
// digest in it, is not the one the evaluation recomputes from the bytes.
func checkRunDigests(h HopResult, run HopRun) (outcome, reason, detail string) {
	if computedRunDigest(run) != run.RunDigest || observationDigest(h) != h.ObservationDigest {
		return OutcomeError, ReasonRunDigestMismatch, "the digest of the run file, or of this observation in it, does not match the bytes"
	}
	return "", "", ""
}

// MaxClockSkew is how far in the future the takenAt of a run may lie: the
// clock that wrote the run may differ from the one that reads it.
const MaxClockSkew = 5 * time.Minute

// runFreshness is why a run may not be evaluated: run-stale when it is more
// than 30 days old or its takenAt is no time, run-in-future when its takenAt
// lies in the future beyond the clock skew; "" while the run is fresh.
func runFreshness(run HopRun, now time.Time) (reason, detail string) {
	taken, err := time.Parse(time.RFC3339, run.TakenAt)
	if err != nil {
		return ReasonRunStale, fmt.Sprintf("the run was taken at %s, which is no time", run.TakenAt)
	}
	if now.Sub(taken) > MaxRunAge {
		return ReasonRunStale, fmt.Sprintf("the run was taken at %s, more than 30 days before the evaluation", run.TakenAt)
	}
	if taken.Sub(now) > MaxClockSkew {
		return ReasonRunInFuture, fmt.Sprintf("the run was taken at %s, in the future beyond a clock skew of 5 minutes", run.TakenAt)
	}
	return "", ""
}

// timeOf is when a run was taken; the zero time when its takenAt is no time,
// which sorts first, as such a run is refused anyway.
func timeOf(run HopRun) time.Time {
	taken, _ := time.Parse(time.RFC3339, run.TakenAt)
	return taken
}

// checkHopResult applies the checks of the contract that come before the
// observed value is read, to a result of a fresh run whose digests hold:
// the claim the result is of, the repository, the failures, the pins, the
// from side and the clean cluster. It returns the outcome, the reason and
// the detail of the first check the result fails, or none when the result
// may be observed.
func checkHopResult(c Claim, h HopResult, run HopRun, digests claimDigests) (outcome, reason, detail string) {
	s := c.Subject
	from, _ := hopEnd(s.From)
	to, _ := hopEnd(s.To)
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
	// A chart with any member recorded was read: it is recorded whole, and
	// what it holds is compared with the claim without reserve. A chart the
	// run installed, failed to install, upgraded to or failed to make ready
	// was read, whatever it holds, and so was a chart helm refused: helm
	// refused it once it had the chart, so a decisive helm-rejected is never
	// given for a chart nobody names. A chart with nothing recorded was not
	// read: nothing of it is compared, and the stage says why.
	fromRead, toRead := chartRecorded(h.FromChart), chartRecorded(h.ToChart)
	if fromRead || oneOf(h.Stages.Install, StageInstalled, StageHelmRejected, StageFailed) {
		if reason, detail := chartWhole("from", h.FromChart); reason != "" {
			return OutcomeError, reason, detail
		}
	}
	if toRead || oneOf(h.Stages.Upgrade, StageUpgraded, StageHelmRejected, StageApplyRejected, StageFailed) {
		if reason, detail := chartWhole("to", h.ToChart); reason != "" {
			return OutcomeError, reason, detail
		}
	}
	// The run skipped the upgrade and still reports the release or a probe at
	// to: an inconsistent result decides nothing, whatever it says it saw.
	if h.Stages.Upgrade == StageSkipped && statesAtTo(h) {
		return OutcomeError, ReasonToolFailed, "the upgrade was skipped, and the run still reports the release or a probe at to"
	}
	if fromRead {
		if diff := chartOf("from", from.Chart, h.FromChart); diff != "" {
			return OutcomeError, ReasonClaimMismatch, diff
		}
	}
	if toRead {
		if diff := chartOf("to", to.Chart, h.ToChart); diff != "" {
			return OutcomeError, ReasonClaimMismatch, diff
		}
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
	// The result holds exactly the entries the claim declares; a run that
	// answered with another set is not this claim's result.
	if diff := entriesProblem(s, h); diff != "" {
		return OutcomeError, ReasonClaimMismatch, diff
	}
	if fromRead {
		if reason, detail := chartMismatch("from", from, h.FromChart); reason != "" {
			return OutcomeError, reason, detail
		}
	}
	if toRead {
		if reason, detail := chartMismatch("to", to, h.ToChart); reason != "" {
			return OutcomeError, reason, detail
		}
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

// statesAtTo reports whether a result says something of the release or of a
// probe at to: the stage after is not skipped, or a probe at to is not.
func statesAtTo(h HopResult) bool {
	if h.Stages.After != StageSkipped {
		return true
	}
	for _, p := range h.Probes {
		if p.When == WhenAfter && p.Outcome != StageSkipped {
			return true
		}
	}
	return false
}

// chartRecorded reports whether a run recorded anything of a chart. Such a
// chart was read and must be recorded whole.
func chartRecorded(chart HopChartRef) bool {
	return chart.Repository != "" || chart.Name != "" || chart.Version != "" || chart.AppVersion != "" || chart.SHA256 != ""
}

// chartWhole reports why a chart the run read is not recorded whole, or "".
// A chart that was read names its repository, its name, the version the run
// used, the appVersion it declares and the digest of its package: anything
// missing is no answer, never a decision.
func chartWhole(side string, chart HopChartRef) (reason, detail string) {
	for _, member := range []struct{ name, value string }{{"repository", chart.Repository}, {"name", chart.Name}, {"version", chart.Version}, {"appVersion", chart.AppVersion}, {"sha256", chart.SHA256}} {
		if member.value == "" {
			return ReasonToolFailed, fmt.Sprintf("the run recorded no %s of the %s chart it read", member.name, side)
		}
	}
	return "", ""
}

// chartOf reports a run that read another repository or chart than the
// claim names.
func chartOf(side string, want HopChart, got HopChartRef) string {
	if got.Repository != want.Repository {
		return fmt.Sprintf("the run read the %s chart from %q; the claim names %s", side, got.Repository, want.Repository)
	}
	if got.Name != want.Name {
		return fmt.Sprintf("the run read the %s chart %q; the claim names %s", side, got.Name, want.Name)
	}
	return ""
}

// chartMismatch reports a pinned chart version or digest the run did not
// read, or an appVersion that differs after normalization. The run records
// the chart's own string.
func chartMismatch(side string, end HopEnd, got HopChartRef) (reason, detail string) {
	if end.Chart.Version != "" && end.Chart.Version != got.Version {
		return ReasonChartDigestMismatch, fmt.Sprintf("the %s chart is version %s in the run; the claim pins %s", side, orNone(got.Version), end.Chart.Version)
	}
	if end.Chart.SHA256 != "" && end.Chart.SHA256 != got.SHA256 {
		return ReasonChartDigestMismatch, fmt.Sprintf("the %s chart has digest %s in the run; the claim pins %s", side, orNone(got.SHA256), end.Chart.SHA256)
	}
	if normalizeAppVersion(got.AppVersion) != normalizeAppVersion(end.AppVersion) {
		return ReasonChartAppVersionMismatch, fmt.Sprintf("the %s chart declares appVersion %s in the run; the claim says %s", side, orNone(got.AppVersion), end.AppVersion)
	}
	return "", ""
}

// entriesProblem reports the first entry a result lacks, or adds, against
// what the claim declares: one seed object per before-seed with the same api
// and name, one create-after probe per after-seed, and one probe per probe of
// the claim with its kind, when and target. Order does not count; what the
// run did with an entry does not either.
func entriesProblem(s Subject, h HopResult) string {
	var wantSeed, wantProbes []string
	heads, _ := seedHeads(s.Seed)
	for _, hd := range heads {
		if hd.Metadata == nil {
			continue
		}
		if hd.After {
			wantProbes = append(wantProbes, probeKey(HopProbeResult{Kind: ProbeCreateAfter, When: WhenAfter, Target: probeTarget(hd.APIVersion, hd.Kind, hd.Metadata.Name)}))
			continue
		}
		wantSeed = append(wantSeed, seedKey(SeedObjectResult{API: hd.APIVersion + " " + hd.Kind, Name: hd.Metadata.Name}))
	}
	for _, p := range s.Probes {
		wantProbes = append(wantProbes, probeKey(HopProbeResult{Kind: p.Probe, When: p.when(), Target: p.target(s.Namespace)}))
	}
	var gotSeed, gotProbes []string
	for _, o := range h.SeedObjects {
		gotSeed = append(gotSeed, seedKey(o))
	}
	for _, p := range h.Probes {
		gotProbes = append(gotProbes, probeKey(p))
	}
	if diff := multisetProblem("seed object", wantSeed, gotSeed); diff != "" {
		return diff
	}
	return multisetProblem("probe", wantProbes, gotProbes)
}

// seedKey is how a seed object of a result is compared with the claim's
// before-seed: its api and its name.
func seedKey(o SeedObjectResult) string { return o.API + " " + o.Name }

// probeKey is how a probe of a result is compared with the claim's
// declaration: its kind, when and target.
func probeKey(p HopProbeResult) string { return p.Kind + " " + p.When + " " + p.Target }

// multisetProblem reports the first entry of a kind the result lacks, or
// else the first it adds, against the expected entries; "" when they are the
// same set.
func multisetProblem(what string, want, got []string) string {
	counts := map[string]int{}
	for _, k := range got {
		counts[k]++
	}
	for _, k := range want {
		if counts[k] == 0 {
			return fmt.Sprintf("the result lacks the %s %s of the claim", what, k)
		}
		counts[k]--
	}
	counts = map[string]int{}
	for _, k := range want {
		counts[k]++
	}
	for _, k := range got {
		if counts[k] == 0 {
			return fmt.Sprintf("the result adds a %s the claim does not declare: %s", what, k)
		}
		counts[k]--
	}
	return ""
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
		// Runs of one line that do not agree are timing; runs that agree
		// within each line but not across lines are a difference between the
		// lines, which no repetition on one line explains. Either way the
		// claim is undetermined.
		cr.Reason = ReasonLinesDisagree
		cr.Detail = where + ": the lines do not agree: " + observedList(seen)
		if disagreeWithinLine(seen) {
			cr.Reason = ReasonPossibleTiming
			cr.Detail = where + ": the runs do not agree: " + observedList(seen)
		}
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
// (two run files with different digests and different cluster identities,
// takenAt at least ten minutes apart) with one observation digest, and
// narrows deciding to that pair.
func repeating(seen []observedRef, deciding *[]hopRef) bool {
	for i, a := range seen {
		for _, b := range seen[i+1:] {
			ta, tb := timeOf(a.ref.run), timeOf(b.ref.run)
			if ta.IsZero() || tb.IsZero() || a.ref.run.RunDigest == b.ref.run.RunDigest || a.ref.run.ClusterUID == b.ref.run.ClusterUID {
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

// disagreeWithinLine reports whether two results of one line observed
// different values.
func disagreeWithinLine(seen []observedRef) bool {
	byLine := map[string]string{}
	for _, o := range seen {
		if v, ok := byLine[o.ref.run.Line]; ok && v != o.observed {
			return true
		}
		byLine[o.ref.run.Line] = o.observed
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
