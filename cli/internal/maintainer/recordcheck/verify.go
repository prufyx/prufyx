// SPDX-License-Identifier: AGPL-3.0-only

package recordcheck

import (
	"sort"
)

// Pins are everything both runs were given and everything the record must
// equal. They come from the gate side (the pinned public bytes), never from a
// runner's results.
type Pins struct {
	Project        string
	From           string
	To             string
	Repo           string
	FromCommit     string
	ToCommit       string
	ManifestSHA256 string
	// NodeImages maps each release line of the run to the digest of the pinned
	// kindest/node image of that line ("sha256:<hex>"). The digests recorded
	// in the record are recomputed from this map; the digests a run reports
	// are compared with it.
	NodeImages          map[string]string
	PrufyxSHA256        string // signed release binary
	KindVersion         string
	KindSHA256          string
	ClusterConfigSHA256 string
	HarnessSHA256       string
	// Claims is the claim list derived from the signed binary and the pair.
	Claims []ClaimEntry
	// ControlsJSON is the bytes of the reviewed controls file of the signed
	// harness (cli/internal/tools/kindval/controls.json).
	ControlsJSON []byte
	// Attempts counts every attempt, retries included: 2 or 4.
	Attempts int
}

type checkedPins struct {
	claimListSHA string
	kinds        map[string]bool
	nodeDigests  []string // sorted, unique
	lines        []string // sorted numerically
}

func validatePins(p Pins) (checkedPins, error) {
	var out checkedPins
	if !validPair(p.Project, p.From, p.To) || !validSubjects(Subjects{Repo: p.Repo, FromCommit: p.FromCommit, ToCommit: p.ToCommit,
		ManifestSHA256: p.ManifestSHA256, NodeImageDigests: []string{"sha256:" + zero64}}) ||
		!validTooling(Tooling{PrufyxSHA256: p.PrufyxSHA256, KindVersion: p.KindVersion, KindSHA256: p.KindSHA256,
			ClusterConfigSHA256: p.ClusterConfigSHA256, HarnessSHA256: p.HarnessSHA256}) {
		return out, refuse(ReasonPins)
	}
	if p.Attempts != AttemptsPair && p.Attempts != AttemptsWithRetry {
		return out, refuse(ReasonPins)
	}
	if len(p.NodeImages) == 0 {
		return out, refuse(ReasonPins)
	}
	set := map[string]bool{}
	for line, d := range p.NodeImages {
		if !reLine.MatchString(line) || !reDigest.MatchString(d) {
			return out, refuse(ReasonPins)
		}
		out.lines = append(out.lines, line)
		set[d] = true
	}
	sort.Slice(out.lines, func(i, j int) bool { return lineLess(out.lines[i], out.lines[j]) })
	for d := range set {
		out.nodeDigests = append(out.nodeDigests, d)
	}
	sort.Strings(out.nodeDigests)
	if len(p.Claims) == 0 {
		return out, refuse(ReasonNoClaims)
	}
	if len(p.Claims) > maxClaims {
		return out, refuse(ReasonPins)
	}
	out.kinds = map[string]bool{}
	display := map[string]bool{}
	crd := false
	for _, c := range p.Claims {
		out.kinds[c.Kind] = true
		crd = crd || crdKinds[c.Kind]
		display[DisplayID(c.ID)] = true
	}
	if len(display) != len(p.Claims) {
		return out, refuse(ReasonPins)
	}
	if !crd {
		return out, refuse(ReasonNoClaims)
	}
	listSHA, err := ClaimListSHA(p.Claims)
	if err != nil {
		return out, err
	}
	out.claimListSHA = listSHA
	return out, nil
}

const zero64 = "0000000000000000000000000000000000000000000000000000000000000000"

// Verify checks one record against two result files and the pins. It returns
// Admit only when every statement of the record is re-derived and true:
//
//   - the record bytes are the strict canonical form and its digest is right;
//   - both runs are kind-val v2 results, distinct files from distinct runners;
//   - a refuted claim in either run is a HOLD that names display ids, never a
//     blocker and never a record;
//   - both runs report the pinned binary and the pinned node image digests, and
//     are equal on the canonical projection;
//   - both runs hold the complete reviewed control set, all ok, no finding of
//     high or medium severity;
//   - every claim of the pinned list is confirmed, and the claim list digest,
//     the display ids, the node image digests, the lines, the control states,
//     the results digests, the attempts and the fidelity budget of the record
//     equal what was derived here.
//
// The answers of the API server are covered only by the second run, which the
// gate side starts on another box; Verify compares the two files and cannot
// tell that a run happened.
func Verify(recordBytes []byte, first, second Run, pins Pins) Verdict {
	cp, err := validatePins(pins)
	if err != nil {
		return refused(ReasonOf(err))
	}
	a, err := parseRun(first)
	if err != nil {
		return refused(ReasonOf(err))
	}
	b, err := parseRun(second)
	if err != nil {
		return refused(ReasonOf(err))
	}

	// A refuted claim is a HOLD before anything else about the runs.
	pinnedIDs := map[string]string{}
	for _, c := range pins.Claims {
		pinnedIDs[c.ID] = c.Kind
	}
	refuted := map[string]bool{}
	unnamed := 0
	for _, r := range []parsedRun{a, b} {
		for _, c := range r.claims {
			if c.Verdict != VerdictRefuted {
				continue
			}
			if _, ok := pinnedIDs[c.ID]; ok {
				refuted[DisplayID(c.ID)] = true
			} else {
				unnamed++
			}
		}
	}
	if len(refuted) > 0 || unnamed > 0 {
		ids := make([]string, 0, len(refuted))
		for id := range refuted {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		return Verdict{Outcome: Hold, Reason: HoldRefuted, Claims: ids, Unnamed: unnamed}
	}

	if a.runner == b.runner || a.sha == b.sha {
		return refused(ReasonNotIndependent)
	}
	for _, r := range []parsedRun{a, b} {
		if len(r.claims) != len(pinnedIDs) {
			return refused(ReasonClaimList)
		}
		for _, c := range r.claims {
			if k, ok := pinnedIDs[c.ID]; !ok || k != c.Kind {
				return refused(ReasonClaimList)
			}
		}
	}

	// Pin drift: the binary, the lines and the node image digests.
	digests := setOf(cp.nodeDigests...)
	for _, r := range []parsedRun{a, b} {
		if r.prufyxSHA != pins.PrufyxSHA256 || len(r.lines) != len(cp.lines) {
			return held(HoldPinDrift)
		}
		for i, l := range r.lines {
			if l.Line != cp.lines[i] || l.Digest != pins.NodeImages[l.Line] {
				return held(HoldPinDrift)
			}
		}
		for _, c := range r.claims {
			if c.Verdict == VerdictConfirmed && !digests[c.NodeImageDigest] {
				return held(HoldPinDrift)
			}
		}
	}

	pa, err := a.projectionBytes()
	if err != nil {
		return refused(ReasonBadResults)
	}
	pb, err := b.projectionBytes()
	if err != nil {
		return refused(ReasonBadResults)
	}
	if string(pa) != string(pb) {
		return held(HoldRunDisagreement)
	}

	for _, r := range []parsedRun{a, b} {
		if r.high > 0 || r.medium > 0 || r.findingsHM {
			return refused(ReasonFindings)
		}
		if err := checkControlSet(r, pins.ControlsJSON, cp.lines, cp.kinds); err != nil {
			return refused(ReasonOf(err))
		}
		for _, c := range r.claims {
			if c.Verdict != VerdictConfirmed {
				return refused(ReasonVerdictOpen)
			}
		}
	}

	rec, err := DecodeRecord(recordBytes)
	if err != nil {
		return refused(ReasonOf(err))
	}
	if rec.ClaimListSHA256 != cp.claimListSHA {
		return refused(ReasonClaimList)
	}
	groups, err := ExpectedGroups(pins.ControlsJSON, cp.lines, cp.kinds)
	if err != nil {
		return refused(ReasonOf(err))
	}
	if !recordMatches(rec, pins, cp, a, b, groups) {
		return refused(ReasonMismatch)
	}
	out := rec
	return Verdict{Outcome: Admit, rec: &out}
}

// recordMatches compares every derivable field of the record with the value
// derived here. The verdict list is rebuilt from the real claims of the run
// through DisplayID, so a list that is self-consistent but names other claims
// does not match.
func recordMatches(rec Record, pins Pins, cp checkedPins, a, b parsedRun, groups []ExpectedGroup) bool {
	if rec.Pair != (Pair{Project: pins.Project, From: pins.From, To: pins.To}) {
		return false
	}
	s := rec.Subjects
	if s.Repo != pins.Repo || s.FromCommit != pins.FromCommit || s.ToCommit != pins.ToCommit || s.ManifestSHA256 != pins.ManifestSHA256 ||
		!eqStrings(s.NodeImageDigests, cp.nodeDigests) {
		return false
	}
	t := rec.Tooling
	if t.PrufyxSHA256 != pins.PrufyxSHA256 || t.KindVersion != pins.KindVersion || t.KindSHA256 != pins.KindSHA256 ||
		t.ClusterConfigSHA256 != pins.ClusterConfigSHA256 || t.HarnessSHA256 != pins.HarnessSHA256 || t.ProjectionVersion != ProjectionVersion {
		return false
	}
	if len(rec.Lines) != len(a.lines) {
		return false
	}
	for i, l := range a.lines {
		if rec.Lines[i] != (RecordLine{Line: l.Line, ServerVersion: l.ServerVersion}) {
			return false
		}
	}
	want := groupStates(groups)
	if len(rec.Controls) != len(want) {
		return false
	}
	for i := range want {
		if rec.Controls[i] != want[i] {
			return false
		}
	}
	if rec.Totals != (Totals{Confirmed: len(a.claims)}) || rec.Attempts != pins.Attempts {
		return false
	}
	if !eqStrings(rec.ResultsSHA256, sortedCopy([]string{a.sha, b.sha})) {
		return false
	}
	if rec.Timestamps != (Timestamps{FirstRunGeneratedAt: a.generatedAt, SecondRunGeneratedAt: b.generatedAt}) {
		return false
	}
	verdicts := make([]ClaimVerdict, 0, len(a.claims))
	for _, c := range a.claims {
		verdicts = append(verdicts, ClaimVerdict{ID: DisplayID(c.ID), Kind: c.Kind, Verdict: VerdictConfirmed, NodeImageDigest: c.NodeImageDigest})
	}
	sort.Slice(verdicts, func(i, j int) bool { return verdicts[i].ID < verdicts[j].ID })
	if len(rec.Verdicts) != len(verdicts) {
		return false
	}
	for i := range verdicts {
		if rec.Verdicts[i] != verdicts[i] {
			return false
		}
	}
	return rec.Fidelity.equal(FixedBudget())
}
