// SPDX-License-Identifier: AGPL-3.0-only

package hoprecord

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strings"
	"time"
)

// Outcome is the typed result of the checker. The zero value is Refuse, so an
// uninitialised verdict admits nothing.
type Outcome int

const (
	// Refuse: the record, the runs or the pins are invalid. Nothing is published.
	Refuse Outcome = iota
	// Hold: a human decides. Nothing is published and nothing is a blocker.
	Hold
	// Admit: the record may be shown as a display-only side document.
	Admit
)

func (o Outcome) String() string {
	switch o {
	case Hold:
		return "hold"
	case Admit:
		return "admit"
	}
	return "refuse"
}

// Reason is a closed code. Verdicts and errors carry nothing else about a
// refusal: no input text is ever echoed.
type Reason string

const (
	ReasonNone           Reason = ""
	ReasonInvalidRecord  Reason = "invalid-record"
	ReasonNotCanonical   Reason = "bytes-not-canonical"
	ReasonDigest         Reason = "record-digest-mismatch"
	ReasonForbiddenField Reason = "forbidden-field"
	ReasonFidelity       Reason = "fidelity-budget-differs"
	ReasonWording        Reason = "wording-differs"
	ReasonPins           Reason = "bad-pins"
	ReasonBadRun         Reason = "bad-run"
	ReasonRunPins        Reason = "run-differs-from-pins"
	ReasonProbeList      Reason = "probe-list-differs"
	ReasonNotIndependent Reason = "runs-not-independent"
	ReasonMismatch       Reason = "record-differs-from-derived"

	// Hold reasons.
	HoldUpgradeSkipped   Reason = "upgrade-skipped"
	HoldFromProbe        Reason = "from-state-probe-unmet"
	HoldNotReady         Reason = "readiness-not-reached"
	HoldRunDisagreement  Reason = "run-disagreement"
	HoldSecondRunMissing Reason = "second-run-missing"
)

type refusal struct{ reason Reason }

func (e *refusal) Error() string { return "hoprecord: refused: " + string(e.reason) }

func refuse(r Reason) error { return &refusal{reason: r} }

// ReasonOf returns the code of an error made by this package, or
// ReasonInvalidRecord for any other error (fail closed).
func ReasonOf(err error) Reason {
	var r *refusal
	if errors.As(err, &r) {
		return r.reason
	}
	return ReasonInvalidRecord
}

// Verdict is the result of Verify.
type Verdict struct {
	Outcome Outcome
	Reason  Reason
	rec     *Record
}

// Admitted is true only for an Admit verdict that holds a record.
func (v Verdict) Admitted() bool { return v.Outcome == Admit && v.rec != nil }

// Record returns the admitted record; ok is false for any other verdict.
func (v Verdict) Record() (Record, bool) {
	if !v.Admitted() {
		return Record{}, false
	}
	return *v.rec, true
}

func refused(r Reason) Verdict { return Verdict{Outcome: Refuse, Reason: r} }
func held(r Reason) Verdict    { return Verdict{Outcome: Hold, Reason: r} }

// Pins are everything both runs were given and everything the record must
// equal. The caller derives them from the pinned public bytes (the claims file,
// the chart pins, the tool pins), never from a run. Probes is the probe list of
// the pinned claims file in run order, create-after probes of after-seeds
// included; ClaimsSHA256 is the digest of that file.
type Pins struct {
	Pair                Pair
	ClaimsSHA256        string
	ClaimDigest         string // what a run must report as the digest of its claim
	ClaimID             string
	ChartSHA256From     string
	ChartSHA256To       string
	DependencySetSHA256 string
	NodeImageDigest     string
	ValuesSHA256        string
	SeedSHA256          string
	ProbeListSHA256     string
	Probes              []Probe
	Tooling             Tooling
	Writer              string
}

func validPins(p Pins) bool {
	for _, h := range []string{p.ClaimsSHA256, p.ClaimDigest, p.ChartSHA256From, p.ChartSHA256To, p.DependencySetSHA256, p.ValuesSHA256, p.SeedSHA256, p.ProbeListSHA256} {
		if !reHex64.MatchString(h) {
			return false
		}
	}
	return validPair(p.Pair) && reClaimID.MatchString(p.ClaimID) && reDigest.MatchString(p.NodeImageDigest) &&
		validProbes(p.Probes) && validTooling(p.Tooling) && reID.MatchString(p.Writer)
}

// Run is one hop run file as the gate holds it. Runner is the identity of the
// box that produced it; it is compared and never read from the file.
type Run struct {
	Runner string
	Bytes  []byte
}

const maxRunBytes = 16 << 20

type runChart struct {
	Version    string `json:"version"`
	AppVersion string `json:"appVersion"`
	SHA256     string `json:"sha256"`
}

type runProbe struct {
	Kind    string `json:"kind"`
	When    string `json:"when"`
	Target  string `json:"target"`
	Outcome string `json:"outcome"`
}

type runImage struct {
	ImageID string `json:"imageID"`
}

type runHop struct {
	ID              string     `json:"id"`
	ClaimDigest     string     `json:"claimDigest"`
	Project         string     `json:"project"`
	Profile         string     `json:"profile"`
	Release         string     `json:"release"`
	Namespace       string     `json:"namespace"`
	ValuesDigest    string     `json:"valuesDigest"`
	SeedDigest      string     `json:"seedDigest"`
	ProbesDigest    string     `json:"probesDigest"`
	CleanBefore     string     `json:"cleanBefore"`
	RepositoryCheck string     `json:"repositoryCheck"`
	Failure         string     `json:"failure,omitempty"`
	FromChart       runChart   `json:"fromChart"`
	ToChart         runChart   `json:"toChart"`
	Stages          Stages     `json:"stages"`
	Probes          []runProbe `json:"probes"`
	Images          struct {
		From []runImage `json:"from"`
		To   []runImage `json:"to"`
	} `json:"images"`
}

// runFile is the closed subset of a kind-val-hop-run/v2 file the checker reads.
// The members it does not read (diagnosis text, messages, the run digest) never
// reach a record. Readiness is derived from the stages and probes, not read
// from any outcome word.
type runFile struct {
	Schema              string   `json:"schema"`
	Line                string   `json:"line"`
	Image               string   `json:"image"`
	ServerVersion       string   `json:"serverVersion"`
	HelmVersion         string   `json:"helmVersion"`
	TakenAt             string   `json:"takenAt"`
	ClusterConfigDigest string   `json:"clusterConfigDigest"`
	ClusterUID          string   `json:"clusterUID"`
	Hops                []runHop `json:"hops"`
}

type parsedRun struct {
	run runFile
	hop runHop
	at  time.Time
	sha string
}

func parseRun(r Run, claimID string) (parsedRun, error) {
	if len(r.Bytes) == 0 || len(r.Bytes) > maxRunBytes {
		return parsedRun{}, refuse(ReasonBadRun)
	}
	got, err := decodeGeneric(r.Bytes)
	if err != nil {
		return parsedRun{}, refuse(ReasonBadRun)
	}
	var f runFile
	if err := json.Unmarshal(r.Bytes, &f); err != nil {
		return parsedRun{}, refuse(ReasonBadRun)
	}
	back, err := json.Marshal(f)
	if err != nil {
		return parsedRun{}, refuse(ReasonBadRun)
	}
	var want any
	if err := json.Unmarshal(back, &want); err != nil || !keysExact(want, got) {
		return parsedRun{}, refuse(ReasonBadRun)
	}
	at, err := time.Parse(time.RFC3339, f.TakenAt)
	if f.Schema != RunSchema || err != nil || !reLine.MatchString(f.Line) || !reServer.MatchString(f.ServerVersion) ||
		f.ClusterUID == "" || len(f.ClusterUID) > 64 || strings.IndexFunc(f.ClusterUID, func(c rune) bool { return c < 0x21 || c > 0x7e }) >= 0 {
		return parsedRun{}, refuse(ReasonBadRun)
	}
	var hop runHop
	n := 0
	for _, h := range f.Hops {
		if h.ID == claimID {
			hop, n = h, n+1
		}
	}
	if n != 1 {
		return parsedRun{}, refuse(ReasonBadRun)
	}
	return parsedRun{run: f, hop: hop, at: at, sha: sha(r.Bytes)}, nil
}

func imageIDs(in []runImage) []string {
	out := []string{}
	for _, i := range in {
		out = append(out, i.ImageID)
	}
	sort.Strings(out)
	w := 0
	for i, s := range out {
		if i == 0 || s != out[i-1] {
			out[w] = s
			w++
		}
	}
	return out[:w]
}

// matchesPins reports whether the run was made of exactly the pinned inputs.
func (p parsedRun) matchesPins(pn Pins) bool {
	r, h, pr := p.run, p.hop, pn.Pair
	return strings.HasPrefix(r.Image, "kindest/node:") && strings.HasSuffix(r.Image, "@"+pn.NodeImageDigest) &&
		r.HelmVersion == pn.Tooling.HelmVersion && r.ClusterConfigDigest == "sha256:"+pn.Tooling.ClusterConfigSHA256 &&
		h.Project == pr.Project && h.Profile == pr.Profile && h.Release == pr.Release && h.Namespace == pr.Namespace &&
		h.ClaimDigest == "sha256:"+pn.ClaimDigest && h.ValuesDigest == "sha256:"+pn.ValuesSHA256 && h.SeedDigest == "sha256:"+pn.SeedSHA256 && h.ProbesDigest == "sha256:"+pn.ProbeListSHA256 &&
		h.FromChart == runChart{Version: pr.ChartFrom, AppVersion: pr.AppFrom, SHA256: "sha256:" + pn.ChartSHA256From} &&
		h.ToChart == runChart{Version: pr.ChartTo, AppVersion: pr.AppTo, SHA256: "sha256:" + pn.ChartSHA256To}
}

// probesMatch reports whether the run's probes are the pinned list: none
// missing, none extra, same order.
func (p parsedRun) probesMatch(pins []Probe) bool {
	if len(p.hop.Probes) != len(pins) {
		return false
	}
	for i, q := range p.hop.Probes {
		if q.Kind != pins[i].Kind || q.When != pins[i].When || q.Target != pins[i].ObjectRef {
			return false
		}
	}
	return true
}

// hold derives readiness from the stages and the probe results. It never reads
// an outcome word.
func (p parsedRun) hold() Reason {
	h := p.hop
	if h.Stages.Upgrade == "skipped" {
		return HoldUpgradeSkipped
	}
	for _, q := range h.Probes {
		if q.When == "from" && q.Outcome == "unmet" {
			return HoldFromProbe
		}
	}
	if h.Stages != readyStages || h.Failure != "" || (h.CleanBefore != "fresh" && h.CleanBefore != "verified") || h.RepositoryCheck != "public" {
		return HoldNotReady
	}
	for _, q := range h.Probes {
		if q.Outcome != "ok" {
			return HoldNotReady
		}
	}
	return ReasonNone
}

// imagesOK reports whether the run names its images by digest at both versions.
// It is asked only of a run that reached readiness: a run that did not may have
// none at the new version.
func (p parsedRun) imagesOK() bool {
	return validImageIDs(imageIDs(p.hop.Images.From)) && validImageIDs(imageIDs(p.hop.Images.To))
}

type probeOutcome struct{ ID, Outcome string }

// projection is what two runs must agree on: time and the run digest are out.
type projection struct {
	Line, ServerVersion, Image, HelmVersion, ConfigDigest string
	ClaimDigest, ValuesDigest, SeedDigest, ProbesDigest   string
	ChartFrom, ChartTo                                    string
	Stages                                                Stages
	Probes                                                []probeOutcome
	ImageIDsFrom, ImageIDsTo                              []string
}

func (p parsedRun) projection(pins []Probe) projection {
	out := projection{p.run.Line, p.run.ServerVersion, p.run.Image, p.run.HelmVersion, p.run.ClusterConfigDigest,
		p.hop.ClaimDigest, p.hop.ValuesDigest, p.hop.SeedDigest, p.hop.ProbesDigest,
		p.hop.FromChart.SHA256, p.hop.ToChart.SHA256, p.hop.Stages, []probeOutcome{}, imageIDs(p.hop.Images.From), imageIDs(p.hop.Images.To)}
	for i, q := range p.hop.Probes {
		out.Probes = append(out.Probes, probeOutcome{pins[i].ID, q.Outcome})
	}
	return out
}

// Verify checks one record against two hop run files and the pins. It returns
// Admit only when every statement of the record is checked and true. What a run
// is compared with is either read from both runs or echoed from the pins:
//
//   - taken from the runs and compared with the pins: the chart digests, versions
//     and app versions, the claim, values, seed and probe-list digests, the
//     node image, the helm version, the cluster config digest, the project,
//     profile, release and namespace, and each probe's kind, when and target;
//   - taken from the runs only: the line, server version, image ids, stages,
//     probe outcomes, run times, run digests (the sha256 of the files) and the
//     cluster identity;
//   - echoed from the pins with no evidence in a run: claimsSha256, the
//     dependency set digest, the kind, kubectl and helm binary digests and
//     versions, the harness digest, each probe's id and definition digest, and
//     the writer. The record is only as true as the caller's pins.
//
// The checks are:
//
//   - the record bytes are the strict canonical form and its digest is right;
//   - the runs are two distinct files, from two distinct runner identities, none
//     of them the writer, from two distinct clusters;
//   - both runs were made of the pinned inputs and hold exactly the pinned
//     probe list, in order;
//   - both runs reached readiness as the checker derives it from the stages and
//     probes (a run that did not is a HOLD, never a blocker);
//   - the runs agree on the comparison projection (a difference is a HOLD);
//   - the record equals, byte for byte, what is derived from the runs and pins,
//     and carries the constant fidelity budget.
//
// Verify cannot tell that a run happened; it compares what the files say.
func Verify(recordBytes []byte, first, second Run, pins Pins) Verdict {
	if !validPins(pins) {
		return refused(ReasonPins)
	}
	// One run alone is never a record: with no second run and no record the
	// answer is a HOLD, after the one run has been checked like any other.
	absent := second.Runner == "" && len(second.Bytes) == 0
	if absent && len(recordBytes) != 0 {
		return refused(ReasonNotIndependent)
	}
	var rec Record
	if !absent {
		var err error
		if rec, err = DecodeRecord(recordBytes); err != nil {
			return refused(ReasonOf(err))
		}
	}
	runs := []Run{first}
	if !absent {
		runs = append(runs, second)
	}
	parsed := make([]parsedRun, len(runs))
	for i, r := range runs {
		if !reID.MatchString(r.Runner) {
			return refused(ReasonBadRun)
		}
		if r.Runner == pins.Writer {
			return refused(ReasonNotIndependent)
		}
		p, err := parseRun(r, pins.ClaimID)
		if err != nil {
			return refused(ReasonOf(err))
		}
		if !p.matchesPins(pins) {
			return refused(ReasonRunPins)
		}
		if !p.probesMatch(pins.Probes) {
			return refused(ReasonProbeList)
		}
		parsed[i] = p
	}
	a := parsed[0]
	if !absent && (first.Runner == second.Runner || a.sha == parsed[1].sha || a.run.ClusterUID == parsed[1].run.ClusterUID) {
		return refused(ReasonNotIndependent)
	}
	for _, p := range parsed {
		if r := p.hold(); r != ReasonNone {
			return held(r)
		}
	}
	for _, p := range parsed {
		if !p.imagesOK() {
			return refused(ReasonBadRun)
		}
	}
	if absent {
		return held(HoldSecondRunMissing)
	}
	b := parsed[1]
	if !reflect.DeepEqual(a.projection(pins.Probes), b.projection(pins.Probes)) {
		return held(HoldRunDisagreement)
	}
	want := derive(pins, first, second, a, b)
	var err error
	if want.RecordDigest, err = ComputeDigest(want); err != nil {
		return refused(ReasonMismatch)
	}
	if got, err := CanonicalBytes(want); err != nil || !bytes.Equal(got, recordBytes) {
		return refused(ReasonMismatch)
	}
	return Verdict{Outcome: Admit, rec: &rec}
}

// derive builds the record the runs and pins imply.
func derive(p Pins, first, second Run, a, b parsedRun) Record {
	runners := []string{first.Runner, second.Runner}
	sort.Strings(runners)
	results := []string{a.sha, b.sha}
	sort.Strings(results)
	taken := []time.Time{a.at, b.at}
	sort.Slice(taken, func(i, j int) bool { return taken[i].Before(taken[j]) })
	return Record{Schema: SchemaID, Family: Family, Backend: Backend, State: StateReady, Pair: p.Pair,
		ClaimsSHA256: p.ClaimsSHA256, ClaimID: p.ClaimID,
		Subjects: Subjects{ChartSHA256From: p.ChartSHA256From, ChartSHA256To: p.ChartSHA256To, DependencySetSHA256: p.DependencySetSHA256,
			NodeImageDigest: p.NodeImageDigest, ImageIDsFrom: imageIDs(a.hop.Images.From), ImageIDsTo: imageIDs(a.hop.Images.To)},
		ValuesSHA256: p.ValuesSHA256, SeedSHA256: p.SeedSHA256, Probes: append([]Probe{}, p.Probes...), ProbeListSHA256: p.ProbeListSHA256,
		Tooling: p.Tooling, Lines: []RecordLine{{Line: a.run.Line, ServerVersion: a.run.ServerVersion}},
		Runners: runners, Writer: p.Writer, ResultsSHA256: results, Stages: readyStages, Fidelity: FixedBudget(),
		Scope: ScopeHop, Attempts: Attempts,
		TakenAt: []string{taken[0].Format(time.RFC3339), taken[1].Format(time.RFC3339)}}
}
