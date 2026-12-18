// SPDX-License-Identifier: AGPL-3.0-only

// Package hoprecord is the format, the strict reader and the checker of the hop
// record: a display-only side document saying that one add-on chart pair,
// installed under stated values on a kind cluster, was upgraded in place and
// reached readiness, and that the listed probes were met, in two runs made by
// two runners other than the writer.
//
// The record is not a rule, not a basis and not an input of any decision. It has
// no field that could hold a verdict on an upgrade, a blocker, a grade, an exit
// code or a count, and the checker has no way to produce one. A hop that did not
// reach readiness is a HOLD for a human, never a blocker and never a record.
//
// Residual: the probes are chosen by the author of the claim. A record shows
// what the listed probes saw and nothing else; it says nothing about behaviour
// no probe covered. Status: reference-only, not published.
//
// The package imports the standard library only. It shares no code with the
// program that writes records: everything a record asserts is re-derived here
// from the two run files and from pins the caller supplies; nothing is read
// from a run to decide what a run must contain.
package hoprecord

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Identifiers of the format.
const (
	SchemaID   = "prufyx.io/hop-record/v1"
	Family     = "tested-in-kind-hop"
	Backend    = "kind"
	ScopeHop   = "hop-on-kind"
	StateReady = "ready"
	RunSchema  = "prufyx.io/kind-val-hop-run/v2"
	Attempts   = 2

	// WordingTemplate is the only sentence a record may be shown with. The verbs
	// are: project, chart version from, chart version to, probe ids.
	WordingTemplate = "Upgrade test on a kind cluster (not production fidelity): %s chart %s -> %s, reached readiness on kind under the stated values; probes met: %s"

	maxRecordBytes = 1 << 20
	maxProbes      = 100
)

// FidelityBudget is what the runs reproduced, approximated, stubbed and omitted.
// Its content is fixed: a record cannot widen what it claims.
type FidelityBudget struct {
	Reproduced   []string `json:"reproduced"`
	Approximated []string `json:"approximated"`
	Stubbed      []string `json:"stubbed"`
	Omitted      []string `json:"omitted"`
}

// FixedBudget returns a copy of the one budget a record may carry.
func FixedBudget() FidelityBudget {
	return FidelityBudget{
		Reproduced:   []string{"chart-install", "seed", "in-place-upgrade", "rollout-and-readiness", "listed-probes"},
		Approximated: []string{"kind-node-kubernetes-version"},
		Stubbed:      []string{},
		Omitted: []string{"production-storage", "production-network", "production-identity", "production-load",
			"multi-replica-failover", "version-skew-during-rollout", "data-under-real-volumes", "behaviour-no-probe-covered"},
	}
}

func (b FidelityBudget) equal(o FidelityBudget) bool {
	return eqStrings(b.Reproduced, o.Reproduced) && eqStrings(b.Approximated, o.Approximated) &&
		eqStrings(b.Stubbed, o.Stubbed) && eqStrings(b.Omitted, o.Omitted)
}

var (
	reHex64   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reDigest  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	reID      = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`) // a letter first: a name never reads as a number
	reName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	reClaimID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$`)
	reRef     = regexp.MustCompile(`^[A-Za-z0-9/@._ -]{1,300}$`)
	reImageID = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._:/+-]{0,199}@)?sha256:[0-9a-f]{64}$`) // always ends in a digest
	reLine    = regexp.MustCompile(`^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$`)
	reServer  = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)

	probeKinds = map[string]bool{"readable": true, "writable": true, "condition": true, "create-after": true}
	probeWhen  = map[string]bool{"from": true, "after": true}
)

func eqStrings(a, b []string) bool {
	if len(a) != len(b) || (a == nil) != (b == nil) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sortedUnique(s []string) bool {
	for i := 1; i < len(s); i++ {
		if s[i-1] >= s[i] {
			return false
		}
	}
	return true
}

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// bannedWord reports a name that holds a word the display sentence must never
// carry, in any case. It matches substrings on purpose, so honest names such as
// compass or bypass are refused too: refusing is the safe direction.
func bannedWord(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(l, "safe") || strings.Contains(l, "pass") || strings.Contains(l, "count") || strings.Contains(l, "tested-ok")
}

// ---- record ----

// Pair names the project, the exact chart and app versions and the install.
type Pair struct {
	Project   string `json:"project"`
	ChartFrom string `json:"chartFrom"`
	ChartTo   string `json:"chartTo"`
	AppFrom   string `json:"appFrom"`
	AppTo     string `json:"appTo"`
	Profile   string `json:"profile"`
	Release   string `json:"release"`
	Namespace string `json:"namespace"`
}

// Subjects are the exact inputs the runs used and the images they observed.
type Subjects struct {
	ChartSHA256From     string   `json:"chartSha256From"`
	ChartSHA256To       string   `json:"chartSha256To"`
	DependencySetSHA256 string   `json:"dependencySetSha256"`
	NodeImageDigest     string   `json:"nodeImageDigest"`
	ImageIDsFrom        []string `json:"imageIdsFrom"`
	ImageIDsTo          []string `json:"imageIdsTo"`
}

// Probe is one listed probe, in the order of the pinned claim.
type Probe struct {
	ID               string `json:"id"`
	Kind             string `json:"kind"`
	When             string `json:"when"`
	ObjectRef        string `json:"objectRef"`
	DefinitionSHA256 string `json:"definitionSha256"`
}

// Tooling pins the programs and the harness.
type Tooling struct {
	KindVersion         string `json:"kindVersion"`
	KindSHA256          string `json:"kindSha256"`
	HelmVersion         string `json:"helmVersion"`
	HelmSHA256          string `json:"helmSha256"`
	KubectlVersion      string `json:"kubectlVersion"`
	KubectlSHA256       string `json:"kubectlSha256"`
	ClusterConfigSHA256 string `json:"clusterConfigSha256"`
	HarnessSHA256       string `json:"harnessSha256"`
}

// RecordLine is the cluster line of the runs.
type RecordLine struct {
	Line          string `json:"line"`
	ServerVersion string `json:"serverVersion"`
}

// Stages is the summary of the stages: the only values a record can hold.
type Stages struct {
	Install string `json:"install"`
	Ready   string `json:"ready"`
	Seed    string `json:"seed"`
	Upgrade string `json:"upgrade"`
	After   string `json:"after"`
}

var readyStages = Stages{Install: "installed", Ready: "ready", Seed: "accepted", Upgrade: "upgraded", After: "ready"}

// Record is the closed schema. There is no verdict, blocker, grade, exit code,
// decision, capability, count or same-box field, and none may be added without
// a new owner decision (TestRecordHasNoDecisionField guards it).
type Record struct {
	Schema          string         `json:"schema"`
	Family          string         `json:"family"`
	Backend         string         `json:"backend"`
	State           string         `json:"state"`
	Pair            Pair           `json:"pair"`
	ClaimsSHA256    string         `json:"claimsSha256"`
	ClaimID         string         `json:"claimId"`
	Subjects        Subjects       `json:"subjects"`
	ValuesSHA256    string         `json:"valuesSha256"`
	SeedSHA256      string         `json:"seedSha256"`
	Probes          []Probe        `json:"probes"`
	ProbeListSHA256 string         `json:"probeListSha256"`
	Tooling         Tooling        `json:"tooling"`
	Lines           []RecordLine   `json:"lines"`
	Runners         []string       `json:"runners"`
	Writer          string         `json:"writer"`
	ResultsSHA256   []string       `json:"resultsSha256"`
	Stages          Stages         `json:"stages"`
	Fidelity        FidelityBudget `json:"fidelityBudget"`
	Scope           string         `json:"scope"`
	Attempts        int            `json:"attempts"`
	TakenAt         []string       `json:"takenAt"`
	RecordDigest    string         `json:"recordDigest"`
}

// ComputeDigest is the sha256 of the canonical bytes with RecordDigest empty.
func ComputeDigest(r Record) (string, error) {
	r.RecordDigest = ""
	b, err := canonicalJSON(r)
	if err != nil {
		return "", err
	}
	return sha(b), nil
}

// CanonicalBytes is the one byte form of a record: sorted-key compact JSON and
// one newline.
func CanonicalBytes(r Record) ([]byte, error) {
	b, err := canonicalJSON(r)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// forbiddenKeys name fields that could carry a decision. A record containing
// one, at any depth and in any case (case and "_" or "-" ignored), is refused
// before anything else.
var forbiddenKeys = map[string]bool{
	"verdict": true, "verdicts": true, "blocker": true, "blockers": true, "grade": true, "grades": true,
	"exitcode": true, "exit": true, "decision": true, "decisions": true, "capability": true, "capabilities": true,
	"safe": true, "pass": true, "passed": true, "passes": true, "count": true, "counts": true, "samebox": true,
}

func hasForbiddenKey(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if forbiddenKeys[strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(k))] || hasForbiddenKey(e) {
				return true
			}
		}
	case []any:
		for _, e := range t {
			if hasForbiddenKey(e) {
				return true
			}
		}
	}
	return false
}

// DecodeRecord parses record bytes under the strict rules: one JSON value, valid
// UTF-8, at most 1 MiB and 48 levels, no repeated key and no case variant of a
// key, no field that could carry a decision, no unknown field, closed
// vocabularies, and the bytes equal to the canonical form. The record digest is
// recomputed and compared. DecodeRecord says nothing about whether the record is
// true; Verify does.
func DecodeRecord(b []byte) (Record, error) {
	if len(b) == 0 || len(b) > maxRecordBytes {
		return Record{}, refuse(ReasonInvalidRecord)
	}
	generic, err := decodeGeneric(b)
	if err != nil {
		return Record{}, refuse(ReasonInvalidRecord)
	}
	if hasForbiddenKey(generic) {
		return Record{}, refuse(ReasonForbiddenField)
	}
	var rec Record
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil {
		return Record{}, refuse(ReasonInvalidRecord)
	}
	if err := validateRecord(rec); err != nil {
		return Record{}, err
	}
	if want, err := CanonicalBytes(rec); err != nil || !bytes.Equal(want, b) {
		return Record{}, refuse(ReasonNotCanonical)
	}
	return rec, nil
}

func validPair(p Pair) bool {
	for _, s := range []string{p.Project, p.ChartFrom, p.ChartTo, p.AppFrom, p.AppTo, p.Profile, p.Release, p.Namespace} {
		if bannedWord(s) {
			return false
		}
	}
	return reID.MatchString(p.Project) && reName.MatchString(p.ChartFrom) && reName.MatchString(p.ChartTo) && p.ChartFrom != p.ChartTo &&
		reName.MatchString(p.AppFrom) && reName.MatchString(p.AppTo) && reName.MatchString(p.Profile) &&
		reName.MatchString(p.Release) && reName.MatchString(p.Namespace)
}

func validProbes(ps []Probe) bool {
	if len(ps) == 0 || len(ps) > maxProbes {
		return false
	}
	ids := map[string]bool{}
	for _, p := range ps {
		if !reID.MatchString(p.ID) || bannedWord(p.ID) || ids[p.ID] || !probeKinds[p.Kind] || !probeWhen[p.When] ||
			!reRef.MatchString(p.ObjectRef) || !reHex64.MatchString(p.DefinitionSHA256) {
			return false
		}
		ids[p.ID] = true
	}
	return true
}

func validTooling(t Tooling) bool {
	for _, v := range []string{t.KindVersion, t.HelmVersion, t.KubectlVersion} {
		if !reName.MatchString(v) {
			return false
		}
	}
	for _, h := range []string{t.KindSHA256, t.HelmSHA256, t.KubectlSHA256, t.ClusterConfigSHA256, t.HarnessSHA256} {
		if !reHex64.MatchString(h) {
			return false
		}
	}
	return true
}

func validImageIDs(s []string) bool {
	if len(s) == 0 || !sortedUnique(s) {
		return false
	}
	for _, id := range s {
		if !reImageID.MatchString(id) {
			return false
		}
	}
	return true
}

func validSubjects(s Subjects) bool {
	for _, h := range []string{s.ChartSHA256From, s.ChartSHA256To, s.DependencySetSHA256} {
		if !reHex64.MatchString(h) {
			return false
		}
	}
	return reDigest.MatchString(s.NodeImageDigest) && validImageIDs(s.ImageIDsFrom) && validImageIDs(s.ImageIDsTo)
}

// validateRecord checks everything that needs no outside input: constants,
// closed vocabularies, formats, order and the digest.
func validateRecord(r Record) error {
	if r.Probes == nil || r.Lines == nil || r.Runners == nil || r.ResultsSHA256 == nil || r.TakenAt == nil ||
		r.Subjects.ImageIDsFrom == nil || r.Subjects.ImageIDsTo == nil || r.Fidelity.Reproduced == nil ||
		r.Fidelity.Approximated == nil || r.Fidelity.Stubbed == nil || r.Fidelity.Omitted == nil {
		return refuse(ReasonInvalidRecord)
	}
	if r.Schema != SchemaID || r.Family != Family || r.Backend != Backend || r.Scope != ScopeHop || r.State != StateReady ||
		r.Attempts != Attempts || r.Stages != readyStages {
		return refuse(ReasonInvalidRecord)
	}
	if !validPair(r.Pair) || !reHex64.MatchString(r.ClaimsSHA256) || !reClaimID.MatchString(r.ClaimID) || !validSubjects(r.Subjects) ||
		!reHex64.MatchString(r.ValuesSHA256) || !reHex64.MatchString(r.SeedSHA256) || !reHex64.MatchString(r.ProbeListSHA256) ||
		!validProbes(r.Probes) || !validTooling(r.Tooling) {
		return refuse(ReasonInvalidRecord)
	}
	if len(r.Lines) != 1 || !reLine.MatchString(r.Lines[0].Line) || !reServer.MatchString(r.Lines[0].ServerVersion) {
		return refuse(ReasonInvalidRecord)
	}
	if len(r.Runners) != 2 || !sortedUnique(r.Runners) || !reID.MatchString(r.Runners[0]) || !reID.MatchString(r.Runners[1]) ||
		!reID.MatchString(r.Writer) || r.Writer == r.Runners[0] || r.Writer == r.Runners[1] {
		return refuse(ReasonInvalidRecord)
	}
	if len(r.ResultsSHA256) != 2 || !sortedUnique(r.ResultsSHA256) || !reHex64.MatchString(r.ResultsSHA256[0]) || !reHex64.MatchString(r.ResultsSHA256[1]) {
		return refuse(ReasonInvalidRecord)
	}
	if len(r.TakenAt) != 2 {
		return refuse(ReasonInvalidRecord)
	}
	var at [2]time.Time
	for i, s := range r.TakenAt {
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			return refuse(ReasonInvalidRecord)
		}
		at[i] = t
	}
	if at[1].Before(at[0]) {
		return refuse(ReasonInvalidRecord)
	}
	if !r.Fidelity.equal(FixedBudget()) {
		return refuse(ReasonFidelity)
	}
	if want, err := ComputeDigest(r); err != nil || r.RecordDigest != want {
		return refuse(ReasonDigest)
	}
	return nil
}

// Wording renders the one display sentence for a record from the fixed
// template. It exists only for an exact chart from and to of the record. The
// caller must show it only for a record that Verify admitted and only in a
// detail section.
func Wording(r Record, from, to string) (string, error) {
	if validateRecord(r) != nil {
		return "", refuse(ReasonInvalidRecord)
	}
	if from != r.Pair.ChartFrom || to != r.Pair.ChartTo {
		return "", refuse(ReasonWording)
	}
	ids := make([]string, len(r.Probes))
	for i, p := range r.Probes {
		ids[i] = p.ID
	}
	return fmt.Sprintf(WordingTemplate, r.Pair.Project, from, to, strings.Join(ids, ", ")), nil
}

// CheckWording reports whether sentence is, byte for byte, the template
// rendered for the record at that exact from and to. It accepts any record that
// is self-consistent (validateRecord), not only an admitted one: tying the
// sentence to an Admit verdict of Verify is the job of the first caller, which
// must do it before it shows the sentence.
func CheckWording(r Record, from, to, sentence string) error {
	want, err := Wording(r, from, to)
	if err != nil {
		return err
	}
	if sentence != want {
		return refuse(ReasonWording)
	}
	return nil
}
