// SPDX-License-Identifier: AGPL-3.0-only

// Package recordcheck verifies the "tested in kind" record: a display-only side
// document saying that one exact claim list ran against one exact pinned
// install on kind and the API server answered as claimed.
//
// The record is not a rule, not a basis, and not an input of any decision. It
// carries no field that could hold a verdict on an upgrade, a blocker, a grade,
// an exit code or a tests-required flag, and the checker has no way to produce
// one. A refuted claim is never turned into a blocker: it is a HOLD for a human.
//
// The package imports the standard library only. It shares no code with the
// program that writes records: everything a record asserts is re-derived here
// from the two result files and from pins that the caller supplies.
package recordcheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Identifiers of the format. See docs/test-record-format.md.
const (
	SchemaID          = "prufyx.io/test-record/v3"
	Family            = "tested-in-kind"
	Backend           = "kind"
	ScopeCRDOnly      = "crd-definitions-only"
	ProjectionVersion = "prufyx.io/test-record-projection/v1"
	ResultsSchemaV2   = "prufyx.io/kind-val-results/v2"
	ControlsSchema    = "prufyx.io/kind-val-controls/v1"

	StateConfirmed = "confirmed"

	VerdictConfirmed    = "confirmed-by-execution"
	VerdictRefuted      = "refuted"
	VerdictUndetermined = "undetermined"
	VerdictError        = "error"

	ControlOK = "ok"

	// Caps are constants on purpose: they are signed with the gate, and nothing
	// reads them from configuration or from a record.
	MaxActivePerPair = 1
	MaxRecordsPerPR  = 25
	MaxBlockers      = 0

	// AttemptsPair is one pair of runs; AttemptsWithRetry is one pair plus one
	// retry pair. Nothing else is a number of attempts.
	AttemptsPair      = 2
	AttemptsWithRetry = 4

	// WordingTemplate is the only sentence a record may be shown with. The
	// verbs are: claim display id, from version, to version.
	WordingTemplate = "API-server check in kind (definitions only; no controllers, webhooks, workloads): %s, %s -> %s; not production fidelity"

	claimListDomain = "prufyx.io/claim-list/v2\n"
	harnessDomain   = "prufyx.io/harness/v1\n"

	maxClaims       = 200
	maxSubjectBytes = 4096
	maxRecordBytes  = 1 << 20
	maxResultsBytes = 16 << 20
	maxControlBytes = 4 << 20
)

// FidelityBudget is what the run reproduced, approximated, stubbed and
// omitted. It is typed and its content is fixed: Verify compares it with the
// constant below, so a record cannot widen what it claims.
type FidelityBudget struct {
	Reproduced   []string `json:"reproduced"`
	Approximated []string `json:"approximated"`
	Stubbed      []string `json:"stubbed"`
	Omitted      []string `json:"omitted"`
}

// FixedBudget returns a copy of the one budget a record may carry.
func FixedBudget() FidelityBudget {
	return FidelityBudget{
		Reproduced:   []string{"crd-definitions-installed"},
		Approximated: []string{"kind-node-kubernetes-version"},
		Stubbed:      []string{},
		Omitted:      []string{"controllers", "conversion-webhooks", "dataplane", "provider-infrastructure", "stored-objects", "webhooks", "workloads"},
	}
}

func (b FidelityBudget) equal(o FidelityBudget) bool {
	if b.Reproduced == nil || b.Approximated == nil || b.Stubbed == nil || b.Omitted == nil {
		return false
	}
	return eqStrings(b.Reproduced, o.Reproduced) && eqStrings(b.Approximated, o.Approximated) &&
		eqStrings(b.Stubbed, o.Stubbed) && eqStrings(b.Omitted, o.Omitted)
}

var (
	claimKinds = setOf("k8s-served-api", "k8s-removal", "crd-version", "crd-removal", "crd-pair")
	crdKinds   = setOf("crd-version", "crd-removal", "crd-pair")

	reHex64     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reHex40     = regexp.MustCompile(`^[0-9a-f]{40}$`)
	reDigest    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	reProject   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	reVersion   = regexp.MustCompile(`^v?[0-9]+\.[0-9]+(\.[0-9]+)?(-(alpha|beta|rc)\.[0-9]+)?$`)
	reRealID    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,199}$`)
	reDisplayID = regexp.MustCompile(`^claim-[0-9a-f]{32}$`)
	reExpect    = regexp.MustCompile(`^[a-z_]{1,32}$`)
	reRepo      = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}(/[A-Za-z0-9._-]{1,100}){1,4}$`)
	reKindVer   = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
	reLine      = regexp.MustCompile(`^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$`)
	reServerVer = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
	reRunner    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	reKindTag   = regexp.MustCompile(`^kindest/node:[A-Za-z0-9._-]{1,128}@(sha256:[0-9a-f]{64})$`)
)

func setOf(s ...string) map[string]bool {
	m := make(map[string]bool, len(s))
	for _, v := range s {
		m[v] = true
	}
	return m
}

func eqStrings(a, b []string) bool {
	if len(a) != len(b) {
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

func sortedCopy(s []string) []string {
	c := append([]string{}, s...)
	sort.Strings(c)
	return c
}

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// mentionsSafe is the fail-closed vocabulary rule: a name that contains "safe"
// in any case is refused, so no record can read as a safety statement.
func mentionsSafe(s string) bool { return strings.Contains(strings.ToLower(s), "safe") }

// lineLess orders release lines numerically (1.9 < 1.10).
func lineLess(a, b string) bool {
	if a == "" || b == "" {
		return a == "" && b != ""
	}
	am, an := splitLine(a)
	bm, bn := splitLine(b)
	if am != bm {
		return am < bm
	}
	return an < bn
}

func splitLine(l string) (int, int) {
	var maj, min int
	if n, err := fmt.Sscanf(l, "%d.%d", &maj, &min); err != nil || n != 2 || !reLine.MatchString(l) {
		return -1, -1
	}
	return maj, min
}

// ---- record ----

// Pair names the project and the exact catalogue versions.
type Pair struct {
	Project string `json:"project"`
	From    string `json:"from"`
	To      string `json:"to"`
}

// Subjects are the exact installs the run used.
type Subjects struct {
	Repo             string   `json:"repo"`
	FromCommit       string   `json:"fromCommit"`
	ToCommit         string   `json:"toCommit"`
	ManifestSHA256   string   `json:"manifestSha256"`
	NodeImageDigests []string `json:"nodeImageDigests"`
}

// Tooling pins the programs and the harness.
type Tooling struct {
	PrufyxSHA256        string `json:"prufyxSha256"`
	KindVersion         string `json:"kindVersion"`
	KindSHA256          string `json:"kindSha256"`
	ClusterConfigSHA256 string `json:"clusterConfigSha256"`
	HarnessSHA256       string `json:"harnessSha256"`
	ProjectionVersion   string `json:"projectionVersion"`
}

// RecordLine is one cluster line of the run.
type RecordLine struct {
	Line          string `json:"line"`
	ServerVersion string `json:"serverVersion"`
}

// ControlState is the state of one control group.
type ControlState struct {
	Kind  string `json:"kind"`
	Line  string `json:"line"`
	State string `json:"state"`
}

// Totals count the confirmed claims; High and Medium are always zero.
type Totals struct {
	Confirmed int `json:"confirmed"`
	High      int `json:"high"`
	Medium    int `json:"medium"`
}

// ClaimVerdict is one confirmed claim under its display id.
type ClaimVerdict struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"`
	Verdict         string `json:"verdict"`
	NodeImageDigest string `json:"nodeImageDigest"`
}

// Timestamps are the generation times of the two result files: facts for
// display, never compared between runs.
type Timestamps struct {
	FirstRunGeneratedAt  string `json:"firstRunGeneratedAt"`
	SecondRunGeneratedAt string `json:"secondRunGeneratedAt"`
}

// Record is the closed schema. There is no blocker, rule, basis, grade, exit
// code, decision or tests-required field, and none may be added without a new
// owner decision (TestRecordHasNoDecisionField guards it).
type Record struct {
	Schema          string         `json:"schema"`
	Family          string         `json:"family"`
	Backend         string         `json:"backend"`
	State           string         `json:"state"`
	Pair            Pair           `json:"pair"`
	ClaimListSHA256 string         `json:"claimListSha256"`
	Subjects        Subjects       `json:"subjects"`
	Tooling         Tooling        `json:"tooling"`
	Lines           []RecordLine   `json:"lines"`
	Controls        []ControlState `json:"controls"`
	Totals          Totals         `json:"totals"`
	ResultsSHA256   []string       `json:"resultsSha256"`
	Fidelity        FidelityBudget `json:"fidelityBudget"`
	Scope           string         `json:"scope"`
	Verdicts        []ClaimVerdict `json:"verdicts"`
	Attempts        int            `json:"attempts"`
	Timestamps      Timestamps     `json:"timestamps"`
	RecordDigest    string         `json:"recordDigest"`
}

// DisplayID is the id a record carries for a claim: "claim-" and the first 32
// hex digits of sha256 of the real id. Real ids are free-form and never reach
// a record or a sentence.
func DisplayID(realID string) string { return "claim-" + sha([]byte(realID))[:32] }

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
// one of them, at any depth and in any case, is refused before anything else.
// The per-claim "verdict" inside "verdicts" is the fixed execution outcome of
// the schema, not a decision, and the list does not contain it.
var forbiddenKeys = setOf(
	"blocker", "blockers", "grade", "grades", "exitcode", "exit_code", "exit", "testsrequired", "tests_required",
	"testrecords", "decision", "decisions", "rule", "rules", "basis", "capability", "capabilities",
	"requiredcapabilities", "required_capabilities", "safe", "severity", "status", "result", "headline", "summary",
)

func hasForbiddenKey(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if forbiddenKeys[strings.ToLower(k)] || hasForbiddenKey(e) {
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

// DecodeRecord parses record bytes under the strict rules: one JSON value,
// valid UTF-8, no repeated key and no case variant of a key, no field that
// could carry a decision, no unknown field, a valid closed-vocabulary record,
// and the bytes equal to the canonical form (so a re-ordered, padded or
// null-for-empty form is refused). The record digest is recomputed and
// compared. DecodeRecord says nothing about whether the record is true; Verify
// does.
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
	want, err := CanonicalBytes(rec)
	if err != nil || !bytes.Equal(want, b) {
		return Record{}, refuse(ReasonNotCanonical)
	}
	return rec, nil
}

func validPair(project, from, to string) bool {
	return reProject.MatchString(project) && !mentionsSafe(project) &&
		reVersion.MatchString(from) && reVersion.MatchString(to) && from != to &&
		!mentionsSafe(from) && !mentionsSafe(to)
}

func validSubjects(s Subjects) bool {
	if !reRepo.MatchString(s.Repo) || mentionsSafe(s.Repo) || !reHex40.MatchString(s.FromCommit) ||
		!reHex40.MatchString(s.ToCommit) || !reHex64.MatchString(s.ManifestSHA256) {
		return false
	}
	return validDigestSet(s.NodeImageDigests)
}

func validDigestSet(s []string) bool {
	if len(s) == 0 || !sortedUnique(s) {
		return false
	}
	for _, d := range s {
		if !reDigest.MatchString(d) {
			return false
		}
	}
	return true
}

func validTooling(t Tooling) bool {
	return reHex64.MatchString(t.PrufyxSHA256) && reKindVer.MatchString(t.KindVersion) && reHex64.MatchString(t.KindSHA256) &&
		reHex64.MatchString(t.ClusterConfigSHA256) && reHex64.MatchString(t.HarnessSHA256)
}

func validTime(s string) bool {
	_, err := time.Parse(time.RFC3339, s)
	return err == nil
}

// validateRecord checks everything that needs no outside input: constants,
// closed vocabularies, formats, sort order, internal arithmetic and the digest.
func validateRecord(r Record) error {
	if r.Schema != SchemaID || r.Family != Family || r.Backend != Backend || r.Scope != ScopeCRDOnly || r.State != StateConfirmed {
		return refuse(ReasonInvalidRecord)
	}
	if !validPair(r.Pair.Project, r.Pair.From, r.Pair.To) || !reHex64.MatchString(r.ClaimListSHA256) ||
		!validSubjects(r.Subjects) || !validTooling(r.Tooling) || r.Tooling.ProjectionVersion != ProjectionVersion {
		return refuse(ReasonInvalidRecord)
	}
	if len(r.Lines) == 0 {
		return refuse(ReasonInvalidRecord)
	}
	for i, l := range r.Lines {
		if !reLine.MatchString(l.Line) || !reServerVer.MatchString(l.ServerVersion) || (i > 0 && !lineLess(r.Lines[i-1].Line, l.Line)) {
			return refuse(ReasonInvalidRecord)
		}
	}
	if len(r.Controls) == 0 {
		return refuse(ReasonControls)
	}
	for i, c := range r.Controls {
		if !claimKinds[c.Kind] || (c.Line != "" && !reLine.MatchString(c.Line)) {
			return refuse(ReasonInvalidRecord)
		}
		if c.State != ControlOK {
			return refuse(ReasonControls)
		}
		if i > 0 && !controlLess(r.Controls[i-1], c) {
			return refuse(ReasonInvalidRecord)
		}
	}
	if r.Totals.High != 0 || r.Totals.Medium != 0 {
		return refuse(ReasonFindings)
	}
	if len(r.ResultsSHA256) != 2 || !sortedUnique(r.ResultsSHA256) || !reHex64.MatchString(r.ResultsSHA256[0]) || !reHex64.MatchString(r.ResultsSHA256[1]) {
		return refuse(ReasonNotIndependent)
	}
	if !r.Fidelity.equal(FixedBudget()) {
		return refuse(ReasonFidelity)
	}
	if len(r.Verdicts) == 0 {
		return refuse(ReasonNoClaims)
	}
	if len(r.Verdicts) > maxClaims || r.Totals.Confirmed != len(r.Verdicts) {
		return refuse(ReasonInvalidRecord)
	}
	pinned := setOf(r.Subjects.NodeImageDigests...)
	crd := false
	for i, v := range r.Verdicts {
		if !reDisplayID.MatchString(v.ID) || !claimKinds[v.Kind] || !pinned[v.NodeImageDigest] || (i > 0 && r.Verdicts[i-1].ID >= v.ID) {
			return refuse(ReasonInvalidRecord)
		}
		if v.Verdict != VerdictConfirmed {
			return refuse(ReasonInvalidRecord)
		}
		crd = crd || crdKinds[v.Kind]
	}
	if !crd {
		return refuse(ReasonNoClaims)
	}
	if r.Attempts != AttemptsPair && r.Attempts != AttemptsWithRetry {
		return refuse(ReasonInvalidRecord)
	}
	if !validTime(r.Timestamps.FirstRunGeneratedAt) || !validTime(r.Timestamps.SecondRunGeneratedAt) {
		return refuse(ReasonInvalidRecord)
	}
	want, err := ComputeDigest(r)
	if err != nil || r.RecordDigest != want {
		return refuse(ReasonDigest)
	}
	return nil
}

func controlLess(a, b ControlState) bool {
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	return lineLess(a.Line, b.Line)
}

// Wording renders the one display sentence for a claim of a record from the
// fixed template. The caller must show it only for a record that Verify
// admitted, only on the exact from and to, and only in a detail section.
func Wording(r Record, displayID string) (string, error) {
	if validateRecord(r) != nil {
		return "", refuse(ReasonInvalidRecord)
	}
	for _, v := range r.Verdicts {
		if v.ID == displayID {
			return fmt.Sprintf(WordingTemplate, v.ID, r.Pair.From, r.Pair.To), nil
		}
	}
	return "", refuse(ReasonInvalidRecord)
}

// CheckWording reports whether sentence is, byte for byte, the template
// rendered for the claim of the record.
func CheckWording(r Record, displayID, sentence string) error {
	want, err := Wording(r, displayID)
	if err != nil {
		return err
	}
	if sentence != want {
		return refuse(ReasonWording)
	}
	return nil
}

// ---- pinned claim list and harness ----

// ClaimEntry is one claim of the pinned claim list as the gate derives it.
type ClaimEntry struct {
	ID      string
	Kind    string
	Subject json.RawMessage
	Expect  string // empty when the claim has none
}

// ClaimListSHA binds the exact claim list: sha256 over a domain line and, for
// each claim sorted by id, the canonical JSON {expect,id,kind,subject} and a
// newline.
func ClaimListSHA(claims []ClaimEntry) (string, error) {
	c := append([]ClaimEntry(nil), claims...)
	sort.Slice(c, func(i, j int) bool { return c[i].ID < c[j].ID })
	var buf bytes.Buffer
	buf.WriteString(claimListDomain)
	for i, e := range c {
		if !reRealID.MatchString(e.ID) || !claimKinds[e.Kind] || (e.Expect != "" && !reExpect.MatchString(e.Expect)) {
			return "", refuse(ReasonPins)
		}
		if i > 0 && c[i-1].ID == e.ID {
			return "", refuse(ReasonPins)
		}
		if len(e.Subject) == 0 || len(e.Subject) > maxSubjectBytes {
			return "", refuse(ReasonPins)
		}
		subj, err := decodeGeneric(e.Subject)
		if err != nil {
			return "", refuse(ReasonPins)
		}
		if _, isObj := subj.(map[string]any); !isObj {
			return "", refuse(ReasonPins)
		}
		line, err := canonicalJSON(struct {
			Expect  string `json:"expect"`
			ID      string `json:"id"`
			Kind    string `json:"kind"`
			Subject any    `json:"subject"`
		}{e.Expect, e.ID, e.Kind, subj})
		if err != nil {
			return "", refuse(ReasonPins)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return sha(buf.Bytes()), nil
}

// HarnessSHA is the harness binding: sha256 over a domain line and, per path in
// sorted order, "path NUL sha256(file) LF".
func HarnessSHA(files map[string][]byte) string {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var buf bytes.Buffer
	buf.WriteString(harnessDomain)
	for _, p := range paths {
		buf.WriteString(p)
		buf.WriteByte(0)
		buf.WriteString(sha(files[p]))
		buf.WriteByte('\n')
	}
	return sha(buf.Bytes())
}
