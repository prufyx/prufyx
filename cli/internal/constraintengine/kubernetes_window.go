// SPDX-License-Identifier: AGPL-3.0-only

package constraintengine

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// A Kubernetes window rule states which Kubernetes minor lines the upstream of
// a project says one of its release lines supports (or was tested on, or
// requires at least). It is a vendor statement with a pinned citation, never a
// result of Prufyx, and it has its own contracts:
//
//   - the rule operator, the schema level and the engine and scope contracts
//     below exist only for a document that holds nothing but such rules, so
//     every other document keeps its schema, digest and replay bytes, and a
//     binary that predates the operator rejects the document as a whole;
//   - a claim is verdict-neutral in the pass direction by construction: a
//     decided in-window answer has its own status, WITHIN_STATED_WINDOW, which
//     no consumer can read as PASS, so it is never counted as verified
//     evidence, never listed in EvaluatedRuleIDs, never SCOPE_COMPLETE_PASS and
//     never turns an exit code into 0. Below the documented minimum is
//     UNSUPPORTED (the existing status, exit 11); everything else is UNKNOWN;
//   - the aggregate of a window report is always UNKNOWN;
//   - the K_ reason codes belong to the engine: no other rule may carry one.

const (
	// OperatorKubernetesWindow is the only operator of a window document.
	OperatorKubernetesWindow = "require_kubernetes_window"

	// RulesSchemaKubernetesWindow is carried by, and only by, a rule document
	// that holds window rules and nothing else.
	RulesSchemaKubernetesWindow = "prufyx.io/deterministic-constraint-rules/v1alpha12"

	// ScopeContractVersionKubernetesWindow is its scope-completeness contract.
	ScopeContractVersionKubernetesWindow = "scope-completeness-contract-v11"

	// StatusWithinStatedWindow is the claim status of a window rule whose
	// statement covers the proposed Kubernetes version. It is deliberately not
	// PASS: it is neither verified evidence nor a pass of anything.
	StatusWithinStatedWindow = "WITHIN_STATED_WINDOW"

	// Statement kinds: what upstream says, never upgraded.
	WindowKindSupported      = "supported"
	WindowKindUpstreamTested = "upstream-tested"
	WindowKindRequired       = "required"

	// KubernetesWindowLabel ends every printed line of a window claim.
	KubernetesWindowLabel = "upstream-stated support window; not reproduced by Prufyx; not production fidelity"

	// Reason codes issued by the engine for a window rule.
	ReasonKubernetesWindowRow    = "K_WINDOW_STATEMENT"
	ReasonKWithinWindow          = "K_WITHIN_DOCUMENTED_WINDOW"
	ReasonKBelowMin              = "K_BELOW_DOCUMENTED_MIN"
	ReasonKBelowTestedRange      = "K_BELOW_UPSTREAM_TESTED_RANGE"
	ReasonKAboveMax              = "K_ABOVE_DOCUMENTED_MAX"
	ReasonKLineNotStated         = "K_LINE_NOT_STATED"
	ReasonKPatchNotStated        = "K_PATCH_NOT_STATED"
	ReasonKMaxNotStated          = "K_MAX_NOT_STATED"
	ReasonKMinNotStated          = "K_MIN_NOT_STATED"
	ReasonKNoCommonOrder         = "K_NO_COMMON_ORDER"
	ReasonKOrderEvidenceUnusable = "K_ORDER_EVIDENCE_UNUSABLE"
	ReasonKRowNotSelected        = "K_ROW_NOT_SELECTED"

	// reservedKubernetesReasonPrefix is the reason-code prefix of the engine.
	reservedKubernetesReasonPrefix = "K_"

	// UnresolvedKubernetesWindowNotVerified is the unresolved scope reason of
	// a window report that has nothing more specific: a vendor statement is
	// not a verification.
	UnresolvedKubernetesWindowNotVerified = "KUBERNETES_WINDOW_IS_NOT_A_VERIFICATION"

	// Roles a window claim can play in the answer for its component.
	WindowRoleAnswer      = "answer"
	WindowRoleNotSelected = "not_selected"
	WindowRoleWithheld    = "withheld"

	// Orderings of a transition in which the project line and Kubernetes both
	// change.
	WindowOrderKubernetesFirst = "kubernetes_first"
	WindowOrderProjectFirst    = "project_first"
	WindowOrderEither          = "either"

	// kubernetesWindowRuleAction is the one next action a window rule carries:
	// the claim's own next action is issued by the engine.
	kubernetesWindowRuleAction = "see the upstream-stated Kubernetes window for this project line"

	maxWindowQuoteLines = 8
	maxWindowQuoteBytes = 1024

	kubernetesWindowSemantics = "kubernetes-window:operator:" + OperatorKubernetesWindow +
		";document:window-rules-only;kinds:" + WindowKindSupported + "," + WindowKindUpstreamTested + "," + WindowKindRequired +
		";status:" + StatusWithinStatedWindow + ":never-pass:never-verified:never-evaluated-rule" +
		";below-min:supported-required:" + StatusUnsupported + ":" + ReasonKBelowMin + ";below-min:upstream-tested:UNKNOWN:" + ReasonKBelowTestedRange +
		";above-max:UNKNOWN:" + ReasonKAboveMax + ";min-only:never-pass:" + ReasonKMaxNotStated + ";max-only:never-decides:" + ReasonKMinNotStated +
		";missing:" + ReasonKLineNotStated + "," + ReasonKPatchNotStated + ";proposed-state-is-the-answer;current-state-is-context" +
		";transition:weakest-of-proposed-and-better-mixed-state:" + ReasonKNoCommonOrder + ";" + ReasonKOrderEvidenceUnusable +
		";row:one-per-key;patch-ranges-never-overlap;quote:lines-of-span;quote:bounds-are-whole-version-tokens;quote:table-needs-header;path:no-vendor-or-test-fixtures" +
		";assessment:always-UNKNOWN;scope:never-evaluated;unresolved:" + UnresolvedKubernetesWindowNotVerified + ";label:" + KubernetesWindowLabel
)

// kubernetesWindowReasons are the reason codes the engine issues for a window
// rule. No other rule may carry one, and none may be the reason of a claim
// outside the window contract.
var kubernetesWindowReasons = map[string]struct{}{
	ReasonKubernetesWindowRow:             {},
	ReasonKWithinWindow:                   {},
	ReasonKBelowMin:                       {},
	ReasonKBelowTestedRange:               {},
	ReasonKAboveMax:                       {},
	ReasonKLineNotStated:                  {},
	ReasonKPatchNotStated:                 {},
	ReasonKMaxNotStated:                   {},
	ReasonKMinNotStated:                   {},
	ReasonKNoCommonOrder:                  {},
	ReasonKOrderEvidenceUnusable:          {},
	ReasonKRowNotSelected:                 {},
	UnresolvedKubernetesWindowNotVerified: {},
}

// reservedKubernetesWindowReason reports a reason code the engine reserves:
// the exact codes it issues, and the whole K_ prefix, so no code the engine
// adds later can be carried by another rule or claim before it exists.
func reservedKubernetesWindowReason(reason string) bool {
	if strings.HasPrefix(reason, reservedKubernetesReasonPrefix) {
		return true
	}
	_, reserved := kubernetesWindowReasons[reason]
	return reserved
}

var (
	windowLineRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

	// windowForbiddenPathParts are directories whose content is not an
	// upstream statement about its own support.
	windowForbiddenPathParts = map[string]struct{}{"vendor": {}, "third_party": {}, "testdata": {}, "fixtures": {}, "fixture": {}}
)

// kubernetesWindow is the statement a window rule makes. Kubernetes lines are
// minor lines, inclusive on both ends; an absent bound is "not documented",
// stored as absent, never read as unbounded.
type kubernetesWindow struct {
	KMin          string       `json:"kMin,omitempty"`
	KMax          string       `json:"kMax,omitempty"`
	StatementKind string       `json:"statementKind"`
	Quote         *windowQuote `json:"quote"`
	HeaderQuote   *windowQuote `json:"headerQuote,omitempty"`
}

// windowQuote is the whole of the cited lines of one source, one array element
// per line (no line terminator inside an element).
type windowQuote struct {
	SourceID string   `json:"sourceId"`
	Lines    []string `json:"lines"`
}

// KubernetesWindowState is the evaluation of one (project, Kubernetes) state.
type KubernetesWindowState struct {
	Project    string `json:"project"`
	Kubernetes string `json:"kubernetes,omitempty"`
	Status     string `json:"status"`
	ReasonCode string `json:"reasonCode"`
}

// KubernetesWindowMatch discloses the row a window claim is about and, on the
// answer row, the proposed state, the current state and the ordering. It is
// present on every claim of a window document and on no other claim.
type KubernetesWindowMatch struct {
	Role          string `json:"role"`
	StatementKind string `json:"statementKind"`
	Line          string `json:"line"`
	PatchFrom     string `json:"patchFrom"`
	PatchTo       string `json:"patchTo,omitempty"`
	KMin          string `json:"kMin,omitempty"`
	KMax          string `json:"kMax,omitempty"`
	// ProposedProject and ProposedKubernetes are the proposed state, which is
	// the answer; CurrentState is context only.
	ProposedProject    string                 `json:"proposedProject,omitempty"`
	ProposedKubernetes string                 `json:"proposedKubernetes,omitempty"`
	CurrentState       *KubernetesWindowState `json:"currentState,omitempty"`
	Ordering           string                 `json:"ordering,omitempty"`
}

// IsKubernetesWindow reports whether the claim comes from a window rule.
func (c Claim) IsKubernetesWindow() bool { return c.Operator == OperatorKubernetesWindow }

// AnyKubernetesWindowRule reports whether any raw rule uses the window
// operator, which needs RulesSchemaKubernetesWindow. It reads the operator key
// only; ParseRuleSet remains the authority on validity.
func AnyKubernetesWindowRule(rules []json.RawMessage) (bool, error) {
	for _, raw := range rules {
		var shape struct {
			Operator string `json:"operator"`
		}
		if err := json.Unmarshal(raw, &shape); err != nil {
			return false, fmt.Errorf("rule shape: %w", ErrInvalid)
		}
		if shape.Operator == OperatorKubernetesWindow {
			return true, nil
		}
	}
	return false, nil
}

// engineContractDigestKubernetesWindow identifies the contract of a window
// document. It extends no other contract: it admits no other rule.
func engineContractDigestKubernetesWindow() string {
	return digestBytes([]byte(EngineVersion + "\n" + InputSchema + "\n" + RulesSchemaKubernetesWindow + "\n" + ReportSchema + "\n" + InputAuthority + "\n" + RulesAuthority + "\n" + kubernetesComponent + "\nclaim:kubernetesWindow\n" + kubernetesWindowSemantics))
}

// EngineContractDigestKubernetesWindow exposes the contract identity.
func EngineContractDigestKubernetesWindow() string { return engineContractDigestKubernetesWindow() }

// scopeContractDigestKubernetesWindow is the scope contract paired with it.
func scopeContractDigestKubernetesWindow() string {
	return digestBytes([]byte(ScopeContractVersionKubernetesWindow + "\n" + ScopeDeclaration + "\n" + CorpusAttestation + "\n" + AssessmentUnknown + "\n" + ApplicabilityApplicable + "\n" + ApplicabilityNotApplicable + "\n" + ApplicabilityUndetermined + "\n" + omissionWholeUpgradeNotChecked + "\n" + kubernetesWindowSemantics))
}

// ScopeContractDigestKubernetesWindow exposes the scope contract identity.
func ScopeContractDigestKubernetesWindow() string { return scopeContractDigestKubernetesWindow() }

// ---------------------------------------------------------------------------
// Parse-time validation.

// windowTextOK reports whether one quoted line is printable and cannot carry a
// look-alike: every letter and digit is ASCII, and no control, format, private
// or unassigned character is present. Symbols and punctuation stay allowed so
// a table marker can be quoted.
func windowTextOK(line string) bool {
	if !utf8.ValidString(line) {
		return false
	}
	for _, character := range line {
		switch {
		case character == '\t':
		case character < 0x20 || character == 0x7f:
			return false
		case character < 0x7f:
		case !unicode.IsPrint(character) || unicode.IsLetter(character) || unicode.IsDigit(character) || unicode.IsMark(character) || unicode.IsSpace(character):
			return false
		}
	}
	return true
}

// validWindowQuote checks one quote against its source: the lines are exactly
// as many as the cited span, within the bounds, and every line is plain text.
func validWindowQuote(quote *windowQuote, sources []SourceEvidence) (SourceEvidence, bool) {
	if quote == nil {
		return SourceEvidence{}, false
	}
	var source SourceEvidence
	found := false
	for _, candidate := range sources {
		if candidate.ID == quote.SourceID {
			source, found = candidate, true
		}
	}
	if !found || len(quote.Lines) == 0 || len(quote.Lines) > maxWindowQuoteLines || len(quote.Lines) != source.EndLine-source.StartLine+1 {
		return SourceEvidence{}, false
	}
	total, content := 0, false
	for _, line := range quote.Lines {
		total += len(line) + 1
		if !windowTextOK(line) {
			return SourceEvidence{}, false
		}
		content = content || strings.TrimSpace(line) != ""
	}
	if total-1 > maxWindowQuoteBytes || !content {
		return SourceEvidence{}, false
	}
	return source, true
}

func (q windowQuote) text() string { return strings.Join(q.Lines, "\n") }

func isASCIIDigit(b byte) bool { return b >= '0' && b <= '9' }

// containsVersionToken reports whether token occurs in text as a whole version
// token: not inside a longer number ("1.3" is not in "1.30" or "11.3") and not
// followed by a further numeric component ("1.27" is not the token of
// "1.27.3").
func containsVersionToken(text, token string) bool {
	for start := 0; ; {
		index := strings.Index(text[start:], token)
		if index < 0 {
			return false
		}
		index += start
		end := index + len(token)
		before := index == 0 || !isASCIIDigit(text[index-1]) && text[index-1] != '.'
		after := end == len(text) || !isASCIIDigit(text[end]) && !(text[end] == '.' && end+1 < len(text) && isASCIIDigit(text[end+1]))
		if before && after {
			return true
		}
		start = index + 1
	}
}

func windowPathAllowed(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	for _, part := range strings.Split(strings.ToLower(parsed.Path), "/") {
		if _, forbidden := windowForbiddenPathParts[part]; forbidden {
			return false
		}
	}
	return true
}

func majorMinor(version string) string {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) < 2 {
		return ""
	}
	return parts[0] + "." + parts[1]
}

// compareWindowLines orders two minor lines through the shared version
// comparison.
func compareWindowLines(left, right string) (int, bool) {
	return compareVersions(left+".0", right+".0")
}

func textRefusedForWindow(value string) bool {
	return strings.Contains(strings.ToLower(value), "safe")
}

// validateKubernetesWindowRule checks one window rule. Every failure is
// ErrInvalid.
func validateKubernetesWindowRule(r rule) error {
	if !idRE.MatchString(r.ID) || textRefusedForWindow(r.ID) {
		return fmt.Errorf("window rule id: %w", ErrInvalid)
	}
	if r.ReasonCode != ReasonKubernetesWindowRow || r.NextAction != kubernetesWindowRuleAction {
		return fmt.Errorf("a window rule carries the fixed reason code and next action: %w", ErrInvalid)
	}
	if r.Condition != nil || r.SetCondition != nil || len(r.AppliesWhen) != 0 || r.Dependency != nil || r.Intermediate != "" || r.Severity != "" || r.Crossing != nil || r.Range != nil {
		return fmt.Errorf("window rule structure: %w", ErrInvalid)
	}
	subject := r.Subject
	if !componentRE.MatchString(subject.Component) || subject.Component == kubernetesComponent || subject.Chart != nil || subject.From != "" || subject.To != "" {
		return fmt.Errorf("window rule subject: %w", ErrInvalid)
	}
	if !windowLineRE.MatchString(subject.Line) || !validVersion(subject.PatchFrom) || majorMinor(subject.PatchFrom) != subject.Line {
		return fmt.Errorf("window rule line or first patch: %w", ErrInvalid)
	}
	if subject.PatchTo != "" {
		if !validVersion(subject.PatchTo) || majorMinor(subject.PatchTo) != subject.Line {
			return fmt.Errorf("window rule last patch: %w", ErrInvalid)
		}
		if order, ok := compareVersions(subject.PatchFrom, subject.PatchTo); !ok || order > 0 {
			return fmt.Errorf("window rule patch range: %w", ErrInvalid)
		}
	}
	if err := validateEvidence(r.Evidence, false); err != nil {
		return fmt.Errorf("rule evidence: %w", err)
	}
	if basis := EffectiveBasis(r.Evidence.Basis); basis != BasisReviewed && basis != BasisMechanical {
		return fmt.Errorf("a window rule is reviewed or mechanical: %w", ErrInvalid)
	}
	if r.Evidence.Lease != "" && r.Evidence.Lease != LeaseTime {
		return fmt.Errorf("a window rule keeps the time lease: %w", ErrInvalid)
	}
	for _, source := range r.Evidence.Sources {
		if !windowPathAllowed(source.URL) {
			return fmt.Errorf("window source path: %w", ErrInvalid)
		}
	}
	return validateWindowSpec(r)
}

func validateWindowSpec(r rule) error {
	window := r.Window
	if window == nil {
		return fmt.Errorf("window: %w", ErrInvalid)
	}
	switch window.StatementKind {
	case WindowKindSupported, WindowKindUpstreamTested, WindowKindRequired:
	default:
		return fmt.Errorf("window statement kind: %w", ErrInvalid)
	}
	for _, bound := range []string{window.KMin, window.KMax} {
		if bound != "" && !windowLineRE.MatchString(bound) {
			return fmt.Errorf("window bound: %w", ErrInvalid)
		}
	}
	if window.KMin == "" && window.KMax == "" {
		return fmt.Errorf("window states no bound: %w", ErrInvalid)
	}
	if window.KMin != "" && window.KMax != "" {
		if order, ok := compareWindowLines(window.KMin, window.KMax); !ok || order > 0 {
			return fmt.Errorf("window minimum above its maximum: %w", ErrInvalid)
		}
	}
	// A requirement is a lower bound only.
	if window.StatementKind == WindowKindRequired && (window.KMin == "" || window.KMax != "") {
		return fmt.Errorf("a requirement states a minimum only: %w", ErrInvalid)
	}
	source, ok := validWindowQuote(window.Quote, r.Evidence.Sources)
	if !ok {
		return fmt.Errorf("window quote: %w", ErrInvalid)
	}
	text := window.Quote.text()
	if !containsVersionToken(text, r.Subject.Line) {
		return fmt.Errorf("window quote does not name the line: %w", ErrInvalid)
	}
	for _, bound := range []string{window.KMin, window.KMax} {
		if bound != "" && !containsVersionToken(text, bound) {
			return fmt.Errorf("window quote does not hold a bound: %w", ErrInvalid)
		}
	}
	table := strings.Contains(text, "|")
	if !table {
		if window.HeaderQuote != nil {
			return fmt.Errorf("a header belongs to a table row: %w", ErrInvalid)
		}
		return nil
	}
	header, ok := validWindowQuote(window.HeaderQuote, r.Evidence.Sources)
	if !ok || window.HeaderQuote.SourceID == window.Quote.SourceID || !strings.Contains(window.HeaderQuote.text(), "|") {
		return fmt.Errorf("window table row needs its header: %w", ErrInvalid)
	}
	if header.URL != source.URL || header.Revision != source.Revision || header.EndLine >= source.StartLine {
		return fmt.Errorf("window header is not above the row of the same file: %w", ErrInvalid)
	}
	return nil
}

// validateKubernetesWindowDocument checks a window document as a whole: it
// holds window rules only, one row per (component, line, first patch), and no
// two patch ranges of one line overlap.
func validateKubernetesWindowDocument(document ruleDocument) error {
	type key struct{ component, line string }
	groups := make(map[key][]rule, len(document.Rules))
	for _, r := range document.Rules {
		if r.Operator != OperatorKubernetesWindow {
			return fmt.Errorf("a window document holds window rules only: %w", ErrInvalid)
		}
		k := key{r.Subject.Component, r.Subject.Line}
		for _, other := range groups[k] {
			if windowRangesOverlap(other.Subject, r.Subject) {
				return fmt.Errorf("window rows of one line overlap or repeat a key: %w", ErrInvalid)
			}
		}
		groups[k] = append(groups[k], r)
	}
	return nil
}

func windowRangesOverlap(a, b transition) bool {
	// a and b are patch ranges of one line; an empty PatchTo is open ended.
	before := func(x, y transition) bool {
		if x.PatchTo == "" {
			return false
		}
		order, _ := compareVersions(x.PatchTo, y.PatchFrom)
		return order < 0
	}
	return !before(a, b) && !before(b, a)
}

// ---------------------------------------------------------------------------
// Evaluation.

// windowAnswer is the answer for one component.
type windowAnswer struct {
	status, reason, action string
	selected               int
	proposedProject        string
	proposedKubernetes     string
	current                *KubernetesWindowState
	ordering               string
}

type windowPoint struct{ status, reason string }

// decided reports whether the point rests on a statement that places the
// state inside or outside the window, as opposed to a missing statement.
func (p windowPoint) decided() bool {
	return p.status == StatusWithinStatedWindow || p.status == StatusUnsupported || p.reason == ReasonKAboveMax || p.reason == ReasonKBelowTestedRange
}

// evaluateWindowPoint decides one (row, Kubernetes version) state. The version
// is a strict X.Y.Z.
func evaluateWindowPoint(window *kubernetesWindow, kubernetesVersion string) windowPoint {
	line := majorMinor(kubernetesVersion)
	below, above := false, false
	if window.KMin != "" {
		order, ok := compareWindowLines(line, window.KMin)
		if !ok {
			return windowPoint{"UNKNOWN", ReasonDependencyVersionNotComparable}
		}
		below = order < 0
	}
	if window.KMax != "" {
		order, ok := compareWindowLines(line, window.KMax)
		if !ok {
			return windowPoint{"UNKNOWN", ReasonDependencyVersionNotComparable}
		}
		above = order > 0
	}
	switch {
	case window.KMin == "":
		return windowPoint{"UNKNOWN", ReasonKMinNotStated}
	case below && window.StatementKind == WindowKindUpstreamTested:
		return windowPoint{"UNKNOWN", ReasonKBelowTestedRange}
	case below:
		return windowPoint{StatusUnsupported, ReasonKBelowMin}
	case window.KMax == "":
		return windowPoint{"UNKNOWN", ReasonKMaxNotStated}
	case above:
		return windowPoint{"UNKNOWN", ReasonKAboveMax}
	case window.StatementKind == WindowKindRequired:
		// Unreachable: a requirement carries no maximum. Refuse rather than
		// answer.
		return windowPoint{"UNKNOWN", ReasonKMaxNotStated}
	}
	return windowPoint{StatusWithinStatedWindow, ReasonKWithinWindow}
}

// windowRowFor selects the row that states the declared project version, or
// says why none does.
func windowRowFor(rules []rule, component, version string) (int, string) {
	line, sawLine := majorMinor(version), false
	for index, r := range rules {
		if r.Operator != OperatorKubernetesWindow || r.Subject.Component != component || r.Subject.Line != line {
			continue
		}
		sawLine = true
		if low, ok := compareVersions(version, r.Subject.PatchFrom); !ok || low < 0 {
			continue
		}
		if r.Subject.PatchTo != "" {
			if high, ok := compareVersions(version, r.Subject.PatchTo); !ok || high > 0 {
				continue
			}
		}
		return index, ""
	}
	if sawLine {
		return -1, ReasonKPatchNotStated
	}
	return -1, ReasonKLineNotStated
}

// strictKubernetes reports a Kubernetes component entry that the window can be
// compared with: a plain X.Y.Z, no chart, no distribution build.
func strictKubernetes(component inputComponent) bool {
	_, ok := parseVersion(component.Version)
	return ok && component.Chart == nil && plainDistribution(component.Distribution)
}

// plainDistribution reports a declared version that is a plain upstream
// X.Y.Z. A distribution build normalised to an upstream minor is an inference
// the window never makes.
func plainDistribution(distribution string) bool {
	return distribution == "" || distribution == DistributionUpstream
}

func windowAction(reason, kind string) string {
	var action string
	switch reason {
	case ReasonKWithinWindow:
		if kind == WindowKindUpstreamTested {
			action = "upstream CI ran on this Kubernetes version for this line; upstream's statement, not a check by Prufyx"
		} else {
			action = "upstream states support for this line on this Kubernetes version; upstream's statement, not a check by Prufyx"
		}
	case ReasonKBelowMin:
		action = "the Kubernetes version is below the minimum upstream documents for this line; change the project line or Kubernetes so both sit inside upstream's window"
	case ReasonKBelowTestedRange:
		action = "the Kubernetes version is below the lowest version upstream CI ran on for this line; upstream said nothing about it; read the project's own notes"
	case ReasonKAboveMax:
		action = "the Kubernetes version is above the maximum upstream documents for this line; read the project's own notes for it before relying on this line"
	case ReasonKLineNotStated:
		action = "no upstream window is recorded for this project line; record a reviewed upstream statement if one is published, or leave it unknown"
	case ReasonKPatchNotStated:
		action = "the declared patch is outside every patch range an upstream statement covers; record a reviewed statement for it, or leave it unknown"
	case ReasonKMaxNotStated:
		action = "upstream documents a minimum Kubernetes version only; meeting it is necessary, not sufficient, and no maximum is stated"
	case ReasonKMinNotStated:
		action = "upstream documents a maximum Kubernetes version only; with no minimum stated neither side is decided"
	case ReasonKNoCommonOrder:
		action = "no upgrade order keeps both steps inside upstream's stated windows; pick an intermediate project line whose window holds both Kubernetes versions"
	case ReasonKOrderEvidenceUnusable:
		action = "a row needed to order this change has evidence that is stale, withdrawn or not yet reviewed; use newer knowledge, or leave it unknown"
	case ReasonDependencyVersionNotComparable:
		action = "a declared version cannot be compared: declare the upstream X.Y.Z for the project and for Kubernetes (no suffix, no pre-release, no distribution build)"
	case "RULE_SUBJECT_COMPONENT_MISSING":
		action = "the project is missing from the input: declare it with its current and proposed version in the input file"
	case ReasonKRowNotSelected:
		action = "this row does not describe the proposed state; no action is needed for this row"
	default:
		action = "no window answer for this change; leave it unknown"
	}
	return boundedAction(action, "no window answer for this change; leave it unknown")
}

func kubernetesMissingAction(side string) string {
	return boundedAction(fmt.Sprintf("the Kubernetes version is missing from the input: declare %s as X.Y.Z on the %s side", kubernetesComponent, side),
		"the Kubernetes version is missing from the input: declare it in the input file")
}

// answerKubernetesWindow computes the answer for one component. usable marks
// the rows whose evidence is current.
func answerKubernetesWindow(input inputDocument, rules []rule, usable []bool, component string) windowAnswer {
	unknown := func(reason, action string) windowAnswer {
		return windowAnswer{status: "UNKNOWN", reason: reason, action: action, selected: -1}
	}
	current, currentFound := findComponent(input, "current", component)
	proposed, proposedFound := findComponent(input, "proposed", component)
	if !currentFound || !proposedFound {
		return unknown("RULE_SUBJECT_COMPONENT_MISSING", windowAction("RULE_SUBJECT_COMPONENT_MISSING", ""))
	}
	if current.Chart != nil || proposed.Chart != nil {
		return unknown(ReasonAppVersionNotDeclared, chartSubjectAction(transition{}))
	}
	if !plainDistribution(current.Distribution) || !plainDistribution(proposed.Distribution) {
		return unknown(ReasonDependencyVersionNotComparable, windowAction(ReasonDependencyVersionNotComparable, ""))
	}
	// A project version is compared as a plain X.Y.Z only: a pre-release or
	// any other shape is not placed in a patch range.
	if _, plain := parseVersion(current.Version); !plain {
		return unknown(ReasonDependencyVersionNotComparable, windowAction(ReasonDependencyVersionNotComparable, ""))
	}
	if _, plain := parseVersion(proposed.Version); !plain {
		return unknown(ReasonDependencyVersionNotComparable, windowAction(ReasonDependencyVersionNotComparable, ""))
	}
	kubernetesProposed, found := findComponent(input, "proposed", kubernetesComponent)
	if !found {
		return unknown("RULE_DEPENDENCY_COMPONENT_MISSING", kubernetesMissingAction("proposed"))
	}
	if !strictKubernetes(kubernetesProposed) {
		return unknown(ReasonDependencyVersionNotComparable, windowAction(ReasonDependencyVersionNotComparable, ""))
	}
	proposedRow, rowReason := windowRowFor(rules, component, proposed.Version)
	if proposedRow < 0 {
		answer := unknown(rowReason, windowAction(rowReason, ""))
		answer.proposedProject, answer.proposedKubernetes = proposed.Version, kubernetesProposed.Version
		return answer
	}
	selected := windowAnswer{status: "UNKNOWN", reason: ReasonKOrderEvidenceUnusable, action: windowAction(ReasonKOrderEvidenceUnusable, ""), selected: proposedRow, proposedProject: proposed.Version, proposedKubernetes: kubernetesProposed.Version}
	if !usable[proposedRow] {
		// The row's own claim carries its evidence reason.
		return selected
	}
	window := rules[proposedRow].Window
	endpoint := evaluateWindowPoint(window, kubernetesProposed.Version)

	// Current state: context only, never the answer for the change.
	kubernetesCurrent, kubernetesCurrentFound := findComponent(input, "current", kubernetesComponent)
	currentRow, currentReason := windowRowFor(rules, component, current.Version)
	state := &KubernetesWindowState{Project: current.Version}
	currentPoint := windowPoint{"UNKNOWN", currentReason}
	switch {
	case !kubernetesCurrentFound:
		currentPoint = windowPoint{"UNKNOWN", "RULE_DEPENDENCY_COMPONENT_MISSING"}
	case !strictKubernetes(kubernetesCurrent):
		state.Kubernetes = kubernetesCurrent.Version
		currentPoint = windowPoint{"UNKNOWN", ReasonDependencyVersionNotComparable}
	default:
		state.Kubernetes = kubernetesCurrent.Version
		if currentRow >= 0 {
			if usable[currentRow] {
				currentPoint = evaluateWindowPoint(rules[currentRow].Window, kubernetesCurrent.Version)
			} else {
				currentPoint = windowPoint{"UNKNOWN", ReasonKOrderEvidenceUnusable}
			}
		}
	}
	state.Status, state.ReasonCode = currentPoint.status, currentPoint.reason
	selected.current = state

	answer := func(point windowPoint, ordering string) windowAnswer {
		selected.status, selected.reason, selected.action, selected.ordering = point.status, point.reason, windowAction(point.reason, window.StatementKind), ordering
		if point.status != StatusWithinStatedWindow {
			// An order is stated only for an answer that is inside a window.
			selected.ordering = ""
		}
		return selected
	}

	// The proposed state is the answer. When it is not inside the window, that
	// answer stands: no mixed state can improve it, and none may mask it.
	if endpoint.status != StatusWithinStatedWindow {
		return answer(endpoint, "")
	}

	// A change that moves to another row (another project line, or another
	// patch range of the same line) and moves the Kubernetes minor too needs
	// an order in which each step stays inside a stated window.
	if currentRow != proposedRow {
		switch {
		case !kubernetesCurrentFound:
			missing := answer(windowPoint{"UNKNOWN", "RULE_DEPENDENCY_COMPONENT_MISSING"}, "")
			missing.action = kubernetesMissingAction("current")
			return missing
		case !strictKubernetes(kubernetesCurrent):
			return answer(windowPoint{"UNKNOWN", ReasonDependencyVersionNotComparable}, "")
		}
		if majorMinor(kubernetesCurrent.Version) != majorMinor(kubernetesProposed.Version) {
			// Mixed states: the project moves first (the proposed row on the
			// current Kubernetes), or Kubernetes moves first (the current row
			// on the proposed Kubernetes).
			projectFirst := evaluateWindowPoint(window, kubernetesCurrent.Version)
			kubernetesFirst := currentPoint
			if currentRow >= 0 && usable[currentRow] {
				kubernetesFirst = evaluateWindowPoint(rules[currentRow].Window, kubernetesProposed.Version)
			}
			projectOK, kubernetesOK := projectFirst.status == StatusWithinStatedWindow, kubernetesFirst.status == StatusWithinStatedWindow
			switch {
			case projectOK && kubernetesOK:
				return answer(endpoint, WindowOrderEither)
			case projectOK:
				return answer(endpoint, WindowOrderProjectFirst)
			case kubernetesOK:
				return answer(endpoint, WindowOrderKubernetesFirst)
			case !projectFirst.decided():
				return answer(projectFirst, "")
			case !kubernetesFirst.decided():
				return answer(kubernetesFirst, "")
			}
			return answer(windowPoint{"UNKNOWN", ReasonKNoCommonOrder}, "")
		}
	}
	return answer(endpoint, "")
}

// kubernetesFreshClaim opens a window claim and applies the evidence checks
// every rule shares. usable is false when the claim already holds its final
// UNKNOWN.
func kubernetesFreshClaim(r rule, now time.Time) (Claim, bool) {
	claim, usable := freshClaim(r, now)
	claim.KubernetesWindow = &KubernetesWindowMatch{
		Role: WindowRoleWithheld, StatementKind: r.Window.StatementKind, Line: r.Subject.Line, PatchFrom: r.Subject.PatchFrom, PatchTo: r.Subject.PatchTo,
		KMin: r.Window.KMin, KMax: r.Window.KMax,
	}
	return claim, usable
}

// evaluateKubernetesWindowRules decides every rule of a window document. The
// answer for a component is computed once and carried by the one row that
// states the proposed version; every other row of the component says it was
// not selected.
func evaluateKubernetesWindowRules(input inputDocument, rules []rule, now time.Time) []Claim {
	claims := make([]Claim, len(rules))
	usable := make([]bool, len(rules))
	for index, r := range rules {
		claims[index], usable[index] = kubernetesFreshClaim(r, now)
	}
	answers := make(map[string]windowAnswer)
	for index, r := range rules {
		if !usable[index] {
			continue
		}
		answer, done := answers[r.Subject.Component]
		if !done {
			answer = answerKubernetesWindow(input, rules, usable, r.Subject.Component)
			answers[r.Subject.Component] = answer
		}
		claim := claims[index]
		match := claim.KubernetesWindow
		switch {
		case answer.selected == index:
			claim.Status, claim.ReasonCode, claim.NextAction = answer.status, answer.reason, answer.action
			match.Role, match.ProposedProject, match.ProposedKubernetes, match.CurrentState, match.Ordering = WindowRoleAnswer, answer.proposedProject, answer.proposedKubernetes, answer.current, answer.ordering
		case answer.selected >= 0:
			claim.Status, claim.ReasonCode, claim.NextAction = "UNKNOWN", ReasonKRowNotSelected, windowAction(ReasonKRowNotSelected, "")
			match.Role = WindowRoleNotSelected
		default:
			claim.Status, claim.ReasonCode, claim.NextAction = answer.status, answer.reason, answer.action
		}
		claims[index] = claim
	}
	return claims
}

// ---------------------------------------------------------------------------
// Report wording.

// kubernetesWindowKindPhrase is how a statement kind reads in a report. The
// bare word for a project's own CI never appears: it belongs to Prufyx's own
// reproduced tests.
func kubernetesWindowKindPhrase(kind string) string {
	switch kind {
	case WindowKindUpstreamTested:
		return "upstream CI ran on these versions"
	case WindowKindRequired:
		return "upstream requires at least"
	}
	return "upstream states support"
}

func windowLine(text string) string {
	line := text + " [" + KubernetesWindowLabel + "]"
	if len(line) <= maxStringBytes {
		return line
	}
	return "window statement shown in short form [" + KubernetesWindowLabel + "]"
}

func windowStateText(state *KubernetesWindowState) string {
	text := "current state: " + state.Project
	if state.Kubernetes != "" {
		text += " on Kubernetes " + state.Kubernetes
	}
	return text + ": " + windowStatusWord(state.Status, state.ReasonCode)
}

func windowStatusWord(status, reason string) string {
	switch status {
	case StatusWithinStatedWindow:
		return "inside the stated window"
	case StatusUnsupported:
		return "below the documented minimum"
	}
	return "not decided (" + reason + ")"
}

// KubernetesWindowLines is the human statement of a window claim. ok is false
// for every other claim, whose human output is unchanged. A row that is not
// the answer for the proposed state prints nothing. Every line ends with the
// window label, says "upstream", and never says the change is safe or
// verified.
func (c Claim) KubernetesWindowLines() (lines []string, ok bool) {
	if !c.IsKubernetesWindow() || c.KubernetesWindow == nil {
		return nil, false
	}
	match := c.KubernetesWindow
	if match.Role == WindowRoleNotSelected {
		return nil, true
	}
	head := "kubernetes window " + match.Line + ": " + windowStatusWord(c.Status, c.ReasonCode)
	if c.Status == StatusWithinStatedWindow || c.Status == StatusUnsupported {
		head = "kubernetes window " + match.Line + ": " + kubernetesWindowKindPhrase(match.StatementKind) + " " + match.windowRange() + "; proposed Kubernetes " + match.ProposedKubernetes + " is " + windowStatusWord(c.Status, c.ReasonCode)
	}
	lines = append(lines, windowLine(head+" ("+c.ReasonCode+")"))
	if match.CurrentState != nil {
		lines = append(lines, windowLine(windowStateText(match.CurrentState)))
	}
	switch match.Ordering {
	case WindowOrderKubernetesFirst:
		lines = append(lines, windowLine("order: the upstream-stated windows allow this order: Kubernetes first, then the project"))
	case WindowOrderProjectFirst:
		lines = append(lines, windowLine("order: the upstream-stated windows allow this order: the project first, then Kubernetes"))
	case WindowOrderEither:
		lines = append(lines, windowLine("order: the upstream-stated windows allow either order"))
	}
	return append(lines, windowLine("next: "+c.NextAction)), true
}

func (m *KubernetesWindowMatch) windowRange() string {
	switch {
	case m.KMin != "" && m.KMax != "":
		return m.KMin + " to " + m.KMax
	case m.KMin != "":
		return "from " + m.KMin
	}
	return "up to " + m.KMax
}

// ---------------------------------------------------------------------------
// Scope, aggregate and report validation.

// kubernetesNotEvaluated lists a window claim in the scope block. A window
// claim is never evaluated: it is applicable and not verified, not applicable
// (another row answers), or undetermined.
func kubernetesNotEvaluated(ruleID string, claim Claim) NotEvaluatedRule {
	switch {
	case claim.Status == StatusWithinStatedWindow || claim.Status == StatusUnsupported:
		return NotEvaluatedRule{RuleID: ruleID, Applicability: ApplicabilityApplicable, ReasonCode: claim.ReasonCode}
	case claim.Status == "UNKNOWN" && claim.ReasonCode == ReasonKRowNotSelected:
		return NotEvaluatedRule{RuleID: ruleID, Applicability: ApplicabilityNotApplicable, ReasonCode: claim.ReasonCode}
	}
	return NotEvaluatedRule{RuleID: ruleID, Applicability: ApplicabilityUndetermined, ReasonCode: claim.ReasonCode}
}

// deriveKubernetesAssessment is the aggregate of a window report: always
// UNKNOWN. The unresolved reason names the most specific gap.
func deriveKubernetesAssessment(scope *ScopeCompleteness, claims []Claim) (string, string, error) {
	byID := make(map[string]Claim, len(claims))
	for _, claim := range claims {
		byID[claim.RuleID] = claim
	}
	unsupported, undetermined := false, false
	for _, component := range scope.Components {
		if len(component.EvaluatedRuleIDs) != 0 {
			return "", "", ErrIntegrity
		}
		for _, skipped := range component.NotEvaluated {
			claim, found := byID[skipped.RuleID]
			if !found || kubernetesNotEvaluated(skipped.RuleID, claim) != skipped {
				return "", "", ErrIntegrity
			}
			switch skipped.Applicability {
			case ApplicabilityUndetermined:
				undetermined = true
			case ApplicabilityApplicable:
				unsupported = unsupported || claim.Status == StatusUnsupported
			}
		}
	}
	// No completeness is claimed, so a component without an attestation (the
	// Kubernetes component itself never has one) changes nothing here.
	switch {
	case unsupported:
		return AssessmentUnknown, UnresolvedUnsupportedCombination, nil
	case undetermined:
		return AssessmentUnknown, unresolvedApplicability, nil
	}
	return AssessmentUnknown, UnresolvedKubernetesWindowNotVerified, nil
}

// validKubernetesScopeBlock checks the scope block of a window report: no
// evaluated rule, never resolved, and every window claim of a declared
// component listed exactly once as the claim itself dictates.
func validKubernetesScopeBlock(scope *ScopeCompleteness, claims []Claim) bool {
	if scope.Resolved || scope.NoticeRules != 0 || scope.LeadRules != 0 {
		return false
	}
	known := make(map[string]Claim, len(claims))
	for _, claim := range claims {
		known[claim.RuleID] = claim
	}
	referenced := make(map[string]struct{}, len(claims))
	for index, component := range scope.Components {
		if !componentRE.MatchString(component.Component) || (index > 0 && scope.Components[index-1].Component >= component.Component) || component.Chart != nil || len(component.EvaluatedRuleIDs) != 0 {
			return false
		}
		if !validSideVersion(component.Component, component.From) || !validSideVersion(component.Component, component.To) {
			return false
		}
		for position, skipped := range component.NotEvaluated {
			claim, found := known[skipped.RuleID]
			if !found || position > 0 && component.NotEvaluated[position-1].RuleID >= skipped.RuleID || claim.KubernetesWindow == nil || kubernetesNotEvaluated(skipped.RuleID, claim) != skipped {
				return false
			}
			if _, duplicate := referenced[skipped.RuleID]; duplicate {
				return false
			}
			referenced[skipped.RuleID] = struct{}{}
		}
	}
	return len(referenced)+scope.OutOfScopeRules == len(claims)
}

// validKubernetesWindowClaims binds the window semantics to the window
// contract. Under it every claim is a window claim whose status is
// WITHIN_STATED_WINDOW, UNSUPPORTED or UNKNOWN, with a reason from the closed
// set; outside it no claim is a window claim, carries a window status, or
// carries a window reason code.
func validKubernetesWindowClaims(report Report) bool {
	contract := report.EngineContractDigest == engineContractDigestKubernetesWindow()
	if contract && report.Assessment != AssessmentUnknown {
		return false
	}
	for _, claim := range report.Claims {
		window := claim.IsKubernetesWindow() || claim.KubernetesWindow != nil || claim.Status == StatusWithinStatedWindow
		if !contract {
			if window || reservedKubernetesWindowReason(claim.ReasonCode) {
				return false
			}
			continue
		}
		match := claim.KubernetesWindow
		if !claim.IsKubernetesWindow() || match == nil || claim.Severity != "" || claim.SubjectMatch != nil || claim.CrossingMatch != nil || claim.MatchedMembers != nil || claim.MissingMembers != nil || claim.CoveringRuleID != "" || claim.EvidenceFreshness == FreshnessPinned {
			return false
		}
		if !validWindowMatch(match) {
			return false
		}
		switch claim.Status {
		case StatusWithinStatedWindow:
			if claim.ReasonCode != ReasonKWithinWindow || claim.EvidenceFreshness != "current" || match.Role != WindowRoleAnswer || match.KMin == "" || match.KMax == "" || match.StatementKind == WindowKindRequired {
				return false
			}
			if placement, ok := windowPlacement(match); !ok || placement != windowInside {
				return false
			}
		case StatusUnsupported:
			if claim.ReasonCode != ReasonKBelowMin || claim.EvidenceFreshness != "current" || match.Role != WindowRoleAnswer || match.StatementKind == WindowKindUpstreamTested || match.KMin == "" {
				return false
			}
			if placement, ok := windowPlacement(match); !ok || placement != windowBelow {
				return false
			}
		case "UNKNOWN":
			if !validWindowUnknownReason(claim.ReasonCode) || claim.ReasonCode == ReasonKWithinWindow || claim.ReasonCode == ReasonKBelowMin {
				return false
			}
			if (claim.ReasonCode == ReasonKRowNotSelected) != (match.Role == WindowRoleNotSelected) {
				return false
			}
		default:
			return false
		}
		if match.Role != WindowRoleAnswer && (match.CurrentState != nil || match.Ordering != "") {
			return false
		}
	}
	return true
}

const (
	windowBelow  = -1
	windowInside = 0
	windowAbove  = 1
)

// windowPlacement re-derives from the claim's own stated bounds where the
// proposed Kubernetes version lies. ok is false when it cannot be derived.
func windowPlacement(match *KubernetesWindowMatch) (int, bool) {
	if _, plain := parseVersion(match.ProposedKubernetes); !plain || match.KMin == "" {
		return 0, false
	}
	line := majorMinor(match.ProposedKubernetes)
	order, ok := compareWindowLines(line, match.KMin)
	if !ok {
		return 0, false
	}
	if order < 0 {
		return windowBelow, true
	}
	if match.KMax == "" {
		return windowInside, true
	}
	order, ok = compareWindowLines(line, match.KMax)
	if !ok {
		return 0, false
	}
	if order > 0 {
		return windowAbove, true
	}
	return windowInside, true
}

func validWindowUnknownReason(reason string) bool {
	switch reason {
	case ReasonKAboveMax, ReasonKBelowTestedRange, ReasonKLineNotStated, ReasonKPatchNotStated, ReasonKMaxNotStated, ReasonKMinNotStated,
		ReasonKNoCommonOrder, ReasonKOrderEvidenceUnusable, ReasonKRowNotSelected,
		"RULE_EVIDENCE_WITHDRAWN", "RULE_EVIDENCE_CLOCK_BEFORE_REVIEW", "RULE_EVIDENCE_STALE",
		"RULE_SUBJECT_COMPONENT_MISSING", "RULE_DEPENDENCY_COMPONENT_MISSING", ReasonDependencyVersionNotComparable, ReasonAppVersionNotDeclared:
		return true
	}
	return false
}

func validWindowMatch(match *KubernetesWindowMatch) bool {
	switch match.StatementKind {
	case WindowKindSupported, WindowKindUpstreamTested, WindowKindRequired:
	default:
		return false
	}
	switch match.Role {
	case WindowRoleAnswer, WindowRoleNotSelected, WindowRoleWithheld:
	default:
		return false
	}
	if !windowLineRE.MatchString(match.Line) || !validVersion(match.PatchFrom) || majorMinor(match.PatchFrom) != match.Line || match.PatchTo != "" && (!validVersion(match.PatchTo) || majorMinor(match.PatchTo) != match.Line) {
		return false
	}
	for _, bound := range []string{match.KMin, match.KMax} {
		if bound != "" && !windowLineRE.MatchString(bound) {
			return false
		}
	}
	switch match.Ordering {
	case "", WindowOrderKubernetesFirst, WindowOrderProjectFirst, WindowOrderEither:
	default:
		return false
	}
	if state := match.CurrentState; state != nil {
		if !validVersion(state.Project) || state.Kubernetes != "" && !validSideVersion(kubernetesComponent, state.Kubernetes) || !reasonRE.MatchString(state.ReasonCode) {
			return false
		}
		if state.Status != StatusWithinStatedWindow && state.Status != StatusUnsupported && state.Status != "UNKNOWN" {
			return false
		}
	}
	if match.ProposedProject != "" && !validVersion(match.ProposedProject) || match.ProposedKubernetes != "" && !validSideVersion(kubernetesComponent, match.ProposedKubernetes) {
		return false
	}
	return true
}

// validateKubernetesWindowShape is the exact-key gate of a window object and
// its quotes: no aliases, nulls, empty bounds or untyped arrays.
func validateKubernetesWindowShape(raw json.RawMessage) error {
	window, err := exactObject(raw, []string{"statementKind", "quote"}, []string{"kMin", "kMax", "headerQuote"})
	if err != nil {
		return err
	}
	for _, key := range []string{"statementKind", "kMin", "kMax"} {
		if value, ok := window[key]; ok {
			var text string
			if json.Unmarshal(value, &text) != nil || text == "" {
				return ErrInvalid
			}
		}
	}
	if err := validateWindowQuoteShape(window["quote"]); err != nil {
		return err
	}
	if header, ok := window["headerQuote"]; ok {
		return validateWindowQuoteShape(header)
	}
	return nil
}

func validateWindowQuoteShape(raw json.RawMessage) error {
	quote, err := exactObject(raw, []string{"sourceId", "lines"}, nil)
	if err != nil {
		return err
	}
	var sourceID string
	if json.Unmarshal(quote["sourceId"], &sourceID) != nil {
		return ErrInvalid
	}
	lines, err := exactArray(quote["lines"])
	if err != nil || len(lines) == 0 || len(lines) > maxWindowQuoteLines {
		return ErrInvalid
	}
	for _, line := range lines {
		var text string
		if json.Unmarshal(line, &text) != nil {
			return ErrInvalid
		}
	}
	return nil
}
