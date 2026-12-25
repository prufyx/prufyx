// SPDX-License-Identifier: AGPL-3.0-only

// Package scanreport holds the scan report: its types, its deterministic
// order, the verdict and headline, the message catalog that is the only
// source of English text in a report (rule titles and fixes come from rule
// data), and the human and JSON renderers.
//
// The package decides nothing about upgrades. It derives the verdict from
// what the caller assembled, and it can only make the verdict stricter: a
// report reaches SCOPE_COMPLETE_PASS only when it carries no finding and no
// gap, and every planned hop of every path is COVERED.
package scanreport

import (
	"cmp"
	"math"
	"slices"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/providerfacts"
)

// Schema is the report schema.
const Schema = "prufyx.io/scan-report/v1alpha1"

// Verdicts.
const (
	VerdictBlocked = "BLOCKED"
	VerdictUnknown = "UNKNOWN"
	VerdictPass    = "SCOPE_COMPLETE_PASS"
)

// Hop statuses.
const (
	HopBlocked = "BLOCKED"
	HopCovered = "COVERED"
	HopPartial = "PARTIAL"
	HopNoData  = "NO_DATA"
)

// Exit codes of a finished scan.
const (
	ExitPass    = 0
	ExitBlocked = 10
	ExitUnknown = 11
)

// Report is one scan.
type Report struct {
	Schema    string      `json:"schema"`
	Verdict   string      `json:"verdict"`
	Headline  string      `json:"headline"`
	Summary   Summary     `json:"summary"`
	Inventory []Component `json:"inventory"`
	Paths     []Path      `json:"paths"`
	Findings  []Finding   `json:"findings"`
	Gaps      []Gap       `json:"gaps"`
	Passes    []Pass      `json:"passes"`
	// Notices are one-way changes: informational, never part of the
	// verdict, the headline, the exit code or any count but their own.
	Notices []Notice `json:"notices"`
	// Leads are unverified readings: informational, never part of the
	// verdict, like notices.
	Leads []Lead `json:"leads"`
	// Unsupported are combinations outside a documented support range:
	// never a blocker, never a pass; each keeps its hop undecided.
	Unsupported []Unsupported `json:"unsupported"`
	// Provider holds the advisory provider facts for a declared provider
	// distribution. It is never part of the verdict, the headline, the exit
	// code or any count: it can only add information.
	Provider *providerfacts.Section `json:"provider,omitempty"`
	// TrustPolicy is present only when the trust policy left out a rule
	// that applies to the upgrade.
	TrustPolicy *TrustPolicy `json:"trustPolicy,omitempty"`
	// Omitted lists every document or file that was seen but not
	// evaluated, with the reason.
	Omitted []Omitted `json:"omitted"`
	// CustomResources lists every custom resource of the input (an object
	// outside the Kubernetes API groups): evaluated, or not evaluated with a
	// typed reason and the next bounded action. It never carries a pass and
	// is never part of the verdict, the headline or the exit code.
	CustomResources []CustomResource `json:"customResources,omitempty"`
	// Omissions are standing statements of what a scan never checks.
	Omissions []string `json:"omissions"`
	// Notes are informational lines about the input (permission notice).
	Notes      []string   `json:"notes"`
	Provenance Provenance `json:"provenance"`
	// Anchor is the display path of the first input file. It is not part of
	// the JSON report: SARIF uses it as the location of results that belong
	// to the whole scan (gaps), because code scanning shows only results that
	// have a location. Redact replaces it with its digest.
	Anchor string `json:"-"`
}

// Summary counts the report's content.
type Summary struct {
	Blockers           int `json:"blockers"`
	Gaps               int `json:"gaps"`
	Passes             int `json:"passes"`
	ComponentsDetected int `json:"componentsDetected"`
	// ComponentsCovered is the old name of ComponentsWithRules, kept for one
	// release so that readers of the JSON report keep working. "Covered" only
	// ever meant "has rules", never "fully evaluated".
	ComponentsCovered int `json:"componentsCovered"`
	// ComponentsWithRules counts the detected components that scan has rules
	// for. A component with rules can still have undecided hops.
	ComponentsWithRules int `json:"componentsWithRules"`
	Hops                int `json:"hops"`
	DocumentsRead       int `json:"documentsRead"`
	DocumentsOmitted    int `json:"documentsOmitted"`
	// DocumentsAllowlistSkipped counts directory entries skipped by name
	// because they cannot carry a Kubernetes object; they are not gaps.
	DocumentsAllowlistSkipped int `json:"documentsAllowlistSkipped,omitempty"`
	// UnrenderedDocuments counts the documents and files dropped for template
	// syntax that no check read; they keep exit 11 under --fail-on blocked.
	// Partly read ones (Omitted.PartlyRead) are not counted. Every template
	// drop, counted or not, keeps the verdict from PASS.
	UnrenderedDocuments int `json:"unrenderedDocuments,omitempty"`
	Notices             int `json:"notices"`
	Leads               int `json:"leads"`
	Unsupported         int `json:"unsupported"`
	// NothingChecked is true on an UNKNOWN report when nothing of the input
	// was read or checked; --fail-on blocked then keeps exit 11. The caller
	// sets it before Finalize, which clears it on any other verdict.
	NothingChecked bool `json:"nothingChecked,omitempty"`
}

// Component is one component named by a version declaration.
type Component struct {
	Name          string `json:"name"`
	Component     string `json:"component,omitempty"`
	Current       string `json:"current,omitempty"`
	CurrentSource string `json:"currentSource,omitempty"`
	Target        string `json:"target,omitempty"`
	TargetSource  string `json:"targetSource,omitempty"`
	// Catalog is "community" for a project of the community catalog (a
	// project outside the embedded CNCF landscape catalog) and absent for a
	// CNCF project.
	Catalog string `json:"catalog,omitempty"`
	// Chart names the chart when the versions are chart versions of a
	// declared chart hop; absent for application versions.
	Chart string `json:"chart,omitempty"`
	// Covered is true when scan evaluates this component.
	Covered bool `json:"covered"`
	// VersionStage is "prerelease" when the current or target version is a
	// pre-release; absent for a release. A pre-release is never passed.
	VersionStage string `json:"versionStage,omitempty"`
}

// VersionStagePreRelease is the VersionStage of a pre-release version.
const VersionStagePreRelease = "prerelease"

// Path is the planned upgrade of one component.
type Path struct {
	Component string `json:"component"`
	From      string `json:"from"`
	To        string `json:"to"`
	// Policy is the reviewed path policy the plan follows, empty when none.
	Policy string `json:"policy"`
	Hops   []Hop  `json:"hops"`
	// Gap names why no plan exists; Hops is then empty.
	Gap string `json:"gap,omitempty"`
	// ServedList is the served-API list of the target line that a
	// SCOPE_COMPLETE_PASS relied on; it is present only in a PASS report.
	ServedList *ServedList `json:"servedList,omitempty"`
	// Chart is present for a declared chart hop: From and To are then chart
	// versions of this chart, never application versions.
	Chart *PathChart `json:"chart,omitempty"`
	// Jump is the composed answer for a path of several minor lines. It is
	// informational: the verdict and the exit code never read it.
	Jump *Jump `json:"jump,omitempty"`
}

// PathChart describes a chart path: the chart, and what the scan read of
// the values supplied for it. PathsRead counts the key paths of the merged
// values (null values left out); the values-path set holds only the paths
// the rules name (UniverseSize distinct members), and Members of them were
// present. Unnamed counts paths too long to be a set member, which no rule
// can name. Complete is whether the set was declared complete.
type PathChart struct {
	Name         string `json:"name"`
	Source       string `json:"source"`
	PathsRead    int    `json:"pathsRead"`
	Unnamed      int    `json:"unnamed"`
	UniverseSize int    `json:"universeSize"`
	Members      int    `json:"members"`
	Complete     bool   `json:"complete"`
}

// ServedList names the served-API list a scan relied on: its line, basis,
// freshness and validity, and the digest of the exact set of pairs it held
// ("sha256:" over the sorted pairs, one per line).
type ServedList struct {
	Line       string `json:"line"`
	Basis      string `json:"basis"`
	Freshness  string `json:"freshness"`
	ValidUntil string `json:"validUntil,omitempty"`
	// Partial is true when the list covers stable (GA) versions only.
	Partial bool   `json:"partial,omitempty"`
	Digest  string `json:"digest"`
}

// Endpoint is an exact version or a whole release line.
type Endpoint struct {
	Version string `json:"version,omitempty"`
	Line    string `json:"line,omitempty"`
}

// String is the version or the line.
func (e Endpoint) String() string {
	if e.Version != "" {
		return e.Version
	}
	return e.Line
}

// Hop is one evaluated hop of a path.
type Hop struct {
	Index  int      `json:"index"`
	From   Endpoint `json:"from"`
	To     Endpoint `json:"to"`
	Status string   `json:"status"`
	// InputDigest is the digest of the engine input evaluated for the hop.
	InputDigest string `json:"inputDigest,omitempty"`
	// EngineContractDigest is the engine contract the hop's rules were
	// evaluated under. It depends on the features of the selected rules
	// (for example a one-way notice or a lead), so it can differ between
	// hops and between knowledge revisions without any change of verdict.
	EngineContractDigest string       `json:"engineContractDigest,omitempty"`
	Attestation          *Attestation `json:"attestation,omitempty"`
	// Families are the fact families decided on this hop by a line review
	// of the target line, for a component that is otherwise not
	// evaluated. A family result never makes the hop COVERED.
	Families []FamilyResult `json:"families,omitempty"`
	// PatchStep is present on a patch upgrade inside one reviewed release
	// line. It is no family result: it judges no manifest and never makes the
	// hop COVERED.
	PatchStep *PatchStep `json:"patchStep,omitempty"`
	// Reasons are the gap reasons that keep the hop from COVERED.
	Reasons []string `json:"reasons,omitempty"`
}

// Family result statuses.
const (
	FamilyPass    = "PASS"
	FamilyBlocked = "BLOCKED"
)

// FamilyResult is the decided result of one fact family on one hop: the
// current line review of the target line lists every rule the knowledge
// holds for the family on that line, the review read both exact releases
// of the hop, the manifests' set for the family is complete, and every
// listed rule decided the hop. PASS means no listed rule blocks; it holds
// within Scope only, never for the component or the upgrade.
type FamilyResult struct {
	Family string `json:"family"`
	Line   string `json:"line"`
	Status string `json:"status"`
	// Basis is the evidence basis of the line review.
	Basis string `json:"basis"`
	// Scope is the family's compiled statement of what it covers and
	// what it does not.
	Scope string `json:"scope"`
}

// PatchStep is what the review of a release line says about two of its own
// releases: the custom-resource versions served at the earlier one are served
// at the later one, within Statement's words only.
type PatchStep struct {
	Family string `json:"family"`
	Line   string `json:"line"`
	// Basis is the evidence basis of the line review.
	Basis     string `json:"basis"`
	Statement string `json:"statement"`
}

// Attestation is the line review a hop relied on, or found not current.
type Attestation struct {
	Line       string `json:"line"`
	Family     string `json:"family"`
	Basis      string `json:"basis"`
	Freshness  string `json:"freshness"`
	ValidUntil string `json:"validUntil"`
}

// HopRef names a hop of a component's path. WholeUpgrade marks the
// end-to-end transition from the current version to the target, evaluated
// besides the hops for rules that span several lines.
type HopRef struct {
	Index        int    `json:"index"`
	From         string `json:"from"`
	To           string `json:"to"`
	WholeUpgrade bool   `json:"wholeUpgrade,omitempty"`
	// Chart names the chart when From and To are chart versions.
	Chart string `json:"chart,omitempty"`
}

// order sorts hops by index; the whole upgrade sorts after every hop.
func (h HopRef) order() int {
	if h.WholeUpgrade {
		return math.MaxInt
	}
	return h.Index
}

// Finding is one decided blocker, reported once at the first hop where it
// blocks.
type Finding struct {
	RuleID    string   `json:"ruleId"`
	Component string   `json:"component"`
	Hop       HopRef   `json:"hop"`
	AlsoAt    []HopRef `json:"alsoAt,omitempty"`
	Title     string   `json:"title"`
	Fix       string   `json:"fix"`
	// Match is how the rule matched: "anchor" (its reviewed pair), "range"
	// (inside its reviewed range) or "crossing" (the hop crosses the rule's
	// reviewed removal release; a crossing only blocks).
	Match string `json:"match"`
	// Crossing discloses a crossing match: the reviewed anchor pair, the
	// removal release the hop crosses and the exclusive bound the crossing is
	// reviewed to. Present exactly when Match is "crossing".
	Crossing *constraintengine.CrossingMatch `json:"crossing,omitempty"`
	// CrossedLine discloses a finding on a hop that skips release lines:
	// the rule decided the step of the hop that enters that line, which
	// every upgrade over the hop takes. Absent otherwise. When present,
	// Match and the evidence (the rule's range, or its crossing) describe
	// that step, not the hop the finding is attached to, and InputDigest /
	// EngineContractDigest of the step are the ones in CrossedLine.
	CrossedLine *CrossedLine `json:"crossedLine,omitempty"`
	Locations   []Location   `json:"locations"`
	// DeclaredEvidence labels a finding that rests on declared, not observed,
	// input; it stands where locations would be. Absent otherwise.
	DeclaredEvidence string `json:"declaredEvidence,omitempty"`
	// Computed is a line scan itself generated for the finding (for example
	// the exact declared and minimum versions). It is never part of the
	// rule's title or fix, and it says so. Absent otherwise.
	Computed string `json:"computed,omitempty"`
	// Keys are the Helm values keys a chart values rule found: required
	// keys the supplied values do not set, or refused keys they set, as
	// values-path set members. Absent for every other finding.
	Keys       []string                          `json:"keys,omitempty"`
	Basis      string                            `json:"basis"`
	Extractor  string                            `json:"extractor,omitempty"`
	Citations  []constraintengine.SourceEvidence `json:"citations"`
	RuleDigest string                            `json:"ruleDigest"`
}

// CrossedLine is the step a rule decided for a hop that skips release
// lines: From -> To enters Line. From and To are an exact version of the
// hop's ends or a whole release line in between. InputDigest is the digest
// of the engine input evaluated for the step and EngineContractDigest the
// digest of the engine contract it was evaluated under. A bare line in From
// or To (such as "1.25") is evaluated at M.m.0 in the engine input.
type CrossedLine struct {
	Line                 string `json:"line"`
	From                 string `json:"from"`
	To                   string `json:"to"`
	InputDigest          string `json:"inputDigest"`
	EngineContractDigest string `json:"engineContractDigest"`
}

// Location is one object that made a finding true. It never holds values.
type Location struct {
	File      string `json:"file"`
	Document  int    `json:"document"`
	Item      int    `json:"item"`
	Line      int    `json:"line,omitempty"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

// Gap is one reason the answer is not complete.
type Gap struct {
	Component string  `json:"component"`
	Hop       *HopRef `json:"hop,omitempty"`
	Reason    string  `json:"reason"`
	Detail    string  `json:"detail"`
	Action    string  `json:"action"`
}

// Pass is one decided PASS claim.
type Pass struct {
	RuleID    string `json:"ruleId"`
	Component string `json:"component"`
	Hop       HopRef `json:"hop"`
	// DeclaredEvidence labels a pass that rests on declared, not observed,
	// input. Absent otherwise.
	DeclaredEvidence string `json:"declaredEvidence,omitempty"`
}

// Notice is a one-way notice rule that applies to a hop: the reviewed
// transition cannot be rolled back. Established is false when the notice
// rule applies but could not be evaluated (Reason says why); the absence of a
// notice never says that a rollback is possible.
type Notice struct {
	RuleID      string                            `json:"ruleId"`
	Component   string                            `json:"component"`
	Hop         HopRef                            `json:"hop"`
	AlsoAt      []HopRef                          `json:"alsoAt,omitempty"`
	Established bool                              `json:"established"`
	Reason      string                            `json:"reason,omitempty"`
	Text        string                            `json:"text"`
	Basis       string                            `json:"basis"`
	Citations   []constraintengine.SourceEvidence `json:"citations"`
}

// Lead is an unverified lead rule that would block on a hop. It never
// blocks, never passes and never changes the answer.
type Lead struct {
	RuleID    string                            `json:"ruleId"`
	Component string                            `json:"component"`
	Hop       HopRef                            `json:"hop"`
	AlsoAt    []HopRef                          `json:"alsoAt,omitempty"`
	Text      string                            `json:"text"`
	Citations []constraintengine.SourceEvidence `json:"citations"`
}

// Unsupported is a support-range rule that finds the planned combination
// outside its documented support range on a hop.
type Unsupported struct {
	RuleID    string                            `json:"ruleId"`
	Component string                            `json:"component"`
	Hop       HopRef                            `json:"hop"`
	AlsoAt    []HopRef                          `json:"alsoAt,omitempty"`
	Reason    string                            `json:"reason"`
	Fix       string                            `json:"fix"`
	Basis     string                            `json:"basis"`
	Citations []constraintengine.SourceEvidence `json:"citations"`
}

// TrustPolicy discloses the evidence bases a scan evaluated and how many
// rules that apply to the upgrade it left out: verdict rules (so the answer
// cannot pass) and lead rules (which never take part).
type TrustPolicy struct {
	RequiredBasis     []string `json:"requiredBasis"`
	ExcludedRules     int      `json:"excludedRules"`
	ExcludedLeadRules int      `json:"excludedLeadRules,omitempty"`
}

// Omitted is one document or file that was seen and not evaluated.
type Omitted struct {
	File     string `json:"file"`
	Document int    `json:"document"`
	Item     int    `json:"item"`
	Line     int    `json:"line,omitempty"`
	Reason   string `json:"reason"`
	// APIVersion and Kind name a document dropped for template syntax, when
	// both are literal.
	APIVersion string `json:"apiVersion,omitempty"`
	Kind       string `json:"kind,omitempty"`
	// PartlyRead is true when the removed-API check read the document; nothing
	// else of it was checked.
	PartlyRead bool `json:"partlyRead,omitempty"`
}

// Reasons of omitted documents. The first two are template drops.
const (
	omittedTemplated   = "TEMPLATED"
	omittedUnparseable = "UNPARSEABLE"
	omittedNotShaped   = "NOT_KUBERNETES_SHAPED"
	omittedNestedList  = "NESTED_LIST"
	omittedListShape   = "LIST_SHAPE_UNRESOLVED"
)

// templateDropped reports a document or file dropped for template syntax.
func templateDropped(entry Omitted) bool {
	return entry.Reason == omittedTemplated || entry.Reason == omittedUnparseable
}

// unrendered counts the template drops that were not read. A partly read one
// (literal apiVersion and kind, read by the removed-API check) is not counted:
// it keeps the exit code under --fail-on blocked. It still never passes.
func unrendered(omitted []Omitted) int {
	n := 0
	for _, entry := range omitted {
		if templateDropped(entry) && !entry.PartlyRead {
			n++
		}
	}
	return n
}

// Custom resource states and typed reasons.
const (
	CRStatusEvaluated    = "EVALUATED"
	CRStatusNotEvaluated = "NOT_EVALUATED"
	// CRVerdictBlocked: a rule blocked on this object's group/version/Kind.
	CRVerdictBlocked = "BLOCKED"
	// CRVerdictNoFinding: the checks that ran found nothing for this object.
	// It is not a pass: only the served-version check ran.
	CRVerdictNoFinding = "NO_FINDING"

	// CRComponentVersionUnknown: the owning component has no from/to version.
	CRComponentVersionUnknown = "CR_COMPONENT_VERSION_UNKNOWN"
	// CRPairNotCovered: no reviewed rule decides this component pair.
	CRPairNotCovered = "CR_PAIR_NOT_COVERED"
	// CRKindNotInKnowledge: no reviewed table attributes this group/Kind to
	// exactly one component.
	CRKindNotInKnowledge = "CR_KIND_NOT_IN_KNOWLEDGE"
	// CRKindNotCoveredByRules: rules decided the pair, but none covers this
	// group and Kind.
	CRKindNotCoveredByRules = "CR_KIND_NOT_COVERED_BY_RULES"
)

// CustomResource is one custom resource of the input and what scan did with
// it.
type CustomResource struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Namespace  string `json:"namespace,omitempty"`
	Name       string `json:"name,omitempty"`
	File       string `json:"file"`
	Document   int    `json:"document"`
	Item       int    `json:"item"`
	Line       int    `json:"line,omitempty"`
	// Component is the project that owns the group, when exactly one does.
	Component string `json:"component,omitempty"`
	Status    string `json:"status"`
	// Verdict is set only when Status is EVALUATED.
	Verdict string `json:"verdict,omitempty"`
	// Reason is set only when Status is NOT_EVALUATED.
	Reason string `json:"reason,omitempty"`
	// Next is the next bounded action, or the scope of the check that ran.
	Next string `json:"next"`
}

// Provenance identifies everything the answer depends on.
type Provenance struct {
	EvaluatedAt          string                 `json:"evaluatedAt"`
	InputDigest          string                 `json:"inputDigest"`
	ConfigDigest         string                 `json:"configDigest,omitempty"`
	KnowledgeOrigin      string                 `json:"knowledgeOrigin"`
	KnowledgeRevision    string                 `json:"knowledgeRevision"`
	KnowledgeDigest      string                 `json:"knowledgeDigest"`
	EngineContractDigest string                 `json:"engineContractDigest"`
	NetworkUsed          bool                   `json:"networkUsed"`
	Build                buildidentity.Identity `json:"build"`
	// KnowledgeStore is set when the knowledge was selected from a verified
	// local knowledge database (--knowledge-db). KnowledgeRevision and
	// KnowledgeDigest then identify the selected target.
	KnowledgeStore *KnowledgeStore `json:"knowledgeStore,omitempty"`
	// KnowledgeSelection states how an automatic scan chose between the
	// local database and the embedded knowledge. It is absent when the
	// source was explicit (--knowledge-db, --now, supplied knowledge).
	KnowledgeSelection *KnowledgeSelection `json:"knowledgeSelection,omitempty"`
	// HelmValues identifies the values supplied for each declared chart hop.
	HelmValues []HelmValues `json:"helmValues,omitempty"`
	// KubeletVersions are the kubelet versions the caller declared; absent
	// when none were. They are declared, never observed.
	KubeletVersions *KubeletVersions `json:"kubeletVersions,omitempty"`
}

// KubeletVersions is the caller's declaration of the kubelet versions the
// skew rule was evaluated from. Source is "flag", "file" or "mixed". Observed
// is always false: scan never reads nodes.
type KubeletVersions struct {
	Minimum  string `json:"minimum"`
	Maximum  string `json:"maximum,omitempty"`
	Source   string `json:"source"`
	Observed bool   `json:"observed"`
}

// HelmValues identifies the values supplied for one declared chart: the
// files in precedence order with their digests, the number of --helm-set
// assignments, whether they were declared complete, and Digest, the
// "sha256:" of one line per source in order ("file <digest>" or
// "set <digest of the assignment text>"). Assignment text is never shown.
type HelmValues struct {
	Component string           `json:"component"`
	Chart     string           `json:"chart"`
	Source    string           `json:"source"`
	Digest    string           `json:"digest"`
	Files     []HelmValuesFile `json:"files"`
	Sets      int              `json:"sets"`
	Declared  bool             `json:"declaredComplete"`
}

// HelmValuesFile is one values file read for a chart.
type HelmValuesFile struct {
	File   string `json:"file"`
	Digest string `json:"digest"`
}

// KnowledgeStore identifies the knowledge database a scan read: where it is,
// its layout, the selected target and trust receipt, and each project
// target the scan opened from it.
type KnowledgeStore struct {
	Path               string                  `json:"path"`
	Layout             string                  `json:"layout"`
	TargetPath         string                  `json:"targetPath"`
	TrustReceiptDigest string                  `json:"trustReceiptDigest"`
	Purpose            string                  `json:"purpose"`
	ImportedVerifiedAt string                  `json:"importedVerifiedAt"`
	Projects           []KnowledgeStoreProject `json:"projects,omitempty"`
	// Compat is true when the database holds a feed of a later release read
	// in compat mode; UnreadableProjects are the projects it lists that this
	// prufyx does not know.
	Compat             bool     `json:"compat,omitempty"`
	UnreadableProjects []string `json:"unreadableProjects,omitempty"`
}

// KnowledgeSelection is the automatic choice of knowledge. Chosen is
// "embedded" or "local-db". Reason is "store-newer", "store-corrected",
// "store-older", "identical", "no-store", "forced", "store-expired", "store-too-new" or
// "store-trust-advanced" (the last three fall back to embedded). The
// evidence dates are the latest review dates compared (those of the project
// with older store evidence, for "store-older"), when a comparison was made.
type KnowledgeSelection struct {
	Chosen             string `json:"chosen"`
	Reason             string `json:"reason"`
	EmbeddedEvidenceAt string `json:"embeddedEvidenceAt,omitempty"`
	StoreEvidenceAt    string `json:"storeEvidenceAt,omitempty"`
}

// KnowledgeStoreProject is one project target opened from a per-project
// knowledge database. Status is "present", or "absent_from_index" when the
// selected index has no target for the project.
type KnowledgeStoreProject struct {
	Project    string `json:"project"`
	Status     string `json:"status"`
	TargetPath string `json:"targetPath,omitempty"`
	Revision   string `json:"revision,omitempty"`
	Digest     string `json:"digest,omitempty"`
}

// Finalize puts the report in its canonical order, fills the summary and
// derives the verdict and headline. Call it once, after every part is set.
func Finalize(report *Report) {
	report.Schema = Schema
	sortReport(report)
	report.Summary.Blockers = len(report.Findings)
	report.Summary.Gaps = len(report.Gaps)
	report.Summary.Passes = len(report.Passes)
	report.Summary.ComponentsDetected = len(report.Inventory)
	report.Summary.ComponentsCovered, report.Summary.ComponentsWithRules = 0, 0
	for _, component := range report.Inventory {
		if component.Covered {
			report.Summary.ComponentsCovered++
			report.Summary.ComponentsWithRules++
		}
	}
	report.Summary.Hops = 0
	for _, path := range report.Paths {
		report.Summary.Hops += len(path.Hops)
	}
	report.Summary.DocumentsOmitted = len(report.Omitted)
	report.Summary.UnrenderedDocuments = unrendered(report.Omitted)
	report.Summary.Notices = len(report.Notices)
	report.Summary.Leads = len(report.Leads)
	report.Summary.Unsupported = len(report.Unsupported)
	report.Verdict = verdict(*report)
	report.Summary.NothingChecked = report.Summary.NothingChecked && report.Verdict == VerdictUnknown
	if report.Verdict != VerdictPass {
		// The served list is named only where a PASS rests on it.
		for p := range report.Paths {
			report.Paths[p].ServedList = nil
		}
	}
	report.Headline = headline(*report)
}

// verdict is BLOCKED with any finding; SCOPE_COMPLETE_PASS only with no gap,
// at least one path, and every path planned with every hop COVERED;
// UNKNOWN otherwise.
func verdict(report Report) string {
	if len(report.Findings) > 0 {
		return VerdictBlocked
	}
	if len(report.Gaps) > 0 || len(report.Paths) == 0 || slices.ContainsFunc(report.Omitted, templateDropped) {
		return VerdictUnknown
	}
	for _, path := range report.Paths {
		if path.Gap != "" || len(path.Hops) == 0 {
			return VerdictUnknown
		}
		for _, hop := range path.Hops {
			if hop.Status != HopCovered {
				return VerdictUnknown
			}
		}
	}
	for _, component := range report.Inventory {
		if component.Target != "" && !component.Covered {
			return VerdictUnknown
		}
	}
	return VerdictPass
}

// Exit is the process exit code for the report's verdict.
func Exit(report Report) int {
	switch report.Verdict {
	case VerdictBlocked:
		return ExitBlocked
	case VerdictPass:
		return ExitPass
	}
	return ExitUnknown
}

func sortReport(report *Report) {
	sort.SliceStable(report.Inventory, func(i, j int) bool { return report.Inventory[i].Name < report.Inventory[j].Name })
	sort.SliceStable(report.Paths, func(i, j int) bool { return report.Paths[i].Component < report.Paths[j].Component })
	for p := range report.Paths {
		hops := report.Paths[p].Hops
		sort.SliceStable(hops, func(i, j int) bool { return hops[i].Index < hops[j].Index })
		for h := range hops {
			hops[h].Reasons = uniqueSorted(hops[h].Reasons)
		}
	}
	for f := range report.Findings {
		finding := &report.Findings[f]
		sortLocations(finding.Locations)
		sort.SliceStable(finding.AlsoAt, func(i, j int) bool { return finding.AlsoAt[i].order() < finding.AlsoAt[j].order() })
	}
	sort.SliceStable(report.Findings, func(i, j int) bool {
		a, b := report.Findings[i], report.Findings[j]
		if a.Component != b.Component {
			return a.Component < b.Component
		}
		if a.Hop.order() != b.Hop.order() {
			return a.Hop.order() < b.Hop.order()
		}
		return a.RuleID < b.RuleID
	})
	sort.SliceStable(report.Gaps, func(i, j int) bool { return gapLess(report.Gaps[i], report.Gaps[j]) })
	report.Gaps = uniqueGaps(report.Gaps)
	sort.SliceStable(report.Passes, func(i, j int) bool {
		a, b := report.Passes[i], report.Passes[j]
		if a.Component != b.Component {
			return a.Component < b.Component
		}
		if a.Hop.order() != b.Hop.order() {
			return a.Hop.order() < b.Hop.order()
		}
		return a.RuleID < b.RuleID
	})
	sortOmitted(report.Omitted)
	sortCustomResources(report.CustomResources)
	if report.Inventory == nil {
		report.Inventory = []Component{}
	}
	if report.Paths == nil {
		report.Paths = []Path{}
	}
	for p := range report.Paths {
		if report.Paths[p].Hops == nil {
			report.Paths[p].Hops = []Hop{}
		}
	}
	if report.Findings == nil {
		report.Findings = []Finding{}
	}
	if report.Gaps == nil {
		report.Gaps = []Gap{}
	}
	if report.Passes == nil {
		report.Passes = []Pass{}
	}
	for n := range report.Notices {
		notice := &report.Notices[n]
		sort.SliceStable(notice.AlsoAt, func(i, j int) bool { return notice.AlsoAt[i].order() < notice.AlsoAt[j].order() })
	}
	sort.SliceStable(report.Notices, func(i, j int) bool {
		a, b := report.Notices[i], report.Notices[j]
		if a.Component != b.Component {
			return a.Component < b.Component
		}
		if a.Hop.order() != b.Hop.order() {
			return a.Hop.order() < b.Hop.order()
		}
		return a.RuleID < b.RuleID
	})
	if report.Notices == nil {
		report.Notices = []Notice{}
	}
	for l := range report.Leads {
		lead := &report.Leads[l]
		sort.SliceStable(lead.AlsoAt, func(i, j int) bool { return lead.AlsoAt[i].order() < lead.AlsoAt[j].order() })
	}
	sort.SliceStable(report.Leads, func(i, j int) bool {
		a, b := report.Leads[i], report.Leads[j]
		if a.Component != b.Component {
			return a.Component < b.Component
		}
		if a.Hop.order() != b.Hop.order() {
			return a.Hop.order() < b.Hop.order()
		}
		return a.RuleID < b.RuleID
	})
	if report.Leads == nil {
		report.Leads = []Lead{}
	}
	for u := range report.Unsupported {
		entry := &report.Unsupported[u]
		sort.SliceStable(entry.AlsoAt, func(i, j int) bool { return entry.AlsoAt[i].order() < entry.AlsoAt[j].order() })
	}
	sort.SliceStable(report.Unsupported, func(i, j int) bool {
		a, b := report.Unsupported[i], report.Unsupported[j]
		if a.Component != b.Component {
			return a.Component < b.Component
		}
		if a.Hop.order() != b.Hop.order() {
			return a.Hop.order() < b.Hop.order()
		}
		return a.RuleID < b.RuleID
	})
	if report.Unsupported == nil {
		report.Unsupported = []Unsupported{}
	}
	if report.Omitted == nil {
		report.Omitted = []Omitted{}
	}
	if report.Omissions == nil {
		report.Omissions = []string{}
	}
	if report.Notes == nil {
		report.Notes = []string{}
	}
}

// sortLocations orders a finding's locations by file, document and item.
// Redact calls it again after replacing the file with its digest.
func sortLocations(locations []Location) {
	sort.SliceStable(locations, func(i, j int) bool { return locationLess(locations[i], locations[j]) })
}

// sortOmitted orders omitted documents by file, document, item and reason.
// Redact calls it again after replacing the file with its digest.
func sortOmitted(omitted []Omitted) {
	sort.SliceStable(omitted, func(i, j int) bool {
		a, b := omitted[i], omitted[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Document != b.Document {
			return a.Document < b.Document
		}
		if a.Item != b.Item {
			return a.Item < b.Item
		}
		return a.Reason < b.Reason
	})
}

func locationLess(a, b Location) bool {
	if a.File != b.File {
		return a.File < b.File
	}
	if a.Document != b.Document {
		return a.Document < b.Document
	}
	return a.Item < b.Item
}

func gapOrder(h *HopRef) int {
	if h == nil {
		return -1
	}
	return h.order()
}

func gapLess(a, b Gap) bool {
	if a.Component != b.Component {
		return a.Component < b.Component
	}
	if gapOrder(a.Hop) != gapOrder(b.Hop) {
		return gapOrder(a.Hop) < gapOrder(b.Hop)
	}
	if a.Reason != b.Reason {
		return a.Reason < b.Reason
	}
	if a.Detail != b.Detail {
		return a.Detail < b.Detail
	}
	if a.Action != b.Action {
		return a.Action < b.Action
	}
	return hopRefLess(a.Hop, b.Hop)
}

// hopRefLess breaks the last tie between gaps: two hop references with the
// same order but different fields. Callers do not produce such hops today;
// the tie-break keeps the order total, so it never depends on input order,
// and keeps exact duplicates adjacent for uniqueGaps. It only orders hops;
// it never decides whether a transition matches a rule.
func hopRefLess(a, b *HopRef) bool {
	if a == nil || b == nil {
		return a == nil && b != nil
	}
	whole := func(h *HopRef) int {
		if h.WholeUpgrade {
			return 1
		}
		return 0
	}
	return cmp.Or(cmp.Compare(a.Index, b.Index), strings.Compare(a.From, b.From), strings.Compare(a.To, b.To), cmp.Compare(whole(a), whole(b)), strings.Compare(a.Chart, b.Chart)) < 0
}

// uniqueGaps drops exact repeats of a sorted gap list.
func uniqueGaps(gaps []Gap) []Gap {
	out := make([]Gap, 0, len(gaps))
	for index, gap := range gaps {
		if index > 0 && sameGap(gaps[index-1], gap) {
			continue
		}
		out = append(out, gap)
	}
	return out
}

func sameGap(a, b Gap) bool {
	if a.Component != b.Component || a.Reason != b.Reason || a.Detail != b.Detail || a.Action != b.Action || (a.Hop == nil) != (b.Hop == nil) {
		return false
	}
	return a.Hop == nil || *a.Hop == *b.Hop
}

func uniqueSorted(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	sorted := append([]string(nil), values...)
	sort.Strings(sorted)
	out := sorted[:1]
	for _, value := range sorted[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}

// sortCustomResources orders custom resources by file, document and item.
func sortCustomResources(list []CustomResource) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Document != b.Document {
			return a.Document < b.Document
		}
		return a.Item < b.Item
	})
}
