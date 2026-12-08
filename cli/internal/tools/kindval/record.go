// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Outcomes of a test record. HOP_READY is not a pass: it says the hop
// reached readiness under its stated configuration on kind and its probes
// at to were met.
const RecordReady = "HOP_READY"

// RecordBlocked: the hop stopped at one of four deterministic kinds, or at
// a timing class seen twice on two clusters with one observation.
const RecordBlocked = "HOP_BLOCKED"

// RecordUnknown: a claimed blocker did not reproduce, which is no pass.
const RecordUnknown = "HOP_UNKNOWN"

// recordReproduced is what a hop run reproduces, in these words.
var recordReproduced = []string{
	"the install of the from chart with the stated values",
	"the seed objects",
	"the in-place upgrade to the to chart with the same values",
	"the rollout and readiness of the release",
	"the listed probes",
}

// recordOmitted is what a kind cluster has none of, in these words.
var recordOmitted = []string{
	"production storage, network, identity and load",
	"multi-replica failover and version skew during the rollout",
	"data under real volumes",
	"behaviour no probe covered",
}

// TestRecord is prufyx.io/test-record/v2: what a decided addon-hop claim
// showed on one kind cluster. It is unsigned, reference-only evidence from
// kind, never production fidelity, and nothing in the CLI or in the shipped
// knowledge reads it.
type TestRecord struct {
	// Schema is TestRecordSchema.
	Schema string `json:"schema"`
	// DecisionRules names the rules that decided the claim.
	DecisionRules string `json:"decisionRules"`
	// ClaimsSchema is the schema of the claims file the claim came from.
	ClaimsSchema string `json:"claimsSchema"`
	// ID is the id of the claim.
	ID string `json:"id"`
	// Project of the claim.
	Project string `json:"project"`
	// Component of the claim.
	Component string `json:"component"`
	// Profile of the claim.
	Profile string `json:"profile"`
	// Expect is ready or blocked.
	Expect string `json:"expect"`
	// Observed is ready, a blocker, or a timing class seen twice.
	Observed string `json:"observed"`
	// Outcome is HOP_READY, HOP_BLOCKED or HOP_UNKNOWN.
	Outcome string `json:"outcome"`
	// RuleID is the shipped rule the claim reproduces; omitted when empty.
	RuleID string `json:"ruleId,omitempty"`
	// Declared is what the author declared and the run did not verify;
	// omitted when the claim declares nothing.
	Declared *RecordDeclared `json:"declared,omitempty"`
	// From is the from chart as the run read it.
	From RecordChart `json:"from"`
	// To is the to chart as the run read it.
	To RecordChart `json:"to"`
	// Deployment is how the charts were installed.
	Deployment RecordDeployment `json:"deployment"`
	// Predicates are the configuration predicates the record is scoped to.
	Predicates []HopPredicate `json:"predicates"`
	// Probes are the outcomes of the probes of the run, without detail.
	Probes []HopProbeResult `json:"probes"`
	// Detail is the redacted explanation of the claim's result.
	Detail string `json:"detail"`
	// Images are the images the release ran.
	Images HopImages `json:"images"`
	// Scope says what was reproduced and what was not.
	Scope RecordScope `json:"scope"`
	// Runner is the cluster and the tools that ran the hop.
	Runner RecordRunner `json:"runner"`
	// Run is the run file the record comes from.
	Run RecordRun `json:"run"`
	// ClaimDigest is what the run took the claim to be.
	ClaimDigest string `json:"claimDigest"`
	// ObservationDigest is what the run observed for the claim.
	ObservationDigest string `json:"observationDigest"`
	// Tool is the prufyx binary, the claims file and the log, by digest.
	Tool RecordTool `json:"tool"`
	// GeneratedAt is the evaluation time.
	GeneratedAt string `json:"generatedAt"`
	// ValidUntil is exactly 90 days after the run was taken.
	ValidUntil string `json:"validUntil"`
}

// RecordDeclared is what the author declared, labelled unverified.
type RecordDeclared struct {
	// SourceCommit is what the author declared for the two releases.
	SourceCommit HopCommits `json:"sourceCommit"`
	// Unverified is always true: the run does not verify the commits.
	Unverified bool `json:"unverified"`
}

// RecordChart is one chart of the hop as the run read it.
type RecordChart struct {
	// Repository the chart came from.
	Repository string `json:"repository"`
	// Chart is the chart name.
	Chart string `json:"chart"`
	// Version is the chart version the run used.
	Version string `json:"version"`
	// AppVersion is the appVersion of the chart's Chart.yaml, its own string.
	AppVersion string `json:"appVersion"`
	// SHA256 is the digest of the chart package.
	SHA256 string `json:"sha256"`
}

// RecordDeployment is how the charts of the hop were installed.
type RecordDeployment struct {
	// Mode is helm.
	Mode string `json:"mode"`
	// Release is the release both charts were installed as.
	Release string `json:"release"`
	// Namespace of the release.
	Namespace string `json:"namespace"`
	// ValuesDigest, SeedDigest and ProbesDigest are what the run applied.
	ValuesDigest string `json:"valuesDigest"`
	// SeedDigest of the seed array.
	SeedDigest string `json:"seedDigest"`
	// ProbesDigest of the probes.
	ProbesDigest string `json:"probesDigest"`
}

// RecordScope is what the run reproduced and what it left out.
type RecordScope struct {
	// Backend is kind.
	Backend string `json:"backend"`
	// Reproduced is the fixed list of what the run exercised.
	Reproduced []string `json:"reproduced"`
	// Approximated is empty.
	Approximated []string `json:"approximated"`
	// Omitted is the fixed list of what a kind cluster has none of.
	Omitted []string `json:"omitted"`
}

// RecordRunner is the cluster and the tools that ran the hop.
type RecordRunner struct {
	// Line is the release line of the cluster.
	Line string `json:"line"`
	// ServerVersion is the version of the API server.
	ServerVersion string `json:"serverVersion"`
	// NodeImage is the node image the cluster was created from.
	NodeImage string `json:"nodeImage"`
	// ObservedImageDigests are the digests of the image the node ran.
	ObservedImageDigests []string `json:"observedImageDigests"`
	// HelmVersion is the version of helm that ran the hop.
	HelmVersion string `json:"helmVersion"`
	// Architecture is the architecture of the nodes.
	Architecture string `json:"architecture"`
	// ContainerRuntimeVersion is what the nodes run.
	ContainerRuntimeVersion string `json:"containerRuntimeVersion"`
	// ClusterConfigDigest is the digest of the cluster configuration bytes.
	ClusterConfigDigest string `json:"clusterConfigDigest"`
	// Nodes are the nodes of the cluster by role and ordinal.
	Nodes []HopNode `json:"nodes"`
}

// RecordRun is the run file the record comes from.
type RecordRun struct {
	// RunDigest is the digest of the run file.
	RunDigest string `json:"runDigest"`
	// RunTakenAt is when the run started.
	RunTakenAt string `json:"runTakenAt"`
}

// RecordTool identifies the prufyx binary, the claims file and the log.
type RecordTool struct {
	// Commit is the source revision the prufyx binary was built from; empty
	// for an unbound development build.
	Commit string `json:"commit"`
	// SHA256 is the digest of the prufyx binary.
	SHA256 string `json:"sha256"`
	// ClaimsDigest is the digest of the claims file.
	ClaimsDigest string `json:"claimsDigest"`
	// LogDigest is the digest of the run log.
	LogDigest string `json:"logDigest"`
}

// recordOutcome is the outcome of an expect and observed pair, or "".
func recordOutcome(expect, observed string) string {
	switch {
	case expect == ExpectHopReady && observed == ObservedReady:
		return RecordReady
	case expect == ExpectHopReady && (hopBlockers[observed] || hopObservations[observed]):
		return RecordBlocked
	case expect == ExpectHopBlocked && hopBlockers[observed]:
		return RecordBlocked
	case expect == ExpectHopBlocked && observed == ObservedReady:
		return RecordUnknown
	}
	return ""
}

// recordObserved is whether an observed value may stand in a record: ready,
// a deterministic blocker, or a timing class that decided by repetition.
func recordObserved(observed string) bool {
	return observed == ObservedReady || hopBlockers[observed] || hopObservations[observed]
}

// validate checks a record against its contract: an unknown member is
// refused by the decoder, and the rest here.
func (r *TestRecord) validate() error {
	if r.Schema != TestRecordSchema {
		return fmt.Errorf("schema %q is not %s", r.Schema, TestRecordSchema)
	}
	if r.DecisionRules != DecisionRules || r.ClaimsSchema != ClaimsSchemaV4 {
		return fmt.Errorf("decisionRules %q is not %s, or claimsSchema %q is not %s", r.DecisionRules, DecisionRules, r.ClaimsSchema, ClaimsSchemaV4)
	}
	if !isFileID(r.ID) || !isSlug(r.Project) || !componentRef.MatchString(r.Component) || !isSlug(r.Profile) {
		return fmt.Errorf("needs an id that is a file name of at most %d characters, a project slug, component pkg:github/<owner>/<name> and a profile slug", MaxID)
	}
	if r.Expect != ExpectHopReady && r.Expect != ExpectHopBlocked {
		return fmt.Errorf("expect %q is %s or %s", r.Expect, ExpectHopReady, ExpectHopBlocked)
	}
	if !recordObserved(r.Observed) {
		return fmt.Errorf("observed %q is ready, a blocker or a timing class", r.Observed)
	}
	if r.Outcome != RecordReady && r.Outcome != RecordBlocked && r.Outcome != RecordUnknown {
		return fmt.Errorf("outcome %q is %s, %s or %s", r.Outcome, RecordReady, RecordBlocked, RecordUnknown)
	}
	if want := recordOutcome(r.Expect, r.Observed); want == "" || want != r.Outcome {
		return fmt.Errorf("outcome %q does not match expect %q and observed %q", r.Outcome, r.Expect, r.Observed)
	}
	if r.Declared != nil && (!r.Declared.Unverified || !commitRef.MatchString(r.Declared.SourceCommit.From) || !commitRef.MatchString(r.Declared.SourceCommit.To)) {
		return errors.New("declared holds two full commits and unverified true")
	}
	control := strings.HasPrefix(r.ID, "control.")
	for side, ch := range map[string]RecordChart{"from": r.From, "to": r.To} {
		if !validChartRepository(ch.Repository, control) || ch.Chart == "" || ch.Version == "" || normalizeAppVersion(ch.AppVersion) == "" || !isDigest(ch.SHA256) || !isChartVersion(ch.Version) || !isChartVersion(ch.AppVersion) {
			return fmt.Errorf("%s is not a chart repository, chart, version, appVersion and sha256:<64 hex>, the version and the appVersion at most %d characters without whitespace", side, MaxVersion)
		}
	}
	if normalizeAppVersion(r.From.AppVersion) == normalizeAppVersion(r.To.AppVersion) {
		return errors.New("from and to name the same appVersion")
	}
	if r.Deployment.Mode != "helm" || !isLabel(r.Deployment.Release) || !isLabel(r.Deployment.Namespace) || !isDigest(r.Deployment.ValuesDigest) || !isDigest(r.Deployment.SeedDigest) || !isDigest(r.Deployment.ProbesDigest) {
		return errors.New("deployment is mode helm, release and namespace as DNS-1123 labels, and three digests sha256:<64 hex>")
	}
	for i, p := range r.Predicates {
		if !strings.HasPrefix(p.Pointer, "/") || hasDashToken(p.Pointer) || len(p.Value) == 0 || string(p.Value) == "null" {
			return fmt.Errorf("predicate %d is a pointer into values starting with / and a value that is not null", i)
		}
	}
	for i, p := range r.Probes {
		if !oneOf(p.Kind, ProbeReadable, ProbeWritable, ProbeCondition, ProbeCreateAfter) || !oneOf(p.When, WhenFrom, WhenAfter) || !targetRef.MatchString(p.Target) || !oneOf(p.Outcome, ProbeOK, ProbeRejected, ProbeUnmet, StageSkipped) || p.Detail != "" {
			return fmt.Errorf("probe %d is not kind, when, a target of at most %d characters and an outcome, without detail", i, MaxTarget)
		}
	}
	if len(r.Detail) > MaxDetail || holdsRedactable(r.Detail) {
		return fmt.Errorf("detail is at most %d characters, redacted", MaxDetail)
	}
	if p := imagesProblem(r.Images); p != "" {
		return errors.New(p)
	}
	if r.Scope.Backend != "kind" || strings.Join(r.Scope.Reproduced, "\x00") != strings.Join(recordReproduced, "\x00") || len(r.Scope.Approximated) != 0 || strings.Join(r.Scope.Omitted, "\x00") != strings.Join(recordOmitted, "\x00") {
		return errors.New("scope is backend kind, the fixed reproduced list, nothing approximated and the fixed omitted list")
	}
	if err := checkNodes(r.Runner.Nodes); err != nil {
		return err
	}
	if !isLine(r.Runner.Line) || r.Runner.Architecture == "" || r.Runner.ContainerRuntimeVersion == "" || !isDigest(r.Runner.ClusterConfigDigest) || !imageDigestRef.MatchString(r.Runner.NodeImage) {
		return errors.New("runner needs a line major.minor, architecture, containerRuntimeVersion, clusterConfigDigest and a nodeImage pinned by a digest")
	}
	if p := runnerProblem(r.Runner.Architecture, r.Runner.ContainerRuntimeVersion); p != "" {
		return fmt.Errorf("runner: %s", p)
	}
	if !versionRef.MatchString(r.Runner.ServerVersion) || !versionRef.MatchString(r.Runner.HelmVersion) {
		return fmt.Errorf("the serverVersion %q and the helmVersion %q of the runner are at most %d characters of letters, digits, '.', '+', '-' and '_'", r.Runner.ServerVersion, r.Runner.HelmVersion, MaxVersion)
	}
	if !observesDigest(r.Runner.ObservedImageDigests, r.Runner.NodeImage) {
		return errors.New("the observed image digests of the runner do not include the digest of its node image")
	}
	if !isDigest(r.Run.RunDigest) {
		return fmt.Errorf("run digest %q is not sha256:<64 hex>", r.Run.RunDigest)
	}
	taken, err := time.Parse(time.RFC3339, r.Run.RunTakenAt)
	if err != nil {
		return fmt.Errorf("runTakenAt %q is not RFC 3339", r.Run.RunTakenAt)
	}
	if !isDigest(r.ClaimDigest) || !isDigest(r.ObservationDigest) {
		return errors.New("claimDigest and observationDigest are sha256:<64 hex>")
	}
	if r.Tool.Commit != "" && !commitRef.MatchString(r.Tool.Commit) {
		return fmt.Errorf("tool commit %q is not a full lowercase hex commit", r.Tool.Commit)
	}
	if !isDigest(r.Tool.SHA256) || !isDigest(r.Tool.ClaimsDigest) || !isDigest(r.Tool.LogDigest) {
		return errors.New("tool needs the digests of the prufyx binary, the claims file and the log")
	}
	if _, err := time.Parse(time.RFC3339, r.GeneratedAt); err != nil {
		return fmt.Errorf("generatedAt %q is not RFC 3339", r.GeneratedAt)
	}
	validUntil, err := time.Parse(time.RFC3339, r.ValidUntil)
	if err != nil {
		return fmt.Errorf("validUntil %q is not RFC 3339", r.ValidUntil)
	}
	// Freshness is one rule: time counts from takenAt in both places.
	if !validUntil.Equal(taken.Add(RecordLife)) {
		return errors.New("validUntil is exactly 90 days after runTakenAt")
	}
	return nil
}

// checkNodes requires nodes named by role and ordinal, in name order, each
// with roles control-plane or worker, in order, once each.
func checkNodes(nodes []HopNode) error {
	if len(nodes) == 0 {
		return errors.New("the runner lists its nodes")
	}
	for i, n := range nodes {
		if !nodeOrdinalRef.MatchString(n.Name) || !nodeRoles(n.Roles) || !strings.HasPrefix(n.Name, n.Roles[0]+"-") {
			return fmt.Errorf("node %d is not named by its role and an ordinal, with roles control-plane or worker in order", i)
		}
		if i > 0 && nodes[i-1].Name >= n.Name {
			return errors.New("nodes are in name order, each once")
		}
	}
	return nil
}

// observesDigest reports whether the observed digests of a node include the
// configured digest of its image.
func observesDigest(observed []string, image string) bool {
	if !strings.Contains(image, "@sha256:") {
		return false
	}
	for _, o := range observed {
		if imageDigest(o) == imageDigest(image) {
			return true
		}
	}
	return false
}
