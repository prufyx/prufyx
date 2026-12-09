// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// HopRun is prufyx.io/kind-val-hop-run/v2: the add-on upgrade hops run on
// one cluster, as the run saw them. It is the raw observation; the
// evaluation reads it and nothing else.
type HopRun struct {
	// Schema is HopRunSchema.
	Schema string `json:"schema"`
	// Line is the release line of the cluster.
	Line string `json:"line"`
	// Image is the node image the cluster was created from.
	Image string `json:"image"`
	// ObservedImageDigests: see Snapshot.
	ObservedImageDigests []string `json:"observedImageDigests,omitempty"`
	// ServerVersion is the version of the API server.
	ServerVersion string `json:"serverVersion"`
	// HelmVersion is the version of helm that ran the hops.
	HelmVersion string `json:"helmVersion"`
	// TakenAt is when the run started.
	TakenAt string `json:"takenAt"`
	// Architecture is the architecture of the nodes, amd64 for example.
	Architecture string `json:"architecture"`
	// ContainerRuntimeVersion is what the nodes run, containerd://1.7.x.
	ContainerRuntimeVersion string `json:"containerRuntimeVersion"`
	// ClusterConfigDigest is the digest of the bytes of the cluster
	// configuration the cluster was created from.
	ClusterConfigDigest string `json:"clusterConfigDigest"`
	// Nodes are the nodes of the cluster by role and ordinal, in name order.
	Nodes []HopNode `json:"nodes"`
	// ClusterUID is the identity of the cluster: the UID of its kube-system
	// namespace, read once per run. A repetition needs two different ones.
	ClusterUID string `json:"clusterUID"`
	// RunDigest binds the file: the digest of the file with this member
	// removed.
	RunDigest string `json:"runDigest"`
	// Hops is one result per hop of the claims the run was given.
	Hops []HopResult `json:"hops"`
	// fileDigest is the digest recomputed from the bytes the file was read
	// from; a run that was never written recomputes its own.
	fileDigest string
}

// HopNode is one node of the cluster with its roles.
type HopNode struct {
	// Name of the node: its role and an ordinal.
	Name string `json:"name"`
	// Roles of the node, control-plane and worker.
	Roles []string `json:"roles"`
}

// HopResult is what one cluster said about one add-on upgrade hop.
type HopResult struct {
	// ID is the id of the claim the hop ran.
	ID string `json:"id"`
	// ClaimDigest is what the run took the claim to be.
	ClaimDigest string `json:"claimDigest"`
	// Project of the claim.
	Project string `json:"project"`
	// Profile of the claim.
	Profile string `json:"profile"`
	// Release is the release both charts were installed as.
	Release string `json:"release"`
	// Namespace of the release.
	Namespace string `json:"namespace"`
	// ValuesDigest, SeedDigest and ProbesDigest are what the run took the
	// claim's values, seed and probes to be.
	ValuesDigest string `json:"valuesDigest"`
	// SeedDigest of the seed array the run applied.
	SeedDigest string `json:"seedDigest"`
	// ProbesDigest of the probes the run ran.
	ProbesDigest string `json:"probesDigest"`
	// TimeoutSeconds is the rollout wait budget the run used.
	TimeoutSeconds int `json:"timeoutSeconds,omitempty"`
	// CleanBefore is fresh, verified or unverified.
	CleanBefore string `json:"cleanBefore"`
	// RepositoryCheck is public, private or unresolved.
	RepositoryCheck string `json:"repositoryCheck"`
	// FromChart is the from chart as the run read it.
	FromChart HopChartRef `json:"fromChart"`
	// ToChart is the to chart as the run read it.
	ToChart HopChartRef `json:"toChart"`
	// Stages are the outcomes of the five stages of the hop.
	Stages HopStages `json:"stages"`
	// SeedObjects is one entry per before-seed.
	SeedObjects []SeedObjectResult `json:"seedObjects"`
	// Probes is one entry per probe of the claim and per after-seed.
	Probes []HopProbeResult `json:"probes"`
	// Rejections is what the server refused.
	Rejections []HopRejection `json:"rejections"`
	// Unready is the diagnosis of a release that is not ready.
	Unready []UnreadyWorkload `json:"unready"`
	// Failure is empty or one of the failure codes: an environment or tool
	// failure never counts as a blocker.
	Failure string `json:"failure,omitempty"`
	// Detail is bounded diagnosis text.
	Detail string `json:"detail,omitempty"`
	// Error is the tool message when a stage gave no answer.
	Error string `json:"error,omitempty"`
	// CleanupError is the message of a cleanup that failed after the hop.
	CleanupError string `json:"cleanupError,omitempty"`
	// ObservationDigest is the digest of what the run observed.
	ObservationDigest string `json:"observationDigest"`
	// Images are the images the release ran, at from and at to.
	Images HopImages `json:"images"`
	// CRDs are the served versions of every definition at from and at to.
	CRDs HopCRDs `json:"crds"`
}

// HopChartRef is a chart as the run read it: the chart version it used, the
// appVersion of the chart's own Chart.yaml and the digest of the package.
type HopChartRef struct {
	// Repository the chart came from.
	Repository string `json:"repository"`
	// Name of the chart.
	Name string `json:"name"`
	// Version is the chart version the run used.
	Version string `json:"version"`
	// AppVersion is the appVersion of the chart's Chart.yaml, its own string.
	AppVersion string `json:"appVersion"`
	// SHA256 is the digest of the chart package; required once the chart was
	// installed or upgraded to.
	SHA256 string `json:"sha256"`
}

// HopStages are the outcomes of the five stages of a hop.
type HopStages struct {
	// Install: installed, helm-rejected, failed, error or skipped.
	Install string `json:"install"`
	// Ready: the workloads of the release at from.
	Ready string `json:"ready"`
	// Seed: the before-seeds.
	Seed string `json:"seed"`
	// Upgrade: the in-place upgrade with the same values.
	Upgrade string `json:"upgrade"`
	// After: the workloads at to.
	After string `json:"after"`
}

// stage is the outcome of the named stage of the hop.
func (s HopStages) stage(name string) string {
	switch name {
	case "install":
		return s.Install
	case "ready":
		return s.Ready
	case "seed":
		return s.Seed
	case "upgrade":
		return s.Upgrade
	}
	return s.After
}

// SeedObjectResult is what the run did with one before-seed.
type SeedObjectResult struct {
	// API is "<apiVersion> <kind>".
	API string `json:"api"`
	// Name of the object.
	Name string `json:"name"`
	// Outcome is created, rejected, error or skipped.
	Outcome string `json:"outcome"`
	// Message is the server's or the tool's message, when there is one.
	Message string `json:"message,omitempty"`
}

// HopProbeResult is the outcome of one probe of the run.
type HopProbeResult struct {
	// Kind is readable, writable, condition or create-after.
	Kind string `json:"kind"`
	// When is from or after.
	When string `json:"when"`
	// Target is a short display string naming the object probed.
	Target string `json:"target"`
	// Outcome is ok, rejected, unmet, skipped or error.
	Outcome string `json:"outcome"`
	// Detail is the message of the probe, when there is one.
	Detail string `json:"detail,omitempty"`
}

// HopRejection is one refusal of the server.
type HopRejection struct {
	// Stage is "upgrade", or the target of the probe refused.
	Stage string `json:"stage"`
	// Reason is the reason the server gave, Invalid or Forbidden for example.
	Reason string `json:"reason"`
	// Object is the object it named, bounded.
	Object string `json:"object"`
	// Deterministic is true only when the reason is one of four and an
	// object is named.
	Deterministic bool `json:"deterministic"`
}

// UnreadyWorkload is one workload of the release that is not ready.
type UnreadyWorkload struct {
	// Workload is the kind and name of the workload.
	Workload string `json:"workload"`
	// Container is the name of the container, when known.
	Container string `json:"container,omitempty"`
	// Reason is why it is not ready, CrashLoopBackOff for example.
	Reason string `json:"reason,omitempty"`
	// ExitCode of the container, when it exited.
	ExitCode int `json:"exitCode,omitempty"`
	// Terminations is how many terminations of that container the run saw.
	Terminations int `json:"terminations,omitempty"`
	// RestartsAgree is true when every termination had the same exit code
	// and there were at least three.
	RestartsAgree bool `json:"restartsAgree,omitempty"`
	// Message is the bounded message.
	Message string `json:"message,omitempty"`
}

// HopImages are the images the release ran at from and at to.
type HopImages struct {
	// From is what the from release ran.
	From []HopImage `json:"from"`
	// To is what the to release ran.
	To []HopImage `json:"to"`
}

// HopImage is one image the release ran.
type HopImage struct {
	// Image is the image reference of the manifest.
	Image string `json:"image"`
	// ImageID is what the runtime resolved it to.
	ImageID string `json:"imageID"`
}

// HopCRDs are the definitions the release has at from and at to.
type HopCRDs struct {
	// From is what the from release installed.
	From []HopCRDRef `json:"from"`
	// To is what the to release has.
	To []HopCRDRef `json:"to"`
	// Removed names "<name> <version>" for every version served at from
	// and not at to.
	Removed []string `json:"removed"`
	// Leftover names the definitions from installed and to no longer has.
	Leftover []string `json:"leftover"`
}

// HopCRDRef is one definition with the versions it serves.
type HopCRDRef struct {
	// Name of the definition.
	Name string `json:"name"`
	// Versions the definition serves.
	Versions []string `json:"versions"`
}

// MaxClusterUID is the longest cluster identity.
const MaxClusterUID = 64

// MaxID is the longest id of a claim; a hop result and a record agree.
const MaxID = 100

// MaxVersion is the longest version string: of a server, of helm, and of a
// chart, its version or its appVersion.
const MaxVersion = 64

// MaxTarget is the longest target of a probe.
const MaxTarget = 300

// MaxCRDName is the longest name of a definition, a DNS subdomain.
const MaxCRDName = 253

// MaxCRDVersion is the longest version of a definition.
const MaxCRDVersion = 32

var versionRef = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)

var targetRef = regexp.MustCompile(`^[A-Za-z0-9/@._ -]{1,300}$`)

var crdVersionRef = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

// architectureRef is the architecture of the nodes as the API server reports
// it: amd64, arm64, s390x for example.
var architectureRef = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)

// runtimeVersionRef is the container runtime of the nodes as the API server
// reports it: a scheme and a version, containerd://2.1.1 or cri-o://1.32.0
// for example.
var runtimeVersionRef = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}://[A-Za-z0-9._+-]{1,64}$`)

// MaxObjectName is the longest name of an object or of a container.
const MaxObjectName = 253

// MaxReason is the longest reason: of a not-ready workload, of a refusal.
const MaxReason = 128

// runnerProblem reports the first of architecture and containerRuntimeVersion
// that is not of its closed shape, or "". Both reach a TestRecord.
func runnerProblem(architecture, runtime string) string {
	if !architectureRef.MatchString(architecture) {
		return fmt.Sprintf("architecture %q is not 1 to 32 characters of lower-case letters, digits and '_'", architecture)
	}
	if !runtimeVersionRef.MatchString(runtime) {
		return fmt.Sprintf("containerRuntimeVersion %q is not <scheme>://<version>: a scheme of at most 32 lower-case letters, digits and '-', a version of at most 64 characters of letters, digits, '.', '_', '+' and '-'", runtime)
	}
	// The text redaction would change every runtime, as a scheme names a
	// host to it; an address in the version is refused on its own rule.
	if _, version, _ := strings.Cut(runtime, "://"); ipv4Ref.MatchString(version) {
		return fmt.Sprintf("the version of containerRuntimeVersion %q holds an address", runtime)
	}
	return ""
}

// isRemovedVersion reports whether s is "<name> <version>": a definition and
// a version it no longer serves.
func isRemovedVersion(s string) bool {
	name, version, ok := strings.Cut(s, " ")
	return ok && isCRDName(name) && isCRDVersion(version)
}

// isClusterUID reports whether s can be the UID of an object: 1 to 64
// printable ASCII characters, without space.
func isClusterUID(s string) bool {
	if s == "" || len(s) > MaxClusterUID {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// isFileID reports whether s is the id of a claim, of a hop result or of a
// record: a file name of at most MaxID characters.
func isFileID(s string) bool { return len(s) <= MaxID && fileNameRef.MatchString(s) }

// isLine reports whether s is a release line, major.minor.
func isLine(s string) bool {
	_, _, ok := minorOf(s)
	return ok && strings.Count(s, ".") == 1
}

// isChartVersion reports whether v is the version or the appVersion of a
// chart as the run read it: at most MaxVersion characters without
// whitespace. A chart the run did not read may hold none; the evaluation
// asks for both once it was read.
func isChartVersion(v string) bool {
	return len(v) <= MaxVersion && strings.IndexFunc(v, unicode.IsSpace) < 0
}

// isCRDName reports whether s is the name of a definition: a DNS subdomain
// of at most MaxCRDName characters.
func isCRDName(s string) bool {
	if s == "" || len(s) > MaxCRDName {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if !isLabel(label) {
			return false
		}
	}
	return true
}

// isCRDVersion reports whether v is the version of a definition: at most
// MaxCRDVersion characters of letters, digits, '.', '_' and '-'.
func isCRDVersion(v string) bool { return crdVersionRef.MatchString(v) }

// nodeRoles reports whether roles are control-plane or worker, in order,
// once each.
func nodeRoles(roles []string) bool {
	for i, role := range roles {
		if !oneOf(role, "control-plane", "worker") || (i > 0 && roles[i-1] >= role) {
			return false
		}
	}
	return len(roles) > 0
}

// shapeProblem reports the first member of a hop result that is not of its
// shape, or "": its id, the versions of its charts, the targets of its
// probes and the names and versions of its definitions are bounded.
func (h HopResult) shapeProblem() string {
	if !isFileID(h.ID) {
		return fmt.Sprintf("id %q is not a file name of at most %d characters", h.ID, MaxID)
	}
	for _, ch := range []HopChartRef{h.FromChart, h.ToChart} {
		if !isChartVersion(ch.Version) || !isChartVersion(ch.AppVersion) {
			return fmt.Sprintf("a chart holds a version or an appVersion that is not at most %d characters without whitespace", MaxVersion)
		}
	}
	for _, p := range h.Probes {
		if !targetRef.MatchString(p.Target) {
			return fmt.Sprintf("the target %q of a probe is not at most %d characters of letters, digits, '/', '.', '@', '-', '_' and space", p.Target, MaxTarget)
		}
	}
	for _, side := range []struct {
		// name of the side.
		name string
		// list is its definitions.
		list []HopCRDRef
	}{{"from", h.CRDs.From}, {"to", h.CRDs.To}} {
		for _, ref := range side.list {
			if !isCRDName(ref.Name) {
				return fmt.Sprintf("the definition %q of the %s side is not a DNS subdomain of at most %d characters", ref.Name, side.name, MaxCRDName)
			}
			for _, v := range ref.Versions {
				if !isCRDVersion(v) {
					return fmt.Sprintf("the version %q of the definition %s is not at most %d characters of letters, digits, '.', '_' and '-'", v, ref.Name, MaxCRDVersion)
				}
			}
		}
	}
	return ""
}

// hopFailures are the failure codes of a hop result.
var hopFailures = map[string]bool{ReasonToolFailed: true, ReasonUnclassifiedFailure: true, ReasonImagePullFailed: true, ReasonUnschedulable: true, ReasonOOMKilled: true, ReasonChartDigestMismatch: true, ReasonChartAppVersionMismatch: true, ReasonCleanupFailed: true}

// deterministicReasons make a rejection deterministic when an object is named.
var deterministicReasons = map[string]bool{"Invalid": true, "Forbidden": true, "BadRequest": true, "AlreadyExists": true}

// freeTextProblem reports the first free text of a hop result that is too
// long or that redaction would still change, or "".
func (h HopResult) freeTextProblem() string {
	texts := []struct {
		// name of the member; text is its value; max its bound.
		name string
		// text is the value.
		text string
		// max is the bound.
		max int
	}{
		{"detail", h.Detail, MaxDetail},
		{"error", h.Error, MaxFreeText},
		{"cleanupError", h.CleanupError, MaxFreeText},
	}
	for _, t := range texts {
		if p := textProblem(t.name, t.text, t.max); p != "" {
			return p
		}
	}
	for _, o := range h.SeedObjects {
		if p := firstTextProblem(
			textProblem("seedObjects.api", o.API, MaxTarget),
			textProblem("seedObjects.name", o.Name, MaxObjectName),
			textProblem("seedObjects.message", o.Message, MaxFreeText),
		); p != "" {
			return p
		}
	}
	for _, p := range h.Probes {
		if p := textProblem("probes.detail", p.Detail, MaxFreeText); p != "" {
			return p
		}
	}
	for _, r := range h.Rejections {
		if p := firstTextProblem(
			textProblem("rejections.reason", r.Reason, MaxReason),
			textProblem("rejections.object", r.Object, MaxFreeText),
		); p != "" {
			return p
		}
	}
	for _, u := range h.Unready {
		if p := firstTextProblem(
			textProblem("unready.workload", u.Workload, MaxTarget),
			textProblem("unready.container", u.Container, MaxObjectName),
			textProblem("unready.reason", u.Reason, MaxReason),
			textProblem("unready.message", u.Message, MaxFreeText),
		); p != "" {
			return p
		}
	}
	return ""
}

// firstTextProblem is the first problem that is not "", or "".
func firstTextProblem(problems ...string) string {
	for _, p := range problems {
		if p != "" {
			return p
		}
	}
	return ""
}

// textProblem reports a free text that is too long or not redacted.
func textProblem(name, text string, max int) string {
	if len(text) > max {
		return fmt.Sprintf("%s is longer than %d characters", name, max)
	}
	if holdsRedactable(text) {
		return fmt.Sprintf("%s still holds a path, an address or a host name", name)
	}
	return ""
}

// validate checks a hop run as it is read: its members and those of every
// hop are complete and of their closed lists, the free text is bounded and
// redacted. A file that breaks this is refused whole: its results would be
// read as evidence.
func (r HopRun) validate() error {
	if r.Line == "" || r.ServerVersion == "" || r.HelmVersion == "" {
		return errors.New("a hop run names its line, serverVersion and helmVersion")
	}
	if !isLine(r.Line) {
		return fmt.Errorf("line %q is not major.minor", r.Line)
	}
	if !versionRef.MatchString(r.ServerVersion) || !versionRef.MatchString(r.HelmVersion) {
		return fmt.Errorf("serverVersion %q and helmVersion %q are at most %d characters of letters, digits, '.', '+', '-' and '_'", r.ServerVersion, r.HelmVersion, MaxVersion)
	}
	if _, err := time.Parse(time.RFC3339, r.TakenAt); err != nil {
		return fmt.Errorf("takenAt %q is not RFC 3339", r.TakenAt)
	}
	if r.Architecture == "" || r.ContainerRuntimeVersion == "" || !isDigest(r.ClusterConfigDigest) || !isDigest(r.RunDigest) {
		return errors.New("a hop run names its architecture, containerRuntimeVersion, clusterConfigDigest and runDigest")
	}
	if p := runnerProblem(r.Architecture, r.ContainerRuntimeVersion); p != "" {
		return errors.New(p)
	}
	if err := checkNodes(r.Nodes); err != nil {
		return err
	}
	if !isClusterUID(r.ClusterUID) {
		return errors.New("clusterUID is the identity of the cluster, the UID of its kube-system namespace: 1 to 64 printable ASCII characters without space")
	}
	ids := map[string]bool{}
	for i, h := range r.Hops {
		if h.ID == "" || ids[h.ID] {
			return fmt.Errorf("hop %d: id %q is empty or repeated", i, h.ID)
		}
		ids[h.ID] = true
		if p := h.shapeProblem(); p != "" {
			return fmt.Errorf("hop %s: %s", h.ID, p)
		}
		if h.Failure != "" && !hopFailures[h.Failure] {
			return fmt.Errorf("hop %s: failure %q is not one of the failure codes", h.ID, h.Failure)
		}
		for _, stage := range hopStages {
			if !hopStageOK(stage, h.Stages.stage(stage)) {
				return fmt.Errorf("hop %s: stage %s is %q, not one of its values", h.ID, stage, h.Stages.stage(stage))
			}
		}
		if !oneOf(h.CleanBefore, CleanFresh, CleanVerified, CleanUnverified) || !oneOf(h.RepositoryCheck, RepositoryPublic, RepositoryPrivate, RepositoryUnresolved) {
			return fmt.Errorf("hop %s: cleanBefore %q or repositoryCheck %q is not one of its values", h.ID, h.CleanBefore, h.RepositoryCheck)
		}
		for _, d := range []string{h.ClaimDigest, h.ValuesDigest, h.SeedDigest, h.ProbesDigest, h.ObservationDigest} {
			if !isDigest(d) {
				return fmt.Errorf("hop %s: a digest is not sha256:<64 hex>", h.ID)
			}
		}
		for j, o := range h.SeedObjects {
			if o.API == "" || o.Name == "" || !oneOf(o.Outcome, "created", StageRejected, StageError, StageSkipped) {
				return fmt.Errorf("hop %s: seed object %d is not api, name and an outcome", h.ID, j)
			}
		}
		for j, p := range h.Probes {
			if !oneOf(p.Kind, ProbeReadable, ProbeWritable, ProbeCondition, ProbeCreateAfter) || !oneOf(p.When, WhenFrom, WhenAfter) || p.Target == "" || !oneOf(p.Outcome, ProbeOK, ProbeRejected, ProbeUnmet, StageSkipped, StageError) {
				return fmt.Errorf("hop %s: probe %d is not kind, when, target and an outcome", h.ID, j)
			}
		}
		for j, x := range h.Rejections {
			if x.Stage == "" || x.Reason == "" || x.Deterministic != (deterministicReasons[x.Reason] && x.Object != "") {
				return fmt.Errorf("hop %s: rejection %d is not a stage, a reason and an honest deterministic flag", h.ID, j)
			}
			// The stage is "upgrade" or the target of a probe: of the shape
			// of a target.
			if !targetRef.MatchString(x.Stage) {
				return fmt.Errorf("hop %s: the stage of rejection %d is not at most %d characters of letters, digits, '/', '.', '@', '-', '_' and space", h.ID, j, MaxTarget)
			}
		}
		for _, s := range h.CRDs.Removed {
			if !isRemovedVersion(s) {
				return fmt.Errorf("hop %s: crds.removed %q is not \"<definition> <version>\"", h.ID, s)
			}
		}
		for _, s := range h.CRDs.Leftover {
			if !isCRDName(s) {
				return fmt.Errorf("hop %s: crds.leftover %q is not a DNS subdomain of at most %d characters", h.ID, s, MaxCRDName)
			}
		}
		if len(h.Unready) > MaxUnready {
			return fmt.Errorf("hop %s: unready lists %d workloads, at most %d", h.ID, len(h.Unready), MaxUnready)
		}
		for _, u := range h.Unready {
			if u.Workload == "" || (u.RestartsAgree && u.Terminations < 3) {
				return fmt.Errorf("hop %s: an unready entry is not a workload, or claims agreeing restarts under three terminations", h.ID)
			}
		}
		if p := h.freeTextProblem(); p != "" {
			return fmt.Errorf("hop %s: %s", h.ID, p)
		}
		// An image reference and an image ID have a validator of their own;
		// the text redaction is not applied to them, since it would change a
		// numeric tag.
		if p := imagesProblem(h.Images); p != "" {
			return fmt.Errorf("hop %s: %s", h.ID, p)
		}
	}
	return nil
}

// runFileDigest is the digest of a run file with its runDigest member
// removed. A file that names a member twice, at the top or deeper, or holds
// data after its one JSON value is refused: the map below would keep the
// last of two members, and the decoder would stop before the rest.
func runFileDigest(data []byte) (string, error) {
	if repeatedMember(data) {
		return "", errors.New("an object names a member twice")
	}
	var members map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&members); err != nil {
		return "", err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return "", errors.New("trailing data after the run")
	}
	delete(members, "runDigest")
	rest, err := json.Marshal(members)
	if err != nil {
		return "", err
	}
	return canonicalDigest(rest)
}

// bindRun sets the digest the evaluation recomputes from the bytes a run
// file was read from.
func (r *HopRun) bindRun(data []byte) error {
	d, err := runFileDigest(data)
	if err != nil {
		return err
	}
	r.fileDigest = d
	return nil
}

// sealedRun is a run whose runDigest is the one the evaluation recomputes
// from the file it becomes: the digest of the run with the member removed.
// A runner calls it before it writes a run.
func sealedRun(run HopRun) HopRun {
	run.RunDigest = ""
	data, err := json.Marshal(run)
	if err != nil {
		return run
	}
	run.RunDigest, _ = runFileDigest(data)
	return run
}

// computedRunDigest is the digest of the run as read: from the file's bytes
// when it was read from one, else from the run itself.
func computedRunDigest(run HopRun) string {
	if run.fileDigest != "" {
		return run.fileDigest
	}
	data, err := json.Marshal(run)
	if err != nil {
		return ""
	}
	d, _ := runFileDigest(data)
	return d
}

// observation is what the observation digest covers: the stages, the
// failure code, every not-ready entry's workload, container, reason, exit
// code and number of terminations, every rejection's reason and object, and
// every probe's kind, when, target and outcome. No time, no pod name, no
// message: two runs of the same failure agree.
type observation struct {
	// Stages are the five stage outcomes.
	Stages HopStages `json:"stages"`
	// Failure is the failure code.
	Failure string `json:"failure"`
	// Unready are the not-ready entries without their messages.
	Unready []observedUnready `json:"unready"`
	// Rejections are the refusals.
	Rejections []observedRefusal `json:"rejections"`
	// Probes are the probes without their details.
	Probes []observedProbe `json:"probes"`
}

// observedUnready is a not-ready entry without its message.
type observedUnready struct {
	// Workload, Container and Reason name and explain the entry.
	Workload, Container, Reason string
	// ExitCode of the container.
	ExitCode int
	// Terminations the run saw.
	Terminations int
}

// observedRefusal is a rejection's reason and object.
type observedRefusal struct {
	// Reason the server gave.
	Reason string `json:"reason"`
	// Object it named.
	Object string `json:"object"`
}

// observedProbe is a probe without its detail.
type observedProbe struct {
	// Kind of the probe.
	Kind string `json:"kind"`
	// When the probe ran.
	When string `json:"when"`
	// Target of the probe.
	Target string `json:"target"`
	// Outcome of the probe.
	Outcome string `json:"outcome"`
}

// observationDigest is the digest of what a hop result observed.
func observationDigest(h HopResult) string {
	o := observation{Stages: h.Stages, Failure: h.Failure, Unready: []observedUnready{}, Rejections: []observedRefusal{}, Probes: []observedProbe{}}
	for _, u := range h.Unready {
		o.Unready = append(o.Unready, observedUnready{Workload: u.Workload, Container: u.Container, Reason: u.Reason, ExitCode: u.ExitCode, Terminations: u.Terminations})
	}
	for _, r := range h.Rejections {
		o.Rejections = append(o.Rejections, observedRefusal{Reason: r.Reason, Object: r.Object})
	}
	for _, p := range h.Probes {
		o.Probes = append(o.Probes, observedProbe{Kind: p.Kind, When: p.When, Target: p.Target, Outcome: p.Outcome})
	}
	data, err := json.Marshal(o)
	if err != nil {
		return ""
	}
	return mustDigest(data)
}

// hopRef is a hop result and the run that holds it.
type hopRef struct {
	result HopResult
	run    HopRun
}

// hopResults indexes the hop results by line, then by claim id, each id
// with every result in run order. A run again on the same line adds a
// result: repetition needs two.
func hopResults(runs Runs) map[string]map[string][]hopRef {
	out := map[string]map[string][]hopRef{}
	for _, run := range runs.Hops {
		if out[run.Line] == nil {
			out[run.Line] = map[string][]hopRef{}
		}
		for _, h := range run.Hops {
			out[run.Line][h.ID] = append(out[run.Line][h.ID], hopRef{result: h, run: run})
		}
	}
	return out
}

// flatHops is the hop results by claim id over every line, lines in order.
func flatHops(byLine map[string]map[string][]hopRef) map[string][]hopRef {
	out := map[string][]hopRef{}
	for _, line := range hopLines(byLine) {
		for id, refs := range byLine[line] {
			out[id] = append(out[id], refs...)
		}
	}
	return out
}

// hopLines are the lines that hold hop results, in order.
func hopLines(byLine map[string]map[string][]hopRef) []string {
	var lines []string
	for line := range byLine {
		lines = append(lines, line)
	}
	sortLines(lines)
	return lines
}
