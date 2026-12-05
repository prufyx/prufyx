// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"regexp"
	"strings"
	"time"
)

// Expectations of an add-on upgrade hop claim (kind addon-hop): the release
// is ready after the upgrade, or the upgrade stops the way `blocker` names.
const ExpectHopReady = "ready"

// ExpectHopBlocked: the claim says the upgrade stops at `blocker`.
const ExpectHopBlocked = "blocked"

// The four deterministic blockers: the ways an upgrade of an add-on chart
// stops that one run proves.
const (
	BlockerHelmRejected  = "helm-rejected"
	BlockerApplyRejected = "apply-rejected"
	BlockerCrashLoop     = "crash-loop"
	BlockerProbeRejected = "probe-rejected"
)

// hopBlockers is the closed list of blockers a claim may name.
var hopBlockers = map[string]bool{BlockerHelmRejected: true, BlockerApplyRejected: true, BlockerCrashLoop: true, BlockerProbeRejected: true}

// The observed value of a hop result that is not a blocker: ready, or one
// of the two timing classes and the transient refusal, which one run never
// decides.
const (
	ObservedReady             = "ready"
	ObservedRejectedTransient = "rejected-transient"
	ObservedNotReady          = "not-ready"
	ObservedProbeUnmet        = "probe-unmet"
)

// hopObservations are the observed values of the timing class.
var hopObservations = map[string]bool{ObservedRejectedTransient: true, ObservedNotReady: true, ObservedProbeUnmet: true}

// Stages of a hop result.
const (
	StageInstalled     = "installed"
	StageHelmRejected  = "helm-rejected"
	StageApplyRejected = "apply-rejected"
	StageFailed        = "failed"
	StageError         = "error"
	StageSkipped       = "skipped"
	StageReady         = "ready"
	StageNotReady      = "not-ready"
	StageUpgraded      = "upgraded"
	StageAccepted      = "accepted"
	StageRejected      = "rejected"
)

// hopStages are the stages of a hop result, in the order they run.
var hopStages = []string{"install", "ready", "seed", "upgrade", "after"}

// hopStageOK reports whether value is one the named stage of a hop result
// may have.
func hopStageOK(stage, value string) bool {
	switch stage {
	case "install":
		return oneOf(value, StageInstalled, StageHelmRejected, StageFailed, StageError, StageSkipped)
	case "ready", "after":
		return oneOf(value, StageReady, StageNotReady, StageError, StageSkipped)
	case "seed":
		return oneOf(value, StageAccepted, StageRejected, StageError, StageSkipped)
	case "upgrade":
		return oneOf(value, StageUpgraded, StageHelmRejected, StageApplyRejected, StageFailed, StageError, StageSkipped)
	}
	return false
}

// oneOf reports whether s is one of the values.
func oneOf(s string, values ...string) bool {
	for _, v := range values {
		if s == v {
			return true
		}
	}
	return false
}

// Kinds of a probe: the three a claim states, and the one the run reports
// for every after-seed.
const (
	ProbeReadable    = "readable"
	ProbeWritable    = "writable"
	ProbeCondition   = "condition"
	ProbeCreateAfter = "create-after"
)

// Outcomes of a probe of a run: ok; rejected, which the runner records only
// after a bounded retry; unmet; skipped; error, no answer.
const (
	ProbeOK       = "ok"
	ProbeRejected = "rejected"
	ProbeUnmet    = "unmet"
)

// When a probe runs: before the upgrade, after the before-seeds; or after
// the upgrade and the after-seeds (the default).
const (
	WhenFrom  = "from"
	WhenAfter = "after"
)

// Statuses of the condition a condition probe waits for.
const (
	ConditionTrue  = "True"
	ConditionFalse = "False"
)

// What the run found of the chart repository: public, private or unresolved.
const (
	RepositoryPublic     = "public"
	RepositoryPrivate    = "private"
	RepositoryUnresolved = "unresolved"
)

// What the run found of the cluster before the hop.
const (
	CleanFresh      = "fresh"
	CleanVerified   = "verified"
	CleanUnverified = "unverified"
)

// Bounds of an addon-hop claim and of a hop result.
const MaxSeedObjects = 32

// MaxUnready is how many not-ready workloads a hop result lists.
const MaxUnready = 20

// MaxFreeText is the longest free text of a run: a message, an object, a
// probe detail, an error.
const MaxFreeText = 500

// MaxDetail is the longest detail of a hop result.
const MaxDetail = 1000

// MinRepeatGap is how far apart the takenAt of two runs that repeat a
// timing class must be.
const MinRepeatGap = 10 * time.Minute

// MaxRunAge is how old a run may be and still be evaluated.
const MaxRunAge = 30 * 24 * time.Hour

// RecordLife is how long a record is valid after the run was taken.
const RecordLife = 90 * 24 * time.Hour

// MinHopTimeout is the shortest rollout wait budget a claim may name.
const MinHopTimeout = 60

// MaxHopTimeout is the longest rollout wait budget a claim may name.
const MaxHopTimeout = 1800

// MinConditionTimeout is the shortest wait of a condition probe.
const MinConditionTimeout = 1

// MaxConditionTimeout is the longest wait of a condition probe.
const MaxConditionTimeout = 600

var slugRef = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

var digestRef = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

var labelRef = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

// ownerNameRef is an owner or repository name on GitHub.
var ownerNameRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// componentRef is pkg:github/<owner>/<name>.
var componentRef = regexp.MustCompile(`^pkg:github/[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)

// fileNameRef is the id of an addon-hop claim: a file name, since the record
// of a decided claim is written as <id>.json.
var fileNameRef = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// commitRef is a full lowercase hex commit.
var commitRef = regexp.MustCompile(`^[0-9a-f]{40}$`)

// nodeOrdinalRef is the name of a node of a run: its role and an ordinal.
var nodeOrdinalRef = regexp.MustCompile(`^(control-plane|worker)-[0-9]+$`)

func isDigest(s string) bool { return digestRef.MatchString(s) }

// isLabel is a DNS-1123 label.
func isLabel(s string) bool { return len(s) <= 63 && labelRef.MatchString(s) }

func isSlug(s string) bool { return slugRef.MatchString(s) }

// githubName splits a repository github.com/<owner>/<name>.
func githubName(repo string) (owner, name string, ok bool) {
	if !strings.HasPrefix(repo, "github.com/") {
		return "", "", false
	}
	owner, name, ok = strings.Cut(strings.TrimPrefix(repo, "github.com/"), "/")
	if !ok || !ownerNameRef.MatchString(owner) || !ownerNameRef.MatchString(name) {
		return "", "", false
	}
	return owner, name, true
}

// normalizeAppVersion is the form two appVersions are compared in: no
// surrounding space, one leading v or V removed.
func normalizeAppVersion(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') {
		v = v[1:]
	}
	return v
}
