// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"github.com/prufyx/prufyx/cli/internal/extract"
)

// Published artifacts.
//
// A target may name, per release, the artifacts its project publishes for
// installing that release. Nothing in this package's derivation reads them:
// Extractor.PublishedStep is the only reader, and nothing calls it yet.

// Kinds of a published artifact.
const (
	ArtifactManifest = "manifest"
	ArtifactChart    = "chart"
)

// PublishedRelease is the published artifacts of one release.
type PublishedRelease struct {
	Version   string
	Artifacts []PublishedArtifact
}

// PublishedArtifact is one artifact, pinned by the sha256 of its bytes.
// Chart and ChartVersion are set for a chart and only for a chart.
type PublishedArtifact struct {
	Kind         string `json:"kind"`
	URL          string `json:"url"`
	SHA256       string `json:"sha256"`
	Chart        string `json:"chart,omitempty"`
	ChartVersion string `json:"chartVersion,omitempty"`
}

type publishedJSON struct {
	Version   string              `json:"version"`
	Artifacts []PublishedArtifact `json:"artifacts"`
}

// Reasons a published step is withheld.
const (
	PublishedNotDeclared        = "not-declared"
	PublishedUnsupportedTarget  = "unsupported-target"
	PublishedUnknownStep        = "unknown-step"
	PublishedLineIncomplete     = "line-incomplete"
	PublishedSourceUnread       = "source-unread"
	PublishedArtifactMissing    = "artifact-missing"
	PublishedDigestMismatch     = "digest-mismatch"
	PublishedChartUnreadable    = "chart-unreadable"
	PublishedChartIdentity      = "chart-identity"
	PublishedDependencyMissing  = "dependency-missing"
	PublishedTemplated          = "templated-template"
	PublishedValuesGated        = "values-gated"
	PublishedUndecodable        = "artifact-undecodable"
	PublishedEmbedded           = "embedded-definition"
	PublishedDuplicate          = "duplicate-definition"
	PublishedEmpty              = "artifact-empty"
	PublishedSetDiffers         = "set-differs"
	PublishedCRDWriteGrant      = "definition-write-grant"
	PublishedEscalationGrant    = "escalation-grant"
	PublishedRoleOutside        = "role-outside-artifact"
	PublishedRightsUnread       = "rights-unread"
	PublishedProgramUnread      = "program-unread"
	PublishedDefinitionRemoved  = "definition-removed"
	PublishedServedDroppedPatch = "served-dropped-within-line"
)

// ArtifactSource returns the bytes of the artifact with the given digest.
type ArtifactSource func(sha256 string) ([]byte, error)

// PublishedProof is what one release's artifacts were found to hold.
type PublishedProof struct {
	Version string   `json:"version"`
	Tag     string   `json:"tag"`
	Commit  string   `json:"commit"`
	SHA256  []string `json:"sha256"`
	// CRDs are the definitions of the artifacts, equal to the release's own
	// inventory; Foreign the ones of another project by the reviewed table.
	CRDs    []CRD    `json:"crds"`
	Foreign []string `json:"foreign,omitempty"`
}

// PublishedDecision answers whether the published artifacts decide a step.
// The zero value decides nothing.
type PublishedDecision struct {
	Decided  bool             `json:"decided"`
	Reason   string           `json:"reason,omitempty"`
	Detail   string           `json:"detail,omitempty"`
	Releases []PublishedProof `json:"releases,omitempty"`
}

// PublishedStep is not implemented yet.
func (x *Extractor) PublishedStep(r extract.PinnedReader, repo extract.RepoRef, index extract.ReleaseIndex, pair extract.VersionPair, fetch ArtifactSource) (PublishedDecision, error) {
	return PublishedDecision{Reason: "not-implemented"}, nil
}
