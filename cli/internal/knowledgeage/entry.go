// SPDX-License-Identifier: AGPL-3.0-only

package knowledgeage

import "time"

// Entry is one end date of the embedded evidence together with the entry it
// belongs to. It feeds a maintainer's read-only list of the evidence due for
// renewal; the release gate itself works on Source.Expiries only.
type Entry struct {
	// Kind names the section the entry is in (see the Kind constants).
	Kind string
	// ID identifies the entry within its kind, from the entry's own fields.
	ID string
	// Origin is OriginMechanical, OriginReviewed or OriginUnknown.
	Origin     string
	ValidUntil time.Time
}

// Entry kinds.
const (
	KindRule            = "rule"
	KindProjectRule     = "project-rule"
	KindLineAttestation = "line-attestation"
	KindServedAPIList   = "served-api-list"
	KindPathPolicy      = "path-policy"
	KindImageIdentity   = "image-identity"
	KindChartSource     = "chart-source"
	KindChartAppVersion = "chart-app-version"
)

// Entry origins. Unknown is used whenever the record holds no basis field
// that says how its evidence was made, or a basis other than these two.
const (
	OriginMechanical = "mechanical"
	OriginReviewed   = "reviewed"
	OriginUnknown    = "unknown"
)

// OriginOfBasis maps an evidence basis token to an origin. The caller first
// applies its record format's own rule for an absent basis (if it has one);
// an absent or other token here is unknown.
func OriginOfBasis(basis string) string {
	switch basis {
	case OriginMechanical:
		return OriginMechanical
	case OriginReviewed:
		return OriginReviewed
	default:
		return OriginUnknown
	}
}
