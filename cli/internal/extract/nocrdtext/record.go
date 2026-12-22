// SPDX-License-Identifier: AGPL-3.0-only

package nocrdtext

import "time"

// MaxValidity is the longest span between producedAt and validUntil.
const MaxValidity = 90 * 24 * time.Hour

// Digest computes the digest over the canonical record (stub).
func Digest(r Record) string { return "" }

// Marshal returns the canonical bytes of a record (stub).
func Marshal(r Record) ([]byte, error) { return nil, nil }

// ParseRecord parses and checks a record (stub: accepts everything).
func ParseRecord(data []byte, now time.Time) (Record, error) { return Record{}, nil }

// ParseRenewal checks a replacement record against the one it replaces
// (stub: accepts everything).
func ParseRenewal(old, replacement []byte, now time.Time) error { return nil }

// CheckWindow refuses a record whose tag set is not exactly the report
// window (stub: accepts everything; 5a phase 2 replaces this stub).
func CheckWindow(r Record, window []string) error { return nil }

// VoidReason names why a stored record no longer counts.
type VoidReason string

// Void reasons.
const (
	VoidExpired        VoidReason = "valid-until-passed"
	VoidNewerTag       VoidReason = "newer-final-tag-known"
	VoidTagMoved       VoidReason = "tag-no-longer-peels-to-commit"
	VoidScannerChanged VoidReason = "scanner-version-differs"
	VoidTokensChanged  VoidReason = "token-list-differs"
)

// VoidContext is what a record is checked against.
type VoidContext struct {
	Now             time.Time
	NewestFinalTag  string
	Source          Source
	ScannerVersion  string
	TokenListDigest string
}

// Voided lists every reason a record no longer counts (stub: none).
func Voided(r Record, c VoidContext) []VoidReason { return nil }

// Render returns the one sentence a record may produce (stub: empty).
func Render(r Record) (string, error) { return "", nil }
