// SPDX-License-Identifier: AGPL-3.0-only

// Package nocrdtext scans every blob of a repository at the peeled commit of
// each release tag for text that could define a Kubernetes custom resource.
// A positive result only says that no such text was found at the scanned
// tags; it is not a statement about the project and it never feeds an
// applicability exemption, the engine, a rule or an attestation.
//
// Phase 1 skeleton: every function below is a stub that gives the wrong
// answer on purpose, so the tests start red.
package nocrdtext

import "time"

// Scanner identity, recorded in every record.
const (
	ScannerID      = "nocrdtext"
	ScannerVersion = "0"
)

// MaxBlobBytes is the read bound for one blob.
const MaxBlobBytes = 5 << 20

// MaxListedEntries is the bound for one recursive tree listing.
const MaxListedEntries = 200000

// MaxHitPaths is the number of paths named in a token-hit stop.
const MaxHitPaths = 5

// Tokens is the closed, versioned token list (case-insensitive byte search).
var Tokens []string

// TokenListDigest is the digest of the canonical token list.
func TokenListDigest() string { return "" }

// ScannerDigest is the digest of the scanner code.
func ScannerDigest() string { return "" }

// HarmlessBinaryExts is the closed list of binary file extensions that do
// not stop a scan.
var HarmlessBinaryExts []string

// Mode is the git file mode of a tree entry.
type Mode string

// Git modes.
const (
	ModeFile    Mode = "100644"
	ModeExec    Mode = "100755"
	ModeSymlink Mode = "120000"
	ModeGitlink Mode = "160000"
)

// Entry is one blob or gitlink found by a recursive listing.
type Entry struct {
	Path     string
	Mode     Mode
	ObjectID string
	Size     int64
}

// Listing is a recursive tree listing.
type Listing struct {
	RootTree  string
	Entries   []Entry
	Truncated bool
}

// Source reads a git object store. Every error is a stop for the scan.
type Source interface {
	// ResolveTag returns the peeled commit (40 hex) of a tag.
	ResolveTag(tag string) (string, error)
	ListTree(commit string) (Listing, error)
	ReadBlob(objectID string) ([]byte, error)
}

// StopReason names why a scan gave no positive result.
type StopReason string

// Stop reasons.
const (
	StopTokenHit         StopReason = "token-hit"
	StopGitlink          StopReason = "gitlink"
	StopOverBound        StopReason = "blob-over-bound"
	StopBinary           StopReason = "binary-not-listed"
	StopArchive          StopReason = "archive"
	StopLFS              StopReason = "lfs-pointer"
	StopTruncated        StopReason = "listing-truncated"
	StopReadError        StopReason = "read-error"
	StopChartDependency  StopReason = "chart-dependency-repository"
	StopKustomizeRemote  StopReason = "kustomize-remote-resource"
	StopTagUnresolved    StopReason = "tag-unresolved"
	StopSymlinkUnclear   StopReason = "symlink-unresolved"
	StopNoTags           StopReason = "no-tags"
	StopTagCommitInvalid StopReason = "tag-commit-invalid"
)

// Stop is one named reason with the tag and up to MaxHitPaths paths.
type Stop struct {
	Reason StopReason
	Tag    string
	Token  string
	Paths  []string
}

// TagEntry is the per-tag part of a record.
type TagEntry struct {
	Tag           string
	Commit        string
	RootTree      string
	EntriesListed int
	BlobsRead     int
	BytesRead     int64
	Unread        int
}

// Record is the positive result for a window of tags.
type Record struct {
	RepoID          int64
	Repo            string
	ScannerID       string
	ScannerVersion  string
	ScannerDigest   string
	TokenListDigest string
	ProducedAt      time.Time
	ValidUntil      time.Time
	Tags            []TagEntry
	Digest          string
}

// RepoRef identifies the scanned repository.
type RepoRef struct {
	ID   int64
	Name string
}

// Result is the outcome of one scan.
type Result struct {
	Positive bool
	Stops    []Stop
	Record   Record
}

// Scan searches every blob at the peeled commit of every tag. Stub: always
// positive with an empty record.
func Scan(src Source, repo RepoRef, tags []string, now time.Time) Result {
	return Result{Positive: true}
}
