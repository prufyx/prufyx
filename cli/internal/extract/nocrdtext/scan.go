// SPDX-License-Identifier: AGPL-3.0-only

// Package nocrdtext scans every blob of a repository at the peeled commit of
// each release tag for text that could define a Kubernetes custom resource.
// A positive result only says that no such text was found at the scanned
// tags; it is not a statement about the project and it never feeds an
// applicability exemption, the engine, a rule or an attestation.
//
// The scanner classifies and searches the bytes itself; it never relies on a
// tool or an attribute file of the scanned repository. Anything it cannot
// read, classify or account for is a named stop, never a pass.
package nocrdtext

import (
	"bytes"
	"crypto/sha256"
	_ "embed" // scanner source, pinned in the version digest
	"encoding/hex"
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strings"
	"time"
)

// Scanner identity, recorded in every record. Any byte change of this file,
// the token list, the harmless list, the archive list or a bound changes the
// scanner digest and needs a new version (TestScannerVersionPinsCodeAndLists).
const (
	ScannerID      = "nocrdtext"
	ScannerVersion = "2"
)

//go:embed scan.go
var scannerSource string

// MaxBlobBytes is the read bound for one blob.
const MaxBlobBytes = 5 << 20

// MaxListedEntries is the bound for one recursive tree listing.
const MaxListedEntries = 200000

// MaxTotalBytes is the bound for the listed bytes of one tree.
const MaxTotalBytes = 256 << 20

// MaxTags is the bound for the number of tags of one scan.
const MaxTags = 100

// ErrMissingObject is what a Source returns for an object the store does not
// hold (a partial or sparse store).
var ErrMissingObject = errors.New("object missing from the store")

// ArchiveExts is the closed list of archive or compressed file extensions. An
// archive is a stop and is never read inside.
var ArchiveExts = []string{".7z", ".bz2", ".gz", ".jar", ".lz4", ".rar", ".tar", ".tar.gz", ".tbz2", ".tgz", ".whl", ".xz", ".zip", ".zst"}

// Params is everything the scanner version is pinned to.
type Params struct {
	CodeDigest       string
	Tokens           []string
	HarmlessExts     []string
	ArchiveExts      []string
	MaxBlobBytes     int64
	MaxListedEntries int
	MaxTotalBytes    int64
}

// CurrentParams returns the parameters of this build.
func CurrentParams() Params {
	sum := sha256.Sum256([]byte(scannerSource))
	return Params{
		CodeDigest: hex.EncodeToString(sum[:]), Tokens: Tokens, HarmlessExts: HarmlessBinaryExts,
		ArchiveExts: ArchiveExts, MaxBlobBytes: MaxBlobBytes, MaxListedEntries: MaxListedEntries,
		MaxTotalBytes: MaxTotalBytes,
	}
}

func jsonDigest(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Digest is the digest of the canonical parameters.
func (p Params) Digest() string { return jsonDigest(p) }

// MaxHitPaths is the number of paths named in a token-hit stop.
const MaxHitPaths = 5

// Tokens is the closed, versioned token list: lower case, searched as an
// ASCII case-folded byte string in every blob and every tree path.
var Tokens = []string{
	"customresourcedefinition", "apiextensions", "customresource", "kubebuilder:",
	"controller-gen", "crd-generator", "kubernetesentity", "groupname=",
	"crd", "openapiv3schema", "x-kubernetes-", "+groupname", "+genclient",
	"deepcopy-gen", "schemegroupversion", "constrainttemplate", "resourcegraphdefinition",
}

// TokenListDigest is the digest of the canonical token list.
func TokenListDigest() string { return jsonDigest(Tokens) }

// ScannerDigest is the digest of the scanner code, token list, harmless list,
// archive list and bounds.
func ScannerDigest() string { return CurrentParams().Digest() }

// HarmlessBinaryExts is the closed list of binary file extensions that do
// not stop a scan, each only with the matching magic bytes.
var HarmlessBinaryExts = []string{".gif", ".jpeg", ".jpg", ".png"}

// Mode is the git file mode of a tree entry.
type Mode string

// Git modes.
const (
	ModeTree    Mode = "040000"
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

// ObjectKind is what a ref peels to.
type ObjectKind string

// Object kinds.
const (
	KindCommit ObjectKind = "commit"
	KindTree   ObjectKind = "tree"
	KindBlob   ObjectKind = "blob"
)

// Ref is the fully peeled target of a ref.
type Ref struct {
	ObjectID string
	Kind     ObjectKind
}

// Source reads a git object store. Every error is a stop for the scan.
type Source interface {
	// ResolveRef resolves one full ref name (refs/tags/<name>) and peels it.
	// The scanner asks for refs/tags/ names only.
	ResolveRef(ref string) (Ref, error)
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
	StopNoTags           StopReason = "no-tags"
	StopTagCommitInvalid StopReason = "tag-commit-invalid"

	// 5a phase 1 additions (trust read B2-B7, 3b).
	StopSymlink           StopReason = "symlink"
	StopUnknownMode       StopReason = "unknown-mode"
	StopMissingObject     StopReason = "missing-object"
	StopUnreadEntry       StopReason = "unread-entry"
	StopOverTreeBound     StopReason = "tree-over-bound"
	StopTagNotCommit      StopReason = "tag-not-commit"
	StopTagMoved          StopReason = "tag-moved-during-scan"
	StopSubmoduleDeclared StopReason = "submodule-declared"
	StopEmptyTree         StopReason = "tree-empty"
	StopTagInvalid        StopReason = "tag-invalid"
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
	TreesWalked   int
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

type stopSet struct{ stops []Stop }

// add records a stop; stops with the same reason, tag and token share one
// entry that names up to MaxHitPaths paths.
func (s *stopSet) add(reason StopReason, tag, token, p string) {
	for i := range s.stops {
		st := &s.stops[i]
		if st.Reason == reason && st.Tag == tag && st.Token == token {
			if p != "" && len(st.Paths) < MaxHitPaths && !slices.Contains(st.Paths, p) {
				st.Paths = append(st.Paths, p)
			}
			return
		}
	}
	st := Stop{Reason: reason, Tag: tag, Token: token}
	if p != "" {
		st.Paths = []string{p}
	}
	s.stops = append(s.stops, st)
}

func readStop(err error) StopReason {
	if errors.Is(err, ErrMissingObject) {
		return StopMissingObject
	}
	return StopReadError
}

func isHex40(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// hitToken returns the first listed token found in b (ASCII case folded).
func hitToken(b []byte) string {
	low := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		low[i] = c
	}
	for _, tok := range Tokens {
		if bytes.Contains(low, []byte(tok)) {
			return tok
		}
	}
	return ""
}

// harmless reports whether a binary blob has a listed extension AND the
// matching magic bytes. It lifts the binary stop only, never the search.
func harmless(p string, data []byte) bool {
	var magic string
	switch strings.ToLower(path.Ext(p)) {
	case ".png":
		magic = "\x89PNG\r\n\x1a\n"
	case ".gif":
		magic = "GIF8"
	case ".jpg", ".jpeg":
		magic = "\xff\xd8\xff"
	default:
		return false
	}
	return bytes.HasPrefix(data, []byte(magic))
}

// chartRepository reports a dependency that names a repository (any value).
func chartRepository(data []byte) bool {
	text := strings.NewReplacer("\"", "", "'", "").Replace(strings.ToLower(string(data)))
	for _, line := range strings.Split(text, "\n") {
		if _, v, ok := strings.Cut(line, "repository:"); ok && strings.Trim(v, " \t\r,}]") != "" {
			return true
		}
	}
	return false
}

// kustomizeRemote reports a remote resource, base, component, chart or
// generator reference (an upper bound: it stops on any remote-looking line).
func kustomizeRemote(data []byte) bool {
	for _, line := range strings.Split(strings.ToLower(string(data)), "\n") {
		t := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "- "))
		if strings.HasPrefix(t, "#") {
			continue
		}
		for _, pat := range []string{"://", "git@", "git::", "?ref=", "github.com/"} {
			if strings.Contains(t, pat) {
				return true
			}
		}
		if v, ok := strings.CutPrefix(t, "repo:"); ok && strings.Trim(v, " \t\r\"'") != "" {
			return true
		}
	}
	return false
}

// scanBlob classifies and searches one blob that was read in full.
func scanBlob(tag string, e Entry, data []byte, ss *stopSet) {
	if tok := hitToken(data); tok != "" {
		ss.add(StopTokenHit, tag, tok, e.Path)
	}
	if bytes.HasPrefix(data, []byte("version https://git-lfs.github.com/spec/v1")) {
		ss.add(StopLFS, tag, "", e.Path)
	}
	if bytes.IndexByte(data, 0) >= 0 && !harmless(e.Path, data) {
		ss.add(StopBinary, tag, "", e.Path)
	}
	switch strings.ToLower(path.Base(e.Path)) {
	case ".gitmodules":
		ss.add(StopSubmoduleDeclared, tag, "", e.Path)
	case "chart.yaml", "requirements.yaml":
		if chartRepository(data) {
			ss.add(StopChartDependency, tag, "", e.Path)
		}
	case "kustomization.yaml", "kustomization.yml", "kustomization":
		if kustomizeRemote(data) {
			ss.add(StopKustomizeRemote, tag, "", e.Path)
		}
	}
}

// scanEntry searches the path, then reads and searches the blob.
// A tree entry counts as walked only when a child of it is listed too.
func scanEntry(src Source, tag string, e Entry, dirs map[string]bool, te *TagEntry, ss *stopSet) {
	if tok := hitToken([]byte(e.Path)); tok != "" {
		ss.add(StopTokenHit, tag, tok, e.Path)
	}
	switch e.Mode {
	case ModeTree:
		if dirs[e.Path] {
			te.TreesWalked++
		} else {
			ss.add(StopUnreadEntry, tag, "", e.Path)
		}
		return
	case ModeSymlink:
		ss.add(StopSymlink, tag, "", e.Path)
		return
	case ModeGitlink:
		ss.add(StopGitlink, tag, "", e.Path)
		return
	case ModeFile, ModeExec:
	default:
		ss.add(StopUnknownMode, tag, "", e.Path)
		return
	}
	low := strings.ToLower(e.Path)
	for _, ext := range ArchiveExts {
		if strings.HasSuffix(low, ext) {
			ss.add(StopArchive, tag, "", e.Path)
			return
		}
	}
	if e.Size > MaxBlobBytes {
		ss.add(StopOverBound, tag, "", e.Path)
		return
	}
	if e.ObjectID == "" {
		ss.add(StopUnreadEntry, tag, "", e.Path)
		return
	}
	data, err := src.ReadBlob(e.ObjectID)
	if err != nil {
		ss.add(readStop(err), tag, "", e.Path)
		return
	}
	if int64(len(data)) != e.Size {
		ss.add(StopUnreadEntry, tag, "", e.Path)
		return
	}
	te.BlobsRead++
	te.BytesRead += int64(len(data))
	scanBlob(tag, e, data, ss)
}

// scanTag lists the tree of one commit and accounts for every entry:
// listed = blobs read + trees walked + unread.
func scanTag(src Source, tag, commit string, ss *stopSet) TagEntry {
	te := TagEntry{Tag: tag, Commit: commit}
	l, err := src.ListTree(commit)
	if err != nil {
		ss.add(readStop(err), tag, "", "")
		return te
	}
	te.RootTree, te.EntriesListed = l.RootTree, len(l.Entries)
	te.Unread = te.EntriesListed
	switch {
	case l.RootTree == "":
		ss.add(StopReadError, tag, "", "")
		return te
	case l.Truncated:
		ss.add(StopTruncated, tag, "", "")
		return te
	case len(l.Entries) == 0:
		ss.add(StopEmptyTree, tag, "", "")
		return te
	case len(l.Entries) > MaxListedEntries:
		ss.add(StopOverTreeBound, tag, "", "")
		return te
	}
	var total int64
	dirs := map[string]bool{}
	for _, e := range l.Entries {
		if e.Size < 0 {
			ss.add(StopUnreadEntry, tag, "", e.Path)
			return te
		}
		total += e.Size
		for i := 0; i < len(e.Path); i++ {
			if e.Path[i] == '/' {
				dirs[e.Path[:i]] = true
			}
		}
	}
	if total > MaxTotalBytes {
		ss.add(StopOverTreeBound, tag, "", "")
		return te
	}
	for _, e := range l.Entries {
		scanEntry(src, tag, e, dirs, &te, ss)
	}
	te.Unread = te.EntriesListed - te.BlobsRead - te.TreesWalked
	if te.BlobsRead == 0 {
		ss.add(StopEmptyTree, tag, "", "")
	}
	return te
}

// validTag allows the characters of a plain release tag name.
func validTag(s string) bool {
	if s == "" || len(s) > 128 || strings.Contains(s, "..") || strings.Contains(s, "//") ||
		strings.ContainsAny(s[:1]+s[len(s)-1:], "/") || strings.ContainsAny(s[:1], "-.") {
		return false
	}
	for _, c := range []byte(s) {
		if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && !strings.ContainsRune("._+-/@", rune(c)) {
			return false
		}
	}
	return true
}

// Scan searches every blob and path at the peeled commit of every tag. Only
// refs/tags/<name> is resolved; every tag is peeled again after the last read.
func Scan(src Source, repo RepoRef, tags []string, now time.Time) Result {
	var ss stopSet
	if len(tags) == 0 {
		ss.add(StopNoTags, "", "", "")
		return Result{Stops: ss.stops}
	}
	seen := map[string]bool{}
	for _, tag := range tags {
		if len(tags) > MaxTags || !validTag(tag) || seen[tag] {
			ss.add(StopTagInvalid, tag, "", "")
		}
		seen[tag] = true
	}
	if len(ss.stops) > 0 {
		return Result{Stops: ss.stops}
	}
	peeled := map[string]Ref{}
	var entries []TagEntry
	for _, tag := range tags {
		ref, err := src.ResolveRef("refs/tags/" + tag)
		switch {
		case err != nil:
			ss.add(StopTagUnresolved, tag, "", "")
		case ref.Kind != KindCommit:
			ss.add(StopTagNotCommit, tag, "", "")
		case !isHex40(ref.ObjectID):
			ss.add(StopTagCommitInvalid, tag, "", "")
		default:
			peeled[tag] = ref
			entries = append(entries, scanTag(src, tag, ref.ObjectID, &ss))
		}
	}
	for _, tag := range tags {
		if first, ok := peeled[tag]; ok {
			if again, err := src.ResolveRef("refs/tags/" + tag); err != nil || again != first {
				ss.add(StopTagMoved, tag, "", "")
			}
		}
	}
	if len(ss.stops) > 0 {
		return Result{Stops: ss.stops}
	}
	rec := Record{
		RepoID: repo.ID, Repo: repo.Name, ScannerID: ScannerID, ScannerVersion: ScannerVersion,
		ScannerDigest: ScannerDigest(), TokenListDigest: TokenListDigest(),
		ProducedAt: now.UTC(), ValidUntil: now.UTC().Add(MaxValidity), Tags: entries,
	}
	rec.Digest = Digest(rec)
	return Result{Positive: true, Record: rec}
}
