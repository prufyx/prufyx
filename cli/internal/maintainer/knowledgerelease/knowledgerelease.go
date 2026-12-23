// SPDX-License-Identifier: AGPL-3.0-only

// Package knowledgerelease builds one complete signed knowledge-database
// release from the reviewed knowledge embedded in this source tree. It is the
// offline, deterministic one-shot composition of the existing export, prepare,
// sign and finalize steps. It never generates keys, reads a clock for metadata,
// uses the network, or publishes anything.
package knowledgerelease

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/currentbundle"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgepublish"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgesign"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// ErrRejected is returned for any unusable input; it never carries key material.
var ErrRejected = errors.New("knowledge release rejected")

// ErrGuard marks a refusal by a pre-signing guard (expectation, replay, expiry
// or state check). No key file has been read when it is returned.
var ErrGuard = errors.New("knowledge release guard")

func guard(format string, a ...any) error {
	return fmt.Errorf("%s: %w", fmt.Sprintf(format, a...), errors.Join(ErrRejected, ErrGuard))
}

// Role lifetimes. Targets and snapshot live longer than the timestamp so that a
// timestamp-only refresh can keep a package fresh without the other two keys.
const (
	ContentLifetime   = 21 * 24 * time.Hour // targets and snapshot
	TimestampLifetime = 14 * 24 * time.Hour
	minRefreshMargin  = 24 * time.Hour
)

const maxPassphraseBytes = 1024

// CNCF layout names. Producers accept only ProfileCNCFProjects, also the
// empty-profile default. ProfileCNCF remains available to legacy readers.
const (
	ProfileCNCF         = "cncf"
	ProfileCNCFProjects = "cncf-projects"
)

// Options are all inputs of one release. Paths are absolute.
type Options struct {
	// Profile defaults to ProfileCNCFProjects. ProfileCNCF is reader-only.
	Profile string
	// PreviousIndex is, for ProfileCNCFProjects, the last published index
	// (a committed, generated file). Projects whose target bytes did not
	// change keep their previous revision, and Revision must be greater than
	// the previous index revision. FirstRelease stands in for it and starts a
	// fresh index layout (no index was published, or an engine capability
	// change made the old one unreadable); exactly one of the two is required.
	// FirstRelease decides the index layout only: it says nothing about
	// whether a live package exists (see NoLivePackage).
	PreviousIndex string
	FirstRelease  bool
	// OldestClient is the oldest supported client version (the content of the
	// version line of the pin file). While it is below cncfcheck.ListedFamilyFloor
	// the listed-family attestations are removed from the package before it is
	// built and signed; empty means unknown and removes them too. A value that
	// is not a version is refused. Below cncfcheck.CommunityTargetFloor the
	// target of every community project that client does not know is removed
	// too, and counted; when the knowledge holds a community project, a value
	// that is empty, not a version, or a release without a reviewed list of the
	// community projects it knows is refused.
	OldestClient string
	// listedCheck replaces the listed-family publish check. It is unexported,
	// so only this package's tests can set it (the command line cannot).
	listedCheck func(index []byte, targets [][]byte, oldestClient string) error
	// Revision is the positive knowledge revision; Version is the positive
	// TUF version used for the targets, snapshot and timestamp roles. With a
	// previous package it must exceed that package's timestamp version.
	Revision string
	Version  int64
	// Root is the signed public TUF root and RootDigest its independently
	// verified SHA-256 ("sha256:<hex>").
	Root       string
	RootDigest string
	// Role key files are encrypted role keys made by knowledge-sign init.
	TargetsKey, SnapshotKey, TimestampKey string
	// PassphraseFile holds the key passphrase (one line, mode 0600 or tighter).
	PassphraseFile string
	// PackageURL is retained for explicit rejection of retired release-plan
	// producer requests. It must be empty.
	PackageURL string
	// OutputDir is a new directory; the release is written inside it.
	OutputDir string
	// Expires optionally sets the targets and snapshot expiry (exact UTC
	// RFC3339); it may not exceed the earliest reviewed-evidence expiry or
	// Now+ContentLifetime, which is also the default. Required in CI mode.
	Expires string
	// TimestampExpires optionally sets an earlier timestamp expiry; the default
	// and maximum is min(targets expiry, Now+TimestampLifetime).
	TimestampExpires string
	// Now is the instant used to reject an already expired release and to
	// derive the default expiries.
	Now time.Time

	// CI marks an unattended run, set only by the explicit --ci flag: Expires, the content and index expectations
	// and the previous package expectation (unless NoLivePackage) are required,
	// and the run attempt must be exactly "1".
	CI bool
	// RunAttempt is the CI run attempt counter (GITHUB_RUN_ATTEMPT), supplied only under --ci. A value
	// other than "1" is always refused; an empty value only outside CI mode.
	RunAttempt string
	// ExpectContentDigest and ExpectIndexDigest bind the signature to the
	// reviewed packet: they are compared with the digests of the exported
	// targets before any key is read.
	ExpectContentDigest string
	ExpectIndexDigest   string
	// PreviousPackage is the live package; it must verify against Root and its
	// digest must equal ExpectPreviousPackageDigest.
	PreviousPackage             string
	ExpectPreviousPackageDigest string
	// NoLivePackage declares that no package is live at all (the very first
	// publication). It is the only way CI mode may sign without a predecessor,
	// and it excludes PreviousPackage and ExpectPreviousPackageDigest.
	NoLivePackage bool
}

// Result describes the written release.
type Result struct {
	// Expires is the targets and snapshot expiry.
	Expires          string                               `json:"expires"`
	TimestampExpires string                               `json:"timestampExpires"`
	Receipt          knowledgepublish.FinalizationReceipt `json:"receipt"`
	Files            []string                             `json:"files"`
	Revision         string                               `json:"revision"`
	ContentDigest    string                               `json:"contentDigest"`
	IndexDigest      string                               `json:"indexDigest"`
	// EvidenceExpiresAt is the evidence expiry bound into the signed package.
	EvidenceExpiresAt string `json:"evidenceExpiresAt"`
	PackageDigest     string `json:"packageDigest"`
	TimestampVersion  int64  `json:"timestampVersion"`
	// ListedAttestationsExcluded is the number of changelog.listed_entries
	// attestations left out of the package because the oldest supported
	// client cannot read the family. They stay in the repository knowledge.
	ListedAttestationsExcluded int `json:"listedAttestationsExcluded"`
	// CommunityProjectsExcluded is the number of community projects whose
	// target and index entry were left out of the package because the oldest
	// supported client does not know them (it would refuse the whole package);
	// CommunityProjectsLeftOut names them. Both are absent when none was left
	// out. Their data stays in the repository knowledge.
	CommunityProjectsExcluded int      `json:"communityProjectsExcluded,omitempty"`
	CommunityProjectsLeftOut  []string `json:"communityProjectsLeftOut,omitempty"`
	// ReleaseNotesExcluded is the number of release notes address records left
	// out of the package because the oldest supported client does not know the
	// section (cncfcheck.ReleaseNotesFloor). It is absent when none were. The
	// records of a community project left out whole are not counted here: that
	// project is counted once, in CommunityProjectsExcluded. They stay in the
	// repository knowledge.
	ReleaseNotesExcluded int `json:"releaseNotesExcluded,omitempty"`
	// PreviousPackageDigest is the verified live package this release replaces.
	PreviousPackageDigest string `json:"previousPackageDigest,omitempty"`
}

// Digests are the keyless identities of the exported targets.
type Digests struct {
	// ContentDigest is the sha256 of the sorted lines "<target path> <sha256 hex>\n"
	// of the index and every project target.
	ContentDigest string `json:"contentDigest"`
	// IndexDigest is the per-project index digest.
	IndexDigest string `json:"indexDigest"`
	// EvidenceExpiresAt is the canonical UTC RFC3339 expiry of the evidence
	// bundle behind the targets; a planned expiry is min(now+21d, this value).
	// It is never guessed: a target set whose evidence expiry is absent or not
	// canonical is refused (ErrEvidenceExpiryUnknown).
	EvidenceExpiresAt string `json:"evidenceExpiresAt"`
}

// ErrEvidenceExpiryUnknown is returned when the evidence expiry of the
// exported targets is absent or not canonical UTC RFC3339.
var ErrEvidenceExpiryUnknown = errors.Join(ErrRejected, errors.New("evidence expiry unknown"))

// evidenceExpiry returns value only when it is canonical UTC RFC3339.
func evidenceExpiry(value string) (string, error) {
	if _, err := parseUTC(value); err != nil {
		return "", ErrEvidenceExpiryUnknown
	}
	return value, nil
}

// built is the exported target set of one release.
type built struct {
	target    []byte // the index
	targetRel string // TUF path of target
	projects  []knowledgepublish.Target
	all       []knowledgepublish.Target // every target, index first
	admission cncfcheck.ExternalAdmission
	digests   Digests
	excluded  int // listed attestations left out of the targets
	// community are the community projects whose target was left out because
	// the oldest supported client does not know them.
	community []string
	notesOut  int // release notes records left out of the targets
}

// ComputeDigests exports the targets without any key and returns their
// digests. It is what a pre-approval plan derives and what Run then enforces.
func ComputeDigests(o Options) (Digests, error) {
	o = o.producerDefaults()
	if err := o.validateBuild(); err != nil {
		return Digests{}, err
	}
	b, err := buildTargets(o)
	if err != nil {
		return Digests{}, err
	}
	return b.digests, nil
}

// ContentDigest hashes a target set independent of order.
func ContentDigest(targets []knowledgepublish.Target) string {
	lines := make([]string, 0, len(targets))
	for _, t := range targets {
		sum := sha256.Sum256(t.Raw)
		lines = append(lines, t.Path+" "+hex.EncodeToString(sum[:])+"\n")
	}
	sort.Strings(lines)
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l))
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func buildTargets(o Options) (built, error) {
	if err := o.validateBuild(); err != nil {
		return built{}, err
	}
	return buildProjectTargets(o)
}

func buildProjectTargets(o Options) (built, error) {
	var index cncfcheck.ExternalTarget
	var projects []cncfcheck.ExternalTarget
	var excluded cncfcheck.PublishExclusions
	var err error
	if o.FirstRelease {
		index, projects, excluded, err = buildPinned(o.Revision, nil, o.OldestClient)
	} else {
		var previous []byte
		if previous, err = read(o.PreviousIndex, cncfcheck.MaxExternalTargetBytes); err != nil {
			return built{}, ErrRejected
		}
		// Refuses a revision that does not advance the previous index.
		index, projects, excluded, err = buildPinned(o.Revision, previous, o.OldestClient)
	}
	if err != nil {
		// Includes cncfcheck.ErrDistributionsNotPublishable: distribution
		// records have no project target yet, so the pack cannot be
		// published in this layout.
		return built{}, fmt.Errorf("build per-project targets: %w", errors.Join(ErrRejected, err))
	}
	raws := make([][]byte, 0, len(projects))
	for _, project := range projects {
		raws = append(raws, project.Bytes)
	}
	check := o.listedCheck
	if check == nil {
		check = cncfcheck.CheckListedFamilyShipping
	}
	if err := check(index.Bytes, raws, o.OldestClient); err != nil {
		return built{}, fmt.Errorf("listed family: %v: %w", err, ErrRejected)
	}
	// The release notes floor is checked on its own: no override of the
	// listed-family check reaches it.
	if err := cncfcheck.CheckReleaseNotesShipping(index.Bytes, raws, o.OldestClient); err != nil {
		return built{}, fmt.Errorf("release notes: %v: %w", err, ErrRejected)
	}
	parsed, err := cncfcheck.ParseExternalIndex(index.Bytes)
	if err != nil {
		return built{}, ErrRejected
	}
	admission, err := parsed.Admission()
	if err != nil {
		return built{}, ErrRejected
	}
	evidence, err := evidenceExpiry(admission.EvidenceExpiresAt)
	if err != nil {
		return built{}, err
	}
	set := make([]knowledgepublish.Target, 0, len(projects))
	for _, project := range projects {
		set = append(set, knowledgepublish.Target{Path: project.Path, Raw: project.Bytes})
	}
	all := append([]knowledgepublish.Target{{Path: index.Path, Raw: index.Bytes}}, set...)
	sum := sha256.Sum256(index.Bytes)
	return built{target: index.Bytes, targetRel: index.Path, projects: set, all: all, admission: admission,
		excluded: excluded.ListedAttestations, community: excluded.CommunityProjects, notesOut: excluded.ReleaseNotes, digests: Digests{ContentDigest: ContentDigest(all), IndexDigest: "sha256:" + hex.EncodeToString(sum[:]), EvidenceExpiresAt: evidence}}, nil
}

// Run builds, signs, verifies and writes one release. Every guard runs before
// the first key file is read.
func Run(o Options) (Result, error) {
	o = o.producerDefaults()
	if err := o.validate(); err != nil {
		return Result{}, err
	}
	rootRaw, err := read(o.Root, knowledgepublish.MaxRootBytes)
	if err != nil {
		return Result{}, ErrRejected
	}
	b, err := buildTargets(o)
	if err != nil {
		return Result{}, err
	}
	previous, err := o.preflight(b)
	if err != nil {
		return Result{}, err
	}
	targetsExp, timestampExp, err := o.expiries(b.admission.EvidenceExpiresAt)
	if err != nil {
		return Result{}, err
	}

	targetsRaw, err := signRole(o, rootRaw, metadata.TARGETS, o.TargetsKey, func() (knowledgepublish.Preparation, error) {
		return knowledgepublish.PrepareTargets(knowledgepublish.TargetsOptions{Root: rootRaw, Target: b.target, Projects: b.projects, RootDigest: o.RootDigest, Version: o.Version, Expires: targetsExp})
	})
	if err != nil {
		return Result{}, err
	}
	snapshotRaw, err := signRole(o, rootRaw, metadata.SNAPSHOT, o.SnapshotKey, func() (knowledgepublish.Preparation, error) {
		return knowledgepublish.PrepareSnapshot(knowledgepublish.SnapshotOptions{Root: rootRaw, Target: b.target, Projects: b.projects, Targets: targetsRaw, RootDigest: o.RootDigest, Version: o.Version, Expires: targetsExp})
	})
	if err != nil {
		return Result{}, err
	}
	timestampRaw, err := signRole(o, rootRaw, metadata.TIMESTAMP, o.TimestampKey, func() (knowledgepublish.Preparation, error) {
		return knowledgepublish.PrepareTimestamp(knowledgepublish.TimestampOptions{Root: rootRaw, Target: b.target, Projects: b.projects, Targets: targetsRaw, Snapshot: snapshotRaw, RootDigest: o.RootDigest, Version: o.Version, Expires: timestampExp})
	})
	if err != nil {
		return Result{}, err
	}
	finalize := knowledgepublish.FinalizePackageOptions{
		Root: rootRaw, Target: b.target, Projects: b.projects, Targets: targetsRaw, Snapshot: snapshotRaw, Timestamp: timestampRaw, RootDigest: o.RootDigest, Now: o.Now,
	}
	packageRaw, receipt, err := knowledgepublish.FinalizePackage(finalize)
	if err != nil {
		return Result{}, ErrRejected
	}
	// The verified target digest is what status.json will publish: it must be
	// the one the reviewed packet announced.
	if receipt.TargetDigest != b.digests.IndexDigest || (o.ExpectIndexDigest != "" && receipt.TargetDigest != o.ExpectIndexDigest) {
		return Result{}, guard("verified target digest differs from the expected index digest")
	}

	version := strconv.FormatInt(o.Version, 10)
	files := []outFile{
		{"root.json", rootRaw},
		{version + ".targets.json", targetsRaw},
		{version + ".snapshot.json", snapshotRaw},
		{"timestamp.json", timestampRaw},
		{ProfileCNCFProjects + "-" + o.Revision + ".tar", packageRaw},
		// The targets keep their TUF paths, so the directory can be fed back
		// to the publisher. The index is the next previous index to commit.
		{b.targetRel, b.target},
	}
	for _, p := range b.projects {
		files = append(files, outFile{p.Path, p.Raw})
	}

	result := Result{
		Expires: targetsExp, TimestampExpires: timestampExp, Receipt: receipt, Revision: o.Revision,
		ContentDigest: b.digests.ContentDigest, IndexDigest: b.digests.IndexDigest, EvidenceExpiresAt: b.digests.EvidenceExpiresAt, PackageDigest: receipt.PackageDigest,
		TimestampVersion: o.Version, ListedAttestationsExcluded: b.excluded, ReleaseNotesExcluded: b.notesOut,
		CommunityProjectsExcluded: len(b.community), CommunityProjectsLeftOut: b.community,
	}
	if previous != nil {
		result.PreviousPackageDigest = previous.PackageDigest
	}
	if err := writeAll(o.OutputDir, files, &result); err != nil {
		return Result{}, err
	}
	return result, nil
}

type outFile struct {
	name string
	raw  []byte
}

func writeAll(dir string, files []outFile, result *Result) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return ErrRejected
	}
	for _, f := range files {
		full := filepath.Join(dir, filepath.FromSlash(f.name))
		if d := path.Dir(f.name); d != "." {
			if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(d)), 0o700); err != nil {
				return ErrRejected
			}
		}
		if err := knowledgepublish.WriteExclusive(full, f.raw); err != nil {
			return ErrRejected
		}
		result.Files = append(result.Files, f.name)
	}
	return nil
}

// preflight runs every guard that must pass before a key is read. It returns
// the verified previous package, if one was given.
func (o Options) preflight(b built) (*LiveState, error) {
	if o.RunAttempt != "" && o.RunAttempt != "1" {
		return nil, guard("run attempt %q is not 1: an approved run is never replayed", o.RunAttempt)
	}
	if o.CI {
		if o.RunAttempt != "1" {
			return nil, guard("CI mode needs run attempt 1")
		}
		if o.Expires == "" {
			return nil, guard("CI mode needs an explicit expires")
		}
		if o.ExpectContentDigest == "" || o.ExpectIndexDigest == "" {
			return nil, guard("CI mode needs the expected content and index digests")
		}
		if !o.NoLivePackage && (o.ExpectPreviousPackageDigest == "" || o.PreviousPackage == "") {
			return nil, guard("CI mode needs the previous package and its expected digest")
		}
	}
	if o.NoLivePackage && (o.ExpectPreviousPackageDigest != "" || o.PreviousPackage != "") {
		return nil, guard("no live package cannot be combined with a previous package")
	}
	if o.NoLivePackage && o.Profile == ProfileCNCFProjects && !o.FirstRelease {
		return nil, guard("no live package means no published index: it needs the first-release layout")
	}
	if o.ExpectContentDigest != "" && o.ExpectContentDigest != b.digests.ContentDigest {
		return nil, guard("content digest differs from the expected one")
	}
	if o.ExpectIndexDigest != "" && o.ExpectIndexDigest != b.digests.IndexDigest {
		return nil, guard("index digest differs from the expected one")
	}
	if o.ExpectPreviousPackageDigest != "" && o.PreviousPackage == "" {
		return nil, guard("a previous package digest cannot be checked without the package")
	}
	if o.PreviousPackage == "" {
		return nil, nil
	}
	if !filepath.IsAbs(o.PreviousPackage) {
		return nil, guard("previous package path is not absolute")
	}
	live, err := InspectLiveAt(o.PreviousPackage, o.Root, o.RootDigest, o.Profile, o.ExpectPreviousPackageDigest, o.Now)
	if err != nil {
		return nil, guard("previous package does not verify against the pinned root: %v", err)
	}
	if o.ExpectPreviousPackageDigest != "" && live.PackageDigest != o.ExpectPreviousPackageDigest {
		return nil, guard("previous package digest differs from the expected one")
	}
	if o.Version <= live.TimestampVersion {
		return nil, guard("version %d does not exceed the live timestamp version %d", o.Version, live.TimestampVersion)
	}
	revision, err := strconv.ParseUint(o.Revision, 10, 63)
	liveRevision, liveErr := strconv.ParseUint(live.Revision, 10, 63)
	if err != nil || liveErr != nil || revision <= liveRevision {
		return nil, guard("revision %s does not exceed the live revision %s", o.Revision, live.Revision)
	}
	return &live, nil
}

// expiries derives the targets/snapshot expiry and the timestamp expiry.
func (o Options) expiries(evidence string) (targets, timestamp string, err error) {
	evidenceEnd, err := parseUTC(evidence)
	if err != nil {
		return "", "", ErrRejected
	}
	end := minTime(evidenceEnd, o.Now.UTC().Add(ContentLifetime))
	if o.Expires != "" {
		requested, perr := parseUTC(o.Expires)
		if perr != nil || requested.After(end) {
			return "", "", guard("expires is not canonical UTC or exceeds min(evidence expiry, now+21d)")
		}
		end = requested
	}
	if !end.After(o.Now) {
		return "", "", guard("targets and snapshot would already be expired")
	}
	tsEnd := minTime(end, o.Now.UTC().Add(TimestampLifetime))
	if o.TimestampExpires != "" {
		requested, perr := parseUTC(o.TimestampExpires)
		if perr != nil || requested.After(tsEnd) {
			return "", "", guard("timestamp expires is not canonical UTC or exceeds min(targets expiry, now+14d)")
		}
		tsEnd = requested
	}
	if !tsEnd.After(o.Now) {
		return "", "", guard("timestamp would already be expired")
	}
	return end.Format(time.RFC3339), tsEnd.Format(time.RFC3339), nil
}

func parseUTC(value string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, value)
	if err != nil || t.Location() != time.UTC || t.Format(time.RFC3339) != value {
		return time.Time{}, ErrRejected
	}
	return t, nil
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b.UTC().Truncate(time.Second)
	}
	return a.UTC().Truncate(time.Second)
}

func (o Options) producerDefaults() Options {
	if o.Profile == "" {
		o.Profile = ProfileCNCFProjects
	}
	return o
}

func (o Options) validateBuild() error {
	if o.Revision == "" {
		return ErrRejected
	}
	if _, err := strconv.ParseUint(o.Revision, 10, 63); err != nil {
		return ErrRejected
	}
	switch o.Profile {
	case ProfileCNCFProjects:
		// Fail closed: an omitted previous index would bump every project.
		// The first comparison is an XOR: both set or both unset is refused.
		if (o.PreviousIndex == "") == !o.FirstRelease || o.PreviousIndex != "" && !filepath.IsAbs(o.PreviousIndex) {
			return fmt.Errorf("the %s profile needs exactly one of a previous index and a first release: %w", ProfileCNCFProjects, ErrRejected)
		}
	default:
		return fmt.Errorf("single-target publication retired; use cncf-projects: %w", ErrRejected)
	}
	if o.PackageURL != "" {
		return fmt.Errorf("release plans are retired: %w", ErrRejected)
	}
	return nil
}

func (o Options) validate() error {
	for _, p := range []string{o.Root, o.TargetsKey, o.SnapshotKey, o.TimestampKey, o.PassphraseFile, o.OutputDir} {
		if !filepath.IsAbs(p) {
			return ErrRejected
		}
	}
	// A per-project release has no release plan, hence no package URL.
	if o.Version <= 0 || o.RootDigest == "" || o.PackageURL != "" || o.Now.IsZero() {
		return ErrRejected
	}
	return o.validateBuild()
}

func signRole(o Options, rootRaw []byte, role, keyPath string, prepare func() (knowledgepublish.Preparation, error)) ([]byte, error) {
	prep, err := prepare()
	if err != nil {
		return nil, ErrRejected
	}
	key, err := read(keyPath, knowledgesign.MaxKeyBytes)
	if err != nil {
		return nil, ErrRejected
	}
	defer wipe(key)
	passphrase, err := readPassphrase(o.PassphraseFile)
	if err != nil {
		return nil, ErrRejected
	}
	envelope, err := knowledgesign.SignRole(knowledgesign.SignOptions{
		Root: rootRaw, RootDigest: o.RootDigest, Role: role,
		Unsigned: prep.UnsignedMetadata, ExpectedPayloadDigest: payloadDigest(prep.Payload),
		EncryptedKey: key, Passphrase: passphrase,
	})
	if err != nil {
		return nil, ErrRejected
	}
	raw, err := knowledgepublish.FinalizeRole(rootRaw, o.RootDigest, role, prep.UnsignedMetadata, envelope)
	if err != nil {
		return nil, ErrRejected
	}
	return raw, nil
}

func read(path string, limit int) ([]byte, error) { return currentbundle.ReadBoundedFile(path, limit) }

func readPassphrase(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, ErrRejected
	}
	raw, err := read(path, maxPassphraseBytes)
	if err != nil {
		return nil, ErrRejected
	}
	raw = bytes.TrimRight(raw, "\r\n")
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w", ErrRejected)
	}
	return raw, nil
}

func payloadDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// Test seams for the per-project builders.
var (
	buildPinned = cncfcheck.BuildEmbeddedExternalTargetsForClient
)
