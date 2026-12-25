// SPDX-License-Identifier: AGPL-3.0-only

package knowledgefixture

import (
	"fmt"
	"path"
	"time"

	"github.com/theupdateframework/go-tuf/v2/metadata"
)

// ProjectsRepository signs per-project CNCF packages with ephemeral test keys
// held only in memory. It exists for tests; it never serializes a private key.
type ProjectsRepository struct {
	keys       map[string]*generatedKey
	Root       []byte
	RootDigest string
	now        time.Time
}

// ProjectsPackage describes one signed package. Targets are signed into the
// targets role by TUF path. Replace places different bytes under a signed
// target's package member; Omit drops a signed target's member; Extra adds
// unsigned package members verbatim.
type ProjectsPackage struct {
	Version int64
	Targets map[string][]byte
	Replace map[string][]byte
	Omit    []string
	Extra   map[string][]byte
	// SignedAt, when set, replaces the repository's creation time as the
	// base of the three expiries (72h, 48h and 24h after it). It lets a test
	// hold an older package whose metadata has expired next to a newer one.
	SignedAt time.Time
	// Expired names roles ("timestamp", "snapshot", "targets") whose expiry
	// is one hour in the past; the others keep their normal expiry.
	Expired []string
	// SnapshotVersion and TimestampVersion, when set, replace Version for that
	// role only (the targets role keeps Version). RootVersion above 1 adds the
	// root versions 2..RootVersion, signed with the same keys, as rotations.
	SnapshotVersion  int64
	TimestampVersion int64
	RootVersion      int64
	// Shift moves the expiry of the named role ("root", "timestamp",
	// "snapshot", "targets"), so that a role of the same version has other
	// bytes.
	Shift map[string]time.Duration
}

func (p ProjectsPackage) expiry(role string, base time.Time, lifetime time.Duration) time.Time {
	base = base.Add(p.Shift[role])
	for _, name := range p.Expired {
		if name == role {
			return time.Now().UTC().Truncate(time.Second).Add(-time.Hour)
		}
	}
	return base.Add(lifetime)
}

// NewProjectsRepository creates a version 1 root with fresh test keys.
func NewProjectsRepository(now time.Time) (*ProjectsRepository, error) {
	keys, err := generateKeySet()
	if err != nil {
		return nil, err
	}
	root, err := signedRoot(1, now, keys, nil)
	if err != nil {
		return nil, err
	}
	raw, err := root.ToBytes(false)
	if err != nil {
		return nil, err
	}
	return &ProjectsRepository{keys: keys, Root: raw, RootDigest: digest(raw), now: now}, nil
}

// Package signs targets, snapshot and timestamp at p.Version and returns the
// canonical package bytes.
func (r *ProjectsRepository) Package(p ProjectsPackage) ([]byte, error) {
	base := r.now
	if !p.SignedAt.IsZero() {
		base = p.SignedAt
	}
	targets := metadata.Targets(p.expiry("targets", base, 72*time.Hour))
	targets.Signed.Version = p.Version
	for name, raw := range p.Targets {
		info, err := metadata.TargetFile().FromBytes(name, raw, "sha256")
		if err != nil {
			return nil, fmt.Errorf("target identity %s: %w", name, err)
		}
		targets.Signed.Targets[name] = info
	}
	if _, err := targets.Sign(r.keys[metadata.TARGETS].signer); err != nil {
		return nil, err
	}
	targetsRaw, err := targets.ToBytes(false)
	if err != nil {
		return nil, err
	}
	snapshotVersion, timestampVersion := p.Version, p.Version
	if p.SnapshotVersion != 0 {
		snapshotVersion = p.SnapshotVersion
	}
	if p.TimestampVersion != 0 {
		timestampVersion = p.TimestampVersion
	}
	snapshot := metadata.Snapshot(p.expiry("snapshot", base, 48*time.Hour))
	snapshot.Signed.Version = snapshotVersion
	snapshot.Signed.Meta["targets.json"] = metaIdentity(p.Version, targetsRaw)
	if _, err := snapshot.Sign(r.keys[metadata.SNAPSHOT].signer); err != nil {
		return nil, err
	}
	snapshotRaw, err := snapshot.ToBytes(false)
	if err != nil {
		return nil, err
	}
	timestamp := metadata.Timestamp(p.expiry("timestamp", base, 24*time.Hour))
	timestamp.Signed.Version = timestampVersion
	timestamp.Signed.Meta["snapshot.json"] = metaIdentity(snapshotVersion, snapshotRaw)
	if _, err := timestamp.Sign(r.keys[metadata.TIMESTAMP].signer); err != nil {
		return nil, err
	}
	timestampRaw, err := timestamp.ToBytes(false)
	if err != nil {
		return nil, err
	}
	entries := map[string][]byte{
		fmt.Sprintf("metadata/%d.snapshot.json", snapshotVersion): snapshotRaw,
		fmt.Sprintf("metadata/%d.targets.json", p.Version):        targetsRaw,
		"metadata/timestamp.json":                                 timestampRaw,
	}
	for version := int64(2); version <= p.RootVersion; version++ {
		rotated, err := signedRoot(version, base.Add(p.Shift["root"]), r.keys, nil)
		if err != nil {
			return nil, err
		}
		rotatedRaw, err := rotated.ToBytes(false)
		if err != nil {
			return nil, err
		}
		entries[fmt.Sprintf("metadata/%d.root.json", version)] = rotatedRaw
	}
	omitted := map[string]bool{}
	for _, name := range p.Omit {
		omitted[name] = true
	}
	for name, raw := range p.Targets {
		if omitted[name] {
			continue
		}
		member := ProjectsPackageMember(name, raw)
		if replacement, ok := p.Replace[name]; ok {
			raw = replacement
		}
		entries[member] = raw
	}
	for name, raw := range p.Extra {
		entries[name] = raw
	}
	return canonicalTar(entries)
}

// ProjectsPackageMember is the hash-prefixed package member of one target.
func ProjectsPackageMember(targetPath string, raw []byte) string {
	return "targets/" + path.Dir(targetPath) + "/" + hexDigest(raw) + "." + path.Base(targetPath)
}

// Close clears the in-memory private keys.
func (r *ProjectsRepository) Close() {
	for _, key := range r.keys {
		for i := range key.private {
			key.private[i] = 0
		}
	}
}
