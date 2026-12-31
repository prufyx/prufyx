// SPDX-License-Identifier: AGPL-3.0-only

// Package tufrole is what signing one TUF role needs and nothing more: opening
// an encrypted role key, admitting the public root, building a role, the bytes
// that are signed, the shape checks of a role and the shape of a target path.
//
// It imports no other package of this module, so a program that signs with it
// carries neither the engine nor the embedded knowledge. The publisher
// (knowledgepublish), the offline signer (knowledgesign) and the feed signer
// (cmd/prufyx-signer) all call it, so they cannot read a role differently.
package tufrole

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/secure-systems-lab/go-securesystemslib/cjson"
	"github.com/secure-systems-lab/go-securesystemslib/encrypted"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const (
	EncryptedPEMType = "ENCRYPTED SIGSTORE PRIVATE KEY"
	MinPassphrase    = 16
	MaxPassphrase    = 1024
	MaxKeyBytes      = 64 << 10
	MaxRootBytes     = 128 << 10
	MaxRoleBytes     = 512 << 10

	// The index target of a per-project publication and the most projects it
	// lists. The test of knowledgerelease holds both to the engine's values.
	IndexPath   = "knowledge/cncf/index.v1.json"
	MaxProjects = 1024
)

var (
	// ErrRejected is returned for any unusable input; it never carries key
	// material.
	ErrRejected = errors.New("tuf role input rejected")

	// The three refusals of a root, in the order they are checked.
	ErrRootIdentity  = errors.New("root identity")
	ErrRootPolicy    = errors.New("root policy")
	ErrRootCanonical = errors.New("root canonical")

	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	keyIDRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)

	// A project target path, by its shape only. Which projects are community
	// projects is a question for the engine's tables, which are not here.
	projectPathRE = regexp.MustCompile(`^knowledge/(cncf|community)/projects/([a-z0-9]+(?:-[a-z0-9]+)*)\.v1\.json$`)
)

const maxProjectSlug = 64

// ValidPassphrase reports whether value has an accepted passphrase length.
func ValidPassphrase(value []byte) bool {
	return len(value) >= MinPassphrase && len(value) <= MaxPassphrase
}

// Wipe zeroes value.
func Wipe(value []byte) {
	for i := range value {
		value[i] = 0
	}
}

// Digest is "sha256:<hex>" of raw.
func Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ValidVersion reports whether version is a positive 31-bit role version.
func ValidVersion(version int64) bool { return version > 0 && version <= int64(^uint32(0)>>1) }

// ParseUTC accepts only canonical UTC RFC3339 ("...Z").
func ParseUTC(value string) (time.Time, error) {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil || parsed.Location() != time.UTC || parsed.Format(time.RFC3339) != value || !strings.HasSuffix(value, "Z") {
		return time.Time{}, ErrRejected
	}
	return parsed, nil
}

// DecryptPrivateKey recovers one Ed25519 private key from an encrypted PEM
// block. It never accepts trailing bytes, PEM headers, or a re-encoded block
// that differs from the exact supplied bytes.
func DecryptPrivateKey(raw, passphrase []byte) (ed25519.PrivateKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil || len(rest) != 0 || block.Type != EncryptedPEMType || len(block.Headers) != 0 || !bytes.Equal(raw, pem.EncodeToMemory(block)) {
		return nil, ErrRejected
	}
	plaintext, err := encrypted.Decrypt(block.Bytes, passphrase)
	if err != nil {
		return nil, ErrRejected
	}
	defer Wipe(plaintext)
	parsed, err := x509.ParsePKCS8PrivateKey(plaintext)
	if err != nil {
		return nil, ErrRejected
	}
	private, ok := parsed.(ed25519.PrivateKey)
	if !ok || len(private) != ed25519.PrivateKeySize {
		return nil, ErrRejected
	}
	defer Wipe(private)
	return append(ed25519.PrivateKey(nil), private...), nil
}

// KeyID is the TUF key identity of the public half of private.
func KeyID(private ed25519.PrivateKey) (string, error) {
	if len(private) != ed25519.PrivateKeySize {
		return "", ErrRejected
	}
	key, err := metadata.KeyFromPublicKey(private.Public())
	if err != nil {
		return "", ErrRejected
	}
	id, err := key.ID()
	if err != nil {
		return "", ErrRejected
	}
	return id, nil
}

// AdmitRoot admits exact public root bytes: the expected digest, the root
// policy (with its own signature) and the canonical form.
func AdmitRoot(raw []byte, expected string) (*metadata.Metadata[metadata.RootType], error) {
	if len(raw) == 0 || len(raw) > MaxRootBytes || !digestRE.MatchString(expected) || Digest(raw) != expected {
		return nil, ErrRootIdentity
	}
	root, err := metadata.Root().FromBytes(raw)
	if err != nil || !ValidVersion(root.Signed.Version) || RootPolicy(root, true) != nil {
		return nil, ErrRootPolicy
	}
	canonical, err := root.ToBytes(false)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, ErrRootCanonical
	}
	return root, nil
}

// RootPolicy holds a root to the only shape this repository publishes: four
// roles, Ed25519 keys, consistent snapshots and no unknown field. With signed
// it also verifies the root's own signatures.
func RootPolicy(root *metadata.Metadata[metadata.RootType], signed bool) error {
	if root == nil || root.Signed.Type != metadata.ROOT || root.Signed.Version < 1 || !ValidVersion(root.Signed.Version) || root.Signed.Expires.IsZero() || !root.Signed.ConsistentSnapshot || len(root.UnrecognizedFields) != 0 || len(root.Signed.UnrecognizedFields) != 0 || len(root.Signed.Roles) != 4 || !bytes.HasPrefix([]byte(root.Signed.SpecVersion), []byte("1.0.")) {
		return ErrRejected
	}
	for _, name := range []string{metadata.ROOT, metadata.TARGETS, metadata.SNAPSHOT, metadata.TIMESTAMP} {
		role := root.Signed.Roles[name]
		if role == nil || role.Threshold < 1 || role.Threshold > len(role.KeyIDs) || len(role.KeyIDs) > 32 || len(role.UnrecognizedFields) != 0 {
			return ErrRejected
		}
		ids := map[string]bool{}
		for _, id := range role.KeyIDs {
			key := root.Signed.Keys[id]
			if ids[id] || !keyIDRE.MatchString(id) || key == nil || key.Type != metadata.KeyTypeEd25519 || key.Scheme != metadata.KeySchemeEd25519 || len(key.UnrecognizedFields) != 0 || len(key.Value.UnrecognizedFields) != 0 {
				return ErrRejected
			}
			got, e := key.ID()
			if e != nil || got != id {
				return ErrRejected
			}
			ids[id] = true
		}
	}
	for id, key := range root.Signed.Keys {
		if key == nil || !keyIDRE.MatchString(id) || key.Type != metadata.KeyTypeEd25519 || key.Scheme != metadata.KeySchemeEd25519 || len(key.UnrecognizedFields) != 0 || len(key.Value.UnrecognizedFields) != 0 {
			return ErrRejected
		}
		computed, err := key.ID()
		if err != nil || computed != id {
			return ErrRejected
		}
	}
	if signed && root.VerifyDelegate(metadata.ROOT, root) != nil {
		return ErrRejected
	}
	return nil
}

// Payload is the OLPC-canonical byte sequence signed for one unsigned role
// envelope. The envelope must be canonical, of that role and without a
// signature.
func Payload(role string, raw []byte) ([]byte, error) {
	switch role {
	case metadata.TARGETS:
		parsed, err := metadata.Targets().FromBytes(raw)
		if err != nil || parsed == nil || len(parsed.Signatures) != 0 {
			return nil, ErrRejected
		}
		canonical, err := parsed.ToBytes(false)
		if err != nil || !bytes.Equal(canonical, raw) || parsed.Signed.Type != metadata.TARGETS {
			return nil, ErrRejected
		}
		return cjson.EncodeCanonical(parsed.Signed)
	case metadata.SNAPSHOT:
		parsed, err := metadata.Snapshot().FromBytes(raw)
		if err != nil || parsed == nil || len(parsed.Signatures) != 0 {
			return nil, ErrRejected
		}
		canonical, err := parsed.ToBytes(false)
		if err != nil || !bytes.Equal(canonical, raw) || parsed.Signed.Type != metadata.SNAPSHOT {
			return nil, ErrRejected
		}
		return cjson.EncodeCanonical(parsed.Signed)
	case metadata.TIMESTAMP:
		parsed, err := metadata.Timestamp().FromBytes(raw)
		if err != nil || parsed == nil || len(parsed.Signatures) != 0 {
			return nil, ErrRejected
		}
		canonical, err := parsed.ToBytes(false)
		if err != nil || !bytes.Equal(canonical, raw) || parsed.Signed.Type != metadata.TIMESTAMP {
			return nil, ErrRejected
		}
		return cjson.EncodeCanonical(parsed.Signed)
	default:
		return nil, ErrRejected
	}
}

// File is one target: its TUF path and exact bytes.
type File struct {
	Path string
	Raw  []byte
}

// NewTargets is the unsigned targets role over files.
func NewTargets(expires time.Time, version int64, files []File) (*metadata.Metadata[metadata.TargetsType], error) {
	role := metadata.Targets(expires)
	role.Signed.Version = version
	for _, file := range files {
		info, err := metadata.TargetFile().FromBytes(file.Path, file.Raw, "sha256")
		if err != nil {
			return nil, ErrRejected
		}
		role.Signed.Targets[file.Path] = info
	}
	return role, nil
}

// NewSnapshot is the unsigned snapshot role over the signed targets bytes.
func NewSnapshot(expires time.Time, version int64, targetsRaw []byte, targetsVersion int64) *metadata.Metadata[metadata.SnapshotType] {
	role := metadata.Snapshot(expires)
	role.Signed.Version = version
	role.Signed.Meta["targets.json"] = metaIdentity(targetsVersion, targetsRaw)
	return role
}

// NewTimestamp is the unsigned timestamp role over the signed snapshot bytes.
func NewTimestamp(expires time.Time, version int64, snapshotRaw []byte, snapshotVersion int64) *metadata.Metadata[metadata.TimestampType] {
	role := metadata.Timestamp(expires)
	role.Signed.Version = version
	role.Signed.Meta["snapshot.json"] = metaIdentity(snapshotVersion, snapshotRaw)
	return role
}

func metaIdentity(version int64, raw []byte) *metadata.MetaFiles {
	return &metadata.MetaFiles{Version: version, Length: int64(len(raw)), Hashes: metadata.Hashes{"sha256": metadata.HexBytes(sha256Bytes(raw))}}
}

// TargetsRules bounds the targets role of a per-project publication. The
// caller says which paths are project targets.
type TargetsRules struct {
	IndexPath      string
	MaxProjects    int
	MaxTargetBytes int64
	ProjectPath    func(string) bool
}

// TargetsShape accepts the per-project role (the index plus project targets).
// It checks the role only, not the bytes the role names.
func TargetsShape(role *metadata.Metadata[metadata.TargetsType], rules TargetsRules) error {
	if rules.ProjectPath == nil || role == nil || role.Signed.Type != metadata.TARGETS || !ValidVersion(role.Signed.Version) || role.Signed.Expires.IsZero() || !strings.HasPrefix(role.Signed.SpecVersion, "1.0.") || role.Signed.Delegations != nil || len(role.Signed.UnrecognizedFields) != 0 || len(role.UnrecognizedFields) != 0 {
		return ErrRejected
	}
	all := role.Signed.Targets
	if len(all) < 2 || len(all) > rules.MaxProjects+1 || all[rules.IndexPath] == nil {
		return ErrRejected
	}
	for name := range all {
		if name != rules.IndexPath && !rules.ProjectPath(name) {
			return ErrRejected
		}
	}
	for _, info := range all {
		if info == nil || info.Length < 1 || info.Length > rules.MaxTargetBytes || info.Custom != nil || len(info.UnrecognizedFields) != 0 || len(info.Hashes) != 1 || len(info.Hashes["sha256"]) != sha256.Size {
			return ErrRejected
		}
	}
	return nil
}

// SnapshotShape accepts a snapshot role that names targets.json and nothing
// else.
func SnapshotShape(role *metadata.Metadata[metadata.SnapshotType]) error {
	if role == nil || role.Signed.Type != metadata.SNAPSHOT || !ValidVersion(role.Signed.Version) || role.Signed.Expires.IsZero() || !strings.HasPrefix(role.Signed.SpecVersion, "1.0.") || len(role.Signed.Meta) != 1 || len(role.Signed.UnrecognizedFields) != 0 || len(role.UnrecognizedFields) != 0 || metaShape(role.Signed.Meta["targets.json"]) != nil {
		return ErrRejected
	}
	return nil
}

// TimestampShape accepts a timestamp role that names snapshot.json and nothing
// else.
func TimestampShape(role *metadata.Metadata[metadata.TimestampType]) error {
	if role == nil || role.Signed.Type != metadata.TIMESTAMP || !ValidVersion(role.Signed.Version) || role.Signed.Expires.IsZero() || !strings.HasPrefix(role.Signed.SpecVersion, "1.0.") || len(role.Signed.Meta) != 1 || len(role.Signed.UnrecognizedFields) != 0 || len(role.UnrecognizedFields) != 0 || metaShape(role.Signed.Meta["snapshot.json"]) != nil {
		return ErrRejected
	}
	return nil
}

// MetaMatches holds one meta entry to the exact bytes and version it names.
func MetaMatches(info *metadata.MetaFiles, raw []byte, version int64) error {
	if metaShape(info) != nil || info.Version != version || info.Length != int64(len(raw)) || !bytes.Equal(info.Hashes["sha256"], sha256Bytes(raw)) {
		return ErrRejected
	}
	return nil
}

func metaShape(info *metadata.MetaFiles) error {
	if info == nil || !ValidVersion(info.Version) || info.Length < 1 || info.Length > MaxRoleBytes || len(info.Hashes) != 1 || len(info.Hashes["sha256"]) != sha256.Size || len(info.UnrecognizedFields) != 0 {
		return ErrRejected
	}
	return nil
}

// ProjectPath reads a project target path by its shape: the project slug and
// whether the path is under the community prefix.
func ProjectPath(path string) (slug string, community, ok bool) {
	match := projectPathRE.FindStringSubmatch(path)
	if match == nil || len(match[2]) > maxProjectSlug {
		return "", false, false
	}
	return match[2], match[1] == "community", true
}

func sha256Bytes(raw []byte) []byte { sum := sha256.Sum256(raw); return sum[:] }
