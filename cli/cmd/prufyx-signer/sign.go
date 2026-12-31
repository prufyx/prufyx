// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/tufrole"
	"github.com/secure-systems-lab/go-securesystemslib/cjson"
	"github.com/theupdateframework/go-tuf/v2/metadata"
)

const (
	// minNumber is the lowest number this signer signs. The number is the run
	// number of the publishing workflow, which starts again at 1 when the
	// workflow file is renamed; every client would then refuse the feed. The
	// floor is above the last run of the workflow when the signer was written
	// (140). It is only ever raised.
	minNumber = 141

	// lifetime is the longest life of the three roles, and margin the shortest.
	lifetime = 14 * 24 * time.Hour
	margin   = 24 * time.Hour

	// What clients accept, which is less than the publisher allows.
	maxTargetsMetadata   = 256 << 10
	maxSnapshotMetadata  = 256 << 10
	maxTimestampMetadata = 64 << 10
)

var numberRE = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)

type options struct {
	targetsDir, root, rootDigest, number, runAttempt, expires, outputDir string
}

type receipt struct {
	Number    int64  `json:"number"`
	Expires   string `json:"expires"`
	Projects  int    `json:"projects"`
	Index     string `json:"indexDigest"`
	Targets   string `json:"targetsDigest"`
	Snapshot  string `json:"snapshotDigest"`
	Timestamp string `json:"timestampDigest"`
}

// sign runs every check, signs, verifies and writes. It returns the one line
// for the log, which holds no key material.
func sign(o options, getenv func(string) string, now time.Time) (string, error) {
	now = now.UTC().Truncate(time.Second)
	if o.runAttempt != "1" {
		return "", errors.New("the run attempt is not 1: an approved run is never replayed")
	}
	number, err := parseNumber(o.number)
	if err != nil {
		return "", err
	}
	asked, err := parseAsked(o.expires, now)
	if err != nil {
		return "", err
	}
	for _, path := range []string{o.targetsDir, o.root, o.outputDir} {
		if !filepath.IsAbs(path) {
			return "", errors.New("the targets directory, the root and the output directory must be absolute paths")
		}
	}
	root, err := readRoot(o.root, o.rootDigest, now)
	if err != nil {
		return "", err
	}
	set, err := readTargets(o.targetsDir, number)
	if err != nil {
		return "", err
	}
	// 14 days, never later than asked for, and never later than the evidence.
	expires := now.Add(lifetime)
	for _, bound := range []time.Time{asked, set.evidence} {
		if bound.Before(expires) {
			expires = bound
		}
	}
	if !expires.After(now.Add(margin)) {
		return "", errors.New("the evidence expires within a day")
	}

	// Every check above passed; only now are the keys opened.
	keys, err := openKeys(root, getenv)
	defer func() {
		for _, key := range keys {
			tufrole.Wipe(key.private)
		}
	}()
	if err != nil {
		return "", err
	}

	targetsRole, err := tufrole.NewTargets(expires, number, set.files)
	if err != nil {
		return "", errors.New("the targets metadata cannot be built")
	}
	targetsRaw, err := signRole(root, metadata.TARGETS, targetsRole, keys[metadata.TARGETS], maxTargetsMetadata)
	if err != nil {
		return "", err
	}
	snapshotRole := tufrole.NewSnapshot(expires, number, targetsRaw, number)
	snapshotRaw, err := signRole(root, metadata.SNAPSHOT, snapshotRole, keys[metadata.SNAPSHOT], maxSnapshotMetadata)
	if err != nil {
		return "", err
	}
	timestampRole := tufrole.NewTimestamp(expires, number, snapshotRaw, number)
	timestampRaw, err := signRole(root, metadata.TIMESTAMP, timestampRole, keys[metadata.TIMESTAMP], maxTimestampMetadata)
	if err != nil {
		return "", err
	}
	if err := verify(root, targetsRaw, snapshotRaw, timestampRaw, number); err != nil {
		return "", err
	}

	version := strconv.FormatInt(number, 10)
	if err := write(o.outputDir, []tufrole.File{
		{Path: version + ".targets.json", Raw: targetsRaw},
		{Path: version + ".snapshot.json", Raw: snapshotRaw},
		{Path: "timestamp.json", Raw: timestampRaw},
	}); err != nil {
		return "", err
	}
	line, err := json.Marshal(receipt{
		Number: number, Expires: expires.Format(time.RFC3339), Projects: len(set.files) - 1,
		Index: tufrole.Digest(set.files[0].Raw), Targets: tufrole.Digest(targetsRaw),
		Snapshot: tufrole.Digest(snapshotRaw), Timestamp: tufrole.Digest(timestampRaw),
	})
	if err != nil {
		return "", errors.New("the receipt cannot be written")
	}
	return string(line), nil
}

func parseNumber(value string) (int64, error) {
	if !numberRE.MatchString(value) {
		return 0, errors.New("the number is not a positive integer")
	}
	number, err := strconv.ParseInt(value, 10, 64)
	if err != nil || !tufrole.ValidVersion(number) {
		return 0, errors.New("the number is out of range")
	}
	if number < minNumber {
		return 0, fmt.Errorf("the number is below the floor %d", minNumber)
	}
	return number, nil
}

func parseAsked(value string, now time.Time) (time.Time, error) {
	if value == "" {
		return time.Time{}, errors.New("the expiry asked for is empty")
	}
	asked, err := tufrole.ParseUTC(value)
	if err != nil {
		return time.Time{}, errors.New("the expiry asked for is not an exact UTC RFC3339 time")
	}
	if !asked.After(now) {
		return time.Time{}, errors.New("the expiry asked for is in the past")
	}
	if !asked.After(now.Add(margin)) {
		return time.Time{}, errors.New("the expiry asked for is less than a day away")
	}
	return asked, nil
}

func readRoot(path, digest string, now time.Time) (*metadata.Metadata[metadata.RootType], error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > tufrole.MaxRootBytes {
		return nil, errors.New("the root is not a regular file of at most 128 KiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("the root cannot be opened")
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, tufrole.MaxRootBytes+1))
	if err != nil {
		return nil, errors.New("the root cannot be read")
	}
	root, err := tufrole.AdmitRoot(raw, digest)
	if err != nil {
		return nil, fmt.Errorf("the root is refused (%v)", err)
	}
	if !root.Signed.Expires.After(now) {
		return nil, errors.New("the root has expired")
	}
	return root, nil
}

type roleKey struct {
	private ed25519.PrivateKey
	id      string
}

// openKeys opens the three role keys and holds each to its role in the root.
// The returned keys must be wiped by the caller, also after an error.
func openKeys(root *metadata.Metadata[metadata.RootType], getenv func(string) string) (map[string]roleKey, error) {
	keys := map[string]roleKey{}
	// The publishing step writes the passphrase without a newline; trailing
	// line ends are dropped, as the publisher drops them from its file.
	passphrase := bytes.TrimRight([]byte(getenv("PASSPHRASE")), "\r\n")
	defer tufrole.Wipe(passphrase)
	if !tufrole.ValidPassphrase(passphrase) {
		return keys, errors.New("PASSPHRASE is empty or not of an accepted length")
	}
	for _, role := range []struct{ name, variable string }{
		{metadata.TARGETS, "TARGETS_KEY"},
		{metadata.SNAPSHOT, "SNAPSHOT_KEY"},
		{metadata.TIMESTAMP, "TIMESTAMP_KEY"},
	} {
		value := getenv(role.variable)
		if value == "" || len(value) >= tufrole.MaxKeyBytes {
			return keys, fmt.Errorf("%s is empty or too large", role.variable)
		}
		// The secret holds the key file without its last newline.
		encoded := []byte(value + "\n")
		private, err := tufrole.DecryptPrivateKey(encoded, passphrase)
		tufrole.Wipe(encoded)
		if err != nil {
			return keys, fmt.Errorf("%s cannot be opened", role.variable)
		}
		id, err := tufrole.KeyID(private)
		delegation := root.Signed.Roles[role.name]
		if err != nil || delegation == nil || !slices.Contains(delegation.KeyIDs, id) {
			tufrole.Wipe(private)
			return keys, fmt.Errorf("%s is not a key of the %s role in the root", role.variable, role.name)
		}
		keys[role.name] = roleKey{private: private, id: id}
	}
	return keys, nil
}

// signRole signs one role, verifies the signature against the root and holds
// the result to the size clients accept.
func signRole[T metadata.Roles](root *metadata.Metadata[metadata.RootType], name string, role *metadata.Metadata[T], key roleKey, limit int) ([]byte, error) {
	payload, err := cjson.EncodeCanonical(role.Signed)
	if err != nil {
		return nil, fmt.Errorf("the %s payload cannot be built", name)
	}
	role.Signatures = []metadata.Signature{{KeyID: key.id, Signature: metadata.HexBytes(ed25519.Sign(key.private, payload))}}
	if err := root.VerifyDelegate(name, role); err != nil {
		return nil, fmt.Errorf("the %s signature does not verify against the root", name)
	}
	raw, err := role.ToBytes(false)
	if err != nil {
		return nil, fmt.Errorf("the %s metadata cannot be encoded", name)
	}
	if err := within(name, raw, limit); err != nil {
		return nil, err
	}
	return raw, nil
}

func within(name string, raw []byte, limit int) error {
	if len(raw) > limit {
		return fmt.Errorf("the %s metadata is larger than %d bytes", name, limit)
	}
	return nil
}

// verify reads the three files back as a client would: signatures, shape and
// the chain of lengths and digests.
func verify(root *metadata.Metadata[metadata.RootType], targetsRaw, snapshotRaw, timestampRaw []byte, number int64) error {
	targets, err := metadata.Targets().FromBytes(targetsRaw)
	rules := tufrole.TargetsRules{IndexPath: indexPath, MaxProjects: maxProjects, MaxTargetBytes: maxTargetBytes, ProjectPath: func(name string) bool {
		_, _, ok := tufrole.ProjectPath(name)
		return ok
	}}
	if err != nil || root.VerifyDelegate(metadata.TARGETS, targets) != nil || tufrole.TargetsShape(targets, rules) != nil || targets.Signed.Version != number {
		return errors.New("the signed targets metadata does not verify")
	}
	snapshot, err := metadata.Snapshot().FromBytes(snapshotRaw)
	if err != nil || root.VerifyDelegate(metadata.SNAPSHOT, snapshot) != nil || tufrole.SnapshotShape(snapshot) != nil || snapshot.Signed.Version != number || tufrole.MetaMatches(snapshot.Signed.Meta["targets.json"], targetsRaw, number) != nil {
		return errors.New("the signed snapshot metadata does not verify")
	}
	timestamp, err := metadata.Timestamp().FromBytes(timestampRaw)
	if err != nil || root.VerifyDelegate(metadata.TIMESTAMP, timestamp) != nil || tufrole.TimestampShape(timestamp) != nil || timestamp.Signed.Version != number || tufrole.MetaMatches(timestamp.Signed.Meta["snapshot.json"], snapshotRaw, number) != nil {
		return errors.New("the signed timestamp metadata does not verify")
	}
	return nil
}

// write creates the output directory, which must not exist, and the files.
func write(dir string, files []tufrole.File) error {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return errors.New("the output directory exists or cannot be created")
	}
	for _, f := range files {
		file, err := os.OpenFile(filepath.Join(dir, f.Path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return errors.New("an output file cannot be created")
		}
		_, writeErr := file.Write(f.Raw)
		if err := errors.Join(writeErr, file.Close()); err != nil {
			return errors.New("an output file cannot be written")
		}
	}
	return nil
}
