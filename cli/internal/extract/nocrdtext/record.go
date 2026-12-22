// SPDX-License-Identifier: AGPL-3.0-only

package nocrdtext

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// MaxValidity is the longest span between producedAt and validUntil.
const MaxValidity = 90 * 24 * time.Hour

// canonical returns the record with its times in UTC.
func canonical(r Record) Record {
	r.ProducedAt, r.ValidUntil = r.ProducedAt.UTC(), r.ValidUntil.UTC()
	return r
}

// Digest computes the digest over the canonical record (empty on failure).
func Digest(r Record) string {
	r = canonical(r)
	r.Digest = ""
	return jsonDigest(r)
}

// Marshal returns the canonical bytes of a record.
func Marshal(r Record) ([]byte, error) { return json.Marshal(canonical(r)) }

// validRepo accepts owner/name with plain characters only.
func validRepo(s string) bool {
	owner, name, ok := strings.Cut(s, "/")
	if !ok || len(s) > 200 {
		return false
	}
	for _, part := range []string{owner, name} {
		if part == "" || part == "." || part == ".." {
			return false
		}
		for _, c := range []byte(part) {
			if (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && !strings.ContainsRune("._-", rune(c)) {
				return false
			}
		}
	}
	return true
}

// check refuses a record that is incomplete, inconsistent or whose digest
// does not match its content.
func check(r Record) error {
	if r.RepoID <= 0 || !validRepo(r.Repo) || r.ScannerID != ScannerID || r.ScannerVersion == "" ||
		r.ScannerDigest == "" || r.TokenListDigest == "" {
		return errors.New("record identity incomplete")
	}
	if r.ProducedAt.IsZero() || !r.ValidUntil.After(r.ProducedAt) || r.ValidUntil.After(r.ProducedAt.Add(MaxValidity)) {
		return errors.New("record validity window wrong")
	}
	if len(r.Tags) == 0 || len(r.Tags) > MaxTags {
		return errors.New("record names no tag")
	}
	seen := map[string]bool{}
	for _, te := range r.Tags {
		switch {
		case !validTag(te.Tag) || seen[te.Tag]:
			return fmt.Errorf("tag entry %q invalid or duplicated", te.Tag)
		case !isHex40(te.Commit) || !isHex40(te.RootTree):
			return fmt.Errorf("tag %s: commit or root tree invalid", te.Tag)
		case te.BlobsRead <= 0 || te.TreesWalked < 0 || te.BytesRead < 0 || te.BytesRead > MaxTotalBytes || te.EntriesListed > MaxListedEntries:
			return fmt.Errorf("tag %s: counts out of range", te.Tag)
		case te.Unread != 0 || te.EntriesListed != te.BlobsRead+te.TreesWalked:
			return fmt.Errorf("tag %s: entries are not all read", te.Tag)
		}
		seen[te.Tag] = true
	}
	if r.Digest == "" || r.Digest != Digest(r) {
		return errors.New("record digest does not match its content")
	}
	return nil
}

func decode(data []byte) (Record, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var r Record
	if err := dec.Decode(&r); err != nil {
		return Record{}, fmt.Errorf("record: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Record{}, errors.New("record: trailing data")
	}
	if err := check(r); err != nil {
		return Record{}, err
	}
	return r, nil
}

// ParseRecord parses and checks a record; an expired one is refused.
func ParseRecord(data []byte, now time.Time) (Record, error) {
	r, err := decode(data)
	if err != nil {
		return Record{}, err
	}
	if !now.Before(r.ValidUntil) {
		return Record{}, errors.New("record validUntil has passed")
	}
	return r, nil
}

// ParseRenewal checks a replacement record against the one it replaces: the
// same repository, and a new scan (producedAt after the old one), never only a
// moved validUntil. The old record may already have expired.
func ParseRenewal(old, replacement []byte, now time.Time) error {
	o, err := decode(old)
	if err != nil {
		return err
	}
	n, err := ParseRecord(replacement, now)
	if err != nil {
		return err
	}
	if n.RepoID != o.RepoID || n.Repo != o.Repo {
		return errors.New("renewal names another repository")
	}
	if !n.ProducedAt.After(o.ProducedAt) {
		return errors.New("renewal is not a new scan")
	}
	return nil
}

// CheckWindow refuses a record whose tag set is not exactly the report
// window (any order; fewer, more, different or duplicated tags are refused).
func CheckWindow(r Record, window []string) error {
	got := make([]string, 0, len(r.Tags))
	for _, te := range r.Tags {
		got = append(got, te.Tag)
	}
	w := slices.Clone(window)
	slices.Sort(got)
	slices.Sort(w)
	if len(w) == 0 || !slices.Equal(got, w) || len(slices.Compact(slices.Clone(w))) != len(w) {
		return errors.New("record tag set is not the report window")
	}
	return nil
}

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
	ScannerDigest   string
	TokenListDigest string
}

// Voided lists every reason a record no longer counts. What cannot be shown
// to hold (no newest tag given, no source, a tag that does not resolve to the
// recorded commit) voids the record.
func Voided(r Record, c VoidContext) []VoidReason {
	var out []VoidReason
	if !c.Now.Before(r.ValidUntil) {
		out = append(out, VoidExpired)
	}
	if len(r.Tags) == 0 || c.NewestFinalTag != r.Tags[len(r.Tags)-1].Tag {
		out = append(out, VoidNewerTag)
	}
	for _, te := range r.Tags {
		ok := false
		if c.Source != nil {
			ref, err := c.Source.ResolveRef("refs/tags/" + te.Tag)
			ok = err == nil && ref.Kind == KindCommit && ref.ObjectID == te.Commit
		}
		if !ok {
			out = append(out, VoidTagMoved)
			break
		}
	}
	if c.ScannerVersion != r.ScannerVersion || c.ScannerDigest != r.ScannerDigest {
		out = append(out, VoidScannerChanged)
	}
	if c.TokenListDigest != r.TokenListDigest {
		out = append(out, VoidTokensChanged)
	}
	return out
}
