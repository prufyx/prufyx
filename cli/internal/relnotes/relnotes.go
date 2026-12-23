// SPDX-License-Identifier: AGPL-3.0-only

// Package relnotes defines the release notes address record: for one project,
// the final releases of its repository with the tag and commit of each, and
// whether upstream published a release text there. The record holds no text,
// no title and no free field. Its address is computed from the repository and
// the tag, never stored.
//
// The record is a statement about where upstream wrote something, never a
// compatibility claim. A parser cannot see the repository: it checks form,
// order and dates, and it cannot know whether a release is missing from the
// list, whether a tag points at the stated commit, or whether a text exists.
// The knowledge gate checks the tags and the commits against git; the text, its
// digest and the date are stated by whoever proposes the record.
package relnotes

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

// PackMember is the rule pack member that holds the section.
const PackMember = "releaseNotes"

// Derivation is the only derivation a record may name.
const Derivation = "release-notes-address/1"

// Limits.
const (
	MaxReleases = 20
	MaxRecords  = 1024
	// ValidityDays is the span from readAt to validUntil.
	ValidityDays = 30
	maxTagBytes  = 128
)

// Text states.
const (
	TextPresent = "present"
	TextNone    = "none"
)

// ErrInvalid marks a malformed record or section. Every typed refusal below is
// joined with it.
var ErrInvalid = errors.New("invalid release notes record")

// Typed refusals.
var (
	ErrShape        = errors.New("a member is repeated, unknown, missing, null or trailing data follows")
	ErrComponent    = errors.New("the component is not pkg:github/<owner>/<repository> in lower case")
	ErrRepository   = errors.New("the repository is not the https://github.com/ address of the component")
	ErrDerivation   = errors.New("the derivation is not " + Derivation)
	ErrDate         = errors.New("a date is not YYYY-MM-DD")
	ErrWindow       = errors.New("validUntil is not readAt plus 30 days")
	ErrCount        = errors.New("a record lists 1 to 20 releases")
	ErrVersion      = errors.New("a version is not a final x.y.z")
	ErrPrerelease   = errors.New("a prerelease is not a release of this record")
	ErrOrder        = errors.New("the releases are not strictly ascending by version")
	ErrDuplicate    = errors.New("a version, tag or component appears twice")
	ErrTag          = errors.New("a tag is not a plain tag name that ends with its version")
	ErrCommit       = errors.New("a commit is not 40 lower-case hex digits")
	ErrText         = errors.New("text is present or none, with a digest exactly when present")
	ErrSectionOrder = errors.New("the records are not strictly ascending by component")
)

func refuse(kind error, format string, args ...any) error {
	return errors.Join(ErrInvalid, fmt.Errorf("%w: %s", kind, fmt.Sprintf(format, args...)))
}

// Release is one final release, in exactly its pack form.
type Release struct {
	Version    string `json:"version"`
	Tag        string `json:"tag"`
	Commit     string `json:"commit"`
	Text       string `json:"text"`
	TextDigest string `json:"textDigest,omitempty"`
}

// Record is one project's record, in exactly its pack form. The field order is
// the order of the digest (RecordDigest).
type Record struct {
	Component  string    `json:"component"`
	Repository string    `json:"repository"`
	Derivation string    `json:"derivation"`
	ReadAt     string    `json:"readAt"`
	ValidUntil string    `json:"validUntil"`
	Releases   []Release `json:"releases"`
}

var (
	componentRE = regexp.MustCompile(`^pkg:github/([a-z0-9][a-z0-9._-]{0,99})/([a-z0-9][a-z0-9._-]{0,99})$`)
	versionRE   = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
	commitRE    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	digestRE    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	repoRE      = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9][A-Za-z0-9._-]{0,99})/([A-Za-z0-9._-]{1,100})$`)
	tagRE       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+@/-]*$`)
)

// Parse decodes and validates a section: a non-empty JSON array of records.
// Decoding is exact: no repeated or case-folded member, no unknown member
// (a text field smuggled into a record or a release is refused), every
// required member present and not null, nothing trailing.
func Parse(raw []byte) ([]Record, error) {
	if err := strictjson.Check(raw); err != nil {
		return nil, refuse(ErrShape, "%v", err)
	}
	var shape []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &shape); err != nil {
		return nil, refuse(ErrShape, "%v", err)
	}
	for i, item := range shape {
		for _, name := range []string{"component", "repository", "derivation", "readAt", "validUntil", "releases"} {
			if v, ok := item[name]; !ok || isNull(v) {
				return nil, refuse(ErrShape, "record %d: member %q is required", i, name)
			}
		}
		var releases []map[string]json.RawMessage
		if err := json.Unmarshal(item["releases"], &releases); err != nil {
			return nil, refuse(ErrShape, "record %d: releases: %v", i, err)
		}
		for j, rel := range releases {
			for _, name := range []string{"version", "tag", "commit", "text"} {
				if v, ok := rel[name]; !ok || isNull(v) {
					return nil, refuse(ErrShape, "record %d release %d: member %q is required", i, j, name)
				}
			}
			if v, ok := rel["textDigest"]; ok && isNull(v) {
				return nil, refuse(ErrShape, "record %d release %d: textDigest is null", i, j)
			}
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var records []Record
	if err := dec.Decode(&records); err != nil {
		return nil, refuse(ErrShape, "%v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, refuse(ErrShape, "trailing data")
	}
	if err := Validate(records); err != nil {
		return nil, err
	}
	return records, nil
}

func isNull(v json.RawMessage) bool { return string(bytes.TrimSpace(v)) == "null" }

// Validate checks every record and the section as a whole: one record per
// component, in ascending component order.
func Validate(records []Record) error {
	if len(records) == 0 || len(records) > MaxRecords {
		return refuse(ErrShape, "a section holds 1-%d records, got %d", MaxRecords, len(records))
	}
	for i, r := range records {
		if err := r.Validate(); err != nil {
			return err
		}
		if i > 0 {
			switch {
			case records[i-1].Component == r.Component:
				return refuse(ErrDuplicate, "component %s", r.Component)
			case records[i-1].Component > r.Component:
				return refuse(ErrSectionOrder, "%s follows %s", r.Component, records[i-1].Component)
			}
		}
	}
	return nil
}

// Validate checks one record on its own.
func (r Record) Validate() error {
	m := componentRE.FindStringSubmatch(r.Component)
	if m == nil {
		return refuse(ErrComponent, "%q", r.Component)
	}
	if !repositoryMatches(r.Repository, m[1], m[2]) {
		return refuse(ErrRepository, "%q for %s", r.Repository, r.Component)
	}
	if r.Derivation != Derivation {
		return refuse(ErrDerivation, "%q", r.Derivation)
	}
	read, err := parseDate(r.ReadAt)
	if err != nil {
		return refuse(ErrDate, "readAt %q", r.ReadAt)
	}
	until, err := parseDate(r.ValidUntil)
	if err != nil {
		return refuse(ErrDate, "validUntil %q", r.ValidUntil)
	}
	if !until.Equal(read.AddDate(0, 0, ValidityDays)) {
		return refuse(ErrWindow, "%s to %s", r.ReadAt, r.ValidUntil)
	}
	if len(r.Releases) == 0 || len(r.Releases) > MaxReleases {
		return refuse(ErrCount, "%d releases", len(r.Releases))
	}
	tags := map[string]bool{}
	for i, rel := range r.Releases {
		if err := rel.validate(); err != nil {
			return err
		}
		if tags[rel.Tag] {
			return refuse(ErrDuplicate, "tag %s", rel.Tag)
		}
		tags[rel.Tag] = true
		if i > 0 {
			prev := r.Releases[i-1].Version
			switch c := Compare(prev, rel.Version); {
			case c == 0:
				return refuse(ErrDuplicate, "version %s", rel.Version)
			case c > 0:
				return refuse(ErrOrder, "%s follows %s", rel.Version, prev)
			}
		}
	}
	return nil
}

func (rel Release) validate() error {
	if !versionRE.MatchString(rel.Version) {
		if strings.ContainsAny(rel.Version, "-+") {
			return refuse(ErrPrerelease, "%q", rel.Version)
		}
		return refuse(ErrVersion, "%q", rel.Version)
	}
	if err := validTag(rel.Tag, rel.Version); err != nil {
		return err
	}
	if !commitRE.MatchString(rel.Commit) {
		return refuse(ErrCommit, "%q", rel.Commit)
	}
	switch rel.Text {
	case TextPresent:
		if !digestRE.MatchString(rel.TextDigest) {
			return refuse(ErrText, "release %s is present without a sha256 digest", rel.Version)
		}
	case TextNone:
		if rel.TextDigest != "" {
			return refuse(ErrText, "release %s has no text and names a digest", rel.Version)
		}
	default:
		return refuse(ErrText, "release %s: %q", rel.Version, rel.Text)
	}
	return nil
}

// repositoryMatches reports whether repository is exactly
// https://github.com/OWNER/NAME in ASCII, NAME not "." or "..", and equal to
// the owner and name of the component when only ASCII letters are folded. No
// byte outside ASCII is ever folded onto a letter.
func repositoryMatches(repository, owner, name string) bool {
	m := repoRE.FindStringSubmatch(repository)
	if m == nil || m[2] == "." || m[2] == ".." {
		return false
	}
	return asciiLower(m[1]) == owner && asciiLower(m[2]) == name
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// validTag requires a plain tag name of at most 128 bytes that ends with the
// version, preceded by nothing, "v", or one of "/-_@", so the tag of 11.2.0 is
// never the tag of 1.2.0. Only the shape is checked here: that the tag exists
// and points at the commit is for git.
func validTag(tag, version string) error {
	if len(tag) > maxTagBytes || !tagRE.MatchString(tag) || strings.Contains(tag, "..") || strings.Contains(tag, "//") || strings.HasSuffix(tag, "/") || strings.HasSuffix(tag, ".lock") || strings.Contains(tag, "@{") {
		return refuse(ErrTag, "%q", tag)
	}
	for _, segment := range strings.Split(tag, "/") {
		if segment == "." || segment == ".." || segment == "" {
			return refuse(ErrTag, "%q has an empty or dot segment", tag)
		}
	}
	if !strings.HasSuffix(tag, version) {
		return refuse(ErrTag, "%q does not end with %s", tag, version)
	}
	if prefix := strings.TrimSuffix(tag, version); prefix != "" && !strings.ContainsAny(prefix[len(prefix)-1:], "v/-_@") {
		return refuse(ErrTag, "%q: the version is not set off from the rest of the tag", tag)
	}
	return nil
}

func parseDate(s string) (time.Time, error) {
	t, err := time.Parse("2006-01-02", s)
	if err != nil || t.Format("2006-01-02") != s {
		return time.Time{}, ErrDate
	}
	return t, nil
}

// Compare orders two final versions numerically: -1, 0 or 1. Both must be
// valid; an invalid value compares as equal to nothing and sorts first.
func Compare(a, b string) int {
	pa, oka := parts(a)
	pb, okb := parts(b)
	switch {
	case !oka && !okb:
		return 0
	case !oka:
		return -1
	case !okb:
		return 1
	}
	for i := range pa {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func parts(v string) ([3]int, bool) {
	m := versionRE.FindStringSubmatch(v)
	var out [3]int
	if m == nil {
		return out, false
	}
	for i := range out {
		n, _ := strconv.Atoi(m[i+1])
		out[i] = n
	}
	return out, true
}

// ParseVersion reads a final x.y.z version with at most one leading "v"; ok is
// false for anything else (a prerelease, a build suffix, another scheme).
func ParseVersion(v string) (string, bool) {
	v = strings.TrimPrefix(v, "v")
	if !versionRE.MatchString(v) {
		return "", false
	}
	return v, true
}

// Marshal renders a section in its pack form, validated and compact.
func Marshal(records []Record) ([]byte, error) {
	if err := Validate(records); err != nil {
		return nil, err
	}
	return json.Marshal(records)
}

// RecordDigest is "sha256:" and the hex SHA-256 of the record as compact JSON,
// fields in the order of Record, an absent textDigest left out, exactly as
// encoding/json writes it, with no trailing newline. It is the one name of a
// record wherever a summary names it. An invalid record has none.
func RecordDigest(r Record) (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return "", refuse(ErrShape, "%v", err)
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// Address is the page of a release: the repository, /releases/tag/ and the
// tag with every byte except letters, digits, "-._~" and the slash written as
// %XX. It is computed, never stored.
func Address(repository, tag string) string {
	var b strings.Builder
	b.WriteString(strings.TrimSuffix(repository, "/"))
	b.WriteString("/releases/tag/")
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~', c == '/':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// Address is the address of one release of the record.
func (r Record) Address(rel Release) string { return Address(r.Repository, rel.Tag) }

// Current reports whether the record may still be shown as read: the date of
// now (UTC) is not after validUntil. After it the address is still shown, with
// the date of the last read, never silently.
func (r Record) Current(now time.Time) bool {
	until, err := parseDate(r.ValidUntil)
	if err != nil {
		return false
	}
	today, _ := parseDate(now.UTC().Format("2006-01-02"))
	return !today.After(until)
}

// End is the last second of validUntil in UTC, the end date an index names for
// a target that holds no other evidence. ok is false for an unreadable date.
func (r Record) End() (time.Time, bool) {
	until, err := parseDate(r.ValidUntil)
	if err != nil {
		return time.Time{}, false
	}
	return until.Add(24*time.Hour - time.Second), true
}

// Step is the part of a record that lies inside an upgrade step.
type Step struct {
	// Inside are the recorded releases after the start and up to the end of
	// the step, in order.
	Inside []Release
	// BeforeOldest is true when the step begins before the oldest recorded
	// release: the releases between the start and it are not known.
	BeforeOldest bool
	// AfterNewest is true when the step ends after the newest recorded
	// release: the releases between it and the end are not known.
	AfterNewest bool
}

// Step selects the releases after from and up to to. ok is false when either
// end is not a final x.y.z (with one optional leading "v") or the step does
// not go up: nothing is then named.
func (r Record) Step(from, to string) (Step, bool) {
	f, okf := ParseVersion(from)
	t, okt := ParseVersion(to)
	if !okf || !okt || Compare(f, t) >= 0 || len(r.Releases) == 0 {
		return Step{}, false
	}
	var s Step
	for _, rel := range r.Releases {
		if Compare(rel.Version, f) > 0 && Compare(rel.Version, t) <= 0 {
			s.Inside = append(s.Inside, rel)
		}
	}
	s.BeforeOldest = Compare(f, r.Releases[0].Version) < 0
	s.AfterNewest = Compare(t, r.Releases[len(r.Releases)-1].Version) > 0
	return s, true
}

// Index looks records up by component. Build it only from a validated
// section.
type Index struct{ byComponent map[string]Record }

// NewIndex indexes records (copied).
func NewIndex(records []Record) Index {
	ix := Index{byComponent: make(map[string]Record, len(records))}
	for _, r := range records {
		r.Releases = append([]Release(nil), r.Releases...)
		ix.byComponent[r.Component] = r
	}
	return ix
}

// For returns the record of a component.
func (ix Index) For(component string) (Record, bool) {
	r, ok := ix.byComponent[component]
	if !ok {
		return Record{}, false
	}
	r.Releases = append([]Release(nil), r.Releases...)
	return r, true
}

// Len is the number of indexed records.
func (ix Index) Len() int { return len(ix.byComponent) }
