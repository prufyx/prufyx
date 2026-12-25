// SPDX-License-Identifier: AGPL-3.0-only

// Package communityidentity is the second list of public project identities,
// beside the custom-resource table: a project that has no custom resource
// definitions and is not in the CNCF landscape catalog can be named by its
// GitHub repository. The list ships empty and is compiled into the program.
//
// A row is a repository (owner and name), its numeric repository identifier,
// and a licence label with the licence file it was read from at a pinned
// commit. It holds no API group, no fact, no version and no free text, and it
// asserts nothing about the project: a row alone changes no answer.
//
// The slug is computed from the repository (owner, a hyphen, the repository
// name, lower case, every character that is not a small letter or digit
// becomes one hyphen) and the loader computes it again and compares. A slug
// that is longer than 64 characters, that starts or ends with a hyphen, that
// holds two hyphens in a row, or whose repository name starts with a dot is
// refused, never repaired. The display name (owner/repository) and the
// component (pkg:github/owner/repository, lower case) are computed and not in
// the file.
//
// The slug is internal. A user names the project by owner/repository and the
// slug does not resolve as input (SlugOf takes the display name only).
//
// This package reads nothing but its own file. Uniqueness against the other
// identity sources is decided by the caller that can see them: Taken is the
// set a caller fills, List.Clashes the refusal.
//
// Which sources are held against the list, and where:
//   - At load, in the program itself: the CNCF landscape catalog with its extra
//     components, the custom-resource table and the project registry. A row
//     that clashes with any of them refuses the whole bundle, naming the row
//     and the source (a program with a contradicting built-in list must not
//     answer, so this stays closed).
//   - Only in the CI test and the maintainer command (package identitysources):
//     the sub-project overlay, which is a repository file and not compiled in,
//     and the project names of the image table. The running program does not
//     read them.
//
// Names compare in ASCII only (asciiLower): a name with a byte outside ASCII
// matches nothing.
//
// The numeric repository identifier is checked only to be a positive whole
// number that no other row of this list repeats. Nothing compares it with the
// real repository on the host, and no other source holds it, so a project
// renamed on GitHub can stand in another source under its old address and
// here under the new one without a clash. A row needs a check of the
// identifier against the host first; until then the shipped list stays empty.
package communityidentity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Schema is the schema of the identities file.
const Schema = "prufyx.io/community-identities/v1"

const (
	// MaxSlugLength is the longest slug a project target path admits.
	MaxSlugLength = 64
	// MaxRows bounds the list.
	MaxRows = 4096
	// MaxBytes bounds the file.
	MaxBytes = 4 << 20
	// NoAssertion is the licence value of a repository whose licence is not
	// identified; it is shown as "not identified".
	NoAssertion = "NOASSERTION"

	maxJSONDepth = 8
	maxClip      = 80
)

// Refusal kinds: one per rule.
const (
	KindDecode          = "decode"
	KindSchema          = "schema"
	KindUnknownField    = "unknown-field"
	KindDuplicateKey    = "duplicate-key"
	KindTrailing        = "trailing-data"
	KindTooMany         = "too-many-rows"
	KindOrder           = "order"
	KindDuplicate       = "duplicate"
	KindRepository      = "repository"
	KindRepositoryID    = "repository-id"
	KindLeadingDot      = "leading-dot"
	KindTooLong         = "too-long"
	KindSeparatorEdge   = "separator-at-edge"
	KindDoubleSeparator = "double-separator"
	KindSlugMismatch    = "slug-mismatch"
	KindLicense         = "license"
	KindLicenseSource   = "license-source"
	KindClash           = "clash"
)

// ErrRefused is matched (errors.Is) by every refusal of the list. A refused
// list is refused as a whole.
var ErrRefused = errors.New("community identities refused")

// Refusal is a typed refusal: Kind names the rule, Slug the row (empty for a
// file-level refusal).
type Refusal struct {
	Kind   string
	Slug   string
	Detail string
}

func (e *Refusal) Error() string {
	if e.Slug == "" {
		return fmt.Sprintf("community identities: %s: %s", e.Kind, e.Detail)
	}
	return fmt.Sprintf("community identities: row %q: %s: %s", clip(e.Slug), e.Kind, e.Detail)
}

// Is makes every Refusal an ErrRefused.
func (e *Refusal) Is(target error) bool { return target == ErrRefused }

func refuse(kind, slug, format string, args ...any) *Refusal {
	return &Refusal{Kind: kind, Slug: slug, Detail: fmt.Sprintf(format, args...)}
}

func clip(s string) string {
	if len(s) > maxClip {
		return s[:maxClip] + "..."
	}
	return s
}

// Identity is one row of the file.
type Identity struct {
	Slug          string `json:"slug"`
	Repository    string `json:"repository"`
	RepositoryID  int64  `json:"repositoryId"`
	License       string `json:"license"`
	LicenseSource string `json:"licenseSource"`
}

var (
	// repositoryRE is a plain GitHub repository: an owner of 1 to 39 letters,
	// digits and inner hyphens, and a repository name of 1 to 100 letters,
	// digits, dots, underscores and hyphens.
	repositoryRE = regexp.MustCompile(`^https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)/([A-Za-z0-9._-]{1,100})$`)
	// licenseFileRE is the licence file under the repository, at a full commit.
	licenseFileRE = regexp.MustCompile(`^/blob/[0-9a-f]{40}/(LICENSE|COPYING)([.-][A-Za-z0-9]{1,16})?$`)
)

// closedLicense reports whether value is on the closed list of licence values
// (SPDX identifiers). Any other licence is NOASSERTION.
func closedLicense(value string) bool {
	switch value {
	case "Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MPL-2.0", "Unlicense",
		"GPL-2.0-only", "GPL-3.0-only", "LGPL-2.1-only", "LGPL-3.0-only", "AGPL-3.0-only", NoAssertion:
		return true
	}
	return false
}

func splitRepository(repository string) (owner, name string, ok bool) {
	match := repositoryRE.FindStringSubmatch(repository)
	if match == nil {
		return "", "", false
	}
	return match[1], match[2], true
}

// asciiLower folds the ASCII capital letters only. A letter outside ASCII is
// left as it is, so no byte of a name ever folds onto a letter it is not (the
// Kelvin sign is not a k): a name with any such byte matches nothing.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// ComputeSlug computes the slug of a repository: owner, a hyphen, the
// repository name, lower case, every character that is not a small letter or
// digit becoming one hyphen. A result that does not fit the slug rules is a
// typed refusal and is never repaired.
func ComputeSlug(owner, repository string) (string, *Refusal) {
	if strings.HasPrefix(repository, ".") {
		return "", refuse(KindLeadingDot, "", "the repository name starts with a dot")
	}
	lower := asciiLower(owner + "-" + repository)
	out := make([]byte, len(lower))
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' {
			out[i] = c
		} else {
			out[i] = '-'
		}
	}
	slug := string(out)
	switch {
	case len(slug) > MaxSlugLength:
		return "", refuse(KindTooLong, "", "the slug has %d characters; the longest is %d", len(slug), MaxSlugLength)
	case slug[0] == '-' || slug[len(slug)-1] == '-':
		return "", refuse(KindSeparatorEdge, "", "the slug starts or ends with a hyphen")
	case strings.Contains(slug, "--"):
		return "", refuse(KindDoubleSeparator, "", "the slug holds two hyphens in a row")
	}
	return slug, nil
}

// Display is the name a user types and reads: owner/repository, as the
// repository spells it. It is empty for a row that is not a plain repository.
func (i Identity) Display() string {
	owner, name, ok := splitRepository(i.Repository)
	if !ok {
		return ""
	}
	return owner + "/" + name
}

// Component is the package URL of the repository, lower case.
func (i Identity) Component() string {
	display := i.Display()
	if display == "" {
		return ""
	}
	return "pkg:github/" + asciiLower(display)
}

// licenseLabel is the licence as shown to a user: NOASSERTION is "not
// identified".
func (i Identity) licenseLabel() string {
	if i.License == NoAssertion {
		return "not identified"
	}
	return i.License
}

// check validates one row on its own.
func (i Identity) check() *Refusal {
	owner, name, ok := splitRepository(i.Repository)
	if !ok {
		return refuse(KindRepository, i.Slug, "the repository is not https://github.com/<owner>/<repository>")
	}
	slug, r := ComputeSlug(owner, name)
	if r != nil {
		r.Slug = i.Slug
		return r
	}
	if slug != i.Slug {
		return refuse(KindSlugMismatch, i.Slug, "the slug is not the one computed from the repository")
	}
	if i.RepositoryID < 1 {
		return refuse(KindRepositoryID, i.Slug, "the repository identifier is not a positive whole number")
	}
	if !closedLicense(i.License) {
		return refuse(KindLicense, i.Slug, "the licence is not a value of the closed list")
	}
	if i.LicenseSource == "" && i.License == NoAssertion {
		return nil
	}
	rest, found := strings.CutPrefix(i.LicenseSource, i.Repository)
	if !found || !licenseFileRE.MatchString(rest) {
		return refuse(KindLicenseSource, i.Slug, "the licence source is not the licence file of the repository at a full commit")
	}
	return nil
}

type document struct {
	Schema   string     `json:"schema"`
	Projects []Identity `json:"projects"`
}

// List is a parsed, validated list. The zero value is the empty list.
type List struct {
	rows      []Identity
	bySlug    map[string]int
	byDisplay map[string]int
}

// Len is the number of rows.
func (l List) Len() int { return len(l.rows) }

// Identities returns a copy of the rows, ordered by slug.
func (l List) Identities() []Identity { return append([]Identity(nil), l.rows...) }

// Lookup returns the row of a slug.
func (l List) Lookup(slug string) (Identity, bool) {
	i, ok := l.bySlug[slug]
	if !ok {
		return Identity{}, false
	}
	return l.rows[i], true
}

// ByDisplay returns the row of an owner/repository name. GitHub names are not
// case sensitive, so any letter case finds the row; the row keeps the spelling
// it was listed with.
func (l List) ByDisplay(display string) (Identity, bool) {
	i, ok := l.byDisplay[asciiLower(display)]
	if !ok {
		return Identity{}, false
	}
	return l.rows[i], true
}

func newList(rows []Identity) List {
	l := List{rows: rows, bySlug: make(map[string]int, len(rows)), byDisplay: make(map[string]int, len(rows))}
	for i, r := range rows {
		l.bySlug[r.Slug] = i
		l.byDisplay[asciiLower(r.Display())] = i
	}
	return l
}

// NewList builds a list from rows and refuses it exactly as Parse refuses the
// file that holds them. It is for callers that hold rows already decoded (a
// proposal), so the proposal is held to the loader's rules.
func NewList(rows []Identity) (List, error) {
	if len(rows) > MaxRows {
		return List{}, refuse(KindTooMany, "", "more than %d rows", MaxRows)
	}
	seenID := map[int64]bool{}
	for index, row := range rows {
		if r := row.check(); r != nil {
			return List{}, r
		}
		if index > 0 {
			switch {
			case rows[index-1].Slug == row.Slug:
				return List{}, refuse(KindDuplicate, row.Slug, "the slug is listed twice")
			case rows[index-1].Slug > row.Slug:
				return List{}, refuse(KindOrder, row.Slug, "the rows are not sorted by slug")
			}
		}
		if seenID[row.RepositoryID] {
			return List{}, refuse(KindDuplicate, row.Slug, "the repository identifier is listed twice")
		}
		seenID[row.RepositoryID] = true
	}
	return newList(append([]Identity(nil), rows...)), nil
}

// Parse strictly decodes and checks the identities file: one JSON object, no
// unknown field, no duplicate key, no trailing bytes, the schema, rows sorted
// by slug, and every row valid. Any failure refuses the whole file with a
// *Refusal.
func Parse(raw []byte) (List, error) {
	if len(raw) == 0 || len(raw) > MaxBytes {
		return List{}, refuse(KindDecode, "", "the file is empty or larger than %d bytes", MaxBytes)
	}
	if err := rejectDuplicateKeys(raw); err != nil {
		if errors.Is(err, errDuplicateKey) {
			return List{}, refuse(KindDuplicateKey, "", "an object holds a key twice")
		}
		if errors.Is(err, errTooManyKeys) {
			return List{}, refuse(KindDecode, "", "an object holds more than %d keys", maxObjectKeys)
		}
		return List{}, refuse(KindDecode, "", "the file is not one JSON document")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var doc document
	if err := decoder.Decode(&doc); err != nil {
		if strings.Contains(err.Error(), "unknown field") {
			return List{}, refuse(KindUnknownField, "", "the file holds a field this format does not define")
		}
		return List{}, refuse(KindDecode, "", "the file does not decode")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return List{}, refuse(KindTrailing, "", "bytes follow the document")
	}
	if doc.Schema != Schema {
		return List{}, refuse(KindSchema, "", "the schema is not %s", Schema)
	}
	if doc.Projects == nil {
		return List{}, refuse(KindDecode, "", "projects is missing or null")
	}
	return NewList(doc.Projects)
}

var errDuplicateKey = errors.New("duplicate key")

// maxObjectKeys bounds the keys of one object. The format has at most a
// handful per object; the cap keeps the comparison of keys (each against those
// seen before it) small on a file of the largest size.
const maxObjectKeys = 64

var errTooManyKeys = errors.New("too many keys in one object")

// rejectDuplicateKeys walks the first JSON value and refuses an object that
// holds a key twice; encoding/json keeps the last one silently.
func rejectDuplicateKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	return walkValue(decoder, 0)
}

func walkValue(decoder *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return errors.New("nesting too deep")
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, isDelim := token.(json.Delim)
	if !isDelim {
		return nil
	}
	switch delim {
	case '{':
		var seen []string
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, _ := keyToken.(string)
			// The decoder matches a field name without regard to case and
			// keeps the last of two: keys that differ only in case are one key.
			// The comparison is the decoder's own (Unicode simple folding), so
			// "slug" beside a long s spelling, or "k" beside the Kelvin sign,
			// is a duplicate.
			if len(seen) >= maxObjectKeys {
				return errTooManyKeys
			}
			for _, earlier := range seen {
				if strings.EqualFold(earlier, key) {
					return errDuplicateKey
				}
			}
			seen = append(seen, key)
			if err := walkValue(decoder, depth+1); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := walkValue(decoder, depth+1); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	}
	return nil
}

// Marshal is the canonical file of a list: two-space indented JSON and a final
// newline. Parse(Marshal(l)) is l.
func Marshal(l List) ([]byte, error) {
	rows := append([]Identity{}, l.rows...)
	raw, err := json.MarshalIndent(document{Schema: Schema, Projects: rows}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// Taken is the set of slugs and components the identity sources already hold,
// each with the name of the source that holds it. A caller that can see every
// source fills it (see NewTaken); a component is compared in lower case.
type Taken struct {
	slugs      map[string]string
	components map[string]string
}

// NewTaken returns an empty set.
func NewTaken() Taken {
	return Taken{slugs: map[string]string{}, components: map[string]string{}}
}

// AddSlug records a slug held by source. The first source to hold it keeps it.
func (t *Taken) AddSlug(source, slug string) {
	if slug == "" {
		return
	}
	if t.slugs == nil {
		t.slugs = map[string]string{}
	}
	if _, held := t.slugs[slug]; !held {
		t.slugs[slug] = source
	}
}

// AddComponent records a component held by source.
func (t *Taken) AddComponent(source, component string) {
	component = asciiLower(component)
	if component == "" {
		return
	}
	if t.components == nil {
		t.components = map[string]string{}
	}
	if _, held := t.components[component]; !held {
		t.components[component] = source
	}
}

// SlugSource names the source that holds slug.
func (t Taken) SlugSource(slug string) (string, bool) {
	source, ok := t.slugs[slug]
	return source, ok
}

// componentSource names the source that holds component.
func (t Taken) componentSource(component string) (string, bool) {
	source, ok := t.components[asciiLower(component)]
	return source, ok
}

// Slugs returns a copy of the held slugs, each with its source.
func (t Taken) Slugs() map[string]string { return copyMap(t.slugs) }

// Components returns a copy of the held components, each with its source.
func (t Taken) Components() map[string]string { return copyMap(t.components) }

func copyMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// Clashes returns one refusal per row whose slug or component another source
// already holds. A row is never repaired: the caller refuses the row, or for
// a catalogue refresh drops it (Drop), because the catalogue wins.
func (l List) Clashes(t Taken) []*Refusal {
	var out []*Refusal
	for _, row := range l.rows {
		if source, held := t.slugs[row.Slug]; held {
			out = append(out, refuse(KindClash, row.Slug, "the slug is already held by the %s", source))
		}
		if source, held := t.components[asciiLower(row.Component())]; held {
			out = append(out, refuse(KindClash, row.Slug, "the component %s is already held by the %s", row.Component(), source))
		}
	}
	return out
}

// Drop is the catalogue-wins step of a refresh: it parses the file, removes
// every row that clashes with taken and returns the canonical file without
// them and the slugs removed. A file that does not parse is an error and
// nothing is returned: a refresh never rewrites a list it cannot read.
func Drop(raw []byte, t Taken) (out []byte, dropped []string, err error) {
	l, err := Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	gone := map[string]bool{}
	for _, c := range l.Clashes(t) {
		gone[c.Slug] = true
	}
	var kept []Identity
	for _, row := range l.rows {
		if gone[row.Slug] {
			dropped = append(dropped, row.Slug)
			continue
		}
		kept = append(kept, row)
	}
	next, err := NewList(kept)
	if err != nil {
		return nil, nil, err
	}
	out, err = Marshal(next)
	if err != nil {
		return nil, nil, err
	}
	return out, dropped, nil
}
