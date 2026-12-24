// SPDX-License-Identifier: AGPL-3.0-only

// Package shipped holds the option records that are built into the program: one
// file, pinned by its digest. Each entry is a prufyx.io/program-options/v1
// record of a linux/amd64 image, as optionsrecord reads it, with the basis it
// rests on and the two sightings of the release, one per platform. The file is
// read as strictly as a record: anything not understood in full refuses all of
// it. It is not signed.
package shipped

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/prufyx/prufyx/cli/internal/optionsrecord"
)

// Schema is the only form of the file.
const Schema = "prufyx.io/shipped-program-options/v1"

// BasisReleased is the only basis an entry may rest on.
const BasisReleased = "seen by starting the released program"

// Digest pins the file. A changed file does not load.
const Digest = "sha256:94d3631ef815de6c36c6a173e7fce1ad70a7a2d5c08c4404258ea8ba123e67f5"

// The platforms of the two sightings, in this order. The record is of the first.
const (
	firstPlatform  = "linux/amd64"
	secondPlatform = "linux/arm64"
)

// Bounds of the file.
const (
	maxBytes   = 32 << 20
	maxRecords = 4096
)

//go:embed records.json
var data []byte

// ErrShipped reports that the records in the program are not accepted.
var ErrShipped = errors.New("the option records in this program are not accepted")

var imageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Sighting is one start of the released program.
type Sighting struct{ Platform, Digest, Date string }

// Seen is what an entry says about its record.
type Seen struct {
	Basis         string
	First, Second Sighting
}

// Set is the records of the file, in its order.
type Set struct {
	records []*optionsrecord.Record
	seen    map[*optionsrecord.Record]Seen
}

// Records lists the records.
func (s *Set) Records() []*optionsrecord.Record { return slices.Clone(s.records) }

// Seen is what the file says about a record of this set.
func (s *Set) Seen(record *optionsrecord.Record) (Seen, bool) {
	seen, found := s.seen[record]
	return seen, found
}

// Load reads the file built into the program.
func Load() (*Set, error) { return load(data, Digest) }

func load(raw []byte, pinned string) (*Set, error) {
	if digest(raw) != pinned {
		return nil, refuse("the file is not the one the program was built with")
	}
	return Parse(raw)
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrShipped}, args...)...)
}

// Parse reads a file of this form. It does not check the digest: Load does.
func Parse(raw []byte) (*Set, error) {
	if len(raw) == 0 || len(raw) > maxBytes {
		return nil, refuse("empty or larger than %d bytes", maxBytes)
	}
	if !utf8.Valid(raw) {
		return nil, refuse("not UTF-8")
	}
	for _, b := range raw {
		if b != '\n' && (b < 0x20 || b == 0x7f) {
			return nil, refuse("a control character")
		}
	}
	if raw[0] != '{' || !bytes.HasSuffix(raw, []byte("}\n")) {
		return nil, refuse("it must be one object followed by one newline")
	}
	r := &reader{decoder: json.NewDecoder(bytes.NewReader(raw))}
	set := &Set{seen: map[*optionsrecord.Record]Seen{}}
	last := ""
	// The members are read in one fixed order, ascending: none can be missing,
	// unknown or written twice.
	r.delim('{')
	r.key("records")
	r.delim('[')
	for r.more() {
		if len(set.records) >= maxRecords {
			r.fail("more than %d records", maxRecords)
			break
		}
		record, seen := r.entry()
		if r.err != nil {
			break
		}
		// One release is written with or without the v and the project's name.
		at := strings.Join([]string{record.Project, optionsrecord.Version(record.Project, record.Release),
			record.Program, record.Subcommand}, "\x00")
		if at <= last {
			r.fail("the records are not in order, or one release is recorded twice")
		}
		last = at
		set.records = append(set.records, record)
		set.seen[record] = seen
	}
	r.delim(']')
	r.key("schema")
	if r.text() != Schema {
		r.fail("the schema is not %s", Schema)
	}
	r.delim('}')
	if r.err == nil {
		if _, err := r.decoder.Token(); err != io.EOF {
			r.fail("text after the object")
		}
	}
	if r.err != nil {
		return nil, r.err
	}
	return set, nil
}

// reader reads the file token by token; the first thing not of the form is kept
// in err and nothing is read after it.
type reader struct {
	decoder *json.Decoder
	err     error
}

func (r *reader) fail(format string, args ...any) {
	if r.err == nil {
		r.err = refuse(format, args...)
	}
}

func (r *reader) token() any {
	if r.err != nil {
		return nil
	}
	token, err := r.decoder.Token()
	if err != nil {
		r.fail("not JSON")
	}
	return token
}

func (r *reader) delim(want rune) {
	if got, ok := r.token().(json.Delim); !ok || rune(got) != want {
		r.fail("%q does not stand where the form has it", want)
	}
}

func (r *reader) text() string {
	text, ok := r.token().(string)
	if !ok {
		r.fail("a text does not stand where the form has one")
	}
	return text
}

func (r *reader) key(name string) {
	if r.text() != name {
		r.fail("the field %s does not stand where the form has it", name)
	}
}

func (r *reader) more() bool { return r.err == nil && r.decoder.More() }

func (r *reader) entry() (*optionsrecord.Record, Seen) {
	var seen Seen
	r.delim('{')
	r.key("basis")
	if seen.Basis = r.text(); seen.Basis != BasisReleased {
		r.fail("the basis is not %q", BasisReleased)
	}
	r.key("record")
	var written json.RawMessage
	if r.err == nil && r.decoder.Decode(&written) != nil {
		r.fail("not JSON")
	}
	r.key("seen")
	r.delim('[')
	seen.First = r.sighting(firstPlatform)
	seen.Second = r.sighting(secondPlatform)
	r.delim(']')
	r.delim('}')
	if seen.Second.Date < seen.First.Date {
		r.fail("the second sighting is dated before the first")
	}
	if seen.Second.Digest == seen.First.Digest {
		r.fail("both sightings name one image")
	}
	if r.err != nil {
		return nil, Seen{}
	}
	// The record is read as the file of a record is: with its newline.
	raw := append(slices.Clone([]byte(written)), '\n')
	record, err := optionsrecord.Parse(raw)
	if err != nil {
		r.fail("%v", err)
		return nil, Seen{}
	}
	if record.Platform != firstPlatform {
		r.fail("a record is not of %s", firstPlatform)
	}
	if record.Digest != seen.First.Digest {
		r.fail("the image seen on %s is not the image of the record", firstPlatform)
	}
	record.SHA256 = digest(raw)
	return record, seen
}

func (r *reader) sighting(platform string) Sighting {
	var s Sighting
	r.delim('{')
	r.key("date")
	s.Date = r.text()
	if day, err := time.Parse(time.DateOnly, s.Date); err != nil || day.Format(time.DateOnly) != s.Date {
		r.fail("a date is not of the form YYYY-MM-DD")
	}
	r.key("digest")
	if s.Digest = r.text(); !imageDigest.MatchString(s.Digest) {
		r.fail("an image digest is not of its form")
	}
	r.key("platform")
	if s.Platform = r.text(); s.Platform != platform {
		r.fail("the sightings are not %s, then %s", firstPlatform, secondPlatform)
	}
	r.delim('}')
	return s
}
