// SPDX-License-Identifier: AGPL-3.0-only

// Package optionsrecord reads records of the options a released program takes.
// A record is made elsewhere from one published image: per release, program,
// subcommand and platform it names the options the program accepted and those
// it refused to start with. The reader is strict: a record it does not fully
// understand is refused as a whole.
//
// A record is not signed. It is only used when the user names the directory.
package optionsrecord

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Schema is the only form this reader reads.
const Schema = "prufyx.io/program-options/v1"

// Bounds of one record.
const (
	MaxRecordBytes = 4 << 20
	maxEntries     = 8192
	maxText        = 4096
	maxDepth       = 6
)

// ErrRecord reports a record, or a directory of records, that is not accepted.
var ErrRecord = errors.New("option record not accepted")

var (
	optionName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	projectName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	// versionName is a release without the project's name and the v.
	versionName = regexp.MustCompile(`^[0-9][0-9A-Za-z.+-]{0,63}$`)
	programName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	subcommands = regexp.MustCompile(`^$|^[a-z0-9][a-z0-9_-]{0,63}( [a-z0-9][a-z0-9_-]{0,63}){0,3}$`)
	repository  = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9]+([._-]+[a-z0-9]+)*)+$`)
	imageDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	platform    = regexp.MustCompile(`^linux/(amd64|arm64)$`)
	programPath = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,256}$`)
)

// ValidOptionName reports a name, without dashes, that may be an option.
func ValidOptionName(name string) bool { return optionName.MatchString(name) }

// Version is the version a release or an image tag names: without the
// project's own name before it, then without one leading v. A record keeps the
// release as its published tag, so "mimir-2.11.0", "v2.11.0" and "2.11.0" are
// one release of mimir. Nothing else is taken off.
func Version(project, release string) string {
	return strings.TrimPrefix(strings.TrimPrefix(release, project+"-"), "v")
}

// Accepted is an option the program takes. TakesValue and Default are nil when
// not known; Allowed is nil when no values are listed.
type Accepted struct {
	Name       string
	TakesValue *bool
	Default    *string
	Allowed    []string
	Proof      string
}

// Forms are the spellings the program takes; a nil member is not known.
type Forms struct {
	OneDash, TwoDashes, Equals, SeparateValue, NoPrefix *bool
}

// Record is one program of one release, for one subcommand and platform.
type Record struct {
	Project, Release, Program, Subcommand string
	Repository, Digest, Platform          string
	accepted                              map[string]Accepted
	// refused maps a name to its new name, "" when none is given.
	refused    map[string]string
	deprecated map[string]bool
	Forms      Forms
	// Entrypoint is the start of the image, nil when not known.
	Entrypoint []string
	// SHA256 is the digest of the record file.
	SHA256 string
}

// Accepted returns the option the program takes under name.
func (r *Record) Accepted(name string) (Accepted, bool) {
	a, ok := r.accepted[name]
	return a, ok
}

// Refused reports that the program did not start with name, and the new name.
func (r *Record) Refused(name string) (string, bool) {
	n, ok := r.refused[name]
	return n, ok
}

// Deprecated reports a name the record marks as deprecated.
func (r *Record) Deprecated(name string) bool { return r.deprecated[name] }

// Path is where the record lies in a directory of records.
func (r *Record) Path() string {
	program := r.Program
	if r.Subcommand != "" {
		program += "." + strings.ReplaceAll(r.Subcommand, " ", ".")
	}
	return r.Project + "/" + r.Release + "/" + program + "." + strings.ReplaceAll(r.Platform, "/", "-") + ".json"
}

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrRecord}, args...)...)
}

// Parse reads one record.
func Parse(raw []byte) (*Record, error) {
	if len(raw) == 0 || len(raw) > MaxRecordBytes {
		return nil, refuse("empty or larger than %d bytes", MaxRecordBytes)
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
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := readValue(decoder, 0)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, refuse("text after the object")
	}
	r := &reader{}
	out := r.record(value)
	if r.err != nil {
		return nil, r.err
	}
	return out, nil
}

// readValue decodes one value and checks the canonical form: keys in ascending
// order, so none is written twice, and no control character in any string.
func readValue(decoder *json.Decoder, depth int) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, refuse("not JSON")
	}
	switch value := token.(type) {
	case nil, bool:
		return value, nil
	case string:
		return value, checkText(value)
	case json.Delim:
		if depth >= maxDepth {
			return nil, refuse("nested too deep")
		}
		if value == '[' {
			list := []any{}
			for decoder.More() {
				item, err := readValue(decoder, depth+1)
				if err != nil {
					return nil, err
				}
				if list = append(list, item); len(list) > maxEntries {
					return nil, refuse("a list of more than %d entries", maxEntries)
				}
			}
			if _, err := decoder.Token(); err != nil {
				return nil, refuse("not JSON")
			}
			return list, nil
		}
		object, last := map[string]any{}, ""
		for decoder.More() {
			token, err := decoder.Token()
			key, ok := token.(string)
			if err != nil || !ok {
				return nil, refuse("not JSON")
			}
			if len(object) > 0 && key <= last {
				return nil, refuse("keys are not in order, or one is written twice")
			}
			if err := checkText(key); err != nil {
				return nil, err
			}
			last = key
			if object[key], err = readValue(decoder, depth+1); err != nil {
				return nil, err
			}
		}
		if _, err := decoder.Token(); err != nil {
			return nil, refuse("not JSON")
		}
		return object, nil
	}
	return nil, refuse("a number; the form holds none")
}

func checkText(text string) error {
	if len(text) > maxText {
		return refuse("a text longer than %d bytes", maxText)
	}
	for _, r := range text {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return refuse("a control character in a text")
		}
	}
	return nil
}

// reader turns the decoded value into a Record; the first thing not of the form
// is kept in err.
type reader struct{ err error }

func (r *reader) fail(format string, args ...any) {
	if r.err == nil {
		r.err = refuse(format, args...)
	}
}

// object requires exactly the given members.
func (r *reader) object(value any, what string, members ...string) map[string]any {
	object, ok := value.(map[string]any)
	if !ok {
		r.fail("%s is not an object", what)
		return map[string]any{}
	}
	for key := range object {
		if !slices.Contains(members, key) {
			r.fail("%s holds an unknown field", what)
		}
	}
	for _, member := range members {
		if _, found := object[member]; !found {
			r.fail("%s lacks the field %s", what, member)
		}
	}
	return object
}

func (r *reader) text(value any, what string, form *regexp.Regexp) string {
	text, ok := value.(string)
	if !ok || form != nil && !form.MatchString(text) {
		r.fail("%s is not of its form", what)
	}
	return text
}

// list reads a list, nil for null.
func (r *reader) list(value any, what string) []any {
	if value == nil {
		return nil
	}
	list, ok := value.([]any)
	if !ok {
		r.fail("%s is neither a list nor null", what)
	}
	return list
}

// sorted requires strictly ascending names.
func (r *reader) sorted(last *string, name, what string) {
	if name <= *last {
		r.fail("%s is not in order, or holds a name twice", what)
	}
	*last = name
}

func (r *reader) flag(value any, what string) *bool {
	if value == nil {
		return nil
	}
	b, ok := value.(bool)
	if !ok {
		r.fail("%s is not true, false or null", what)
	}
	return &b
}

func (r *reader) words(value any, what string, ordered bool) []string {
	list := r.list(value, what)
	if list == nil {
		return nil
	}
	out, last := []string{}, ""
	for index, item := range list {
		word := r.text(item, what, nil)
		if ordered {
			if index > 0 && word <= last {
				r.fail("%s is not in order, or holds an entry twice", what)
			}
			last = word
		}
		out = append(out, word)
	}
	return out
}

func (r *reader) record(value any) *Record {
	top := r.object(value, "the record", "accepted", "deprecated", "forms", "image", "moving", "program", "project",
		"refused", "release", "schema", "start", "subcommand", "tool")
	if r.err != nil {
		return nil
	}
	if r.text(top["schema"], "schema", nil) != Schema {
		r.fail("the schema is not %s", Schema)
	}
	out := &Record{
		Project: r.text(top["project"], "project", projectName),
		Release: r.text(top["release"], "release", nil),
		Program: r.text(top["program"], "program", programName),

		accepted: map[string]Accepted{}, refused: map[string]string{}, deprecated: map[string]bool{},
	}
	// The release names a folder. Before the version stand only the project's
	// name, which holds no dot and no slash, and a v.
	if !versionName.MatchString(Version(out.Project, out.Release)) {
		r.fail("release is not of its form")
	}
	if top["subcommand"] != nil {
		out.Subcommand = r.text(top["subcommand"], "subcommand", subcommands)
	}
	image := r.object(top["image"], "image", "digest", "platform", "repository")
	out.Repository = r.text(image["repository"], "image.repository", repository)
	out.Digest = r.text(image["digest"], "image.digest", imageDigest)
	out.Platform = r.text(image["platform"], "image.platform", platform)

	last := ""
	for _, item := range r.list(top["accepted"], "accepted") {
		entry := r.object(item, "accepted", "allowed", "default", "name", "proof", "takesValue")
		a := Accepted{
			Name:       r.text(entry["name"], "accepted.name", optionName),
			TakesValue: r.flag(entry["takesValue"], "accepted.takesValue"),
			Allowed:    r.words(entry["allowed"], "accepted.allowed", true),
			Proof:      r.text(entry["proof"], "accepted.proof", nil),
		}
		if a.Proof != "help" && a.Proof != "start" {
			r.fail("accepted.proof is neither help nor start")
		}
		if entry["default"] != nil {
			text := r.text(entry["default"], "accepted.default", nil)
			a.Default = &text
		}
		r.sorted(&last, a.Name, "accepted")
		out.accepted[a.Name] = a
	}
	last = ""
	for _, item := range r.list(top["refused"], "refused") {
		entry := r.object(item, "refused", "name", "newName")
		name, newName := r.text(entry["name"], "refused.name", optionName), ""
		if entry["newName"] != nil {
			newName = r.text(entry["newName"], "refused.newName", optionName)
		}
		r.sorted(&last, name, "refused")
		if _, both := out.accepted[name]; both {
			r.fail("a name is both accepted and refused")
		}
		out.refused[name] = newName
	}
	last = ""
	for _, item := range r.list(top["deprecated"], "deprecated") {
		entry := r.object(item, "deprecated", "name")
		name := r.text(entry["name"], "deprecated.name", optionName)
		r.sorted(&last, name, "deprecated")
		out.deprecated[name] = true
	}
	for name, newName := range out.refused {
		if _, also := out.refused[newName]; newName == name || also {
			r.fail("a new name is itself refused")
		}
	}
	if top["forms"] != nil {
		forms := r.object(top["forms"], "forms", "equals", "noPrefix", "oneDash", "separateValue", "twoDashes")
		out.Forms = Forms{
			OneDash: r.flag(forms["oneDash"], "forms.oneDash"), TwoDashes: r.flag(forms["twoDashes"], "forms.twoDashes"),
			Equals: r.flag(forms["equals"], "forms.equals"), SeparateValue: r.flag(forms["separateValue"], "forms.separateValue"),
			NoPrefix: r.flag(forms["noPrefix"], "forms.noPrefix"),
		}
	}
	if top["start"] != nil {
		start := r.object(top["start"], "start", "args", "entrypoint")
		r.words(start["args"], "start.args", false)
		out.Entrypoint = r.words(start["entrypoint"], "start.entrypoint", false)
		if len(out.Entrypoint) > 0 && !programPath.MatchString(out.Entrypoint[0]) {
			r.fail("start.entrypoint is not of its form")
		}
	}
	for _, name := range r.words(top["moving"], "moving", true) {
		if !optionName.MatchString(name) {
			r.fail("moving is not of its form")
		}
	}
	tool := r.object(top["tool"], "tool", "reader", "version")
	r.text(tool["reader"], "tool.reader", nil)
	r.text(tool["version"], "tool.version", nil)
	return out
}
