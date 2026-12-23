// SPDX-License-Identifier: AGPL-3.0-only

// Package projectfile reads .prufyx-project.yaml, the file a maintainer may
// keep in the root of the project's own repository to say where to look. It is
// never evidence: nothing in it states a compatibility fact, and nothing in the
// verdict routes reads it.
//
// The input is written by strangers. The schema is closed, the file is bounded,
// YAML features beyond plain mappings, lists and strings are refused, and one
// problem refuses the whole file. A refusal names a code, a line and a field;
// it repeats no text of the file beyond a short field name.
package projectfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// FileName is the one name, in the root of the repository.
	FileName = ".prufyx-project.yaml"
	// APIVersion and Kind identify the document.
	APIVersion = "prufyx.io/v1alpha1"
	Kind       = "ProjectSources"

	// MaxBytes bounds the file.
	MaxBytes = 8 << 10
	// MaxProducts, MaxPaths (per product) and MaxOtherRepositories are the
	// limits of the schema.
	MaxProducts          = 10
	MaxPaths             = 10
	MaxOtherRepositories = 3
	// MaxOtherTags bounds the otherTags list.
	MaxOtherTags = 20

	maxDepth       = 8
	maxFieldEcho   = 32
	scanConfigKind = "ScanConfig"
	scanConfigName = "prufyx.yaml"
)

// Code is the name of a refusal.
type Code string

// The refusals. RELEASE_DECLARED_NO_RELEASE is not here: it needs the list of
// published releases, which no offline reader has.
const (
	FileVersionUnknown    Code = "FILE_VERSION_UNKNOWN"
	FieldUnknown          Code = "FIELD_UNKNOWN"
	FieldRepeated         Code = "FIELD_REPEATED"
	FieldMissing          Code = "FIELD_MISSING"
	ValueNotAllowed       Code = "VALUE_NOT_ALLOWED"
	FileTooLarge          Code = "FILE_TOO_LARGE"
	YAMLFeatureNotAllowed Code = "YAML_FEATURE_NOT_ALLOWED"
	PathNotFound          Code = "PATH_NOT_FOUND"
	TagNotPlaced          Code = "TAG_NOT_PLACED"
)

// Error is a refusal of the whole file.
type Error struct {
	Code Code
	// Line is 1-based, 0 when the refusal has no place in the file.
	Line int
	// Field is the path of the field, "" when the refusal is not about one.
	Field string
	// Detail is a sentence of the program's own words.
	Detail string
	// Tags lists, for TAG_NOT_PLACED, every tag without a place, ready to
	// print.
	Tags []string
}

func (e *Error) Error() string {
	parts := []string{string(e.Code)}
	if e.Line > 0 {
		parts = append(parts, fmt.Sprintf("line %d", e.Line))
	}
	if e.Field != "" {
		parts = append(parts, "field "+e.Field)
	}
	if e.Detail != "" {
		parts = append(parts, e.Detail)
	}
	return strings.Join(parts, ": ")
}

func refuse(code Code, line int, field, detail string) *Error {
	return &Error{Code: code, Line: line, Field: field, Detail: detail}
}

// File is an accepted project file.
type File struct {
	Repository string
	Products   []Product
	OtherTags  []string
}

// Product is one product of the repository.
type Product struct {
	Name      string
	TagPrefix string
	// Definitions are folders or files of the definitions users install.
	Definitions []string
	Chart       *Chart
	// Changelog is "" when not named.
	Changelog string

	definitionLines []int
	changelogLine   int
}

// Chart names a Helm chart.
type Chart struct {
	// Repository is "" for this repository.
	Repository string
	Path       string
	// TagPrefix is nil when not named.
	TagPrefix *string

	pathLine int
}

// topKeys is the closed set of keys of the document.
var topKeys = []string{"apiVersion", "kind", "repository", "products", "otherTags"}

// IsDocument reports whether a document is that of a project file, so that a
// scan of a folder can list it as omitted: the exact version and kind, and no
// top-level key outside the schema. A document that holds anything else (an
// items list, say) is not one.
func IsDocument(apiVersion, kind string, document map[string]any) bool {
	if apiVersion != APIVersion || kind != Kind {
		return false
	}
	for key := range document {
		if !slices.Contains(topKeys, key) {
			return false
		}
	}
	return true
}

// Parse reads the bytes of one project file.
func Parse(raw []byte) (File, error) {
	root, err := document(raw)
	if err != nil {
		return File{}, err
	}
	file, err := build(root)
	if err != nil {
		return File{}, err
	}
	return file, nil
}

// document returns the root mapping of the single YAML document in raw, after
// every byte and node rule.
func document(raw []byte) (root *yaml.Node, err error) {
	if len(raw) > MaxBytes {
		return nil, refuse(FileTooLarge, 0, "", fmt.Sprintf("the file is larger than %d bytes", MaxBytes))
	}
	line := 1
	for i, b := range raw {
		switch {
		case b == '\n':
			line++
		case b == '\r' && i+1 < len(raw) && raw[i+1] == '\n':
		case b < 0x20 || b > 0x7e:
			return nil, refuse(ValueNotAllowed, line, "", "only printable ASCII is accepted (no tabs)")
		}
	}
	lines := bytes.Split(raw, []byte("\n"))
	for i, text := range lines {
		if len(text) > 0 && text[0] == '%' {
			return nil, refuse(YAMLFeatureNotAllowed, i+1, "", "YAML directives are not accepted")
		}
	}
	invalid := refuse(YAMLFeatureNotAllowed, 0, "", "not one plain YAML document")
	defer func() {
		// A parser failure on hostile bytes is a refusal, never a crash.
		if recover() != nil {
			root, err = nil, invalid
		}
	}()
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var first, second yaml.Node
	switch decodeErr := decoder.Decode(&first); {
	case errors.Is(decodeErr, io.EOF):
		return nil, refuse(FieldMissing, 0, "apiVersion", "the file holds no document")
	case decodeErr != nil:
		// The parser's own text may quote the file, so it is not passed on.
		return nil, invalid
	}
	if decodeErr := decoder.Decode(&second); !errors.Is(decodeErr, io.EOF) {
		return nil, refuse(YAMLFeatureNotAllowed, second.Line, "", "exactly one YAML document is accepted")
	}
	if first.Kind != yaml.DocumentNode || len(first.Content) != 1 {
		return nil, invalid
	}
	root = first.Content[0]
	if err := plain(root, lines, "", 0); err != nil {
		return nil, err
	}
	if root.Kind != yaml.MappingNode {
		return nil, refuse(ValueNotAllowed, root.Line, "", "the document must be a mapping")
	}
	return root, nil
}

// plain refuses every YAML feature beyond plain mappings, lists and scalars,
// and repeated keys, at every depth.
func plain(node *yaml.Node, lines [][]byte, path string, depth int) error {
	switch {
	case node.Anchor != "" || node.Alias != nil || node.Kind == yaml.AliasNode:
		return refuse(YAMLFeatureNotAllowed, node.Line, "", "anchors and aliases are not accepted")
	case node.Style&yaml.TaggedStyle != 0 || startsWithTag(node, lines):
		return refuse(YAMLFeatureNotAllowed, node.Line, "", "tags are not accepted")
	case depth > maxDepth:
		return refuse(YAMLFeatureNotAllowed, node.Line, "", "nesting is too deep")
	}
	switch node.Kind {
	case yaml.MappingNode:
		seen := map[string]bool{}
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i], node.Content[i+1]
			if err := plain(key, lines, path, depth+1); err != nil {
				return err
			}
			if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
				return refuse(YAMLFeatureNotAllowed, key.Line, "", "merge keys and keys that are not plain text are not accepted")
			}
			field := join(path, key.Value)
			if seen[key.Value] {
				return refuse(FieldRepeated, key.Line, field, "")
			}
			seen[key.Value] = true
			if err := plain(value, lines, field, depth+1); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for i, child := range node.Content {
			if err := plain(child, lines, fmt.Sprintf("%s[%d]", path, i), depth+1); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
	default:
		return refuse(YAMLFeatureNotAllowed, node.Line, "", "not a plain value")
	}
	return nil
}

// startsWithTag reports whether the source of node begins with "!". The parser
// does not mark the non-specific tag "!", and no plain value may begin with it.
func startsWithTag(node *yaml.Node, lines [][]byte) bool {
	line, column := node.Line-1, node.Column-1
	return line >= 0 && line < len(lines) && column >= 0 && column < len(lines[line]) && lines[line][column] == '!'
}

// shortName is the only form of file text a message may repeat.
var shortName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)

func join(path, key string) string {
	if len(key) > maxFieldEcho || !shortName.MatchString(key) {
		key = "(unprintable name)"
	}
	if path == "" {
		return key
	}
	return path + "." + key
}

// mapping is a mapping node whose keys are all known.
type mapping struct {
	line   int
	path   string
	values map[string]*yaml.Node
}

func object(node *yaml.Node, path string, allowed ...string) (mapping, error) {
	if node.Kind != yaml.MappingNode {
		return mapping{}, refuse(ValueNotAllowed, node.Line, path, "must be a mapping")
	}
	out := mapping{line: node.Line, path: path, values: map[string]*yaml.Node{}}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i]
		known := false
		for _, name := range allowed {
			known = known || key.Value == name
		}
		if !known {
			return mapping{}, refuse(FieldUnknown, key.Line, join(path, key.Value), "")
		}
		out.values[key.Value] = node.Content[i+1]
	}
	return out, nil
}

func (m mapping) required(name string) (*yaml.Node, error) {
	if node, ok := m.values[name]; ok {
		return node, nil
	}
	return nil, refuse(FieldMissing, m.line, join(m.path, name), "")
}

func text(node *yaml.Node, field string) (string, error) {
	if node.Kind != yaml.ScalarNode || node.ShortTag() != "!!str" {
		return "", refuse(ValueNotAllowed, node.Line, field, "must be text")
	}
	return node.Value, nil
}

func list(node *yaml.Node, field string, max int) ([]*yaml.Node, error) {
	if node.Kind != yaml.SequenceNode || len(node.Content) == 0 || len(node.Content) > max {
		return nil, refuse(ValueNotAllowed, node.Line, field, fmt.Sprintf("must be a list of 1 to %d entries", max))
	}
	return node.Content, nil
}

var (
	repositoryRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`)
	productRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	prefixRE     = regexp.MustCompile(`^[A-Za-z0-9._/@-]{0,64}$`)
	// endsInNumber matches a prefix that would take part of the version.
	endsInNumber = regexp.MustCompile(`[0-9]\.?$`)
	segmentRE    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

func repository(node *yaml.Node, field string) (string, error) {
	value, err := text(node, field)
	if err != nil {
		return "", err
	}
	_, name, _ := strings.Cut(value, "/")
	if !repositoryRE.MatchString(value) || name == "." || name == ".." || strings.HasSuffix(strings.ToLower(name), ".git") {
		return "", refuse(ValueNotAllowed, node.Line, field, "must be OWNER/NAME on GitHub, not an address")
	}
	return value, nil
}

func prefix(node *yaml.Node, field string) (string, error) {
	value, err := text(node, field)
	if err != nil {
		return "", err
	}
	if !prefixRE.MatchString(value) || endsInNumber.MatchString(value) {
		return "", refuse(ValueNotAllowed, node.Line, field, `must be the literal start of a tag before the version (for example "v" or "operator-")`)
	}
	return value, nil
}

// relative accepts a literal path inside the repository in clean form.
func relative(node *yaml.Node, field string) (string, error) {
	value, err := text(node, field)
	if err != nil {
		return "", err
	}
	bad := refuse(ValueNotAllowed, node.Line, field, `must be a plain relative path: letters, digits, ".", "_", "-" and "/", no "." or ".." elements`)
	if value == "" || len(value) > 200 {
		return "", bad
	}
	for _, segment := range strings.Split(value, "/") {
		if !segmentRE.MatchString(segment) || segment == "." || segment == ".." || strings.EqualFold(segment, ".git") {
			return "", bad
		}
	}
	return value, nil
}

func build(node *yaml.Node) (File, error) {
	// The identity is read first, so that the other file, and a newer form of
	// this one, are named as such and not as unknown fields.
	values := map[string]*yaml.Node{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		values[node.Content[i].Value] = node.Content[i+1]
	}
	identity := mapping{line: node.Line, values: values}
	if kind, ok := values["kind"]; ok && kind.Value == scanConfigKind {
		return File{}, refuse(ValueNotAllowed, kind.Line, "kind", "this is a scan configuration (kind "+scanConfigKind+"): its file is "+scanConfigName+"; "+FileName+" holds kind "+Kind)
	}
	version, err := identity.required("apiVersion")
	if err != nil {
		return File{}, err
	}
	if version.Kind != yaml.ScalarNode || version.Value != APIVersion {
		return File{}, refuse(FileVersionUnknown, version.Line, "apiVersion", "this reader knows "+APIVersion)
	}
	kind, err := identity.required("kind")
	if err != nil {
		return File{}, err
	}
	if value, err := text(kind, "kind"); err != nil || value != Kind {
		return File{}, refuse(ValueNotAllowed, kind.Line, "kind", "must be "+Kind)
	}
	m, err := object(node, "", topKeys...)
	if err != nil {
		return File{}, err
	}
	var file File
	at, err := m.required("repository")
	if err != nil {
		return File{}, err
	}
	if file.Repository, err = repository(at, "repository"); err != nil {
		return File{}, err
	}
	at, err = m.required("products")
	if err != nil {
		return File{}, err
	}
	entries, err := list(at, "products", MaxProducts)
	if err != nil {
		return File{}, err
	}
	names, prefixes, others := map[string]bool{}, map[string]bool{}, map[string]bool{}
	// local holds every tag prefix of this repository.
	var local []string
	for i, entry := range entries {
		path := fmt.Sprintf("products[%d]", i)
		product, err := buildProduct(entry, path)
		if err != nil {
			return File{}, err
		}
		if names[product.Name] {
			return File{}, refuse(ValueNotAllowed, entry.Line, path+".name", "two products have one name")
		}
		if prefixes[product.TagPrefix] {
			return File{}, refuse(ValueNotAllowed, entry.Line, path+".tagPrefix", "two products have one tag prefix")
		}
		names[product.Name], prefixes[product.TagPrefix] = true, true
		local = append(local, product.TagPrefix)
		if chart := product.Chart; chart != nil {
			// GitHub names do not differ by letter case.
			if strings.EqualFold(chart.Repository, file.Repository) {
				chart.Repository = ""
			}
			if chart.Repository != "" {
				others[chart.Repository] = true
			} else if chart.TagPrefix != nil {
				local = append(local, *chart.TagPrefix)
			}
		}
		file.Products = append(file.Products, product)
	}
	if len(others) > MaxOtherRepositories {
		return File{}, refuse(ValueNotAllowed, at.Line, "products", fmt.Sprintf("more than %d other repositories", MaxOtherRepositories))
	}
	if at, ok := m.values["otherTags"]; ok {
		entries, err := list(at, "otherTags", MaxOtherTags)
		if err != nil {
			return File{}, err
		}
		for i, entry := range entries {
			field := fmt.Sprintf("otherTags[%d]", i)
			value, err := text(entry, field)
			if err != nil {
				return File{}, err
			}
			if value == "" || !prefixRE.MatchString(value) {
				return File{}, refuse(ValueNotAllowed, entry.Line, field, "must be the literal start of a tag")
			}
			for _, tagPrefix := range local {
				if hides(value, tagPrefix) {
					return File{}, refuse(ValueNotAllowed, entry.Line, field, "would take releases of a declared tag prefix")
				}
			}
			file.OtherTags = append(file.OtherTags, value)
		}
	}
	return file, nil
}

// versionStart matches what a version may begin with after a prefix.
var versionStart = regexp.MustCompile(`^[0-9][0-9.]*$`)

// hides reports whether a tag that is tagPrefix followed by a version can start
// with other.
func hides(other, tagPrefix string) bool {
	if strings.HasPrefix(tagPrefix, other) {
		return true
	}
	return strings.HasPrefix(other, tagPrefix) && versionStart.MatchString(other[len(tagPrefix):])
}

func buildProduct(node *yaml.Node, path string) (Product, error) {
	var product Product
	m, err := object(node, path, "name", "tagPrefix", "definitions", "chart", "changelog")
	if err != nil {
		return product, err
	}
	at, err := m.required("name")
	if err != nil {
		return product, err
	}
	if product.Name, err = text(at, path+".name"); err != nil {
		return product, err
	}
	if !productRE.MatchString(product.Name) {
		return product, refuse(ValueNotAllowed, at.Line, path+".name", `must be 1 to 64 small letters, digits, ".", "_" or "-"`)
	}
	at, err = m.required("tagPrefix")
	if err != nil {
		return product, err
	}
	if product.TagPrefix, err = prefix(at, path+".tagPrefix"); err != nil {
		return product, err
	}
	paths := 0
	if at, ok := m.values["definitions"]; ok {
		entries, err := list(at, path+".definitions", MaxPaths)
		if err != nil {
			return product, err
		}
		seen := map[string]bool{}
		for i, entry := range entries {
			field := fmt.Sprintf("%s.definitions[%d]", path, i)
			d, err := object(entry, field, "path")
			if err != nil {
				return product, err
			}
			value, err := d.required("path")
			if err != nil {
				return product, err
			}
			literal, err := relative(value, field+".path")
			if err != nil {
				return product, err
			}
			if seen[literal] {
				return product, refuse(ValueNotAllowed, value.Line, field+".path", "one path is named twice")
			}
			seen[literal] = true
			product.Definitions = append(product.Definitions, literal)
			product.definitionLines = append(product.definitionLines, value.Line)
			paths++
		}
	}
	if at, ok := m.values["chart"]; ok {
		c, err := object(at, path+".chart", "repository", "path", "tagPrefix")
		if err != nil {
			return product, err
		}
		chart := &Chart{}
		value, err := c.required("path")
		if err != nil {
			return product, err
		}
		if chart.Path, err = relative(value, path+".chart.path"); err != nil {
			return product, err
		}
		chart.pathLine = value.Line
		if value, ok := c.values["repository"]; ok {
			if chart.Repository, err = repository(value, path+".chart.repository"); err != nil {
				return product, err
			}
		}
		if value, ok := c.values["tagPrefix"]; ok {
			tagPrefix, err := prefix(value, path+".chart.tagPrefix")
			if err != nil {
				return product, err
			}
			chart.TagPrefix = &tagPrefix
		}
		product.Chart = chart
		paths++
	}
	if value, ok := m.values["changelog"]; ok {
		if product.Changelog, err = relative(value, path+".changelog"); err != nil {
			return product, err
		}
		product.changelogLine = value.Line
		paths++
	}
	if paths > MaxPaths {
		return product, refuse(ValueNotAllowed, node.Line, path, fmt.Sprintf("more than %d paths", MaxPaths))
	}
	return product, nil
}
