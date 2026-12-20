// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
)

// Bounds. A file, a tag or a CRD beyond them withholds the pair.
const (
	MaxFileBytes       = 8 << 20
	MaxCRDsPerTag      = 512
	MaxVersionsPerCRD  = 64
	crdAPIGroupPrefix  = "apiextensions.k8s.io/"
	crdAPIVersion      = "apiextensions.k8s.io/v1"
	crdKind            = "CustomResourceDefinition"
	templateMarker     = "{{"
	templateClose      = "}}"
	maxNameBytes       = 253
	maxVersionNameByte = 63
)

var (
	groupRE   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)+$`)
	pluralRE  = regexp.MustCompile(`^[a-z]([-a-z0-9]*[a-z0-9])?$`)
	kindRE    = regexp.MustCompile(`^[A-Z][A-Za-z0-9]{0,62}$`)
	versionRE = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,61}[a-z0-9])?$`)
)

// problem marks a reason to withhold a pair; any other error aborts the run.
type problem struct{ msg string }

func (p problem) Error() string { return p.msg }

func problemf(format string, args ...any) error { return problem{fmt.Sprintf(format, args...)} }

func asProblem(err error) (problem, bool) {
	var p problem
	if errors.As(err, &p) {
		return p, true
	}
	return problem{}, false
}

// CRDVersion is one entry of spec.versions, or the one version a v1beta1
// definition states as spec.version alone (the form; see ImpliedFlags).
// Lines are 1-based lines of the file: StartLine..EndLine is the whole
// entry, ServedLine and StorageLine the lines of its served and storage
// keys; for the form every line is that of the spec.version key.
type CRDVersion struct {
	SourcePath  string `json:"sourcePath,omitempty"`
	Name        string `json:"name"`
	Served      bool   `json:"served"`
	Storage     bool   `json:"storage"`
	StartLine   int    `json:"startLine"`
	EndLine     int    `json:"endLine"`
	ServedLine  int    `json:"servedLine"`
	StorageLine int    `json:"storageLine"`
	// ImpliedFlags marks the one version of a v1beta1 definition stating
	// spec.version and no spec.versions: served and storage are the API
	// server's default and every cited line is that of the spec.version key.
	ImpliedFlags bool `json:"impliedFlags,omitempty"`
}

// CRD is one parsed apiextensions.k8s.io/v1 CustomResourceDefinition.
type CRD struct {
	VersionsPath   string       `json:"versionsPath,omitempty"`
	Name           string       `json:"name"`
	Group          string       `json:"group"`
	Kind           string       `json:"kind"`
	Plural         string       `json:"plural"`
	Scope          string       `json:"scope"`
	Path           string       `json:"path"`
	Document       int          `json:"document"`
	StartLine      int          `json:"startLine"`
	VersionsLine   int          `json:"versionsLine"`
	StorageVersion string       `json:"storageVersion"`
	Versions       []CRDVersion `json:"versions"`
	// Repo and Commit name where the file was read when it is not the
	// release's own repository and commit (a Remote source); they are
	// absent for a definition of the release's own repository.
	Repo   string `json:"repo,omitempty"`
	Commit string `json:"commit,omitempty"`
	// SourceAPIVersion is the apiextensions apiVersion the definition was
	// read from when it is not v1: "apiextensions.k8s.io/v1beta1" for a
	// definition read by the narrow v1beta1 reader. It is empty for v1,
	// which keeps every v1 record byte-identical to earlier output.
	SourceAPIVersion string `json:"sourceApiVersion,omitempty"`
}

// version returns the named version entry.
func (c *CRD) version(name string) (CRDVersion, bool) {
	for _, v := range c.Versions {
		if v.Name == name {
			return v, true
		}
	}
	return CRDVersion{}, false
}

// specVersionForm reports whether c was read from the spec.version-only form
// of a v1beta1 definition: its one version carries the marker.
func (c *CRD) specVersionForm() bool {
	return len(c.Versions) == 1 && c.Versions[0].ImpliedFlags
}

// FileRecord is one file the inventory parsed.
type FileRecord struct {
	Path           string `json:"path"`
	SHA256         string `json:"sha256"`
	Size           int    `json:"size"`
	Lines          int    `json:"lines"`
	Documents      int    `json:"documents"`
	CRDs           int    `json:"crds"`
	OtherDocuments int    `json:"otherDocuments"`
	// Legacy is the number of the file's apiextensions.k8s.io/v1beta1
	// documents left out beside a v1 definition of the same name, group
	// and kind (each is a LegacyNote of the inventory); absent when there
	// are none. CRDs counts the definitions that are sources (kept, or left
	// out as another project's), so for a file, documents = crds +
	// otherDocuments + legacy.
	Legacy int `json:"legacy,omitempty"`
	// TemplateRead is set when the file carries template markers and was
	// read under the metadata-only rule (template_metadata.go): the markers
	// lie in full-line comments and in label and annotation strings only.
	TemplateRead string `json:"templateRead,omitempty"`
	// Repo and Commit are set for a file read from another repository (a
	// Remote source) and absent for a file of the release's own.
	Repo   string `json:"repo,omitempty"`
	Commit string `json:"commit,omitempty"`
}

// parseFile parses every document of one file. CRD documents are returned;
// other documents are counted. Any byte the strict decoder refuses, any
// template syntax and any CRD that is not a complete
// apiextensions.k8s.io/v1 definition is a problem.
func parseFile(path string, data []byte) (FileRecord, []CRD, error) {
	rec, crds, _, err := parseValues(path, data)
	return rec, crds, err
}

// parseValues is parseFile that also returns the decoded documents.
func parseValues(path string, data []byte) (FileRecord, []CRD, []any, error) {
	rec, crds, _, values, err := parseValuesAs(path, data, false)
	return rec, crds, values, err
}

// parseInventoryFile is parseFile for a listed definition file, the source
// of a fact (readDefinitions): it also reads a complete
// apiextensions.k8s.io/v1beta1 definition (see v1beta1Refusal for what
// makes one complete) and the spec.version-only form of one (see
// specVersionForm), and returns any other v1beta1 document whose
// identity can be read among the legacy documents, with the reason the
// narrow reader gives for it, instead of refusing the file at it: the
// listing decides over that document. What the reader cannot read, and a
// document without a valid identity, refuse the file as parseFile refuses
// them. The readers of the scan (parseFile, parseValues) refuse every
// v1beta1 document.
func parseInventoryFile(path string, data []byte) (FileRecord, []CRD, []legacyDocument, error) {
	rec, crds, legacy, _, err := parseValuesAs(path, data, true)
	return rec, crds, legacy, err
}

// LegacyNote is one apiextensions.k8s.io/v1beta1 definition of a listed file
// that was left out because the same listing holds a v1 definition of the
// same name, group and kind kept as this project's own: the v1 definition is
// the source, and the v1beta1 one is neither a source nor a refusal.
type LegacyNote struct {
	Path     string `json:"path"`
	Document int    `json:"document"`
	Name     string `json:"name"`
	// Complete is false for a document the narrow reader does not read as
	// a source.
	Complete bool `json:"complete"`
	// Served are the members a complete document states as served; absent
	// when it states none.
	Served []string `json:"served,omitempty"`
	// SourcePath and SourceDocument are the v1 definition read instead.
	SourcePath     string `json:"sourcePath"`
	SourceDocument int    `json:"sourceDocument"`
}

// legacyDocument is an apiextensions.k8s.io/v1beta1 document of a listed
// file that is not read as a source (v1beta1Refusal or specVersionForm gives a
// reason for it, or it is the spec.version-only form of a group and kind the
// listing gives to another project) and whose identity can be read: name,
// group, plural, kind and scope pass the checks of parseCRDV1beta1. refusal is
// the reason the narrow reader gives for the document, and others the number
// of documents of other kinds the reader had counted when it met it: a
// listing that refuses the file over the document restores the record to what
// that refusal left. The listing decides over it (readDefinitions); it is
// never serialised.
type legacyDocument struct {
	document          int
	name, group, kind string
	refusal           string
	others            int
}

// specVersionOnlyText is the reason the listing's reader gave a
// spec.version-only document before it read the form; a form of another
// project's group and kind, or one whose identity cannot be read, still
// refuses its file with the line it had. It is also the reason for a
// spec.versions key that holds no non-empty list, as it always was.
const specVersionOnlyText = "it has no spec.versions list (the spec.version-only form states no served or storage line)"

// narrowRefusal is the line of a v1beta1 document the listing's reader does
// not read as a source: the v1-only reader's line and the narrow reason.
func narrowRefusal(path string, doc int, reason string) string {
	return fmt.Sprintf("%s document %d is a CustomResourceDefinition of apiVersion %q; only %s is read (%s is read only with spec.versions: %s)", path, doc, crdAPIVersionV1beta1, crdAPIVersion, crdAPIVersionV1beta1, reason)
}

// v1beta1Refusal returns why a v1beta1 definition is not read as a source:
// the empty string when it states spec.versions as a non-empty list whose
// entries all carry boolean served and storage, and spec.version, when
// given, names the first entry. A definition that states no spec.versions
// key is decided by specVersionForm: the spec.version-only form is read,
// with one served and stored version cited at its spec.version key. A key
// that is present and holds no non-empty list keeps the reason the reader
// always gave it, so the withheld reason of such a file does not move.
func v1beta1Refusal(obj map[string]any) string {
	spec := mapping(obj, "spec")
	items, ok := spec["versions"].([]any)
	if !ok || len(items) == 0 {
		return specVersionOnlyText
	}
	for i, item := range items {
		vm, ok := item.(map[string]any)
		if !ok {
			return fmt.Sprintf("spec.versions[%d] is not a mapping", i)
		}
		if _, ok := vm["served"].(bool); !ok {
			return fmt.Sprintf("spec.versions[%d] does not state served as a boolean", i)
		}
		if _, ok := vm["storage"].(bool); !ok {
			return fmt.Sprintf("spec.versions[%d] does not state storage as a boolean", i)
		}
	}
	if single, has := spec["version"]; has {
		first, _ := items[0].(map[string]any)
		name, _ := single.(string)
		if fn, _ := first["name"].(string); name == "" || name != fn {
			return "spec.version is not the name of the first spec.versions entry"
		}
	}
	return ""
}

// afterParseV1beta1 is nil in production. A test sets it to alter a parsed
// v1beta1 definition (for example to zero a line) before the citation guard
// runs, so that removing the guard call fails a test.
var afterParseV1beta1 func(*CRD)

// checkCitedLines refuses a definition whose citation lines are not all
// set: a zero line cannot be cited. It guards every definition read from a
// source apiVersion other than v1.
func checkCitedLines(c CRD) error {
	if c.StartLine < 1 || c.VersionsLine < 1 {
		return problemf("%s: no citable line for the definition or its spec.versions", c.Name)
	}
	for _, v := range c.Versions {
		if v.StartLine < 1 || v.EndLine < v.StartLine || v.ServedLine < 1 || v.StorageLine < 1 {
			return problemf("%s: version %s has no citable served and storage lines", c.Name, v.Name)
		}
	}
	return nil
}

// parseValuesAs is the reader of every manifest. With narrowV1beta1 (the
// listing, parseInventoryFile) a complete apiextensions.k8s.io/v1beta1
// definition and the spec.version-only form are sources, and any other
// v1beta1 document whose identity can be read is a legacy document while the
// file is read on; without it (the scan) a v1beta1 document refuses the file.
func parseValuesAs(path string, data []byte, narrowV1beta1 bool) (FileRecord, []CRD, []legacyDocument, []any, error) {
	sum := sha256.Sum256(data)
	rec := FileRecord{Path: path, SHA256: "sha256:" + hex.EncodeToString(sum[:]), Size: len(data), Lines: extract.CountLines(data)}
	refuse := func(err error) (FileRecord, []CRD, []legacyDocument, []any, error) {
		return rec, nil, nil, nil, err
	}
	if len(data) > MaxFileBytes {
		return refuse(problemf("%s is %d bytes, over the %d-byte bound", path, len(data), MaxFileBytes))
	}
	nodes, values, err := decodeStrict(data)
	if bytes.Contains(data, []byte(templateMarker)) {
		// A file that does not decode is read as a template, as before.
		// One that does is a template unless every "{{" lies in a
		// description string of a CRD schema (template.go).
		why := "template syntax"
		if err == nil {
			why = templateOutsideDescriptions(data, values)
			if why != "" && templateInMetadata(data, nodes, values) == "" {
				why = ""
				rec.TemplateRead = templateReadMetadata
			}
		}
		if err != nil || why != "" {
			return refuse(problemf("%s contains template syntax (%q): it is not a rendered manifest", path, templateMarker))
		}
	}
	if err != nil {
		return refuse(problemf("%s is not decodable within the strict YAML subset (anchors, aliases, tags, duplicate keys and oversized documents are refused)", path))
	}
	rec.Documents = len(values)
	lines := splitLines(data)
	var crds []CRD
	var legacy []legacyDocument
	for i, v := range values {
		doc := i + 1
		obj, ok := v.(map[string]any)
		if !ok {
			return refuse(problemf("%s document %d is not a mapping", path, doc))
		}
		apiVersion, _ := obj["apiVersion"].(string)
		kind, _ := obj["kind"].(string)
		if kind == "List" || strings.HasSuffix(kind, "List") {
			return refuse(problemf("%s document %d is a %s: list items are not read", path, doc, kind))
		}
		if kind != crdKind {
			if strings.HasPrefix(apiVersion, crdAPIGroupPrefix) {
				return refuse(problemf("%s document %d has apiVersion %s and kind %q", path, doc, apiVersion, kind))
			}
			rec.OtherDocuments++
			continue
		}
		v1beta1, form, crd := false, false, CRD{}
		if apiVersion != crdAPIVersion {
			refusal := ""
			if narrowV1beta1 && apiVersion == crdAPIVersionV1beta1 {
				if refusal = v1beta1Refusal(obj); refusal == "" {
					v1beta1 = true
				} else if _, listed := mapping(obj, "spec")["versions"]; !listed {
					// No spec.versions key: the spec.version-only form is read;
					// any other such shape goes to the listing with its cause.
					if crd, refusal = specVersionForm(path, doc, obj, nodes[i], rec.TemplateRead); refusal == "" {
						v1beta1, form = true, true
					}
				}
			}
			if !v1beta1 {
				msg := fmt.Sprintf("%s document %d is a CustomResourceDefinition of apiVersion %q; only %s is read", path, doc, apiVersion, crdAPIVersion)
				if refusal != "" {
					// v1beta1Refusal or specVersionForm sets refusal. An
					// incomplete v1beta1 document of a listed file is decided
					// over the whole listing (readDefinitions): left out when
					// a v1 definition of the same name, group and kind is
					// listed, refused over otherwise. One whose identity
					// cannot be read is refused here.
					msg = narrowRefusal(path, doc, refusal)
					if id, why := readIdentity(obj); why == "" {
						legacy = append(legacy, legacyDocument{document: doc, name: id.name, group: id.group, kind: id.kind, refusal: msg, others: rec.OtherDocuments})
						continue
					}
				}
				return refuse(problem{msg})
			}
		}
		var err error
		if !form {
			next := 0
			if i+1 < len(nodes) {
				next = nodes[i+1].Line
			}
			crd, err = parseCRD(path, doc, obj, nodes[i], next, lines)
		}
		if err != nil {
			if pr, ok := asProblem(err); ok && v1beta1 {
				// Every refusal of a v1beta1 definition keeps the reason
				// of the v1-only reader and adds the detail.
				return refuse(problemf("%s document %d is a CustomResourceDefinition of apiVersion %q; only %s is read (%s is read only when complete: %s)", path, doc, apiVersion, crdAPIVersion, crdAPIVersionV1beta1, pr.msg))
			}
			return refuse(err)
		}
		if v1beta1 {
			crd.SourceAPIVersion = crdAPIVersionV1beta1
			if afterParseV1beta1 != nil {
				afterParseV1beta1(&crd)
			}
			if err := checkCitedLines(crd); err != nil {
				return refuse(err)
			}
		}
		crds = append(crds, crd)
	}
	rec.CRDs = len(crds)
	return rec, crds, legacy, values, nil
}

// definitionIdentity is the identity a definition of either API version
// states.
type definitionIdentity struct{ name, group, plural, kind, scope string }

// readIdentity reads the identity of a CustomResourceDefinition mapping and
// reports why it is not valid ("" when it is): the checks parseCRDV1beta1
// applies, with the text of their reasons. A document whose identity passes
// can be told from another of the same name; nothing else is read of it.
func readIdentity(obj map[string]any) (definitionIdentity, string) {
	meta, spec := mapping(obj, "metadata"), mapping(obj, "spec")
	if meta == nil || spec == nil {
		return definitionIdentity{}, "a CustomResourceDefinition without metadata or spec"
	}
	names := mapping(spec, "names")
	id := definitionIdentity{name: str(meta, "name"), group: str(spec, "group"), kind: str(names, "kind"), plural: str(names, "plural"), scope: str(spec, "scope")}
	switch {
	case len(id.group) > maxNameBytes || !groupRE.MatchString(id.group):
		return id, fmt.Sprintf("spec.group %q is not a valid API group", id.group)
	case !pluralRE.MatchString(id.plural):
		return id, fmt.Sprintf("spec.names.plural %q is not valid", id.plural)
	case !kindRE.MatchString(id.kind):
		return id, fmt.Sprintf("spec.names.kind %q is not valid", id.kind)
	case id.name != id.plural+"."+id.group:
		return id, fmt.Sprintf("metadata.name %q is not <plural>.<group>", id.name)
	case id.scope != "Namespaced" && id.scope != "Cluster":
		return id, fmt.Sprintf("spec.scope %q is not Namespaced or Cluster", id.scope)
	}
	return id, ""
}

// specVersionForm reads obj, a v1beta1 definition whose decoded spec mapping
// holds no versions key, as the spec.version-only form when it is one: one
// version, served and stored by the API server's default, every cited line
// the line of its spec.version key node, the marker on the version (the
// definition, ""). Any other such document is not read (the zero definition
// and the reason the listing decides over): the file is read under the
// metadata-only template rule; a versions key sits at the document root,
// under metadata or under spec.names; spec.version is absent or not one
// valid version name; its member is not representable. A document whose
// identity cannot be read keeps the reason the listing had before the form
// was read.
func specVersionForm(path string, doc int, obj map[string]any, root *yaml.Node, templateRead string) (CRD, string) {
	if templateRead != "" {
		return CRD{}, "the spec.version-only form is not read from a file read under the metadata-only template rule"
	}
	for i, at := range []map[string]any{obj, mapping(obj, "metadata"), mapping(mapping(obj, "spec"), "names")} {
		if _, stray := at["versions"]; stray {
			return CRD{}, "a versions key sits at " + [...]string{"the document root", "under metadata", "under spec.names"}[i]
		}
	}
	single, has := mapping(obj, "spec")["version"]
	name, _ := single.(string)
	kind := ""
	switch single.(type) {
	case json.Number:
		kind = "a number"
	case bool:
		kind = "a boolean"
	case []any:
		kind = "a list"
	case map[string]any:
		kind = "a mapping"
	}
	switch {
	case !has:
		return CRD{}, "it states neither spec.version nor a spec.versions list"
	case single == nil:
		return CRD{}, "spec.version is null"
	case kind != "":
		return CRD{}, "spec.version is " + kind
	case name == "":
		return CRD{}, "spec.version is empty"
	case !versionRE.MatchString(name) || len(name) > maxVersionNameByte:
		return CRD{}, fmt.Sprintf("spec.version %q is not a valid version name", name)
	}
	id, why := readIdentity(obj)
	if why != "" {
		return CRD{}, specVersionOnlyText
	}
	spec, _ := child(root, "spec")
	value, key := child(spec, "version")
	if key == nil || value == nil || value.Kind != yaml.ScalarNode || value.Value != name || !constraintengine.ValidSetMember(member(id.group, name, id.kind)) {
		return CRD{}, "its one version cannot be cited as a set member"
	}
	c := CRD{Name: id.name, Group: id.group, Kind: id.kind, Plural: id.plural, Scope: id.scope, Path: path, Document: doc, StartLine: root.Line, VersionsLine: key.Line, StorageVersion: name}
	c.Versions = []CRDVersion{{Name: name, Served: true, Storage: true, StartLine: key.Line, EndLine: key.Line, ServedLine: key.Line, StorageLine: key.Line, ImpliedFlags: true}}
	return c, ""
}

func splitLines(data []byte) []string {
	s := string(data)
	s = strings.TrimSuffix(s, "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func str(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func mapping(m map[string]any, key string) map[string]any {
	v, _ := m[key].(map[string]any)
	return v
}

// child returns the value node of key in a mapping node, and the key node.
func child(n *yaml.Node, key string) (*yaml.Node, *yaml.Node) {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1], n.Content[i]
		}
	}
	return nil, nil
}

// following returns the line of the first node after key's value in the
// mapping n (the next key), or 0 when key is the last.
func following(n *yaml.Node, key string) int {
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key && i+2 < len(n.Content) {
			return n.Content[i+2].Line
		}
	}
	return 0
}

func maxLine(n *yaml.Node) int {
	m := n.Line
	for _, c := range n.Content {
		m = max(m, maxLine(c))
	}
	return m
}

// trimEnd moves end back over blank lines, document markers and comment
// lines indented less than the entry's keys (keyIndent, 0-based), but never
// before floor. Lines indented at or beyond the keys may be the content of a
// block scalar, so they always stay in the span.
func trimEnd(lines []string, end, floor, keyIndent int) int {
	for end > floor && end >= 1 && end <= len(lines) {
		l := lines[end-1]
		t := strings.TrimSpace(l)
		indent := len(l) - len(strings.TrimLeft(l, " \t"))
		switch {
		case t == "":
		case (t == "---" || t == "...") && indent == 0:
		case strings.HasPrefix(t, "#") && indent < keyIndent:
		default:
			return end
		}
		end--
	}
	return end
}

func parseCRD(path string, doc int, obj map[string]any, root *yaml.Node, nextDoc int, lines []string) (CRD, error) {
	where := fmt.Sprintf("%s document %d", path, doc)
	meta, spec := mapping(obj, "metadata"), mapping(obj, "spec")
	if meta == nil || spec == nil {
		return CRD{}, problemf("%s: a CustomResourceDefinition without metadata or spec", where)
	}
	names := mapping(spec, "names")
	c := CRD{Name: str(meta, "name"), Group: str(spec, "group"), Kind: str(names, "kind"), Plural: str(names, "plural"), Scope: str(spec, "scope"), Path: path, Document: doc, StartLine: root.Line}
	switch {
	case len(c.Group) > maxNameBytes || !groupRE.MatchString(c.Group):
		return CRD{}, problemf("%s: spec.group %q is not a valid API group", where, c.Group)
	case !pluralRE.MatchString(c.Plural):
		return CRD{}, problemf("%s: spec.names.plural %q is not valid", where, c.Plural)
	case !kindRE.MatchString(c.Kind):
		return CRD{}, problemf("%s: spec.names.kind %q is not valid", where, c.Kind)
	case c.Name != c.Plural+"."+c.Group:
		return CRD{}, problemf("%s: metadata.name %q is not <plural>.<group>", where, c.Name)
	case c.Scope != "Namespaced" && c.Scope != "Cluster":
		return CRD{}, problemf("%s: spec.scope %q is not Namespaced or Cluster", where, c.Scope)
	}
	items, ok := spec["versions"].([]any)
	if !ok || len(items) == 0 {
		return CRD{}, problemf("%s: CustomResourceDefinition %s has no spec.versions list", where, c.Name)
	}
	if len(items) > MaxVersionsPerCRD {
		return CRD{}, problemf("%s: CustomResourceDefinition %s has %d versions, over the bound of %d", where, c.Name, len(items), MaxVersionsPerCRD)
	}
	specNode, _ := child(root, "spec")
	seqNode, seqKey := child(specNode, "versions")
	if seqNode == nil || seqNode.Kind != yaml.SequenceNode || len(seqNode.Content) != len(items) {
		return CRD{}, problemf("%s: spec.versions could not be located", where)
	}
	c.VersionsLine = seqKey.Line
	// The line after the last entry: the next key of spec, of the document,
	// or the next document.
	after := following(specNode, "versions")
	if after == 0 {
		after = following(root, "spec")
	}
	if after == 0 {
		after = nextDoc
	}
	if after == 0 {
		after = len(lines) + 1
	}
	seen := map[string]bool{}
	storage := 0
	for i, item := range items {
		vm, ok := item.(map[string]any)
		node := seqNode.Content[i]
		if !ok || node.Kind != yaml.MappingNode {
			return CRD{}, problemf("%s: spec.versions[%d] of %s is not a mapping", where, i, c.Name)
		}
		served, sok := vm["served"].(bool)
		stored, tok := vm["storage"].(bool)
		v := CRDVersion{Name: str(vm, "name"), Served: served, Storage: stored, StartLine: node.Line}
		if !versionRE.MatchString(v.Name) || len(v.Name) > maxVersionNameByte {
			return CRD{}, problemf("%s: spec.versions[%d] of %s has name %q, not a valid version name", where, i, c.Name, v.Name)
		}
		if !sok || !tok {
			return CRD{}, problemf("%s: version %s of %s does not state served and storage as booleans", where, v.Name, c.Name)
		}
		if nameNode, _ := child(node, "name"); nameNode == nil || nameNode.Value != v.Name {
			return CRD{}, problemf("%s: version %s of %s could not be located", where, v.Name, c.Name)
		}
		_, sk := child(node, "served")
		_, tk := child(node, "storage")
		v.ServedLine, v.StorageLine = sk.Line, tk.Line
		end := after - 1
		if i+1 < len(seqNode.Content) {
			end = seqNode.Content[i+1].Line - 1
		}
		last := maxLine(node)
		v.EndLine = max(trimEnd(lines, end, last, node.Column-1), last)
		if v.EndLine < v.StartLine || v.EndLine > len(lines) {
			return CRD{}, problemf("%s: version %s of %s spans lines %d-%d of %d", where, v.Name, c.Name, v.StartLine, v.EndLine, len(lines))
		}
		if seen[v.Name] {
			return CRD{}, problemf("%s: version %s of %s is listed twice", where, v.Name, c.Name)
		}
		seen[v.Name] = true
		if v.Storage {
			storage++
			c.StorageVersion = v.Name
		}
		if !constraintengine.ValidSetMember(member(c.Group, v.Name, c.Kind)) {
			return CRD{}, problemf("%s: %s is not representable as a set member", where, member(c.Group, v.Name, c.Kind))
		}
		c.Versions = append(c.Versions, v)
	}
	if storage != 1 {
		return CRD{}, problemf("%s: CustomResourceDefinition %s has %d storage versions, not exactly one", where, c.Name, storage)
	}
	return c, nil
}

// member is the set member naming one served custom-resource version.
func member(group, version, kind string) string { return group + "/" + version + "/" + kind }
