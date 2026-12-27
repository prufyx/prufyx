// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Reason names why a document, or a whole file, contributed no usable
// document to a Workspace.
type Reason string

const (
	// ReasonTemplated marks a document with template syntax in a string scalar.
	// Nothing is rendered: the caller must pass rendered output.
	ReasonTemplated Reason = "TEMPLATED"
	// ReasonUnparseable marks a file that does not parse because of raw
	// template syntax.
	ReasonUnparseable Reason = "UNPARSEABLE"
	// ReasonNotKubernetesShaped marks a document that is not an object with a
	// string apiVersion and a string kind.
	ReasonNotKubernetesShaped Reason = "NOT_KUBERNETES_SHAPED"
	// ReasonNestedList marks a list found inside a list's items.
	ReasonNestedList Reason = "NESTED_LIST"
	// ReasonListShape marks a list that cannot be flattened: a core List that
	// is not v1, no items, an item that is not an object, or invalid list
	// metadata.
	ReasonListShape Reason = "LIST_SHAPE_UNRESOLVED"
	// ReasonSymlinkNotFollowed marks a symlink met while walking a directory.
	// Symlinks are never followed, so the file it names is not read.
	ReasonSymlinkNotFollowed Reason = "SYMLINK_NOT_FOLLOWED"
	// ReasonNotRegularFile marks a pipe, socket or device with a manifest
	// extension met while walking a directory.
	ReasonNotRegularFile Reason = "NOT_REGULAR_FILE"
	// ReasonHiddenDirectorySkipped marks a hidden directory (.git, .deploy)
	// met while walking a directory. It is not entered, so the manifests in
	// it are not read.
	ReasonHiddenDirectorySkipped Reason = "HIDDEN_DIRECTORY_SKIPPED"
	// ReasonNotManifestName marks a regular file met while walking a
	// directory whose name does not end in .yaml, .yml or .json. It is not
	// read, so a manifest saved under another name is not seen.
	ReasonNotManifestName Reason = "NOT_MANIFEST_NAME"
)

// Source says where a document came from. Display is the path as the caller
// gave it; it is provenance for local reports and is never part of a digest.
type Source struct {
	Display  string
	Digest   string // sha256 of the raw bytes of the file
	Document int    // 0-based index among the non-empty YAML documents of the file
	Item     int    // -1, or the 0-based index inside a List's items
	// Line is the 1-based line of the document's apiVersion key (of the item's
	// own apiVersion key for a List item), or 0 when there is none. It is
	// provenance for reports only and never part of a digest.
	Line int
}

// Document is one Kubernetes-shaped object. Secret payloads are never present.
type Document struct {
	Source     Source
	APIVersion string
	Kind       string
	Namespace  string
	Name       string
	Value      map[string]any
	// ListMetadata is the metadata value of the containing List, when Source.Item >= 0.
	ListMetadata any
	// CommentAction is set when the text of the document holds a mark of a
	// template, a comment included: a renderer may change or drop part of it.
	CommentAction bool
	// ExplicitNulls are the keys the file writes with a null.
	ExplicitNulls map[string]bool
}

// Omission records content that was seen but not used.
type Omission struct {
	Source Source
	Reason Reason
	// OpenAction is set when the omitted document holds a template control
	// action (if, range, with, define, block, else, end) that it does not
	// open and close within one value. Such an action can span the other
	// documents of the same file, so they may not be rendered at all.
	OpenAction bool
	// Where is set on a TEMPLATED omission: the kind, the field path and the
	// line of the first template or variable syntax that keeps the document
	// unread. It holds no value. A map key is written only when it looks like a
	// field name, and no key under data, stringData, binaryData, annotations,
	// labels, matchLabels or nodeSelector is written; other maps whose keys the
	// author chooses are not told apart from fields.
	Where string
	// APIVersion and Kind are those of a document omitted as TEMPLATED, set
	// only when both are literal strings. Objects holds the objects such a
	// document declares with literal apiVersion and kind (each carries nothing
	// else of the document), and WholeLiteral says that is all of them.
	APIVersion, Kind string
	Objects          []Document
	WholeLiteral     bool
	// CommentAction is set when the file holds an action of Go templates in a
	// comment: such a document may never be rendered. The removed-API check
	// reads it, and its answer stays as it is.
	CommentAction bool
}

// Workspace is the decoded content of one file (Decode) or of every input
// of an Open call.
type Workspace struct {
	Documents []Document
	Omissions []Omission
	// AllowlistSkipped counts the entries of a walked directory that were
	// skipped by name because they cannot carry a Kubernetes object (.git,
	// documentation, images, ignore files). They are not omissions.
	AllowlistSkipped int
	// Auxiliary holds the decoded value of top-level documents that are not
	// Kubernetes-shaped but come from a file named exactly Chart.yaml,
	// kustomization.yaml, kustomization.yml or Kustomization. The same
	// documents are still listed as NOT_KUBERNETES_SHAPED omissions, so every
	// other output is unchanged. A templated document is never retained.
	// Document.Kind is empty when the file carries no kind.
	Auxiliary []Document
	// Encrypted holds the source of every top-level document that is not
	// Kubernetes-shaped but carries a SOPS metadata block. Only the source is
	// kept, never the value; the document is still listed as a
	// NOT_KUBERNETES_SHAPED omission.
	Encrypted []Source
	// NodeConfigs holds, of a top-level document that names no apiVersion and
	// no kind and hands options to a Kubernetes component as a k3s or RKE2
	// configuration file does, the *-arg keys, which components it disables
	// and nothing else: such a file also holds tokens and keys. Only a file
	// that is one for certain by its name and place is kept (nodeConfigFile).
	// The document is still listed as an omission: NOT_KUBERNETES_SHAPED, or
	// TEMPLATED when it holds template syntax. Any other such document is kept
	// as one that may be such a file and was not read (UnreadNodes).
	NodeConfigs []Document
	// UnreadNodes holds the source of every input that may be, or change, such
	// a file and was not read as one: it does not parse, is encrypted, is not a
	// mapping, names an apiVersion or kind beside those keys, has a templated
	// key, holds more than one document or an empty one first, has template
	// marks in comments, a template condition or a Jinja comment, carries the
	// keys of such a file under a name that is not one for certain (a file of
	// values), or (Open only) is a link, a special file, a YAML file under
	// another name, a template by its name, or a hidden directory that is not
	// a tool's own. Only the source is kept.
	UnreadNodes []Source
	// CarriedConfigs holds the source of every file whose text writes node or
	// component configuration that is not read (see carried.go).
	CarriedConfigs []Source
	// UnreadClusters holds the source of every input that may be or hold a
	// kubeadm cluster configuration and was not read.
	UnreadClusters []Source
	// Files, Digest and Notices are filled by Open only.
	Files []FileRecord
	// Digest is sha256 over the sorted file digests.
	Digest  string
	Notices []string
	// keepText holds, while one top-level value is added, the answer of the
	// rendered mode for it.
	keepText bool
}

// ErrDecode reports bytes that are not valid or not within bounds.
var ErrDecode = errors.New("input is not a bounded YAML or JSON document set")

// DecodeError is an ErrDecode that names the file, the 1-based line and the
// refused construct. File is escaped when printed.
type DecodeError struct {
	File string
	Line int
	What string
}

func (e *DecodeError) Error() string {
	return fmt.Sprintf("%s: line %d: %s", strconv.QuoteToASCII(e.File), e.Line, e.What)
}

func (e *DecodeError) Is(target error) bool { return target == ErrDecode }

// Decode reads one file's bytes as single or multi-document YAML or JSON. The
// manifest options keep the strictness of the JSON preparers (duplicate keys
// that differ only in case are rejected) and read untagged timestamps as text.
//
// Typed lists and core v1 Lists are flattened one level. Secret data and
// stringData are removed before the value is stored. A document with template
// syntax in a string scalar, and a file that cannot be parsed because of such
// syntax, become omissions; any other undecodable input is an error.
func Decode(display string, raw []byte) (Workspace, error) {
	workspace, err := decodeFile(display, raw, decodeOptions{})
	if err != nil {
		return Workspace{}, ErrDecode
	}
	return workspace, nil
}

// DecodeRendered is Decode for the output of a renderer: braces and `${` inside
// a string do not by themselves make a document unrendered (see rendered.go),
// and aliases are written out within bounds (see aliases.go).
// Scanning a user's files does not use it.
func DecodeRendered(display string, raw []byte) (Workspace, error) {
	workspace, err := decodeFile(display, raw, decodeOptions{rendered: true})
	if err != nil {
		return Workspace{}, RenderedRefusal(err)
	}
	return workspace, nil
}

// decodeFile is Decode with caller-chosen document and node budgets. A bound
// that is exceeded is returned as a limitReached error.
func decodeFile(display string, raw []byte, bounds decodeOptions) (Workspace, error) {
	if len(raw) == 0 || !utf8.Valid(raw) {
		return Workspace{}, ErrDecode
	}
	sum := sha256.Sum256(raw)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	bounds.foldKeys, bounds.timestampStrings = true, true
	bounds.maxDepth = MaxManifestDepth
	var lines []documentLines
	bounds.lines = &lines
	var leadingEmpty bool
	bounds.leadingEmpty = &leadingEmpty
	values, err := decodeDocuments(raw, bounds)
	if err != nil {
		var limit limitReached
		if errors.As(err, &limit) {
			return Workspace{}, err
		}
		// A bound or uniqueness refusal (depth, member or item count,
		// duplicate key) is never blamed on template syntax: it is reported
		// as undecodable.
		if !errors.Is(err, errStructure) && hasTemplateSyntax(string(raw)) {
			source := Source{Display: display, Digest: digest, Item: -1}
			unparsed := Workspace{Omissions: []Omission{{Source: source, Reason: ReasonUnparseable, Where: "a file that does not parse as YAML"}}, UnreadNodes: []Source{source}}
			if clusterSectionRE.Match(raw) {
				unparsed.UnreadClusters = []Source{source}
			}
			return unparsed, nil
		}
		var named refusal
		if errors.As(err, &named) {
			return Workspace{}, &DecodeError{File: display, Line: named.line, What: named.what}
		}
		return Workspace{}, ErrDecode
	}
	var workspace Workspace
	for index, value := range values {
		source := Source{Display: display, Digest: digest, Document: index, Item: -1}
		var itemLines []int
		if index < len(lines) {
			source.Line, itemLines = lines[index].root, lines[index].items
			workspace.keepText = lines[index].keepText
		}
		workspace.add(source, value, nil, "", "", itemLines)
		workspace.keepText = false
	}
	// k3s reads one document of its file; which keys apply is not known here.
	// A template in a comment, or a condition that YAML folds into the value
	// before it, can add or remove lines when it is rendered, so what such a
	// file sets is not known, unless it holds Kubernetes objects only.
	severalNode := (len(values) > 1 || leadingEmpty) && len(workspace.NodeConfigs) > 0
	if severalNode || !allIdentified(values) && renderMarkRE.Match(raw) {
		workspace.UnreadNodes = append(workspace.UnreadNodes, Source{Display: display, Digest: digest, Item: -1})
	}
	// Each document of a manifest is read in part on its own when its text
	// holds a mark of a template; the omissions keep the rule of the file.
	firsts := make([]int, len(lines))
	for index := range lines {
		firsts[index] = lines[index].first
	}
	marked := documentsMarked(raw, firsts)
	for index := range workspace.Documents {
		if document := workspace.Documents[index].Source.Document; document >= 0 && document < len(marked) && marked[document] {
			workspace.Documents[index].CommentAction = true
		}
	}
	if commentActionRE.Match(raw) {
		for index := range workspace.Omissions {
			workspace.Omissions[index].CommentAction = true
		}
	}
	if nulls := explicitNulls(raw); nulls != nil {
		for index := range workspace.Documents {
			workspace.Documents[index].ExplicitNulls = nulls
		}
	}
	file := Source{Display: display, Digest: digest, Item: -1}
	var texts []string
	for _, value := range values {
		if !identified(value) {
			eachString(value, 0, func(text string) { texts = append(texts, text) })
		}
	}
	workspace.noteCarried(file, texts)
	workspace.noteUnreadCluster(file, raw)
	return workspace, nil
}

// renderMarkRE is the one predicate of a mark of a template: what can add,
// remove or repeat lines when a renderer runs. In a text, comments included,
// it matches a Jinja statement or comment mark, an ERB mark, a Terraform
// template directive mark, a Go template action or comment, a Mustache or
// Handlebars section or comment tag, each with or without its trim markers,
// and any of {{, }}, {%, %}, <% or %> after a "#" on a line, which a comment
// of a node file may render to. A "#" inside a quoted string counts too. A
// shell variable, $VAR or ${VAR}, is no mark: it fills in a value and cannot
// switch lines on or off. The predicate never spans lines. One rule in three
// places: the whole text of a node file and of a file searched as text, and
// each document of a manifest (documentsMarked). templateActionRE alone still
// counts the actions a text leaves open.
var renderMarkRE = regexp.MustCompile(`#[^\n]*(\{\{|\}\}|\{%|%\}|<%|%>)|\{%|<%|%\{|\{#|#\}|\{\{[-~]?\s*(/\*|[#^/!]|(if|range|with|define|block|else|end)\b)`)

// documentMarkerRE matches a line that starts a document (---) or ends one
// (...): inside a document every such line is indented.
var documentMarkerRE = regexp.MustCompile(`^(---|\.\.\.)([ \t\r\n]|$)`)

// documentsMarked reports, for each document whose first node stands on the
// line of firsts, whether its text holds a mark of a template. The text of a
// document runs from the marker that precedes its first node, or the first
// line, to the line before the next marker, or the last line.
func documentsMarked(raw []byte, firsts []int) []bool {
	var lines [][]byte
	for len(raw) > 0 {
		end := bytes.IndexByte(raw, '\n')
		if end < 0 {
			end = len(raw)
		} else {
			end++
		}
		lines = append(lines, raw[:end])
		raw = raw[end:]
	}
	var markers []int
	for index, line := range lines {
		if documentMarkerRE.Match(line) {
			markers = append(markers, index+1)
		}
	}
	marked := make([]bool, len(firsts))
	for i, first := range firsts {
		if first <= 0 || first > len(lines) {
			continue
		}
		start, end := 1, len(lines)+1
		for _, marker := range markers {
			if marker <= first && marker > start {
				start = marker
			}
			if marker > first && marker < end {
				end = marker
			}
		}
		for _, line := range lines[start-1 : end-1] {
			if renderMarkRE.Match(line) {
				marked[i] = true
				break
			}
		}
	}
	return marked
}

// allIdentified reports that there is at least one document and each is a
// mapping that names an apiVersion or a kind.
func allIdentified(values []any) bool {
	for _, value := range values {
		object, _ := value.(map[string]any)
		_, api := object["apiVersion"]
		_, kind := object["kind"]
		if !api && !kind {
			return false
		}
	}
	return len(values) > 0
}

// add classifies one decoded top-level value.
// itemLines holds the apiVersion line of each item when value is a List.
func (w *Workspace) add(source Source, value any, listMetadata any, listAPI, itemKind string, itemLines []int) {
	open := valueHasOpenAction(value)
	omit := func(reason Reason) {
		w.Omissions = append(w.Omissions, Omission{Source: source, Reason: reason, OpenAction: open})
	}
	object, ok := value.(map[string]any)
	if !ok {
		if source.Item < 0 {
			w.UnreadNodes = append(w.UnreadNodes, source)
		}
		// A document that is only template text may render to any object.
		if valueHasTemplateSyntax(value) {
			omit(ReasonTemplated)
			return
		}
		omit(ReasonNotKubernetesShaped)
		return
	}
	// Scan for template syntax before the Secret payload is removed, then
	// keep only the boolean: the payload is not retained anywhere.
	api, apiOK := object["apiVersion"].(string)
	kind, kindOK := object["kind"].(string)
	if itemKind != "" && !apiOK && !kindOK {
		// A typed list's items may omit apiVersion and kind; the list's own
		// group, version and kind apply.
		api, kind, apiOK, kindOK = listAPI, itemKind, true, true
		object["apiVersion"], object["kind"] = api, kind
	}
	// keepText is set only for rendered text whose markers all stand where
	// rendered text can hold them.
	var where string
	var templated bool
	if !w.keepText {
		where, templated = unresolvedSyntax(object, api, kind)
	}
	if kind == "Secret" {
		stripSecret(object)
	}
	if source.Item < 0 && nodeUnread(object, apiOK || kindOK) {
		w.UnreadNodes = append(w.UnreadNodes, source)
	}
	if !apiOK || !kindOK || api == "" || kind == "" {
		// Template syntax in a document that declares apiVersion or kind, or
		// in a key that may render to one, leaves it a template not read. A
		// Chart.yaml or kustomization declares an apiVersion of its own.
		_, declaresAPI := object["apiVersion"]
		_, declaresKind := object["kind"]
		// A configuration file of a node is an input a node reads: a value of
		// it that is a template leaves what the node gets unknown, as a
		// template document does, so it is dropped as one and says where.
		declaresObject := declaresKind || nodeConfigFile(source.Display) && templated || !auxiliaryName(source.Display) && (declaresAPI || templatedKey(object))
		if templated && declaresObject {
			omit(ReasonTemplated)
			w.Omissions[len(w.Omissions)-1].Where = where
		} else {
			omit(ReasonNotKubernetesShaped)
		}
		w.retainAuxiliary(source, object, api, kind, templated)
		if !apiOK && !kindOK {
			w.retainNodeConfig(source, object)
		}
		if source.Item < 0 && HasSOPSMetadata(object) {
			w.Encrypted = append(w.Encrypted, source)
		}
		return
	}
	if templated {
		omit(ReasonTemplated)
		omission := &w.Omissions[len(w.Omissions)-1]
		if source.Line > 0 {
			where += " (line " + strconv.Itoa(source.Line) + ")"
		}
		omission.Where = where
		if literalAPI, ok := literalString(api); ok {
			if literalKind, ok := literalString(kind); ok && !templatedKey(object) {
				omission.APIVersion, omission.Kind = literalAPI, literalKind
			}
		}
		omission.Objects, omission.WholeLiteral = literalObjects(source, object, itemLines)
		return
	}
	_, hasItems := object["items"]
	isList := kind == "List" || (strings.HasSuffix(kind, "List") && hasItems)
	if isList {
		if source.Item >= 0 {
			omit(ReasonNestedList)
			return
		}
		if kind == "List" && api != "v1" {
			omit(ReasonListShape)
			return
		}
		items, found := object["items"].([]any)
		if !found || len(items) == 0 {
			omit(ReasonListShape)
			return
		}
		inferred := ""
		if kind != "List" {
			inferred = strings.TrimSuffix(kind, "List")
		}
		for index, item := range items {
			itemSource := source
			itemSource.Item, itemSource.Line = index, 0
			if index < len(itemLines) {
				itemSource.Line = itemLines[index]
			}
			w.add(itemSource, item, object["metadata"], api, inferred, nil)
		}
		return
	}
	document := Document{Source: source, APIVersion: api, Kind: kind, Value: object, ListMetadata: listMetadata}
	if metadata, ok := object["metadata"].(map[string]any); ok {
		document.Namespace, _ = metadata["namespace"].(string)
		document.Name, _ = metadata["name"].(string)
	}
	w.Documents = append(w.Documents, document)
}

// stripSecret removes every place a Secret's payload can be held: data,
// stringData and the last-applied copy of the whole object.
func stripSecret(object map[string]any) {
	delete(object, "data")
	delete(object, "stringData")
	if metadata, ok := object["metadata"].(map[string]any); ok {
		if annotations, ok := metadata["annotations"].(map[string]any); ok {
			delete(annotations, "kubectl.kubernetes.io/last-applied-configuration")
		}
	}
}

func hasTemplateSyntax(text string) bool {
	return strings.Contains(text, "{{") || strings.Contains(text, "${")
}

// templateActionRE matches the start of a template control action.
var templateActionRE = regexp.MustCompile(`\{\{-?\s*(if|range|with|define|block|else|end)\b`)

// hasOpenAction reports whether text holds a control action it does not
// balance: an end or else with nothing open, or an action left open.
func hasOpenAction(text string) bool {
	depth := 0
	for _, match := range templateActionRE.FindAllStringSubmatch(text, -1) {
		switch match[1] {
		case "end":
			depth--
			if depth < 0 {
				return true
			}
		case "else":
			if depth == 0 {
				return true
			}
		default:
			depth++
		}
	}
	return depth != 0
}

// valueHasOpenAction reports whether any key or string value holds a
// control action it does not balance on its own.
func valueHasOpenAction(value any) bool {
	switch typed := value.(type) {
	case string:
		return hasOpenAction(typed)
	case map[string]any:
		for key, child := range typed {
			if hasOpenAction(key) || valueHasOpenAction(child) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if valueHasOpenAction(child) {
				return true
			}
		}
	}
	return false
}

// crdHasTemplateSyntax is valueHasTemplateSyntax with one exception: string
// values of schema `description` keys under spec.versions[].schema.
// openAPIV3Schema and spec.validation.openAPIV3Schema are documentation text
// that Helm never renders into structure, so they may hold literal braces.
// Keys, default, enum, pattern, example and every other field are checked.
func crdHasTemplateSyntax(object map[string]any) bool {
	return mapWalk(object, "", func(path string, child any) (handled bool, bad bool) {
		if path == "spec.validation.openAPIV3Schema" || path == "spec.versions.schema.openAPIV3Schema" {
			return true, schemaHasTemplateSyntax(child)
		}
		return false, false
	})
}

// mapWalk checks keys and values like valueHasTemplateSyntax, but offers the
// child at each path to onChild first; the path names only map keys, with
// list elements transparent.
func mapWalk(value any, path string, onChild func(string, any) (bool, bool)) bool {
	switch typed := value.(type) {
	case string:
		return hasTemplateSyntax(typed)
	case map[string]any:
		for key, child := range typed {
			if hasTemplateSyntax(key) {
				return true
			}
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			if handled, bad := onChild(childPath, child); handled {
				if bad {
					return true
				}
				continue
			}
			if mapWalk(child, childPath, onChild) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if mapWalk(child, path, onChild) {
				return true
			}
		}
	}
	return false
}

// schemaHasTemplateSyntax checks an OpenAPI schema node. Only a string
// `description` of a schema node is exempt; the children that are schemas
// are followed, everything else is checked in full.
func schemaHasTemplateSyntax(node any) bool {
	m, ok := node.(map[string]any)
	if !ok {
		return valueHasTemplateSyntax(node)
	}
	for key, child := range m {
		if hasTemplateSyntax(key) {
			return true
		}
		switch key {
		case "description":
			if _, isString := child.(string); isString {
				continue
			}
		case "properties", "patternProperties", "definitions", "$defs":
			if named, ok := child.(map[string]any); ok {
				for name, sub := range named {
					if hasTemplateSyntax(name) || schemaHasTemplateSyntax(sub) {
						return true
					}
				}
				continue
			}
		case "items", "additionalProperties", "additionalItems", "not":
			if schemaHasTemplateSyntax(child) {
				return true
			}
			continue
		case "allOf", "anyOf", "oneOf":
			if list, ok := child.([]any); ok {
				for _, sub := range list {
					if schemaHasTemplateSyntax(sub) {
						return true
					}
				}
				continue
			}
		}
		if valueHasTemplateSyntax(child) {
			return true
		}
	}
	return false
}

func valueHasTemplateSyntax(value any) bool {
	switch typed := value.(type) {
	case string:
		return hasTemplateSyntax(typed)
	case map[string]any:
		for key, child := range typed {
			if hasTemplateSyntax(key) || valueHasTemplateSyntax(child) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if valueHasTemplateSyntax(child) {
				return true
			}
		}
	}
	return false
}

// auxiliaryName reports whether a file base name is on the closed list of
// files whose non-Kubernetes-shaped content is retained.
func auxiliaryName(display string) bool {
	base := display
	if i := strings.LastIndexAny(display, "/\\"); i >= 0 {
		base = display[i+1:]
	}
	switch base {
	case "Chart.yaml", "kustomization.yaml", "kustomization.yml", "Kustomization":
		return true
	}
	return false
}

// nodeConfigFile reports whether a file is the configuration file of a k3s or
// RKE2 node by its name and place: config.yaml, or a .yaml or .yml file of a
// config.yaml.d directory. Any other mapping without a kind that carries the
// keys of such a file may be anything else, a file of values of a chart
// included, so it is not read as one.
func nodeConfigFile(display string) bool {
	if filepath.Base(display) == "config.yaml" {
		return true
	}
	switch filepath.Ext(display) {
	case ".yaml", ".yml":
		return filepath.Base(filepath.Dir(display)) == "config.yaml.d"
	}
	return false
}

// retainAuxiliary keeps the value of a top-level object from a listed file.
func (w *Workspace) retainAuxiliary(source Source, object map[string]any, api, kind string, templated bool) {
	if templated || source.Item >= 0 || !auxiliaryName(source.Display) {
		return
	}
	w.Auxiliary = append(w.Auxiliary, Document{Source: source, APIVersion: api, Kind: kind, Value: object})
}

// nodeConfigKeys are the keys of a k3s or RKE2 configuration file that are
// kept; each may carry a "+" suffix.
var nodeConfigKeys = []string{"kube-apiserver-arg", "kube-controller-manager-arg", "kube-scheduler-arg", "kubelet-arg", "kube-proxy-arg"}

// nodeDisableKeys are the keys of such a file that stop k3s from running a
// component, so that the component's list is not used.
var nodeDisableKeys = []string{"disable-apiserver", "disable-controller-manager", "disable-scheduler", "disable-kube-proxy", "disable-agent"}

// UnreadableValue stands in NodeConfigs for a list that has template syntax:
// that the key is set is known, what it holds is not.
type UnreadableValue struct{}

// retainNodeConfig keeps the component option keys of a top-level object and,
// of a disable key set to anything but false, that it is set, when the file is
// a node configuration by its name and place. No other key and no value with
// template syntax is kept; an encrypted file is not read. A mapping of any
// other file that carries such keys may be a file of values that a template
// turns into such a file: it is not read as one, and is noted as one that may
// be, so it is named and holds a block.
func (w *Workspace) retainNodeConfig(source Source, object map[string]any) {
	if source.Item >= 0 || HasSOPSMetadata(object) {
		return
	}
	kept := map[string]any{}
	for _, key := range nodeConfigKeys {
		for _, spelled := range []string{key, key + "+"} {
			value, found := object[spelled]
			switch {
			case !found:
			case valueHasTemplateSyntax(value):
				kept[spelled] = UnreadableValue{}
			default:
				kept[spelled] = value
			}
		}
	}
	for _, key := range nodeDisableKeys {
		for _, spelled := range []string{key, key + "+"} {
			if value, found := object[spelled]; found && value != false && value != "false" {
				kept[key] = true
			}
		}
	}
	if len(kept) == 0 {
		return
	}
	if !nodeConfigFile(source.Display) {
		w.noteNode(source)
		return
	}
	w.NodeConfigs = append(w.NodeConfigs, Document{Source: source, Value: kept})
}

// nodeUnread reports a top-level mapping whose keys, as they apply to a k3s or
// RKE2 node, are not read: it names an apiVersion or kind and holds such keys,
// or names neither and is encrypted or has a templated key.
func nodeUnread(object map[string]any, identified bool) bool {
	if !identified {
		return HasSOPSMetadata(object) || templatedKey(object)
	}
	for _, keys := range [][]string{nodeConfigKeys, nodeDisableKeys} {
		for _, key := range keys {
			_, plain := object[key]
			_, added := object[key+"+"]
			if plain || added {
				return true
			}
		}
	}
	return false
}

// HasSOPSMetadata reports the metadata block SOPS adds to a file it encrypts:
// a top-level sops object with a mac, version or lastmodified member.
func HasSOPSMetadata(object map[string]any) bool {
	block, ok := object["sops"].(map[string]any)
	if !ok {
		return false
	}
	for _, member := range []string{"mac", "version", "lastmodified"} {
		if _, found := block[member]; found {
			return true
		}
	}
	return false
}
