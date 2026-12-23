// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"bytes"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strings"
)

// Template markers inside YAML comments.
//
// A file of the full-tree scan that is unread only because of "{{" inside YAML
// comments is read as the same file without those comments, when:
//
//  1. every "{{" lies in a comment, and removing those comments leaves no
//     "{{" and decodes, within the strict subset, to the same documents;
//  2. every action of such a comment is nothing but a plain field reference
//     (such as {{ .ProjectName }}) that ends on its line: no trim marker,
//     pipe, string, comment, variable or function;
//  3. the file is under no "templates" directory, where a renderer evaluates
//     comments.
//
// The reading of a listed file is unchanged. A file read this way keeps no
// pinned source references, is never no-definition by declaration, and never
// takes the class unattributed or a reserved namespace.

// fieldActionRE is the only action text admitted between the markers. It holds
// no quote, slash or brace, so the first "}}" after it is the one that closes
// the action.
var fieldActionRE = regexp.MustCompile(`^ *(\.[A-Za-z_][A-Za-z0-9_]*)+ *$`)

// withoutMarkerComments returns data without the comments that hold "{{", or
// false when the rule above does not hold for the bytes (conditions 1 and 2).
func withoutMarkerComments(data []byte) ([]byte, bool) {
	if len(data) > MaxFileBytes || !bytes.Contains(data, []byte(templateMarker)) {
		return nil, false
	}
	var out []byte
	for _, line := range bytes.SplitAfter(data, []byte("\n")) {
		open := bytes.Index(line, []byte(templateMarker))
		if open < 0 {
			out = append(out, line...)
			continue
		}
		hash := -1
		for i := 0; i < open; i++ {
			if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
				hash = i
				break
			}
		}
		if hash < 0 {
			return nil, false
		}
		body := bytes.TrimRight(line, "\r\n")
		if !inertActions(string(body[hash:])) {
			return nil, false
		}
		out = append(append(out, line[:hash]...), line[len(body):]...)
	}
	if bytes.Contains(out, []byte(templateMarker)) {
		return nil, false
	}
	_, before, err := decodeStrict(data)
	if err != nil {
		return nil, false
	}
	_, after, err := decodeStrict(out)
	if err != nil || !reflect.DeepEqual(before, after) {
		return nil, false
	}
	return out, true
}

// inertActions reports a comment whose every action is a plain field reference
// that ends inside it.
func inertActions(comment string) bool {
	for {
		_, rest, found := strings.Cut(comment, templateMarker)
		if !found {
			return true
		}
		action, after, ends := strings.Cut(rest, templateClose)
		if !ends || !fieldActionRE.MatchString(action) {
			return false
		}
		comment = after
	}
}

// readUncommented is the summary of data read without its marker comments, or
// nil when it is not read so. info is the summary of data itself, which the
// reader refused. It is a function of the bytes and the file kind only; where
// the file lies is asked by at.
func readUncommented(kind int, data []byte, info *blobInfo) *blobInfo {
	if info.include != nil || info.template != nil && info.template.unread == "" && len(info.template.crds) > 0 {
		return nil // already read another way
	}
	stripped, ok := withoutMarkerComments(data)
	if !ok {
		return nil
	}
	read := summarize(kind, stripped)
	if read.unread != "" {
		return nil
	}
	read.commentRead = true
	read.sha256, read.noDef = info.sha256, info.noDef
	read.sealedKustRefs, read.sealedChartRefs = nil, nil
	return read
}

// at is the summary of the bytes where they lie at p.
func (b *blobInfo) at(p string) *blobInfo {
	if b.uncommented == nil || slices.Contains(strings.Split(path.Dir(p), "/"), "templates") {
		return b
	}
	return b.uncommented
}
