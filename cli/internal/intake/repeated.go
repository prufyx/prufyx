// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// A chart can write one label or annotation twice and Helm takes the render,
// the last one winning. LastLabelWins does the same for the labels and
// annotations of an object and of its templates, and says where. Every other
// repeated key stays refused, and no reader of this package drops one by
// itself: a caller asks for it.

// Repeat is a label or annotation key written again in one mapping: the entry
// at line First is dropped and the one at line Last is read.
type Repeat struct {
	Key         string
	First, Last int
}

// LastLabelWins returns raw with each earlier entry of a repeated label or
// annotation key blanked, so that every line keeps its number, and the entries
// dropped. A key repeated anywhere else is refused with a *RepeatedKey. Bytes
// it cannot read are returned as they are, for the reader to refuse.
func LastLabelWins(raw []byte) ([]byte, []Repeat, error) {
	if structuralTokens(raw) > maxRenderedNodes {
		return raw, nil, nil
	}
	out, repeats := blankRepeated(raw)
	var lines []documentLines
	_, err := decodeDocuments(out, decodeOptions{rendered: true, foldKeys: true, timestampStrings: true, maxDepth: MaxManifestDepth, lines: &lines})
	var twice keyRefusal
	if errors.As(err, &twice) {
		return nil, nil, &RepeatedKey{Key: twice.key, Line: twice.line, Folded: twice.what == whatFold}
	}
	return out, repeats, nil
}

// nodesOf parses the documents of raw into their trees.
func nodesOf(raw []byte) ([]*yaml.Node, bool) {
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var out []*yaml.Node
	for {
		node := new(yaml.Node)
		switch err := decoder.Decode(node); {
		case err == io.EOF:
			return out, true
		case err != nil || len(out) > 4*MaxDocuments:
			return nil, false
		}
		out = append(out, node)
	}
}

// blankRepeated blanks the lines of the dropped entries. Only entries of a
// block mapping that stand on lines of their own are dropped, and only when the
// result reads as the trees without them; otherwise raw is returned.
func blankRepeated(raw []byte) ([]byte, []Repeat) {
	// Line numbers must be those the parser counts.
	if bytes.Count(raw, []byte("\r")) != bytes.Count(raw, []byte("\r\n")) || bytes.ContainsAny(raw, "\u0085  ") {
		return raw, nil
	}
	documents, read := nodesOf(raw)
	if !read {
		return raw, nil
	}
	lines := bytes.Split(raw, []byte("\n"))
	own := func(key *yaml.Node) bool {
		return key.Line >= 1 && key.Line <= len(lines) && key.Column >= 1 && key.Column-1 <= len(lines[key.Line-1]) &&
			len(bytes.TrimLeft(lines[key.Line-1][:key.Column-1], " ")) == 0
	}
	var repeats []Repeat
	var spans [][2]int
	for _, document := range documents {
		for _, root := range document.Content {
			repeats = append(repeats, dropRepeated(root, own, &spans)...)
		}
	}
	if len(repeats) == 0 {
		return raw, nil
	}
	blanked := slices.Clone(lines)
	for _, span := range spans {
		for line := span[0]; line < span[1]; line++ {
			blanked[line-1] = nil
		}
	}
	out := bytes.Join(blanked, []byte("\n"))
	again, read := nodesOf(out)
	if !read || !slices.EqualFunc(documents, again, sameTree) {
		return raw, nil
	}
	return out, repeats
}

// sameTree reports that two trees hold the same values.
func sameTree(a, b *yaml.Node) bool {
	return a.Kind == b.Kind && a.Value == b.Value && a.Tag == b.Tag && a.Anchor == b.Anchor && slices.EqualFunc(a.Content, b.Content, sameTree)
}

// metadataPlaces are where the metadata of an object or of a template stands.
var metadataPlaces = []string{
	"metadata",
	"template.metadata",
	"spec.template.metadata",
	"spec.jobTemplate.metadata",
	"spec.jobTemplate.spec.template.metadata",
	"spec.volumeClaimTemplates.metadata",
}

// dropRepeated removes, in the tree of one document, all but the last of the
// entries of a repeated label or annotation key, and returns where. spans
// receives the lines of each removed entry, the end not included.
func dropRepeated(root *yaml.Node, own func(*yaml.Node) bool, spans *[][2]int) []Repeat {
	var out []Repeat
	var walk func(node *yaml.Node, path []string)
	walk = func(node *yaml.Node, path []string) {
		switch node.Kind {
		case yaml.SequenceNode:
			for _, child := range node.Content {
				walk(child, path)
			}
		case yaml.MappingNode:
			if metadataMap(path) && node.Style&yaml.FlowStyle == 0 {
				out = append(out, lastOfEach(node, own, spans)...)
			}
			for index := 0; index+1 < len(node.Content); index += 2 {
				walk(node.Content[index+1], append(slices.Clip(path), node.Content[index].Value))
			}
		}
	}
	walk(root, nil)
	return out
}

// metadataMap reports that path leads to the labels or annotations of metadata.
func metadataMap(path []string) bool {
	if len(path) > 1 && path[0] == "items" {
		path = path[1:]
	}
	if len(path) < 2 {
		return false
	}
	if last := path[len(path)-1]; last != "labels" && last != "annotations" {
		return false
	}
	return slices.Contains(metadataPlaces, strings.Join(path[:len(path)-1], "."))
}

// lastOfEach keeps the last entry of each plain string key of a mapping.
func lastOfEach(node *yaml.Node, own func(*yaml.Node) bool, spans *[][2]int) []Repeat {
	plain := func(key *yaml.Node) bool {
		return key.Kind == yaml.ScalarNode && key.Anchor == "" && key.ShortTag() == "!!str" && key.Value != "" && key.Value != "<<"
	}
	last := map[string]*yaml.Node{}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if key := node.Content[index]; plain(key) {
			last[key.Value] = key
		}
	}
	var out []Repeat
	kept := make([]*yaml.Node, 0, len(node.Content))
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index]
		// The dropped entry ends where the next key begins: there is one, since
		// the last of the repeated key follows.
		if plain(key) && last[key.Value] != key {
			if next := node.Content[index+2]; own(key) && own(next) && next.Line > key.Line {
				out = append(out, Repeat{Key: key.Value, First: key.Line, Last: last[key.Value].Line})
				*spans = append(*spans, [2]int{key.Line, next.Line})
				continue
			}
		}
		kept = append(kept, key, node.Content[index+1])
	}
	if len(out) > 0 {
		node.Content = kept
	}
	return out
}

// RepeatedKey is the refusal of the rendered reader for a key written twice in
// one mapping. Key and File are text of the user.
type RepeatedKey struct {
	File, Key string
	Line      int
	// Folded says that the two keys differ only in letter case.
	Folded bool
}

// What says what is wrong without naming the file or the key.
func (e *RepeatedKey) What() string {
	what := "a key is written twice in one mapping"
	if e.Folded {
		what = "a key is written twice in one mapping, in two letter cases"
	}
	return fmt.Sprintf("line %d: %s", e.Line, what)
}

func (e *RepeatedKey) Error() string {
	return fmt.Sprintf("%s: %s (the key %s): write it once", strconv.QuoteToASCII(e.File), e.What(), strconv.QuoteToASCII(e.Key))
}

// Is makes a RepeatedKey an ErrDecode.
func (e *RepeatedKey) Is(target error) bool { return target == ErrDecode }

// keyRefusal is the refusal of a repeated key, with the key.
type keyRefusal struct {
	structuralRefusal
	key string
}

func (e keyRefusal) Unwrap() error { return e.structuralRefusal }

func repeatedKey(line int, what, key string) error {
	return keyRefusal{structuralRefusal{refusal{line, what}}, key}
}
