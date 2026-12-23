// SPDX-License-Identifier: AGPL-3.0-only

package pieces

import (
	"bytes"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/chartstep/fixedfields"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"gopkg.in/yaml.v3"
)

// imageRef is an image reference: a name with an optional registry, tag and
// digest, the form the compare command accepts.
var imageRef = regexp.MustCompile(`^([A-Za-z0-9.-]+(:[0-9]+)?/)?[a-z0-9]+([._-]+[a-z0-9]+)*(/[a-z0-9]+([._-]+[a-z0-9]+)*)*(:[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?(@sha256:[0-9a-f]{64})?$`)

// podPaths leads, per built-in workload kind, to the pod specification.
var podPaths = map[string][]string{
	"/Pod":                   {"spec"},
	"/PodTemplate":           {"template", "spec"},
	"/ReplicationController": {"spec", "template", "spec"},
	"apps/Deployment":        {"spec", "template", "spec"},
	"apps/StatefulSet":       {"spec", "template", "spec"},
	"apps/DaemonSet":         {"spec", "template", "spec"},
	"apps/ReplicaSet":        {"spec", "template", "spec"},
	"extensions/Deployment":  {"spec", "template", "spec"},
	"extensions/DaemonSet":   {"spec", "template", "spec"},
	"extensions/ReplicaSet":  {"spec", "template", "spec"},
	"batch/Job":              {"spec", "template", "spec"},
	"batch/CronJob":          {"spec", "jobTemplate", "spec", "template", "spec"},
}

var containerLists = []string{"initContainers", "containers", "ephemeralContainers"}

// identity pairs a workload of one render with one of another.
type identity struct{ group, kind, namespace, name string }

// entry is one readable container.
type entry struct {
	id        identity
	object    fixedfields.Object
	container string
	image     reference
	path      string
	place     Place
}

// reference is an image reference taken apart.
type reference struct {
	written string
	// name is the reference as written without tag and digest.
	name string
	// registry and repository are spelled out, so that two spellings of one
	// repository are equal.
	registry, repository string
	tag, digest          string
}

func (r reference) prefix() (string, bool) {
	directory := ""
	if at := strings.LastIndexByte(r.repository, '/'); at >= 0 {
		directory = r.repository[:at]
	}
	// The official images of the public registry share a prefix and nothing
	// else.
	return r.registry + "/" + directory, r.registry != "docker.io" || directory != "library"
}

func (r reference) full() string { return r.registry + "/" + r.repository }

func (r reference) last() string { return r.repository[strings.LastIndexByte(r.repository, '/')+1:] }

func parse(image string) (reference, bool) {
	if len(image) > 512 || !imageRef.MatchString(image) {
		return reference{}, false
	}
	out := reference{written: image}
	rest, digest, _ := strings.Cut(image, "@")
	out.digest = digest
	if at := strings.LastIndexByte(rest, ':'); at > strings.LastIndexByte(rest, '/') {
		rest, out.tag = rest[:at], rest[at+1:]
	}
	out.name = rest
	out.registry, out.repository = "docker.io", rest
	if first, after, found := strings.Cut(rest, "/"); found && (strings.ContainsAny(first, ".:") || first == "localhost") {
		out.registry, out.repository = first, after
	}
	if out.registry == "index.docker.io" {
		out.registry = "docker.io"
	}
	if out.registry == "docker.io" && !strings.Contains(out.repository, "/") {
		out.repository = "library/" + out.repository
	}
	return out, true
}

var versionTag = regexp.MustCompile(`^(v?)([0-9]{1,9}(?:\.[0-9]{1,9}){1,3})([-_.][A-Za-z0-9_.-]*)?$`)

type version struct {
	v, suffix string
	numbers   []int
}

func versionOf(tag string) (version, bool) {
	match := versionTag.FindStringSubmatch(tag)
	if match == nil {
		return version{}, false
	}
	out := version{v: match[1], suffix: match[3]}
	for _, part := range strings.Split(match[2], ".") {
		number, err := strconv.Atoi(part)
		if err != nil {
			return version{}, false
		}
		out.numbers = append(out.numbers, number)
	}
	return out, true
}

// order compares the numbers of two versions. ok is false when one is only a
// shorter form of the other, so that they may name the same thing.
func order(a, b version) (int, bool) {
	for index := 0; index < min(len(a.numbers), len(b.numbers)); index++ {
		if a.numbers[index] != b.numbers[index] {
			if a.numbers[index] < b.numbers[index] {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, len(a.numbers) == len(b.numbers)
}

// maxShown bounds one name of the input in the result.
const maxShown = 253

// clean shows a name of the input without characters that no Kubernetes name
// needs, so that no text of the input can shape a terminal or a page.
func clean(text string) string {
	if len(text) > maxShown {
		text = text[:maxShown]
	}
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-:/", r) {
			return r
		}
		return '?'
	}, text)
}

func objectOf(d intake.Document) fixedfields.Object {
	return fixedfields.Object{APIVersion: clean(d.APIVersion), Kind: clean(d.Kind), Namespace: clean(d.Namespace), Name: clean(d.Name)}
}

func identityOf(d intake.Document) identity {
	return identity{group: customresources.GroupOf(d.APIVersion), kind: d.Kind, namespace: d.Namespace, name: d.Name}
}

// trees decodes the node tree of every document for line numbers. It skips the
// documents the manifest reader skips, so that the indexes agree.
func trees(raw []byte) ([]*yaml.Node, error) {
	var out []*yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		var node yaml.Node
		err := decoder.Decode(&node)
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, ErrInput
		}
		if len(node.Content) != 1 {
			continue
		}
		if root := node.Content[0]; root.Kind == yaml.ScalarNode && root.ShortTag() == "!!null" {
			continue
		}
		out = append(out, node.Content[0])
	}
}

// member returns the key and value nodes of name in a mapping.
func member(node *yaml.Node, name string) (*yaml.Node, *yaml.Node) {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil, nil
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == name {
			return node.Content[index], node.Content[index+1]
		}
	}
	return nil, nil
}

func element(node *yaml.Node, index int) *yaml.Node {
	if node == nil || node.Kind != yaml.SequenceNode || index < 0 || index >= len(node.Content) {
		return nil
	}
	return node.Content[index]
}

// imageLine is the line of the image key of one container, or the line of the
// object when it cannot be found.
func imageLine(documents []*yaml.Node, source intake.Source, path []string, list string, index int) int {
	if source.Document < 0 || source.Document >= len(documents) {
		return source.Line
	}
	node := documents[source.Document]
	if source.Item >= 0 {
		_, items := member(node, "items")
		node = element(items, source.Item)
	}
	for _, step := range path {
		_, node = member(node, step)
	}
	_, containers := member(node, list)
	key, _ := member(element(containers, index), "image")
	if key == nil {
		return source.Line
	}
	return key.Line
}

// read decodes one stream and returns its readable containers in the order they
// are written. What was not read is recorded in result.
func read(side string, raw []byte, result *Result) ([]entry, error) {
	if len(raw) == 0 || len(raw) > fixedfields.MaxRenderBytes {
		return nil, ErrInput
	}
	workspace, err := intake.DecodeRendered("render", raw)
	if err != nil {
		return nil, ErrInput
	}
	gap := func(g Gap) {
		g.Side = side
		result.NotChecked = append(result.NotChecked, g)
	}
	for _, omission := range workspace.Omissions {
		reason := DocumentNotRead
		switch omission.Reason {
		case intake.ReasonUnparseable:
			return nil, ErrInput
		case intake.ReasonTemplated:
			reason = TemplateText
		}
		gap(Gap{Reason: reason, Document: omission.Source.Document + 1})
	}
	documents, err := trees(raw)
	if err != nil {
		return nil, err
	}
	workload := func(d intake.Document) []string {
		return podPaths[customresources.GroupOf(d.APIVersion)+"/"+d.Kind]
	}
	written := map[identity]int{}
	for _, document := range workspace.Documents {
		if workload(document) != nil {
			written[identityOf(document)]++
		}
	}
	var out []entry
	total := 0
	for _, document := range workspace.Documents {
		object, number := objectOf(document), document.Source.Document+1
		// The items of an object that is no List are never read.
		if _, found := document.Value["items"].([]any); found {
			gap(Gap{Reason: DocumentNotRead, Object: object, Document: number})
		}
		path := workload(document)
		if path == nil {
			continue
		}
		if document.Name == "" {
			gap(Gap{Reason: NameMissing, Object: object, Document: number})
			continue
		}
		id := identityOf(document)
		if written[id] > 1 {
			gap(Gap{Reason: DuplicateObject, Object: object, Document: number})
			continue
		}
		body := document.Value
		for _, step := range path {
			body, _ = body[step].(map[string]any)
		}
		if _, found := body["containers"]; !found {
			gap(Gap{Reason: ContainersNotRead, Object: object, Document: number})
		}
		names := map[string]int{}
		for _, list := range containerLists {
			entries, ok := body[list].([]any)
			if _, found := body[list]; found && !ok {
				gap(Gap{Reason: ContainersNotRead, Object: object, Document: number})
			}
			if total += len(entries); total > maxContainers {
				return nil, ErrInput
			}
			for _, each := range entries {
				fields, _ := each.(map[string]any)
				name, _ := fields["name"].(string)
				names[name]++
			}
		}
		for _, list := range containerLists {
			entries, _ := body[list].([]any)
			for index, each := range entries {
				fields, _ := each.(map[string]any)
				name, _ := fields["name"].(string)
				image, _ := fields["image"].(string)
				parsed, ok := parse(image)
				switch {
				case name == "" || strings.Contains(name, "{{") || strings.Contains(name, "${") || !ok:
					gap(Gap{Reason: ContainerNotRead, Object: object, Container: clean(name), Document: number})
				case names[name] > 1:
					gap(Gap{Reason: DuplicateContainer, Object: object, Container: clean(name), Document: number})
				default:
					field := strings.Join(path, ".") + "." + list + "[" + strconv.Itoa(index) + "].image"
					out = append(out, entry{id: id, object: object, container: name, image: parsed, path: field,
						place: Place{Document: number, Line: imageLine(documents, document.Source, path, list, index)}})
				}
			}
		}
	}
	return out, nil
}
