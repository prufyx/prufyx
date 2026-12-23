// SPDX-License-Identifier: AGPL-3.0-only

package valuechecks

import (
	"bytes"
	"errors"
	"io"
	"path"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	maxDepth   = 40
	maxKeys    = 20000
	maxNesting = 3
	schemaFile = "values.schema.json"
)

// ---- the user's values ------------------------------------------------------

type key struct {
	path []string
	line int
	null bool
}

type userValues struct {
	unreadable bool
	// keys are the key paths through mappings, a parent before its children.
	keys []key
	// strings are the string values that hold template syntax.
	strings []text
}

var errValues = errors.New("values are not one plain mapping")

func readValues(data []byte) userValues {
	var out userValues
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc, second yaml.Node
	if err := decoder.Decode(&doc); err != nil {
		out.unreadable = !errors.Is(err, io.EOF)
		return out
	}
	if err := decoder.Decode(&second); !errors.Is(err, io.EOF) || len(doc.Content) != 1 {
		return userValues{unreadable: true}
	}
	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.ShortTag() == "!!null" {
		return out
	}
	if root.Kind != yaml.MappingNode || out.walk(root, nil, 0) != nil {
		return userValues{unreadable: true}
	}
	return out
}

// walk collects keys under prefix; keys inside a list are not paths.
func (u *userValues) walk(node *yaml.Node, prefix []string, depth int) error {
	if depth > maxDepth {
		return errValues
	}
	switch node.Kind {
	case yaml.MappingNode:
		seen := map[string]bool{}
		for i := 0; i+1 < len(node.Content); i += 2 {
			name, value := node.Content[i], node.Content[i+1]
			if name.Kind != yaml.ScalarNode || name.ShortTag() == "!!merge" || seen[name.Value] {
				return errValues
			}
			seen[name.Value] = true
			var here []string
			if prefix != nil || depth == 0 {
				here = append(slices.Clone(prefix), name.Value)
				u.keys = append(u.keys, key{path: here, line: name.Line,
					null: value.Kind == yaml.ScalarNode && value.ShortTag() == "!!null"})
				if len(u.keys) > maxKeys || len(joined(here)) > maxPathBytes {
					return errValues
				}
			}
			if err := u.walk(value, here, depth+1); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		for _, item := range node.Content {
			if err := u.walk(item, nil, depth+1); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		if strings.Contains(node.Value, "{{") {
			u.strings = append(u.strings, text{body: node.Value, file: sideValues, line: node.Line, top: true, all: true})
		}
	default:
		return errValues
	}
	return nil
}

// ---- one chart --------------------------------------------------------------

type pkg struct {
	readable    bool
	badDefaults bool
	badTemplate bool
	// templates counts the top chart's template files, notes apart.
	templates         int
	missingDependency bool
	subchartKube      bool
	// subcharts are the top level value keys that belong to a dependency.
	subcharts map[string]bool
	defaults  map[string]any
	hasSchema bool
	schema    []byte
	kube      string
	kubeLine  int
	// top holds what the top chart's own templates read, all what any
	// template reads, notes what only a notes file reads.
	top, all, notes index
	// reads counts what is kept of them, tooMany that some was not kept.
	reads          int
	tooMany        bool
	builtAtRunTime bool
	usesTpl        bool
	badString      bool
}

// opaque reports that the chart can read a key whose name is not in its text.
func (p *pkg) opaque() bool { return p.builtAtRunTime || p.badString }

type chartMeta struct {
	Name         string `yaml:"name"`
	Type         string `yaml:"type"`
	KubeVersion  string `yaml:"kubeVersion"`
	Dependencies []struct {
		Name      string   `yaml:"name"`
		Alias     string   `yaml:"alias"`
		Condition string   `yaml:"condition"`
		Tags      []string `yaml:"tags"`
	} `yaml:"dependencies"`
}

func readMeta(data []byte) (chartMeta, bool) {
	var meta chartMeta
	if len(data) > MaxFileBytes || yaml.Unmarshal(data, &meta) != nil || meta.Name == "" {
		return chartMeta{}, false
	}
	return meta, true
}

// split cuts a chart path into the chart that holds it ("" for the top chart)
// and the path inside that chart.
func split(name string) (string, string) {
	chart, rest := "", name
	for {
		parts := strings.SplitN(rest, "/", 3)
		if len(parts) < 3 || parts[0] != "charts" {
			return chart, rest
		}
		chart += "charts/" + parts[1] + "/"
		rest = parts[2]
	}
}

func load(c Chart, userStrings []text) *pkg {
	p := &pkg{subcharts: map[string]bool{}}
	meta, ok := readMeta(c["Chart.yaml"])
	if !ok {
		return p
	}
	p.readable = true
	p.kube = strings.TrimSpace(meta.KubeVersion)
	for i, line := range strings.Split(string(c["Chart.yaml"]), "\n") {
		if strings.HasPrefix(line, "kubeVersion:") {
			p.kubeLine = i + 1
		}
	}
	names := make([]string, 0, len(c))
	for name := range c {
		names = append(names, name)
	}
	slices.Sort(names)

	charts := map[string]chartMeta{"": meta}
	carried := map[string]bool{}
	for _, name := range names {
		prefix, rest := split(name)
		if strings.HasPrefix(rest, "charts/") {
			p.missingDependency = true // an archive, not read here
			continue
		}
		if prefix == "" || rest != "Chart.yaml" {
			continue
		}
		sub, ok := readMeta(c[name])
		if !ok {
			p.missingDependency, p.subchartKube = true, true
			continue
		}
		charts[prefix] = sub
		p.subcharts[sub.Name] = true
		carried[strings.TrimSuffix(prefix, "charts/"+path.Base(prefix)+"/")+"\x00"+sub.Name] = true
		p.subchartKube = p.subchartKube || strings.TrimSpace(sub.KubeVersion) != ""
	}
	var top, all, noteReads refs
	if data, ok := c["requirements.yaml"]; ok && meta.Dependencies == nil {
		var requirements chartMeta
		if len(data) > MaxFileBytes || yaml.Unmarshal(data, &requirements) != nil {
			p.missingDependency = true
			requirements = chartMeta{}
		}
		meta.Dependencies = requirements.Dependencies
		charts[""] = meta
	}
	for prefix, m := range charts {
		for _, dep := range m.Dependencies {
			if !carried[prefix+"\x00"+dep.Name] {
				p.missingDependency = true
			}
			if prefix != "" {
				continue
			}
			p.subcharts[dep.Name] = true
			if dep.Alias != "" {
				p.subcharts[dep.Alias] = true
			}
			var conditions [][]string
			for _, condition := range strings.Split(dep.Condition, ",") {
				if condition = strings.TrimSpace(condition); condition != "" {
					conditions = append(conditions, strings.Split(condition, "."))
				}
			}
			for _, tag := range dep.Tags {
				conditions = append(conditions, []string{"tags", tag})
			}
			for _, condition := range conditions {
				r := ref{path: condition, kind: exact, file: "Chart.yaml"}
				p.keep(&top, r)
				p.keep(&all, r)
			}
		}
	}

	var later []text
	for _, name := range names {
		prefix, rest := split(name)
		data := c[name]
		switch {
		case rest == "values.yaml":
			var values map[string]any
			if len(data) > MaxFileBytes || yaml.Unmarshal(data, &values) != nil {
				p.badDefaults = true
				continue
			}
			if prefix == "" {
				p.defaults = values
			}
			var node yaml.Node
			if yaml.Unmarshal(data, &node) != nil {
				p.badDefaults = true
				continue
			}
			for _, found := range p.templateStrings(&node, 0) {
				found.file, found.top, found.all = name, prefix == "", true
				later = append(later, found)
			}
		case prefix == "" && rest == schemaFile:
			p.hasSchema, p.schema = true, data
		case strings.HasPrefix(rest, "templates/"):
			notes := path.Base(rest) == "NOTES.txt"
			if prefix == "" && !notes {
				p.templates++
			}
			if len(data) > MaxFileBytes {
				p.badTemplate = true
				continue
			}
			var read refs
			literals, err := p.scan(name, string(data), 0, 0, &read)
			if err != nil {
				p.badTemplate = true
				continue
			}
			for _, found := range literals {
				found.top, found.all, found.notes = prefix == "" && !notes, !notes, notes
				later = append(later, found)
			}
			switch {
			case notes:
				noteReads = append(noteReads, read...)
			default:
				all = append(all, read...)
				if prefix == "" {
					top = append(top, read...)
				}
			}
		}
	}
	// A string is a template only in a chart that evaluates strings.
	if p.usesTpl {
		later = append(later, userStrings...)
		for i := 0; i < len(later); i++ {
			s := later[i]
			var read refs
			nested, err := p.scan(s.file, s.body, s.line, s.depth, &read)
			if err != nil || s.depth > maxNesting {
				p.badString = true
				continue
			}
			for _, found := range nested {
				found.top, found.all, found.notes = s.top, s.all, s.notes
				later = append(later, found)
			}
			if s.top {
				top = append(top, read...)
			}
			if s.all {
				all = append(all, read...)
			}
			if s.notes {
				noteReads = append(noteReads, read...)
			}
		}
	}
	p.top, p.all, p.notes = newIndex(top), newIndex(all), newIndex(noteReads)
	return p
}

// templateStrings are the string values that hold template syntax, with their
// lines. An alias repeats a string that stands elsewhere.
func (p *pkg) templateStrings(node *yaml.Node, depth int) []text {
	if depth > maxDepth {
		p.badString = true
		return nil
	}
	if node.Kind == yaml.ScalarNode {
		if strings.Contains(node.Value, "{{") {
			return []text{{body: node.Value, line: node.Line}}
		}
		return nil
	}
	var out []text
	for _, item := range node.Content {
		out = append(out, p.templateStrings(item, depth+1)...)
	}
	return out
}

// hasPath reports whether the mappings hold the key path.
func hasPath(values map[string]any, path []string) bool {
	var node any = values
	for _, part := range path {
		m, ok := node.(map[string]any)
		if !ok {
			return false
		}
		if node, ok = m[part]; !ok {
			return false
		}
	}
	return true
}
