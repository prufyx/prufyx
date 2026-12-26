// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// An Argo CD Application can be written by a chart template or by an
// ApplicationSet. Neither template is run. An Application of a chart template is
// read when every field its render depends on is written literally. One of an
// ApplicationSet is read when a list or files of this repository give the values
// and the template only names them. Every path stays inside the repository and
// no link is followed.

const (
	reasonTemplate  = "the application is written by a chart template, which is not run, and a field the render depends on is set by it"
	reasonGenerator = "the ApplicationSet that reads the changed version uses a generator or template that is not read here"

	templateMark = "__prufyx_template__"
)

var (
	applicationRE    = regexp.MustCompile(`(?m)^kind:[ \t]*["']?Application["']?[ \t]*\r?$`)
	applicationSetRE = regexp.MustCompile(`(?m)^kind:[ \t]*["']?ApplicationSet["']?[ \t]*\r?$`)
	actionLineRE     = regexp.MustCompile(`^\{\{-?[^{}]*\}\}$`)
	actionRE         = regexp.MustCompile(`\{\{[^{}]*\}\}`)
	commentLineRE    = regexp.MustCompile(`^\{\{(-[ \t]+)?/\*([^*]|\*+[^*/])*\*+/\}\}$`)
	ifRE             = regexp.MustCompile(`^\{\{-?\s*if\s`)
	endRE            = regexp.MustCompile(`^\{\{-?\s*end\s*-?\}\}$`)
	placeholderRE    = regexp.MustCompile(`\{\{[ \t]*(\.?)([A-Za-z_][A-Za-z0-9_.-]*)[ \t]*\}\}`)
	patternRE        = regexp.MustCompile(`^[A-Za-z0-9._@+*-]+(/[A-Za-z0-9._@+*-]+)*$`)
)

// chartTemplate says that file sits in the templates of a chart.
func (p *planner) chartTemplate(file string) bool {
	parts := strings.Split(file, "/")
	for i, part := range parts[:len(parts)-1] {
		if part == "templates" && p.exists(path.Join(path.Join(parts[:i]...), "Chart.yaml")) {
			return true
		}
	}
	return false
}

// unrun is a chart template with every action inside a value replaced by a mark
// and the one condition around the whole file taken off, line by line. Any other
// action gives nothing.
func unrun(raw []byte) ([]byte, bool) {
	lines := strings.Split(string(raw), "\n")
	// A comment of the template that is a line of its own writes nothing. One
	// that trims what follows would join lines and is not taken off.
	for i, line := range lines {
		if commentLineRE.MatchString(strings.TrimSpace(line)) {
			lines[i] = ""
		}
	}
	var content []int
	for i, line := range lines {
		if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") && t != "---" {
			content = append(content, i)
		}
	}
	conditional := false
	for n, i := range content {
		t := strings.TrimSpace(lines[i])
		switch {
		case !actionLineRE.MatchString(t):
			lines[i] = actionRE.ReplaceAllString(lines[i], templateMark)
		case n == 0 && ifRE.MatchString(t):
			conditional, lines[i] = true, ""
		case conditional && n == len(content)-1 && endRE.MatchString(t):
			conditional, lines[i] = false, ""
		default:
			return nil, false
		}
	}
	out := strings.Join(lines, "\n")
	return []byte(out), !conditional && !strings.Contains(out, "{{") && !strings.Contains(out, "}}")
}

func marked(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	raw, err := yaml.Marshal(node)
	return err != nil || bytes.Contains(raw, []byte(templateMark))
}

// markedKey says that a mapping key somewhere is written by the template.
func markedKey(node *yaml.Node, mark string) bool {
	for i, child := range node.Content {
		if node.Kind == yaml.MappingNode && i%2 == 0 && strings.Contains(child.Value, mark) || markedKey(child, mark) {
			return true
		}
	}
	return false
}

// literalApplication refuses an Application of a chart template in which
// something the render depends on is left to the template.
func literalApplication(doc *yaml.Node) error {
	spec := child(doc, "spec")
	destination := child(spec, "destination")
	if markedKey(doc, templateMark) || spec == nil || spec.Kind != yaml.MappingNode ||
		marked(at(doc, "metadata", "name")) && !releasesNamed(spec) || marked(child(spec, "source")) || marked(child(spec, "sources")) ||
		destination != nil && destination.Kind != yaml.MappingNode || marked(child(destination, "namespace")) {
		return unknown(reasonTemplate)
	}
	return nil
}

// releasesNamed says that every chart source states its release name, so the
// name of the application is not needed.
func releasesNamed(spec *yaml.Node) bool {
	sources := []*yaml.Node{child(spec, "source")}
	if many := child(spec, "sources"); many != nil {
		sources = append(sources, many.Content...)
	}
	for _, source := range sources {
		if child(source, "chart") != nil && text(source, "helm", "releaseName") == "" {
			return false
		}
	}
	return true
}

type appSet struct {
	doc  *yaml.Node
	file string
}

func (p *planner) ownRevision(git *yaml.Node) bool {
	address := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(text(git, "repoURL"), "/"), ".git"))
	revision := text(git, "revision")
	return slices.Contains(p.addresses(), address) && (revision == "" || revision == "HEAD" || revision == p.o.BaseBranch)
}

// readsFile says that some git generator below node may read file: a pattern
// that is not understood counts.
func (p *planner) readsFile(node *yaml.Node, file string) bool {
	if node == nil {
		return false
	}
	if git := child(node, "git"); git != nil && p.ownRevision(git) {
		if files := child(git, "files"); files != nil {
			for _, entry := range files.Content {
				pattern := text(entry, "path")
				if strings.Contains(pattern, "**") || !patternRE.MatchString(pattern) {
					return true
				}
				if ok, err := path.Match(pattern, file); ok || err != nil {
					return true
				}
			}
		}
	}
	return slices.ContainsFunc(node.Content, func(c *yaml.Node) bool { return p.readsFile(c, file) })
}

// only says that a mapping holds no other key than the ones named.
func only(node *yaml.Node, known ...string) bool {
	if node == nil || node.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if !slices.Contains(known, node.Content[i].Value) {
			return false
		}
	}
	return true
}

// parameters are the plain values of an element, by their dotted names.
func parameters(node *yaml.Node, prefix string, out map[string]string) {
	for i := 0; node.Kind == yaml.MappingNode && i+1 < len(node.Content); i += 2 {
		name, value := prefix+node.Content[i].Value, node.Content[i+1]
		if value.Kind == yaml.ScalarNode && value.Tag != "!!null" {
			if plain := plainValue(value.Value); plain != nil && !strings.Contains(*plain, "{{") {
				out[name] = *plain
			}
		}
		parameters(value, name+".", out)
	}
}

// generated reads the Application an ApplicationSet makes from the changed
// version: of the one set that reads the changed file, or holds the changed
// list element.
func (p *planner) generated(h hit, b bump) (target, error) {
	var t target
	var sets []appSet
	broken := false
	listed := b.file + "\x00" + text(h.doc, "metadata", "name")
	err := p.yamlFiles([]string{"ApplicationSet"}, func(file string, raw []byte, docs []document, err error) error {
		if err != nil {
			broken = broken || applicationSetRE.Match(raw)
			return nil
		}
		for _, doc := range docs {
			n := doc.node
			if text(n, "kind") != "ApplicationSet" || !strings.HasPrefix(text(n, "apiVersion"), "argoproj.io/") {
				continue
			}
			inList := file+"\x00"+text(n, "metadata", "name") == listed && len(h.keys) > 2 && h.keys[0] == "spec" && h.keys[1] == "generators"
			if inList || p.readsFile(at(n, "spec", "generators"), b.file) {
				sets = append(sets, appSet{n, file})
			}
		}
		return nil
	})
	switch {
	case err != nil:
		return t, err
	case broken:
		return t, unknown(reasonGenerator)
	case len(sets) == 0:
		return t, unknown(reasonNotAStep)
	case len(sets) > 1:
		return t, unknown(reasonSteps)
	}
	set := sets[0]
	refused := unknown(reasonGenerator)
	spec := child(set.doc, "spec")
	generators, template := child(spec, "generators"), child(spec, "template")
	if !only(spec, "generators", "template", "goTemplate", "goTemplateOptions", "syncPolicy", "preservedFields", "ignoreApplicationDifferences", "strategy") ||
		generators == nil || generators.Kind != yaml.SequenceNode || len(generators.Content) != 1 || !only(template, "metadata", "spec") {
		return t, refused
	}
	goTemplate := text(spec, "goTemplate") == "true"
	values := map[string]string{}
	var changed string
	switch generator := generators.Content[0]; {
	case only(generator, "git"):
		git := child(generator, "git")
		if !only(git, "repoURL", "revision", "files", "requeueAfterSeconds") || !p.ownRevision(git) {
			return t, refused
		}
		files := child(git, "files")
		if files == nil || files.Kind != yaml.SequenceNode {
			return t, refused
		}
		for _, entry := range files.Content {
			if !only(entry, "path") || !patternRE.MatchString(text(entry, "path")) || strings.Contains(text(entry, "path"), "**") {
				return t, refused
			}
		}
		raw, err := p.open(b.file)
		if err != nil {
			return t, err
		}
		docs, err := p.documents(raw)
		if err != nil || len(docs) != 1 || child(docs[0].node, "path") != nil {
			return t, refused
		}
		parameters(docs[0].node, "", values)
		changed = strings.Join(h.keys, ".")
		dir := path.Dir(b.file)
		if goTemplate {
			values["path.path"] = dir
		} else {
			values["path"] = dir
		}
		values["path.basename"], values["path.filename"] = path.Base(dir), path.Base(b.file)
	case only(generator, "list"):
		list := child(generator, "list")
		if !only(list, "elements") || set.file != b.file || len(h.keys) < 7 || !slices.Equal(h.keys[:5], []string{"spec", "generators", "[0]", "list", "elements"}) {
			return t, refused
		}
		n, err := strconv.Atoi(strings.Trim(h.keys[5], "[]"))
		elements := child(list, "elements")
		if err != nil || elements == nil || n < 0 || n >= len(elements.Content) {
			return t, refused
		}
		parameters(elements.Content[n], "", values)
		changed = strings.Join(h.keys[6:], ".")
	default:
		return t, refused
	}
	if markedKey(template, "{{") {
		return t, refused
	}

	ok := true
	var fill func(node *yaml.Node) *yaml.Node
	fill = func(node *yaml.Node) *yaml.Node {
		if node == nil {
			return nil
		}
		out := *node
		out.Content = nil
		for _, c := range node.Content {
			out.Content = append(out.Content, fill(c))
		}
		if out.Kind == yaml.ScalarNode {
			out.Value = placeholderRE.ReplaceAllStringFunc(out.Value, func(found string) string {
				parts := placeholderRE.FindStringSubmatch(found)
				value, known := values[parts[2]]
				// The changed version may only be the chart's version.
				ok = ok && known && (parts[1] == ".") == goTemplate && parts[2] != changed
				if p.spend(len(value)) != nil {
					ok = false
					return ""
				}
				return value
			})
			ok = ok && !strings.Contains(out.Value, "{{") && !strings.Contains(out.Value, "}}")
		}
		return &out
	}
	app := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	add := func(to *yaml.Node, key string, value *yaml.Node) {
		if value != nil {
			to.Content = append(to.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
		}
	}
	metadata := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	add(metadata, "name", fill(at(template, "metadata", "name")))
	add(app, "metadata", metadata)
	appSpec := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	if destination := child(child(template, "spec"), "destination"); destination != nil {
		if destination.Kind != yaml.MappingNode {
			return t, refused
		}
		made := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		add(made, "namespace", fill(child(destination, "namespace")))
		add(appSpec, "destination", made)
	}

	// The source that takes its version from the changed value.
	var chosen *yaml.Node
	versions := 0
	source := func(node *yaml.Node) *yaml.Node {
		revision := child(node, "targetRevision")
		if revision == nil || revision.Kind != yaml.ScalarNode {
			return fill(node)
		}
		parts := placeholderRE.FindStringSubmatch(revision.Value)
		if parts == nil || parts[0] != revision.Value || parts[2] != changed || (parts[1] == ".") != goTemplate {
			return fill(node)
		}
		literal := *node
		literal.Content = slices.Clone(node.Content)
		for i := 0; i+1 < len(literal.Content); i += 2 {
			if literal.Content[i].Value == "targetRevision" {
				literal.Content[i+1] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: b.old}
			}
		}
		chosen = fill(&literal)
		versions++
		return chosen
	}
	templateSpec := child(template, "spec")
	if one := child(templateSpec, "source"); one != nil {
		add(appSpec, "source", source(one))
	}
	if many := child(templateSpec, "sources"); many != nil {
		out := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, one := range many.Content {
			out.Content = append(out.Content, source(one))
		}
		add(appSpec, "sources", out)
	}
	add(app, "spec", appSpec)
	if !ok || versions != 1 || values[changed] != b.old || child(chosen, "chart") == nil {
		return t, refused
	}
	p.reads = append(p.reads, set.file)
	p.notes = append(p.notes, "the application is made by an ApplicationSet; its other applications and its sync settings are not read")
	return p.argo(hit{doc: app, holder: chosen}, set.file, "spec.template.spec")
}
