// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"bytes"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// Flux puts values into "${NAME}" after it builds a folder. A variable is set
// here only from what stands in the repository: the postBuild of the Flux
// Kustomization whose path is nearest above the file, and the ConfigMaps it
// names. A Secret is never read, nor is the environment or a cluster. Where the
// repository does not decide a value, the variable is named and nothing is
// rendered.

const (
	fluxGroup         = "kustomize.toolkit.fluxcd.io"
	substituteOffMark = fluxGroup + "/substitute"
	maxVariableNames  = 10
	maxVariableBytes  = 4096
)

var (
	expressionRE = regexp.MustCompile(`^\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:=|:-|=|-)([^}$]*))?\}`)
	variableRE   = regexp.MustCompile(`^\$\{[#!]?([A-Za-z_][A-Za-z0-9_]{0,127})`)
)

type varSource struct{ kind, name string }

// fluxFolder is one Flux Kustomization. A nil value of inline is one that
// cannot be taken as it stands.
type fluxFolder struct {
	file, path, namespace string
	inline                map[string]*string
	from                  []varSource
	post                  bool
}

// settingsMap is one ConfigMap of the repository; data is nil when it cannot
// be read as written.
type settingsMap struct {
	file, namespace string
	data            map[string]*string
}

type substitution struct {
	folders []fluxFolder
	// override says that some file can change a postBuild in a way that is not
	// read here: a patch, or a file that cannot be read.
	override bool
	configs  map[string][]settingsMap
	unread   map[string]bool
}

func plainValue(value string) *string {
	if len(value) > maxVariableBytes || strings.Contains(value, "${") || strings.ContainsFunc(value, unicode.IsControl) {
		return nil
	}
	return &value
}

func plainMap(node *yaml.Node) map[string]*string {
	out := map[string]*string{}
	if node == nil || node.Kind != yaml.MappingNode {
		return out
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		name, value := node.Content[i].Value, node.Content[i+1]
		out[name] = nil
		if value.Kind == yaml.ScalarNode && value.Tag != "!!null" {
			out[name] = plainValue(value.Value)
		}
	}
	return out
}

// substitution reads, once, the Flux Kustomizations of the base tree and the
// ConfigMaps they take values from.
func (p *planner) substitution() (*substitution, error) {
	if p.variables != nil {
		return p.variables, nil
	}
	s := &substitution{configs: map[string][]settingsMap{}, unread: map[string]bool{}}
	err := p.yamlFiles([]string{fluxGroup, "postBuild"}, func(file string, raw []byte, docs []document, err error) error {
		posts := bytes.Contains(raw, []byte("postBuild"))
		if err != nil || posts && len(docs) == 0 {
			s.override = s.override || posts
			return nil
		}
		for _, doc := range docs {
			s.folder(file, doc.node, posts)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	wanted := map[string]bool{}
	for _, folder := range s.folders {
		for _, source := range folder.from {
			if source.kind == "ConfigMap" {
				wanted[source.name] = true
			}
		}
	}
	// One walk of the tree answers for every name.
	if len(wanted) > 0 {
		sorted := slices.Sorted(maps.Keys(wanted))
		err := p.yamlFiles([]string{"ConfigMap"}, func(file string, raw []byte, docs []document, err error) error {
			if err != nil {
				for _, name := range sorted {
					if s.unread[name] {
						continue
					}
					if err := p.spend(len(raw)); err != nil {
						return err
					}
					s.unread[name] = names(raw, name)
				}
				return nil
			}
			for _, doc := range docs {
				n := doc.node
				name := text(n, "metadata", "name")
				if text(n, "kind") != "ConfigMap" || text(n, "apiVersion") != "v1" || !wanted[name] {
					continue
				}
				found := settingsMap{file: file, namespace: text(n, "metadata", "namespace")}
				// A file encrypted in place holds no value as written.
				if child(n, "sops") == nil {
					found.data = plainMap(child(n, "data"))
				}
				s.configs[name] = append(s.configs[name], found)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	p.variables = s
	return s, nil
}

// folder reads one document of a file that names Flux or postBuild.
func (s *substitution) folder(file string, n *yaml.Node, posts bool) {
	kind, spec := text(n, "kind"), child(n, "spec")
	if kind == "CustomResourceDefinition" {
		return
	}
	flux := kind == "Kustomization" && strings.HasPrefix(text(n, "apiVersion"), fluxGroup+"/")
	// Anything else that says postBuild may be a patch of one.
	if !flux || child(spec, "path") == nil && child(spec, "sourceRef") == nil {
		if posts {
			raw, err := yaml.Marshal(n)
			s.override = s.override || err != nil || bytes.Contains(raw, []byte("postBuild"))
		}
		return
	}
	for _, key := range []string{"patches", "patchesStrategicMerge", "patchesJson6902"} {
		if list := child(spec, key); list != nil {
			raw, err := yaml.Marshal(list)
			s.override = s.override || err != nil || bytes.Contains(raw, []byte("postBuild"))
		}
	}
	folder := fluxFolder{
		file:      file,
		path:      path.Clean(strings.TrimPrefix(text(spec, "path"), "/")),
		namespace: text(n, "metadata", "namespace"),
	}
	if post := child(spec, "postBuild"); post != nil {
		folder.post = true
		folder.inline = plainMap(child(post, "substitute"))
		if list := child(post, "substituteFrom"); list != nil {
			// The later source wins, so of one named twice only the last
			// place counts.
			seen := map[varSource]bool{}
			for i := len(list.Content) - 1; i >= 0; i-- {
				source := varSource{text(list.Content[i], "kind"), text(list.Content[i], "name")}
				if !seen[source] {
					seen[source] = true
					folder.from = append(folder.from, source)
				}
			}
			slices.Reverse(folder.from)
		}
	}
	s.folders = append(s.folders, folder)
}

// covering are the Kustomizations whose path is the nearest above file.
func (s *substitution) covering(file string) []fluxFolder {
	dir := path.Dir(file)
	best, out := -1, []fluxFolder(nil)
	for _, folder := range s.folders {
		if folder.path != "." && dir != folder.path && !strings.HasPrefix(dir, folder.path+"/") {
			continue
		}
		length := len(folder.path)
		if folder.path == "." {
			length = 0
		}
		if length > best {
			best, out = length, nil
		}
		if length == best {
			out = append(out, folder)
		}
	}
	return out
}

type variableState int

const (
	variableUnset variableState = iota
	variableSet
	variableUnknown
)

// lookup is what one Kustomization gives a name: the ConfigMaps in their order,
// then substitute over them.
func (s *substitution) lookup(folder fluxFolder, name string) (string, variableState) {
	value, state := "", variableUnset
	for _, source := range folder.from {
		if source.kind != "ConfigMap" || s.unread[source.name] {
			state = variableUnknown
			continue
		}
		var found []settingsMap
		for _, one := range s.configs[source.name] {
			if one.namespace == "" || folder.namespace == "" || one.namespace == folder.namespace {
				found = append(found, one)
			}
		}
		if len(found) == 0 {
			state = variableUnknown
			continue
		}
		var given []*string
		defines := 0
		for _, one := range found {
			v, ok := one.data[name]
			if ok || one.data == nil {
				defines++
			}
			given = append(given, v)
		}
		if defines == 0 {
			continue
		}
		same := defines == len(found) && given[0] != nil
		for _, v := range given {
			same = same && v != nil && *v == *given[0]
		}
		if !same {
			state = variableUnknown
			continue
		}
		value, state = *given[0], variableSet
	}
	if v, ok := folder.inline[name]; ok {
		if v == nil {
			return "", variableUnknown
		}
		return *v, variableSet
	}
	return value, state
}

// resolver sets the variables of one file.
type resolver struct {
	p       *planner
	known   map[[3]string]resolved
	s       *substitution
	folders []fluxFolder
	applies bool
	set     map[string]bool
	open    map[string]bool
}

// resolved is what an expression was found to give.
type resolved struct {
	value string
	ok    bool
}

// value is what every covering Kustomization gives the expression, looked up
// once for each.
func (r *resolver) value(name, operator, fallback string) (string, bool) {
	key := [3]string{name, operator, fallback}
	found, asked := r.known[key]
	if !asked {
		found.value, found.ok = r.look(name, operator, fallback)
		r.known[key] = found
	}
	return found.value, found.ok
}

func (r *resolver) look(name, operator, fallback string) (string, bool) {
	var out string
	for i, folder := range r.folders {
		if r.p.spend(workUnit*(1+len(folder.from))) != nil {
			return "", false
		}
		value, state := r.s.lookup(folder, name)
		switch {
		case state == variableUnknown:
			return "", false
		case operator != "" && (state == variableUnset || value == "" && strings.HasPrefix(operator, ":")):
			value = fallback
		case state == variableUnset:
			return "", false
		}
		if i > 0 && value != out {
			return "", false
		}
		out = value
	}
	return out, true
}

// expand reads "$$" as "$" and sets each expression.
func (r *resolver) expand(text string) string {
	var out strings.Builder
	for i := 0; i < len(text); {
		rest := text[i:]
		switch {
		case r.applies && strings.HasPrefix(rest, "$$"):
			out.WriteByte('$')
			i += 2
		case strings.HasPrefix(rest, "${"):
			if found := expressionRE.FindStringSubmatch(rest); found != nil && r.applies {
				if value, ok := r.value(found[1], found[2], found[3]); ok {
					// The plan is then refused as a whole.
					if r.p.spend(len(value)) != nil {
						return ""
					}
					r.set[found[1]] = true
					out.WriteString(value)
					i += len(found[0])
					continue
				}
			}
			name := "(an expression that is not read)"
			if found := variableRE.FindStringSubmatch(rest); found != nil {
				name = found[1]
			}
			r.open[name] = true
			out.WriteString("${")
			i += 2
		default:
			out.WriteByte(text[i])
			i++
		}
	}
	return out.String()
}

// resolve builds the resolver of one file.
func (p *planner) resolver(file string) (*resolver, error) {
	s, err := p.substitution()
	if err != nil {
		return nil, err
	}
	folders, asked := p.covered[file]
	if !asked {
		if err := p.spend(workUnit * len(s.folders)); err != nil {
			return nil, err
		}
		folders = s.covering(file)
		p.covered[file] = folders
		// What a value comes from is read: a change of it is more than the
		// version.
		added := map[string]bool{}
		read := func(name string) {
			if !added[name] {
				added[name] = true
				p.reads = append(p.reads, name)
			}
		}
		for _, folder := range folders {
			read(folder.file)
			for _, source := range folder.from {
				if err := p.spend(workUnit * len(s.configs[source.name])); err != nil {
					return nil, err
				}
				for _, one := range s.configs[source.name] {
					read(one.file)
				}
			}
		}
	}
	r := &resolver{p: p, known: map[[3]string]resolved{}, s: s, folders: folders, set: map[string]bool{}, open: map[string]bool{}}
	r.applies = !s.override && len(folders) > 0
	for _, folder := range folders {
		r.applies = r.applies && folder.post
	}
	return r, nil
}

// literal says that no Kustomization of the repository substitutes at all, so
// that an escaped "$${" is left as it is written.
func (r *resolver) literal(raw []byte) bool {
	if r.s.override || slices.ContainsFunc(r.s.folders, func(f fluxFolder) bool { return f.post }) {
		return false
	}
	return !bytes.Contains(bytes.ReplaceAll(raw, []byte("$${"), nil), []byte("${"))
}

func variableList(found map[string]bool, redact bool) string {
	out := slices.Sorted(maps.Keys(found))
	switch {
	case redact:
		return strconv.Itoa(len(out)) + " variable(s)"
	case len(out) > maxVariableNames:
		return strings.Join(out[:maxVariableNames], ", ") + " and " + strconv.Itoa(len(out)-maxVariableNames) + " more"
	}
	return strings.Join(out, ", ")
}

// substituted refuses a file with a variable left open and remembers those set.
func (p *planner) substituted(r *resolver) error {
	if len(r.open) > 0 {
		return &Unknown{Reason: reasonSubstitute, Detail: "not resolved from the repository: " + variableList(r.open, p.o.Redact)}
	}
	if len(r.set) > 0 {
		p.notes = append(p.notes, "variables set from the repository: "+variableList(r.set, p.o.Redact))
	}
	return nil
}

// substituteText sets the variables of a values file, as Flux does in the text
// of the ConfigMap that holds it.
func (p *planner) substituteText(raw []byte, file string) ([]byte, error) {
	if !bytes.Contains(raw, []byte("${")) {
		return raw, nil
	}
	r, err := p.resolver(file)
	if err != nil {
		return nil, err
	}
	if r.literal(raw) {
		return raw, nil
	}
	out := []byte(r.expand(string(raw)))
	return out, p.substituted(r)
}

// substituteDocument is doc with its variables set, or doc itself when it has
// none or turns substitution off.
func (p *planner) substituteDocument(doc *yaml.Node, file string) (*yaml.Node, error) {
	raw, err := yaml.Marshal(doc)
	if err != nil {
		return nil, unknown(reasonYAML)
	}
	if !bytes.Contains(raw, []byte("${")) {
		return doc, nil
	}
	for _, key := range []string{"annotations", "labels"} {
		if text(doc, "metadata", key, substituteOffMark) == "disabled" {
			return doc, nil
		}
	}
	r, err := p.resolver(file)
	if err != nil {
		return nil, err
	}
	if r.literal(raw) {
		return doc, nil
	}
	var copyOf func(node *yaml.Node, key bool) *yaml.Node
	copyOf = func(node *yaml.Node, key bool) *yaml.Node {
		out := *node
		out.Content = nil
		for i, child := range node.Content {
			out.Content = append(out.Content, copyOf(child, node.Kind == yaml.MappingNode && i%2 == 0))
		}
		if out.Kind == yaml.ScalarNode && strings.Contains(out.Value, "$") {
			changed := r.expand(out.Value)
			// An unquoted value is read again with what was put in, as
			// Flux's output is.
			if changed != out.Value && out.Style == 0 && !key {
				out.Tag = ""
			}
			out.Value = changed
		}
		return &out
	}
	out := copyOf(doc, false)
	return out, p.substituted(r)
}
