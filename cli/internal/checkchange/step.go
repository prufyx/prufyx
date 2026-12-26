// SPDX-License-Identifier: AGPL-3.0-only

package checkchange

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"path"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Before anything is compared, this says whether there is something to compare
// at all. A change holds no upgrade step only when every changed file is known
// not to hold one: whatever cannot be told counts as something to compare.

// maxStepBytes bounds a changed YAML file that is read to say so.
const maxStepBytes = 1 << 20

var (
	manifestAPI  = regexp.MustCompile(`(?m)^apiVersion:`)
	manifestKind = regexp.MustCompile(`(?m)^kind:`)
	// versionLike is a text that can name a version of something: a dotted
	// number, a v number, a digest, an address, or a name with a tag.
	versionLike = regexp.MustCompile(`[0-9]\.[0-9]|^v[0-9]|sha(256|512):|://|\?ref=|:[A-Za-z0-9_][A-Za-z0-9_.-]*$|^(latest|stable)$`)
	quantity    = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?(m|k|Ki|Mi|Gi|Ti|M|G|T)?$`)
)

// versionNames are the field names whose value says what is installed.
var versionNames = []string{"version", "chartversion", "appversion", "kubernetesversion", "targetrevision", "revision",
	"tag", "newtag", "image", "newname", "digest", "semver", "ref", "branch", "commit", "chart", "repository", "repo", "repourl", "registry", "url"}

var documentation = []string{".md", ".markdown", ".rst", ".adoc", ".txt", ".png", ".jpg", ".jpeg", ".gif", ".svg"}

var documentationNames = []string{"LICENSE", "NOTICE", "CODEOWNERS", ".gitignore", ".gitattributes"}

func kustomizationName(name string) bool {
	return name == "kustomization.yaml" || name == "kustomization.yml" || name == "Kustomization"
}

func yamlName(name string) bool {
	ext := path.Ext(name)
	return ext == ".yaml" || ext == ".yml" || path.Base(name) == "Kustomization"
}

// holdsDeployment says whether a folder holds at least one file compare knows:
// a chart, a kustomization, a helmfile or a manifest.
func (f folder) holdsDeployment() (bool, error) {
	for _, name := range slices.Sorted(maps.Keys(f.entries)) {
		if f.entries[name].kind != regular {
			continue
		}
		base := path.Base(name)
		if base == "Chart.yaml" || base == "helmfile.yaml" || base == "helmfile.yml" || kustomizationName(base) {
			return true, nil
		}
		if !yamlName(name) {
			continue
		}
		raw, err := f.read(name)
		if err != nil {
			return false, err
		}
		if manifestAPI.Match(raw) && manifestKind.Match(raw) || strings.Contains("/"+name, "/helmfile.d/") {
			return true, nil
		}
	}
	return false, nil
}

// inChartOrKustomization says whether a folder above the file is read as a
// whole by a renderer.
func inChartOrKustomization(name string, sides [2]folder) bool {
	for dir := path.Dir(name); ; dir = path.Dir(dir) {
		for _, side := range sides {
			for _, marker := range []string{"Chart.yaml", "kustomization.yaml", "kustomization.yml", "Kustomization"} {
				if _, ok := side.entries[path.Join(dir, marker)]; ok {
					return true
				}
			}
		}
		if dir == "." {
			return false
		}
	}
}

// inChart says that the file is in a chart, its Chart.yaml included.
func inChart(name string, sides [2]folder) bool {
	for dir := path.Dir(name); ; dir = path.Dir(dir) {
		for _, side := range sides {
			if _, ok := side.entries[path.Join(dir, "Chart.yaml")]; ok {
				return true
			}
		}
		if dir == "." {
			return false
		}
	}
}

// step is what the changed files are. unchecked are the deployment files that
// changed, were read and name no other version. notRead are the files that are
// no YAML and no documentation. doubts are the files of which it cannot be said
// that they hold no upgrade step; without one the change holds none.
type step struct{ unchecked, notRead, doubts []string }

// withoutStep reads every changed file.
func withoutStep(ctx context.Context, o Options, sides [2]folder) (out step, _ error) {
	files := &reader{sides: sides}
	proofs := 0
	names := slices.Collect(maps.Keys(sides[0].entries))
	for name := range sides[1].entries {
		if _, ok := sides[0].entries[name]; !ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		a, inBefore := sides[0].entries[name]
		b, inAfter := sides[1].entries[name]
		if inBefore && inAfter && a == b {
			continue
		}
		if inBefore && a.kind != regular || inAfter && b.kind != regular {
			out.doubts = append(out.doubts, name)
			continue
		}
		if documented, err := files.documentation(name); err != nil {
			return step{}, err
		} else if documented {
			continue
		}
		if !yamlName(name) {
			out.notRead = append(out.notRead, name)
			harmless, err := files.harmless(name)
			if err != nil {
				return step{}, err
			}
			if !harmless {
				out.doubts = append(out.doubts, name)
			}
			continue
		}
		var raw [2][]byte
		for i, present := range []bool{inBefore, inAfter} {
			if !present {
				continue
			}
			read, err := sides[i].read(name)
			if err != nil {
				return step{}, err
			}
			raw[i] = read
		}
		known := noVersionMoved(raw[0], raw[1])
		if !known {
			var err error
			if known, err = chartVersionOnly(name, sides); err != nil {
				return step{}, err
			}
		}
		base := path.Base(name)
		if !known && inAfter && !inChart(name, sides) && !kustomizationName(base) && newObjects(raw[0], raw[1]) && proofs < maxServed {
			proofs++
			var err error
			if known, err = provenServed(ctx, o, raw[1]); err != nil {
				return step{}, err
			}
		}
		if !known {
			out.doubts = append(out.doubts, name)
			continue
		}
		out.unchecked = append(out.unchecked, name)
	}
	return out, nil
}

// sameDocuments reports that a YAML file writes the same documents on both
// sides, comments and layout aside. It is false when that cannot be told.
func sameDocuments(sides [2]folder, name string) bool {
	var documents [2][]any
	for i, side := range sides {
		if _, present := side.entries[name]; !present {
			return false
		}
		raw, err := side.read(name)
		if err != nil || len(raw) > maxStepBytes {
			return false
		}
		decoder := yaml.NewDecoder(bytes.NewReader(raw))
		for {
			var document any
			err := decoder.Decode(&document)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return false
			}
			documents[i] = append(documents[i], document)
		}
	}
	return reflect.DeepEqual(documents[0], documents[1])
}

// noVersionMoved compares the values of two YAML files. It is false when either
// cannot be read exactly or a value that differs can name a version.
func noVersionMoved(before, after []byte) bool {
	old, okOld := values(before)
	next, okNext := values(after)
	if !okOld || !okNext {
		return false
	}
	for _, sides := range [2][2]map[string]field{{old, next}, {next, old}} {
		for at, value := range sides[0] {
			if other, ok := sides[1][at]; (!ok || other != value) && !harmless(value) {
				return false
			}
		}
	}
	return true
}

// field is one value of a file, the name of the field that holds it and, in
// under, the names of all fields it sits below, that one included.
type field struct{ name, value, under string }

// harmless says that a value that differs cannot name a version.
func harmless(f field) bool {
	name := strings.ToLower(f.name)
	// Another apiVersion or kind, or an object more or less.
	if name == "apiversion" || name == "kind" || slices.ContainsFunc(strings.Split(f.under, "\x00"), versionName) {
		return false
	}
	if slices.Contains(versionNames, name) || strings.ContainsAny(f.value, "\n") || strings.Contains(f.value, "{{") || strings.Contains(f.value, "${") {
		return false
	}
	if (name == "cpu" || name == "memory") && quantity.MatchString(f.value) {
		return true
	}
	return !versionLike.MatchString(f.value)
}

// values are the values of every document of a YAML file by their place. A
// file with an alias, a key given twice or a key that is no plain word is not
// read.
func values(raw []byte) (map[string]field, bool) {
	out := map[string]field{}
	if len(raw) > maxStepBytes {
		return nil, false
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var walk func(node *yaml.Node, at, name, under string) bool
	walk = func(node *yaml.Node, at, name, under string) bool {
		switch node.Kind {
		case yaml.DocumentNode:
			return len(node.Content) == 1 && walk(node.Content[0], at, name, under)
		case yaml.ScalarNode:
			out[at] = field{name, node.Value, under}
			return true
		case yaml.SequenceNode:
			if len(node.Content) == 0 {
				out[at] = field{name, "[]", under}
			}
			for i, child := range node.Content {
				if !walk(child, at+"/"+strconv.Itoa(i), name, under) {
					return false
				}
			}
			return true
		case yaml.MappingNode:
			if len(node.Content) == 0 {
				out[at] = field{name, "{}", under}
			}
			seen := map[string]bool{}
			for i := 0; i+1 < len(node.Content); i += 2 {
				key := node.Content[i]
				if key.Kind != yaml.ScalarNode || key.Value == "<<" || seen[key.Value] {
					return false
				}
				seen[key.Value] = true
				if !walk(node.Content[i+1], at+"/"+strconv.Quote(key.Value), key.Value, under+"\x00"+key.Value) {
					return false
				}
			}
			return true
		}
		return false
	}
	for i := 0; ; i++ {
		var document yaml.Node
		err := decoder.Decode(&document)
		if errors.Is(err, io.EOF) {
			return out, true
		}
		if err != nil || !walk(&document, strconv.Itoa(i), "", "") {
			return nil, false
		}
	}
}
