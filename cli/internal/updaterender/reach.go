// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"path"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Reach is what the sources of an application that are not rendered can read of
// the repository. Every source counts as one of this repository: its address
// and revision are not used to leave a file out.
type Reach struct {
	// Any says that it cannot be told, so every file counts.
	Any bool
	// Dirs are the folders of path sources, Files the values files of others.
	Dirs, Files []string
}

// reachKeys are the fields of a source whose effect on what is read is known.
var reachKeys = []string{"repoURL", "targetRevision", "path", "chart", "ref", "name", "helm", "directory"}

// add takes in what one source can read. Whatever is not known sets Any.
func (r *Reach) add(source *yaml.Node) {
	if source == nil || source.Kind != yaml.MappingNode {
		r.Any = true
		return
	}
	for i := 0; i+1 < len(source.Content); i += 2 {
		if !slices.Contains(reachKeys, source.Content[i].Value) {
			r.Any = true
		}
	}
	isPath, isChart := child(source, "path") != nil, child(source, "chart") != nil
	if isPath == isChart || at(source, "directory", "jsonnet") != nil {
		r.Any = true
		return
	}
	dir := ""
	if isPath {
		var ok bool
		if dir, ok = inRepository(strings.TrimSuffix(text(source, "path"), "/")); !ok {
			r.Any = true
			return
		}
		r.Dirs = append(r.Dirs, dir)
	}
	var named []*yaml.Node
	if files := at(source, "helm", "valueFiles"); files != nil {
		if files.Kind != yaml.SequenceNode {
			r.Any = true
		}
		named = append(named, files.Content...)
	}
	if parameters := at(source, "helm", "fileParameters"); parameters != nil {
		if parameters.Kind != yaml.SequenceNode {
			r.Any = true
		}
		for _, one := range parameters.Content {
			named = append(named, child(one, "path"))
		}
	}
	for _, one := range named {
		if one == nil || one.Kind != yaml.ScalarNode {
			r.Any = true
			continue
		}
		value := one.Value
		switch {
		case strings.HasPrefix(value, "$"):
			_, value, _ = strings.Cut(value, "/")
		case strings.Contains(value, "://"):
			continue
		case strings.HasPrefix(value, "/"):
			r.Any = true
			continue
		case isChart:
			// A file of the chart, which is not of this repository.
			continue
		default:
			value = path.Join(dir, value)
		}
		if file, ok := inRepository(value); ok {
			r.Files = append(r.Files, file)
		} else {
			r.Any = true
		}
	}
}

// inRepository is name as a plain path inside the repository.
func inRepository(name string) (string, bool) {
	if !pathRE.MatchString(name) || !filepath.IsLocal(name) {
		return "", false
	}
	return path.Clean(name), true
}
