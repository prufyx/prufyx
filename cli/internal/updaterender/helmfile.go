// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"bytes"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// A helmfile is read for its plain static fields only. helmfile is not run: no
// template, environment, command or remote file of it is used, and a field that
// is not named here gives no plan.

const reasonHelmfile = "the helmfile uses templating or a field that is not a plain static one, which is not run or read"

var (
	fieldRE = regexp.MustCompile(`^[A-Za-z]{1,40}$`)

	// installKeys change how a release is applied, not what is rendered.
	installKeys  = []string{"wait", "waitForJobs", "atomic", "cleanupOnFail", "createNamespace", "timeout", "force", "recreatePods", "historyMax", "kubeContext"}
	releaseKeys  = append([]string{"name", "namespace", "chart", "version", "values", "installed", "labels", "needs"}, installKeys...)
	helmfileKeys = []string{"repositories", "releases", "helmDefaults", "environments"}

	// environmentKeys are what an environment may hold. All of it reaches a
	// release only through a template, and a helmfile with one is not read.
	environmentKeys = []string{"values", "secrets", "kubeContext", "missingFileHandler"}
)

// environments accepts the environments of a helmfile that has no template.
// Nothing they name is opened.
func (p *planner) environments(node *yaml.Node) error {
	if node == nil {
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return unknown(reasonHelmfile)
	}
	for i := 1; i < len(node.Content); i += 2 {
		if one := node.Content[i]; one.Tag != "!!null" {
			if err := p.plainFields(one, environmentKeys); err != nil {
				return err
			}
		}
	}
	p.notes = append(p.notes, "environments of the helmfile are not read: the file has no template, so no release takes a value from them")
	return nil
}

func helmfileName(file string) bool {
	switch base := path.Base(file); {
	case base == "helmfile.yaml" || base == "helmfile.yml":
		return true
	case path.Base(path.Dir(file)) == "helmfile.d":
		return strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml")
	}
	return false
}

// plainFields refuses a mapping that holds another key than the known ones and
// names it, which --redact withholds.
func (p *planner) plainFields(node *yaml.Node, known []string) error {
	if node == nil {
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return unknown(reasonHelmfile)
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if name := node.Content[i].Value; !slices.Contains(known, name) {
			refused := &Unknown{Reason: reasonHelmfile}
			if !p.o.Redact && fieldRE.MatchString(name) {
				refused.Detail = "helmfile field not read: " + name
			}
			return refused
		}
	}
	return nil
}

// items are the entries of a list, or nothing for one that is not there.
func items(node *yaml.Node) ([]*yaml.Node, error) {
	switch {
	case node == nil:
		return nil, nil
	case node.Kind != yaml.SequenceNode:
		return nil, unknown(reasonHelmfile)
	}
	return node.Content, nil
}

// helmfile reads the release of the changed line in file.
func (p *planner) helmfile(h hit, docs []document, file string) (target, error) {
	var t target
	repositories := map[string][]*yaml.Node{}
	for _, doc := range docs {
		if err := p.plainFields(doc.node, helmfileKeys); err != nil {
			return t, err
		}
		if err := p.plainFields(child(doc.node, "helmDefaults"), installKeys); err != nil {
			return t, err
		}
		if err := p.environments(child(doc.node, "environments")); err != nil {
			return t, err
		}
		entries, err := items(child(doc.node, "repositories"))
		if err != nil {
			return t, err
		}
		for _, entry := range entries {
			name := text(entry, "name")
			repositories[name] = append(repositories[name], entry)
		}
	}
	release := h.holder
	if err := p.plainFields(release, releaseKeys); err != nil {
		return t, err
	}
	if installed := child(release, "installed"); installed != nil && text(release, "installed") != "true" {
		return t, unknown(reasonHelmfile)
	}
	t.release, t.crds = text(release, "name"), true
	chart := text(release, "chart")
	var err error
	if strings.HasPrefix(chart, "oci://") {
		if t.chart, err = ociChart(chart); err != nil {
			return t, err
		}
		t.oci = true
	} else {
		alias, name, ok := strings.Cut(chart, "/")
		if !ok || len(repositories[alias]) != 1 {
			return t, unknown(reasonRepository)
		}
		if !chartRE.MatchString(name) {
			return t, unknown(reasonChartName)
		}
		repository := repositories[alias][0]
		for i := 0; i+1 < len(repository.Content); i += 2 {
			if !slices.Contains([]string{"name", "url", "oci"}, repository.Content[i].Value) {
				return t, unknown(reasonPrivate)
			}
		}
		if address := text(repository, "url"); text(repository, "oci") == "true" {
			if strings.Contains(address, "://") {
				return t, unknown(reasonOCI)
			}
			if t.chart, err = ociChart(strings.TrimSuffix(address, "/") + "/" + name); err != nil {
				return t, err
			}
			t.oci = true
		} else {
			t.chart = name
			if t.repo, err = https(address); err != nil {
				return t, err
			}
		}
	}
	if t.namespace, err = p.namespace(text(release, "namespace")); err != nil {
		return t, err
	}
	values, err := items(child(release, "values"))
	if err != nil {
		return t, err
	}
	for _, entry := range values {
		var args []string
		switch entry.Kind {
		case yaml.MappingNode:
			args, err = p.node(entry)
		case yaml.ScalarNode:
			args, err = p.valuesBeside(path.Dir(file), entry.Value)
		default:
			return t, unknown(reasonHelmfile)
		}
		if err != nil {
			return t, err
		}
		t.values = append(t.values, args...)
	}
	return t, nil
}

// valuesBeside reads a values file a helmfile names by a path relative to its
// folder. The path stays inside the repository and follows no link.
func (p *planner) valuesBeside(dir, name string) ([]string, error) {
	file := path.Join(dir, name)
	yamlName := strings.HasSuffix(file, ".yaml") || strings.HasSuffix(file, ".yml")
	if path.IsAbs(name) || !yamlName || !pathRE.MatchString(file) || !filepath.IsLocal(file) {
		return nil, unknown(reasonValuesFile)
	}
	raw, err := p.open(file)
	if err != nil {
		return nil, unknown(reasonValuesFile)
	}
	// helmfile reads a values file that is not *.gotmpl as it stands.
	if err := p.bounded(bytes.Clone(raw)); err != nil {
		return nil, err
	}
	p.reads = append(p.reads, file)
	return p.values(raw)
}
