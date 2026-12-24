// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// A chart in an OCI registry is taken from a public registry only: a host name
// with a top level domain, no port, no user, and no credentials in any object.

const (
	reasonOCI    = "the OCI chart source is not one of a public registry without credentials"
	reasonShared = "the OCI source is not used by exactly one HelmRelease"

	reasonPinnedTag = "the OCIRepository pins a digest beside the tag, which is not read here"
)

var ociRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z](/[a-z0-9]+([._-]+[a-z0-9]+)*)+$`)

// privateSuffixes end the names that no public registry has.
var privateSuffixes = []string{".localhost", ".local", ".localdomain", ".internal", ".svc", ".lan", ".home", ".corp", ".intranet", ".home.arpa", ".test", ".invalid"}

// hostRE is a name with a top level domain: no address in numbers, no port.
var hostRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z]$`)

// publicHost says that host can be one of a public registry or repository.
func publicHost(host string) bool {
	return hostRE.MatchString(host) && !slices.ContainsFunc(privateSuffixes, func(suffix string) bool { return strings.HasSuffix(host, suffix) })
}

// ociChart reads "host/path" of a chart, with or without "oci://".
func ociChart(address string) (string, error) {
	name := strings.TrimSuffix(strings.TrimPrefix(address, "oci://"), "/")
	if len(name) > 255 || !ociRE.MatchString(name) {
		return "", unknown(reasonOCI)
	}
	if host, _, _ := strings.Cut(name, "/"); !publicHost(host) {
		return "", unknown(reasonOCI)
	}
	return "oci://" + name, nil
}

// anonymous says that a source object asks for no credential, no other
// identity and no unchecked connection.
func anonymous(spec *yaml.Node) bool {
	for _, key := range []string{"secretRef", "certSecretRef", "proxySecretRef", "serviceAccountName"} {
		if child(spec, key) != nil {
			return false
		}
	}
	if insecure := child(spec, "insecure"); insecure != nil && text(spec, "insecure") != "false" {
		return false
	}
	return child(spec, "provider") == nil || text(spec, "provider") == "generic"
}

// ociSpec reads the spec of an OCIRepository: the chart's address, pinned by
// a tag and nothing else.
func ociSpec(spec *yaml.Node) (string, error) {
	if spec == nil || spec.Kind != yaml.MappingNode || !anonymous(spec) {
		return "", unknown(reasonOCI)
	}
	known := []string{"url", "ref", "interval", "timeout", "suspend", "provider", "insecure", "layerSelector", "verify"}
	for i := 0; i+1 < len(spec.Content); i += 2 {
		if !slices.Contains(known, spec.Content[i].Value) {
			return "", unknown(reasonOCI)
		}
	}
	ref := child(spec, "ref")
	if child(ref, "tag") != nil && child(ref, "digest") != nil {
		return "", unknown(reasonPinnedTag)
	}
	if ref == nil || ref.Kind != yaml.MappingNode || len(ref.Content) != 2 || ref.Content[0].Value != "tag" {
		return "", unknown(reasonOCI)
	}
	if !strings.HasPrefix(text(spec, "url"), "oci://") {
		return "", unknown(reasonOCI)
	}
	return ociChart(text(spec, "url"))
}

type found struct {
	doc  *yaml.Node
	file string
}

// ociObject plans the step of an OCIRepository of its own: the one HelmRelease
// that takes its chart from it.
func (p *planner) ociObject(h hit, file string) (target, error) {
	var t target
	name, namespace := text(h.doc, "metadata", "name"), text(h.doc, "metadata", "namespace")
	chart, err := ociSpec(child(h.doc, "spec"))
	if err != nil {
		return t, err
	}
	raw, err := yaml.Marshal(h.doc)
	if err != nil {
		return t, unknown(reasonYAML)
	}
	if strings.Contains(string(raw), "${") {
		return t, unknown(reasonSubstitute)
	}
	var releases []found
	sources := 0
	err = p.declared([]string{"HelmRelease", "OCIRepository"}, name, func(relative string, n *yaml.Node) error {
		api, own := text(n, "apiVersion"), text(n, "metadata", "namespace")
		switch text(n, "kind") {
		case "OCIRepository":
			if strings.HasPrefix(api, "source.toolkit.fluxcd.io/") && text(n, "metadata", "name") == name && (own == "" || namespace == "" || own == namespace) {
				sources++
			}
		case "HelmRelease":
			ref := at(n, "spec", "chartRef")
			if !strings.HasPrefix(api, "helm.toolkit.fluxcd.io/") || text(ref, "kind") != "OCIRepository" || text(ref, "name") != name {
				return nil
			}
			if stated := text(ref, "namespace"); stated != "" {
				own = stated
			}
			if own == "" || namespace == "" || own == namespace {
				releases = append(releases, found{n, relative})
			}
		}
		return nil
	})
	if err != nil {
		return t, err
	}
	if sources != 1 || len(releases) != 1 {
		return t, unknown(reasonShared)
	}
	release := releases[0]
	p.reads = append(p.reads, file, release.file)
	spec := child(release.doc, "spec")
	if child(spec, "chart") != nil {
		return t, unknown(reasonOCI)
	}
	t.chart, t.crds, t.oci = chart, true, true
	return t, p.release(&t, release.doc, release.file)
}

// ociInline plans the step of a HelmRelease that holds its OCIRepository.
func (p *planner) ociInline(h hit, file string) (target, error) {
	var t target
	spec := child(h.doc, "spec")
	if child(spec, "chartRef") != nil {
		return t, unknown(reasonOCI)
	}
	chart, err := ociSpec(at(spec, "chart", "spec"))
	if err != nil {
		return t, err
	}
	t.chart, t.crds, t.oci = chart, true, true
	return t, p.release(&t, h.doc, file)
}
