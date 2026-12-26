// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/imageidentity"
	"github.com/prufyx/prufyx/cli/internal/intake"
)

// What the comparison of two renders takes from the scan's own readers. It
// decides nothing: the scan alone evaluates.

// ReaderComponents are the projects whose removed container args or
// configuration keys the scan reads from manifests.
func ReaderComponents() []string { return []string{"cortex", "prometheus", "thanos"} }

// RemovedFlags are the flags the container args reader of slug looks for.
func RemovedFlags(slug string) []string {
	return slices.Clone(argsProjects[slug].removedFlags)
}

// Repository is the repository of an image reference, spelled as scan spells it.
func Repository(reference string) (string, bool) { return repositoryOf(reference) }

// ContainerProject is the reader component a container may run: the one the
// user tied its image to, else the one the readers recognise it as.
func ContainerProject(container map[string]any, ties ProjectImages) (string, bool) {
	image, _ := container["image"].(string)
	for _, slug := range ReaderComponents() {
		if ties.Has(slug, image) {
			return slug, true
		}
	}
	for _, slug := range ReaderComponents() {
		if isProjectContainer(container, slug) {
			return slug, true
		}
	}
	return "", false
}

// ReadsContainer reports whether the reader of slug itself reads the container
// called name in the list of the workload document: its command and args, or
// for prometheus the configuration it is started with. A finding of another
// workload says nothing about a container this reports false for.
func ReadsContainer(document intake.Document, list, name, slug, from, to string, ties ProjectImages, now time.Time) (bool, error) {
	if list != "containers" {
		return false, nil
	}
	if slug == promConfigSlug {
		// The paths the configuration reader follows.
		for _, at := range [][]string{{"spec"}, {"spec", "template", "spec"}, {"spec", "jobTemplate", "spec", "template", "spec"}} {
			pod := document.Value
			for _, key := range at {
				pod, _ = pod[key].(map[string]any)
			}
			if container := containerNamed(pod, name); container != nil {
				image, _ := container["image"].(string)
				upstream, _ := promImage(ties, image)
				return upstream, nil
			}
		}
		return false, nil
	}
	project, ok := argsProjects[slug]
	if !ok {
		return false, nil
	}
	// The reader is asked about this document alone, without the containers that
	// run before or beside the program and would mark the workload as not read.
	spec, _ := document.Value["spec"].(map[string]any)
	template, _ := spec["template"].(map[string]any)
	pod, _ := template["spec"].(map[string]any)
	container := containerNamed(pod, name)
	if image, _ := container["image"].(string); container == nil || !isProjectContainer(container, slug) && !ties.Has(slug, image) {
		return false, nil
	}
	pod, template, spec, value := maps.Clone(pod), maps.Clone(template), maps.Clone(spec), maps.Clone(document.Value)
	delete(pod, "initContainers")
	delete(pod, "ephemeralContainers")
	template["spec"], spec["template"], value["spec"] = pod, template, spec
	document.Value = value
	found, err := readContainerArgs(project, intake.Workspace{Documents: []intake.Document{document}}, ties, slug, from, to, now)
	if err != nil {
		return false, err
	}
	return found.read && len(found.notRead) == 0, nil
}

// OtherProgram names the project that compare knows to publish the repository,
// spelled as Repository spells it, when that is not component: a mirror or a
// build of component is never another project's own repository.
func OtherProgram(repository, component string) (string, bool) {
	if owner, ok := knownRepositories[repository]; ok {
		return owner, owner != component
	}
	table, err := imageidentity.Load()
	if err != nil {
		return "", false
	}
	for _, record := range table.Records {
		for _, image := range record.Images {
			if image.Repo == repository && record.Project != component {
				return record.Project, true
			}
		}
	}
	return "", false
}

// containerNamed is the container called name in the containers of a pod.
func containerNamed(pod map[string]any, name string) map[string]any {
	containers, _ := pod["containers"].([]any)
	for _, item := range containers {
		if container, _ := item.(map[string]any); container["name"] == name {
			return container
		}
	}
	return nil
}

// knownRepositories are the repositories whose tags compare reads as the
// version of a reader component. A repository of the same name elsewhere is not
// taken for it.
var knownRepositories = map[string]string{
	"quay.io/cortexproject/cortex":   "cortex",
	"docker.io/cortexproject/cortex": "cortex",
	"quay.io/prometheus/prometheus":  "prometheus",
	"docker.io/prom/prometheus":      "prometheus",
	"quay.io/thanos/thanos":          "thanos",
	"docker.io/thanosio/thanos":      "thanos",
}

var plainRelease = regexp.MustCompile(`^v?((?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4})\.(?:0|[1-9][0-9]{0,4}))$`)

// TaggedVersion returns the reader component an image reference is from, by its
// repository (one of the project's own, or one the user tied to it), and the
// version its tag names: "" for a tag that is no plain X.Y.Z, and for a
// reference with a digest. known is false for every other repository.
func TaggedVersion(reference string, ties ProjectImages) (slug, version string, known bool) {
	repository, ok := repositoryOf(reference)
	if slug, known = knownRepositories[repository]; !known {
		slug, known = ties[repository]
	}
	if !ok || !known {
		return "", "", false
	}
	if colon := strings.LastIndexByte(reference, ':'); !strings.Contains(reference, "@") && colon > strings.LastIndexByte(reference, '/') {
		if match := plainRelease.FindStringSubmatch(reference[colon+1:]); match != nil {
			version = match[1]
		}
	}
	return slug, version, true
}

// DetectedVersions returns, for each of slugs, the version the manifests give
// without a conflict, by the detection a scan uses for a current version.
func DetectedVersions(documents []intake.Document, slugs []string, now time.Time) (map[string]string, error) {
	charts, err := loadEmbeddedCharts()
	if err != nil {
		return nil, ErrIntegrity
	}
	out := map[string]string{}
	for slug, found := range detectVersions(documents, slugs, charts, now) {
		if !found.Conflict && found.Version != "" {
			out[slug] = found.Version
		}
	}
	return out, nil
}
