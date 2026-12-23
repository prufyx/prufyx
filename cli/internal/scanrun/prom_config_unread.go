// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/imageidentity"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// What the candidate search does not follow is looked at here: it may only
// stop a pass. A renamed image with no Prometheus argument, name or label
// cannot be told apart from any other container; the answer therefore names the
// workloads it is about and the containers nothing recognised.

// promContainer is one entry of a containers or initContainers list, wherever
// it is in a document.
type promContainer struct {
	at    string // dotted path of the list
	value map[string]any
}

// promContents is every container list, image and label set of a document.
type promContents struct {
	containers []promContainer
	images     []string // image strings outside the container lists and spec.image
	labelled   bool     // some metadata.labels names Prometheus
}

func promWalk(node any, at string, out *promContents) {
	switch value := node.(type) {
	case []any:
		for _, item := range value {
			promWalk(item, at, out)
		}
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			child := strings.TrimPrefix(at+"."+key, ".")
			if list, ok := value[key].([]any); ok && (key == "containers" || key == "initContainers") {
				for _, item := range list {
					if container, ok := item.(map[string]any); ok {
						out.containers = append(out.containers, promContainer{child, container})
					}
				}
				continue
			}
			// "repository" is how a custom resource often splits an image from its tag.
			if image, ok := value[key].(string); ok && (key == "image" && at != "spec" || key == "repository") {
				out.images = append(out.images, image)
			}
			if labels, ok := value[key].(map[string]any); ok && key == "labels" && (at == "metadata" || strings.HasSuffix(at, ".metadata")) && labels[labelAppName] == promConfigSlug {
				out.labelled = true
			}
			promWalk(value[key], child, out)
		}
	}
}

// promFollowed reports whether the candidate search reads the images of the
// list at this path itself.
func promFollowed(at string) bool {
	pod, list := path.Split(strings.ReplaceAll(at, ".", "/"))
	return (list == "containers" || list == "initContainers") &&
		slices.Contains([]string{"spec/", "spec/template/spec/", "spec/jobTemplate/spec/template/spec/"}, pod)
}

// promSigns reports whether a container shows that it may run Prometheus by
// something other than its image: its name, its command or a storage argument.
func promSigns(container map[string]any) bool {
	if container["name"] == promConfigSlug {
		return true
	}
	for _, field := range []string{"command", "args"} {
		list, _ := container[field].([]any)
		for index, item := range list {
			text, _ := item.(string)
			if field == "command" && index == 0 && path.Base(text) == promConfigSlug || strings.Contains(text, "--storage.tsdb.") {
				return true
			}
			// A shell line that starts the server.
			for _, word := range strings.Fields(text) {
				if word == "/bin/prometheus" || word == promConfigSlug && strings.ContainsAny(text, " \t\n") {
					return true
				}
			}
		}
	}
	return false
}

// promSuspects are the things of one document that may run Prometheus and are
// not followed. found says the document already is a candidate.
func promSuspects(document intake.Document, contents promContents, ties ProjectImages, found bool) []promCandidate {
	var out []promCandidate
	add := func(why string) { out = append(out, promCandidate{document: document, why: why, suspect: true}) }
	if (document.Kind == "Prometheus" || document.Kind == "PrometheusAgent") && !found {
		add(promWhyOperator)
	}
	for _, container := range contents.containers {
		image, _ := container.value["image"].(string)
		upstream, named := promImage(ties, image)
		init := strings.HasSuffix(container.at, "initContainers")
		switch {
		case promFollowed(container.at) && (upstream || named):
			// A candidate already, or an init container that ran to completion.
		case promFollowed(container.at) && init:
			if container.value["restartPolicy"] == "Always" && promSigns(container.value) {
				add(promWhyInit)
			}
		case upstream || named || promSigns(container.value):
			add(promWhyImage)
		}
	}
	for _, image := range contents.images {
		if upstream, named := promImage(ties, image); upstream || named {
			add(promWhyImage)
		}
	}
	// apps workloads are judged by their labels in promCandidates.
	if contents.labelled && !found && len(contents.containers) > 0 && len(labelSets(document)) == 0 {
		add(promWhyImage)
	}
	return out
}

// promUnrendered reports whether a document says what is applied without being
// it: scan renders none of these.
func promUnrendered(documents []intake.Document) bool {
	for _, document := range documents {
		switch document.Kind {
		case "Kustomization", "Component", "HelmRelease":
			if document.Kind != "Component" || strings.HasPrefix(document.APIVersion, "kustomize.") {
				return true
			}
		case "HelmChart":
			if strings.HasPrefix(document.APIVersion, "helm.cattle.io/") {
				return true
			}
		case "Application", "ApplicationSet":
			if strings.HasPrefix(document.APIVersion, "argoproj.io/") {
				return true
			}
		}
	}
	return false
}

// promWorkloadName is "Kind namespace/name" of a document, as digests under
// redact.
func promWorkloadName(document intake.Document, redact bool) string {
	location := scanreport.Location{Namespace: document.Namespace, Name: document.Name, Kind: document.Kind}
	if redact {
		location = scanreport.RedactLocation(location)
	}
	if location.Namespace != "" {
		return location.Kind + " " + location.Namespace + "/" + location.Name
	}
	return location.Kind + " " + location.Name
}

// promScopeNotes say what an answer about Prometheus is about: the workloads
// recognised, and the containers that belong to no known project.
func promScopeNotes(documents []intake.Document, candidates []promCandidate, ties ProjectImages, redact bool) []string {
	var recognisedAs, unknown []string
	declared := map[string]bool{}
	for _, candidate := range candidates {
		if candidate.suspect {
			continue
		}
		name := promWorkloadName(candidate.document, redact)
		if !slices.Contains(recognisedAs, name) {
			recognisedAs = append(recognisedAs, name)
		}
		declared[name] = declared[name] || candidate.declared
	}
	for i, name := range recognisedAs {
		if declared[name] {
			recognisedAs[i] = name + " (declared)"
		}
	}
	for _, document := range documents {
		var contents promContents
		promWalk(document.Value, "", &contents)
		for _, container := range contents.containers {
			image, _ := container.value["image"].(string)
			if upstream, named := promImage(ties, image); upstream || named || ties.Tied(image) || inImageTable(image) && image != "" {
				continue
			}
			if kind := imageidentity.Match(normalizeReference(image), time.Time{}).Kind; kind == imageidentity.KindMatched || kind == imageidentity.KindDistribution {
				continue
			}
			name, _ := container.value["name"].(string)
			if redact {
				name = scanreport.RedactShort(name)
			}
			unknown = append(unknown, promWorkloadName(document, redact)+" ("+name+")")
		}
	}
	about := "none"
	if len(recognisedAs) > 0 {
		about = strings.Join(recognisedAs, ", ")
	}
	notes := []string{scanreport.Text("for the workloads recognised as Prometheus: %s", about)}
	if len(unknown) > 0 {
		noun := "containers"
		if len(unknown) == 1 {
			noun = "container"
		}
		shown, rest := unknown, ""
		if len(unknown) > 3 {
			shown, rest = unknown[:3], fmt.Sprintf(" and %d more", len(unknown)-3)
		}
		notes = append(notes, scanreport.Text("%s", fmt.Sprintf("%d %s not recognised: %s%s", len(unknown), noun, strings.Join(shown, ", "), rest)),
			"to say which component an image is, add --project-image COMPONENT=REPOSITORY")
	}
	return notes
}
