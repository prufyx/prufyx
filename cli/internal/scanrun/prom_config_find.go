// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"path"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// The configuration is followed from the one Prometheus container: its image,
// its --config.file argument, the volume mounted there and the ConfigMap key.
// Every step that cannot be followed exactly gives a reason and no file.

const (
	promWhyNoContainer = "no Prometheus container was found in the manifests; declare yours with --project-image prometheus=REPOSITORY"
	promWhySeveral     = "several Prometheus candidates are in the manifests; scan them one at a time"
	promWhyOperator    = "the configuration is written by the Prometheus operator, not mounted from your ConfigMap"
	promWhyImage       = "the container is not one of the upstream Prometheus images; if it is yours, declare --project-image prometheus=REPOSITORY"
	promWhyVersion     = "the image tag does not agree with the current version (a digest is not read)"
	promWhyCommand     = "the command is a shell line or a wrapper, not the Prometheus binary"
	promWhyVariable    = "an argument comes from a variable or an argument file"
	promWhyArgument    = "not exactly one --config.file argument with a clean absolute path; the image default is not assumed"
	promWhyMount       = "the file named by --config.file is not mounted from a volume, so it is not the one in the manifests"
	promWhySubPath     = "the configuration is mounted with subPath, which is not followed"
	promWhySecret      = "the configuration comes from a Secret, which scan never reads"
	promWhyEmptyDir    = "the configuration is generated at run time (emptyDir)"
	promWhyProjected   = "the configuration comes from a projected volume, which is not followed"
	promWhyVolume      = "the mounted volume is not one ConfigMap volume of the pod"
	promWhyConfigMap   = "not exactly one ConfigMap of the mounted name in the workload's namespace was read (templated ones are not)"
	promWhyKey         = "the ConfigMap holds no text key for the file named by --config.file"
	promWhyInit        = "Prometheus runs as a restarting init container, which is not followed"
	promWhyTwice       = "another document has the workload's or ConfigMap's kind, name and namespace (a patch?), so which applies is not known"
	promWhyUnread      = "something that may run another Prometheus was not followed, so no pass is given"
	promWhyUnrendered  = "scan renders no kustomize, Helm release or Argo document, so no pass is given for what one applies"
)

// promUpstream are the repositories the Prometheus project publishes. The
// image table has no row for them; a mirror is a candidate that is not read.
var promUpstream = map[string]bool{"quay.io/prometheus/prometheus": true, "docker.io/prom/prometheus": true}

// promCandidate is one thing in the manifests that may run Prometheus. A nil
// container cannot be followed, and why says so.
type promCandidate struct {
	document       intake.Document
	pod, container map[string]any
	upstream       bool
	image          string
	why            string
	// suspect is a candidate that may only stop a pass; declared is one
	// recognised only through --project-image.
	suspect, declared bool
}

type promMounted struct {
	raw       []byte
	locations []scanreport.Location
	// unread says why no pass may be given; empty when nothing was left out.
	unread string
	// declared says the container is Prometheus on the user's word.
	declared bool
}

// promDeclared reports that an image is read as Prometheus only because the
// user tied it with --project-image.
func promDeclared(ties ProjectImages, reference string) bool {
	upstream, _ := promImage(nil, reference)
	return !upstream && ties.Has(promConfigSlug, reference)
}

func promCandidates(documents []intake.Document, ties ProjectImages) []promCandidate {
	var out []promCandidate
	for _, document := range documents {
		if (document.Kind == "Prometheus" || document.Kind == "PrometheusAgent") && strings.HasPrefix(document.APIVersion, "monitoring.coreos.com/") {
			out = append(out, promCandidate{document: document, why: promWhyOperator})
			continue
		}
		before := len(out)
		for _, at := range [][]string{{"spec", "template", "spec"}, {"spec", "jobTemplate", "spec", "template", "spec"}, {"spec"}} {
			pod := document.Value
			for _, key := range at {
				pod, _ = pod[key].(map[string]any)
			}
			containers, _ := pod["containers"].([]any)
			for _, item := range containers {
				container, _ := item.(map[string]any)
				image, _ := container["image"].(string)
				upstream, named := promImage(ties, image)
				if upstream || named {
					out = append(out, promCandidate{document: document, pod: pod, container: container, upstream: upstream, image: image, declared: promDeclared(ties, image)})
				}
			}
			// An init container that restarts runs beside the others.
			sidecars, _ := pod["initContainers"].([]any)
			for _, item := range sidecars {
				container, _ := item.(map[string]any)
				image, _ := container["image"].(string)
				if upstream, named := promImage(ties, image); container["restartPolicy"] == "Always" && (upstream || named) {
					out = append(out, promCandidate{document: document, why: promWhyInit, declared: promDeclared(ties, image)})
				}
			}
		}
		spec, _ := document.Value["spec"].(map[string]any)
		image, _ := spec["image"].(string)
		if upstream, named := promImage(ties, image); upstream || named {
			out = append(out, promCandidate{document: document, why: promWhyImage, declared: promDeclared(ties, image)})
		}
		if len(out) == before {
			for _, labels := range labelSets(document) {
				if labels[labelAppName] == promConfigSlug {
					out = append(out, promCandidate{document: document, why: promWhyImage})
					break
				}
			}
		}
		var contents promContents
		promWalk(document.Value, "", &contents)
		out = append(out, promSuspects(document, contents, ties, len(out) != before)...)
	}
	return out
}

// promImage says whether an image is read as Prometheus (an upstream image, or
// one the user tied to it with --project-image), or one whose last path segment
// is prometheus.
func promImage(ties ProjectImages, reference string) (upstream, named bool) {
	repository, ok := repositoryOf(reference)
	if reference == "" || !ok {
		return false, false
	}
	if len(recognised(promConfigSlug, []string{reference}, time.Time{})) > 0 || promUpstream[repository] || ties.Has(promConfigSlug, reference) {
		return true, true
	}
	return false, path.Base(repository) == promConfigSlug
}

// promArguments returns the --config.file path of the container.
func promArguments(container map[string]any) (string, string) {
	var all []string
	for _, field := range []string{"command", "args"} {
		value, present := container[field]
		if !present || value == nil {
			continue
		}
		list, ok := value.([]any)
		if !ok {
			return "", promWhyArgument
		}
		for index, item := range list {
			text, ok := item.(string)
			if !ok {
				return "", promWhyArgument
			}
			if field == "command" && index == 0 {
				if text != "/bin/prometheus" && text != "prometheus" {
					return "", promWhyCommand
				}
				continue
			}
			all = append(all, text)
		}
	}
	var files []string
	for index := 0; index < len(all); index++ {
		name, value, joined := strings.Cut(all[index], "=")
		if strings.HasPrefix(all[index], "$") || strings.HasPrefix(all[index], "@") || strings.Contains(name, "$") || all[index] == "--" {
			return "", promWhyVariable
		}
		if name != "--config.file" {
			continue
		}
		if !joined {
			if index+1 >= len(all) {
				return "", promWhyArgument
			}
			index++
			value = all[index]
		}
		files = append(files, value)
	}
	switch {
	case len(files) != 1:
		return "", promWhyArgument
	case strings.Contains(files[0], "$"):
		return "", promWhyVariable
	case !path.IsAbs(files[0]) || path.Clean(files[0]) != files[0] || strings.ContainsAny(files[0], " \t\r\n"):
		return "", promWhyArgument
	}
	return files[0], ""
}

// promMount returns the volume mounted deepest over file, and the path of the
// file inside it.
func promMount(container map[string]any, file string) (volume, relative, why string) {
	mounts, _ := container["volumeMounts"].([]any)
	var found map[string]any
	depth, ties := 0, 0
	for _, item := range mounts {
		mount, _ := item.(map[string]any)
		at, _ := mount["mountPath"].(string)
		if !path.IsAbs(at) || strings.Contains(at, "$") {
			return "", "", promWhyMount
		}
		at = path.Clean(at)
		if at != file && !strings.HasPrefix(file, strings.TrimSuffix(at, "/")+"/") {
			continue
		}
		switch {
		case len(at) > depth:
			found, depth, ties = mount, len(at), 0
		case len(at) == depth:
			ties++
		}
	}
	if found == nil || ties > 0 {
		return "", "", promWhyMount
	}
	if _, present := found["subPath"]; present {
		return "", "", promWhySubPath
	}
	if _, present := found["subPathExpr"]; present {
		return "", "", promWhySubPath
	}
	at, _ := found["mountPath"].(string)
	relative, inside := strings.CutPrefix(file, strings.TrimSuffix(path.Clean(at), "/")+"/")
	volume, _ = found["name"].(string)
	if !inside || volume == "" {
		return "", "", promWhyMount
	}
	return volume, relative, ""
}

// promConfigMapKey returns the ConfigMap and key the pod's volume serves at
// relative.
func promConfigMapKey(pod map[string]any, volume, relative string) (name, key, why string) {
	volumes, _ := pod["volumes"].([]any)
	var found []map[string]any
	for _, item := range volumes {
		if entry, ok := item.(map[string]any); ok && entry["name"] == volume {
			found = append(found, entry)
		}
	}
	if len(found) != 1 {
		return "", "", promWhyVolume
	}
	for source, reason := range map[string]string{"secret": promWhySecret, "emptyDir": promWhyEmptyDir, "projected": promWhyProjected} {
		if _, present := found[0][source]; present {
			return "", "", reason
		}
	}
	source, ok := found[0]["configMap"].(map[string]any)
	if !ok || len(found[0]) != 2 {
		return "", "", promWhyVolume
	}
	name, _ = source["name"].(string)
	items, present := source["items"]
	if !present {
		if name == "" || strings.Contains(relative, "/") {
			return "", "", promWhyKey
		}
		return name, relative, ""
	}
	list, _ := items.([]any)
	matches := 0
	for _, item := range list {
		if entry, ok := item.(map[string]any); ok && entry["path"] == relative {
			key, _ = entry["key"].(string)
			matches++
		}
	}
	if name == "" || key == "" || matches != 1 {
		return "", "", promWhyKey
	}
	return name, key, ""
}

// promSameObject are the documents that may be the named object: the kind and
// name agree, and the namespace agrees or one of the two states none (a patch
// often leaves it out).
func promSameObject(documents []intake.Document, kind, namespace, name string) []intake.Document {
	var out []intake.Document
	for _, document := range documents {
		if document.Kind == kind && document.Name == name && (document.Namespace == namespace || document.Namespace == "" || namespace == "") {
			out = append(out, document)
		}
	}
	return out
}

// promMountedConfig is the prometheus.yml the one Prometheus container of the
// manifests reads at the current version, or the reason it is not known.
func promMountedConfig(documents []intake.Document, all []promCandidate, current string) (promMounted, string) {
	var none promMounted
	var candidates, suspects []promCandidate
	for _, candidate := range all {
		if candidate.suspect {
			suspects = append(suspects, candidate)
		} else {
			candidates = append(candidates, candidate)
		}
	}
	switch {
	case len(candidates) == 0 && len(suspects) > 0:
		return none, suspects[0].why
	case len(candidates) == 0:
		return none, promWhyNoContainer
	case len(candidates) > 1:
		return none, promWhySeveral
	case candidates[0].why != "":
		return none, candidates[0].why
	case !candidates[0].upstream:
		return none, promWhyImage
	}
	candidate := candidates[0]
	if len(promSameObject(documents, candidate.document.Kind, candidate.document.Namespace, candidate.document.Name)) > 1 {
		return none, promWhyTwice
	}
	if version, ok := plainTagVersion(candidate.image); !ok || version != current {
		return none, promWhyVersion
	}
	file, why := promArguments(candidate.container)
	if why != "" {
		return none, why
	}
	volume, relative, why := promMount(candidate.container, file)
	if why != "" {
		return none, why
	}
	name, key, why := promConfigMapKey(candidate.pod, volume, relative)
	if why != "" {
		return none, why
	}
	maps := promSameObject(documents, "ConfigMap", candidate.document.Namespace, name)
	if len(maps) > 1 {
		return none, promWhyTwice
	}
	if len(maps) != 1 || maps[0].APIVersion != "v1" || maps[0].Namespace != candidate.document.Namespace {
		return none, promWhyConfigMap
	}
	data, _ := maps[0].Value["data"].(map[string]any)
	text, ok := data[key].(string)
	if binary, _ := maps[0].Value["binaryData"].(map[string]any); !ok || binary[key] != nil {
		return none, promWhyKey
	}
	out := promMounted{raw: []byte(text), declared: candidate.declared}
	switch {
	case len(suspects) > 0:
		out.unread = promWhyUnread
	case promUnrendered(documents):
		out.unread = promWhyUnrendered
	}
	for _, document := range []intake.Document{maps[0], candidate.document} {
		source := document.Source
		out.locations = append(out.locations, scanreport.Location{
			File: source.Display, Document: source.Document, Item: source.Item, Line: source.Line,
			Kind: document.Kind, Namespace: document.Namespace, Name: document.Name,
		})
	}
	return out, ""
}
