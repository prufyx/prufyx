// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"path"
	"slices"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/imageidentity"
	"github.com/prufyx/prufyx/cli/internal/intake"
)

// What the reader does not read must be shown unable to hold a removed flag,
// or the rule does not pass. Nothing here blocks.

// foundContainer is one entry of a container list anywhere in a document.
type foundContainer struct {
	// value is nil for an entry, or a list, that is not readable.
	value map[string]any
	// init is true for init and ephemeral containers.
	init bool
	// template is true for spec.template.spec.containers.
	template bool
}

// everyContainer lists every container a document holds, wherever it holds it.
// A custom resource definition runs nothing and has none.
func everyContainer(document intake.Document) []foundContainer {
	if isDefinition(document) {
		return nil
	}
	var out []foundContainer
	var walk func(node any, at []string)
	walk = func(node any, at []string) {
		switch value := node.(type) {
		case []any:
			for _, item := range value {
				walk(item, at)
			}
		case map[string]any:
			keys := make([]string, 0, len(value))
			for key := range value {
				keys = append(keys, key)
			}
			slices.Sort(keys)
			for _, key := range keys {
				child := value[key]
				switch key {
				case "containers", "initContainers", "ephemeralContainers":
					entry := foundContainer{init: key != "containers", template: key == "containers" && slices.Equal(at, []string{"spec", "template", "spec"})}
					list, ok := child.([]any)
					if !ok && child != nil {
						out = append(out, entry)
					}
					for _, item := range list {
						found := entry
						found.value, _ = item.(map[string]any)
						out = append(out, found)
					}
				case "container", "script", "sidecars":
					list, ok := child.([]any)
					if !ok {
						list = []any{child}
					}
					for _, item := range list {
						if container, ok := item.(map[string]any); ok && (container["image"] != nil || container["command"] != nil || container["args"] != nil) {
							out = append(out, foundContainer{value: container})
						} else {
							walk(item, append(slices.Clone(at), key))
						}
					}
				default:
					walk(child, append(slices.Clone(at), key))
				}
			}
		}
	}
	walk(document.Value, nil)
	return out
}

func isDefinition(document intake.Document) bool {
	return document.Kind == "CustomResourceDefinition" && strings.HasPrefix(document.APIVersion, "apiextensions.k8s.io/")
}

// commandWords are the words of the command and args; followed is false when
// either is not a list of words.
func commandWords(container map[string]any) (command, args []string, followed bool) {
	followed = true
	read := func(key string) []string {
		value := container[key]
		if value == nil {
			return nil
		}
		list, ok := value.([]any)
		if !ok {
			followed = false
			if text, ok := value.(string); ok {
				return []string{text}
			}
			return nil
		}
		var out []string
		for _, item := range list {
			word, ok := item.(string)
			if !ok {
				followed = false
				continue
			}
			out = append(out, word)
		}
		return out
	}
	return read("command"), read("args"), followed
}

var shellNames = []string{"sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "fish", "busybox", "pwsh"}

// unfollowed reports a command line that may pass a flag the manifest does not
// write: a shell or a script, a program taken from a mounted file, an argument
// file, or a variable that may expand into a whole flag or its name. A
// variable inside a written value ("--listen=$(IP):80") cannot.
func unfollowed(container map[string]any) bool {
	command, args, followed := commandWords(container)
	if !followed || container["source"] != nil {
		return true
	}
	for _, word := range append(slices.Clone(command), args...) {
		flag := strings.HasPrefix(word, "-")
		name, _, _ := strings.Cut(word, "=")
		switch {
		case word == "-c" || strings.HasPrefix(word, "$") || strings.HasPrefix(word, "@"):
			return true
		case flag:
			if strings.Contains(name, "$") {
				return true
			}
		case slices.Contains(shellNames, path.Base(word)) || slices.Contains([]string{".sh", ".bash", ".py", ".pl"}, path.Ext(word)):
			return true
		}
	}
	program := command
	if len(command) > 0 {
		if strings.Contains(command[0], "$") {
			return true
		}
	} else if len(args) > 0 {
		program = args[:1]
	}
	mounts, _ := container["volumeMounts"].([]any)
	for _, item := range mounts {
		mount, _ := item.(map[string]any)
		at, _ := mount["mountPath"].(string)
		if at == "" {
			continue
		}
		for _, word := range program {
			if word == at || strings.HasPrefix(word, strings.TrimSuffix(at, "/")+"/") {
				return true
			}
		}
	}
	return false
}

// runsByName reports a command or args that name the project's program or one
// of its removed flags.
func runsByName(project argsProject, container map[string]any, slug string) bool {
	command, args, _ := commandWords(container)
	if len(command) > 0 && path.Base(command[0]) == slug {
		return true
	}
	return slices.ContainsFunc(append(command, args...), func(word string) bool { return namesFlag(project, word) })
}

func namesFlag(project argsProject, text string) bool {
	return slices.ContainsFunc(project.removedFlags, func(flag string) bool { return strings.Contains(text, flag) })
}

// written reports a string anywhere under node, keys included.
func written(node any, match func(string) bool) bool {
	switch value := node.(type) {
	case string:
		return match(value)
	case []any:
		return slices.ContainsFunc(value, func(item any) bool { return written(item, match) })
	case map[string]any:
		for key, item := range value {
			if match(key) || written(item, match) {
				return true
			}
		}
	}
	return false
}

// builtinGroups are the Kubernetes API groups; a kind of one of them creates
// no pod beyond the pod specs it holds, which are read.
var builtinGroups = []string{
	"admissionregistration.k8s.io", "apiextensions.k8s.io", "apiregistration.k8s.io", "apps", "authentication.k8s.io",
	"authorization.k8s.io", "autoscaling", "batch", "certificates.k8s.io", "coordination.k8s.io", "discovery.k8s.io",
	"events.k8s.io", "extensions", "flowcontrol.apiserver.k8s.io", "networking.k8s.io", "node.k8s.io", "policy",
	"rbac.authorization.k8s.io", "scheduling.k8s.io", "storage.k8s.io",
}

// inertKinds are custom resources that, by their own API, create no workload
// of a project read here: monitoring selectors and rules, certificates, and
// the Prometheus operator's servers, whose Thanos sidecar is neither receive
// nor store (containers and flags written in them are still read).
var inertKinds = map[string][]string{
	"cert-manager.io":       {"Certificate", "ClusterIssuer", "Issuer"},
	"monitoring.coreos.com": {"Alertmanager", "AlertmanagerConfig", "PodMonitor", "Probe", "Prometheus", "PrometheusAgent", "PrometheusRule", "ScrapeConfig", "ServiceMonitor"},
}

// mayGenerate reports a custom resource that may create workloads that are not
// in the manifests. Every custom resource may, unless its kind is one that
// cannot.
func mayGenerate(document intake.Document) bool {
	group, _, grouped := strings.Cut(document.APIVersion, "/")
	return grouped && !slices.Contains(builtinGroups, group) && !slices.Contains(inertKinds[group], document.Kind)
}

// knownImage reports an image the image table names as some project's.
func knownImage(reference string, now time.Time) bool {
	return reference != "" && imageidentity.Match(normalizeReference(reference), now).Kind == imageidentity.KindMatched
}
