// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// This file names the things in the manifests, other than API versions, that a
// Kubernetes release removed. It decides nothing: each one is a gap, so the
// answer can never pass over it. No rule, no knowledge revision and no patch
// version takes part.
//
// Sources, read 2026-12-24:
//   - volume types and their removal versions, section "Removed volume types":
//     https://github.com/kubernetes/website/blob/main/content/en/docs/reference/storage/volume-types.md
//     (gitRepo: CHANGELOG-1.33, "Disabled git-repo volume plugin by default");
//   - insecure kube-apiserver flags and dockershim, 1.24:
//     https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.24.md
//   - PodSecurityPolicy admission plugin, 1.25:
//     https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.25.md
//   - SecurityContextDeny admission plugin, 1.30:
//     https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.30.md
//   - gitRepo disabled by default, 1.33:
//     https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.33.md

type removedWhen struct {
	minor uint64 // Kubernetes 1.<minor>
	// crossingOnly: a cluster already at or past the release runs with the
	// replacement (a CSI driver, another Docker provider), so only the upgrade
	// that crosses the release asks about it. Otherwise any target at or past
	// the release does.
	crossingOnly bool
	key          scanreport.GapKey
}

// removedVolumeSources are the volume source fields of a Pod volume or a
// PersistentVolume whose in-tree driver was removed or disabled.
var removedVolumeSources = map[string]removedWhen{
	// No longer work at all.
	"photonPersistentDisk": {minor: 16, key: scanreport.GapRemovedVolume},
	"scaleIO":              {minor: 22, key: scanreport.GapRemovedVolume},
	"flocker":              {minor: 25, key: scanreport.GapRemovedVolume},
	"quobyte":              {minor: 25, key: scanreport.GapRemovedVolume},
	"storageos":            {minor: 25, key: scanreport.GapRemovedVolume},
	"glusterfs":            {minor: 26, key: scanreport.GapRemovedVolume},
	"cephfs":               {minor: 31, key: scanreport.GapRemovedVolume},
	"rbd":                  {minor: 31, key: scanreport.GapRemovedVolume},
	"gitRepo":              {minor: 33, key: scanreport.GapRemovedGitRepo},
	// Redirected to a CSI driver that the scan cannot see.
	"cinder":               {minor: 26, crossingOnly: true, key: scanreport.GapRedirectedDriver},
	"awsElasticBlockStore": {minor: 27, crossingOnly: true, key: scanreport.GapRedirectedDriver},
	"azureDisk":            {minor: 27, crossingOnly: true, key: scanreport.GapRedirectedDriver},
	"gcePersistentDisk":    {minor: 28, crossingOnly: true, key: scanreport.GapRedirectedDriver},
	"azureFile":            {minor: 30, crossingOnly: true, key: scanreport.GapRedirectedDriver},
	"vsphereVolume":        {minor: 30, crossingOnly: true, key: scanreport.GapRedirectedDriver},
	"portworxVolume":       {minor: 36, crossingOnly: true, key: scanreport.GapRedirectedDriver},
}

// removedProvisioners are the StorageClass provisioner names of the same
// in-tree drivers, each with its volume source.
var removedProvisioners = map[string]string{
	"kubernetes.io/photon-pd":       "photonPersistentDisk",
	"kubernetes.io/scaleio":         "scaleIO",
	"kubernetes.io/quobyte":         "quobyte",
	"kubernetes.io/storageos":       "storageos",
	"kubernetes.io/glusterfs":       "glusterfs",
	"kubernetes.io/rbd":             "rbd",
	"kubernetes.io/cinder":          "cinder",
	"kubernetes.io/aws-ebs":         "awsElasticBlockStore",
	"kubernetes.io/azure-disk":      "azureDisk",
	"kubernetes.io/gce-pd":          "gcePersistentDisk",
	"kubernetes.io/azure-file":      "azureFile",
	"kubernetes.io/vsphere-volume":  "vsphereVolume",
	"kubernetes.io/portworx-volume": "portworxVolume",
}

var (
	removedAdmissionPlugins = map[string]removedWhen{
		"PodSecurityPolicy":   {minor: 25, key: scanreport.GapRemovedAdmissionPlugin},
		"SecurityContextDeny": {minor: 30, key: scanreport.GapRemovedAdmissionPlugin},
	}
	removedServerFlags = map[string]removedWhen{
		"insecure-port":         {minor: 24, key: scanreport.GapRemovedServerFlag},
		"insecure-bind-address": {minor: 24, key: scanreport.GapRemovedServerFlag},
	}
	dockerSocket    = removedWhen{minor: 24, crossingOnly: true, key: scanreport.GapRemovedDockerSocket}
	unreadPluginSet = removedWhen{minor: 25, key: scanreport.GapRemovedPluginsUnread}
)

var admissionPluginFlags = []string{"enable-admission-plugins", "disable-admission-plugins", "admission-control"}

// removedUse is one use of a removed thing in one document.
type removedUse struct {
	what  string
	field string
	when  removedWhen
}

// removedThingGaps adds one gap for each removed thing the manifests use and
// the target release no longer has. It names the first object that uses it and
// counts the others. It never removes or changes anything else in the report.
func (r *kubernetesRun) removedThingGaps(from, to string, redact bool) {
	toMajor, toMinor, ok := majorMinor(to)
	if !ok {
		return // no target line: the path already has a gap of its own
	}
	fromMajor, fromMinor, fromOK := majorMinor(from)
	applies := func(when removedWhen) bool {
		if toMajor == 1 && toMinor < when.minor || toMajor < 1 {
			return false
		}
		return !when.crossingOnly || !fromOK || fromMajor < 1 || fromMajor == 1 && fromMinor < when.minor
	}
	type found struct {
		use    removedUse
		source intake.Source
		kind   string
		count  int
	}
	seen := map[string]*found{}
	var order []string
	for _, document := range r.workspace.Documents {
		counted := map[string]bool{}
		for _, use := range removedUses(document.Kind, document.Value) {
			id := string(use.when.key) + "\x00" + use.what
			if !applies(use.when) || counted[id] {
				continue
			}
			counted[id] = true
			if existing := seen[id]; existing != nil {
				existing.count++
				continue
			}
			seen[id] = &found{use: use, source: document.Source, kind: document.Kind, count: 1}
			order = append(order, id)
		}
	}
	slices.Sort(order)
	for _, id := range order {
		f := seen[id]
		more := ""
		if f.count > 1 {
			more = " (and " + strconv.Itoa(f.count-1) + " more objects)"
		}
		r.report.Gaps = append(r.report.Gaps, removedGap(f.use, f.kind, f.source, more, redact))
	}
}

// removedGap words one gap. A kind or a path too long for the text is cut, the
// path from the left, so the file name survives.
func removedGap(use removedUse, kind string, source intake.Source, more string, redact bool) scanreport.Gap {
	if len(kind) > 40 {
		kind = kind[:40]
	}
	file := source.Display
	if redact {
		file = scanreport.RedactShort(file)
	}
	if runes := []rune(file); len(runes) > 48 {
		file = "..." + string(runes[len(runes)-45:])
	}
	place := strconv.Quote(file)
	if source.Line > 0 {
		place += " line " + strconv.Itoa(source.Line)
	}
	release := "1." + strconv.FormatUint(use.when.minor, 10)
	return scanreport.NewGap(kubernetesSlug, nil, use.when.key, kind, use.field, place, use.what, release, more)
}

// removedUses finds every use of a removed thing in one document, at any
// depth, so that every pod template, List item and embedded specification is
// read, whatever kind holds it.
func removedUses(kind string, document map[string]any) []removedUse {
	var uses []removedUse
	volume := func(source string, field string) {
		uses = append(uses, removedUse{what: source, field: field, when: removedVolumeSources[source]})
	}
	socket := func(hostPath any, field string) {
		object, _ := hostPath.(map[string]any)
		if text, _ := object["path"].(string); isDockerSocket(text) {
			uses = append(uses, removedUse{what: "a Docker socket of the node", field: field, when: dockerSocket})
		}
	}
	switch kind {
	case "PersistentVolume":
		spec, _ := document["spec"].(map[string]any)
		for source := range removedVolumeSources {
			if value, ok := spec[source]; ok && value != nil {
				volume(source, "spec."+source)
			}
		}
		socket(spec["hostPath"], "spec.hostPath.path")
		socket(spec["local"], "spec.local.path")
	case "StorageClass":
		if name, _ := document["provisioner"].(string); removedProvisioners[name] != "" {
			volume(removedProvisioners[name], "provisioner")
		}
	case "ClusterConfiguration":
		server, _ := document["apiServer"].(map[string]any)
		uses = append(uses, removedArgumentUses(extraArgTokens(server["extraArgs"]), "apiServer.extraArgs")...)
	}
	var walk func(value any, depth int)
	walk = func(value any, depth int) {
		if depth > maxWalkDepth {
			return
		}
		switch typed := value.(type) {
		case map[string]any:
			if tokens := append(argumentTokens(typed["command"]), argumentTokens(typed["args"])...); len(tokens) > 0 {
				uses = append(uses, removedArgumentUses(tokens, "command/args")...)
			}
			for key, child := range typed {
				// volumes, and the lists custom resources name after it
				// (extraVolumes, additionalVolumes).
				if items, ok := child.([]any); ok && strings.HasSuffix(strings.ToLower(key), "volumes") {
					for _, item := range items {
						entry, _ := item.(map[string]any)
						for source := range removedVolumeSources {
							if value, ok := entry[source]; ok && value != nil {
								volume(source, "volumes[]."+source)
							}
						}
						socket(entry["hostPath"], "volumes[].hostPath.path")
					}
				}
				walk(child, depth+1)
			}
		case []any:
			for _, child := range typed {
				walk(child, depth+1)
			}
		}
	}
	walk(document, 0)
	// Map order must not reach the report.
	slices.SortFunc(uses, func(a, b removedUse) int {
		if c := strings.Compare(a.what, b.what); c != 0 {
			return c
		}
		return strings.Compare(a.field, b.field)
	})
	return uses
}

// maxWalkDepth is far above the depth intake accepts.
const maxWalkDepth = 256

// isDockerSocket reports a host path that names the Docker or dockershim
// socket, or their Windows named pipes.
func isDockerSocket(value string) bool {
	if value == "" {
		return false
	}
	clean := path.Clean(strings.ReplaceAll(value, `\`, "/"))
	switch path.Base(clean) {
	case "docker.sock", "dockershim.sock":
		return true
	case "docker_engine", "dockershim":
		return strings.Contains(clean, "/pipe/")
	}
	return false
}

// argumentTokens splits a command or args value into words. A word holding a
// whole shell command line is split too, so "sh -c '...'" is read.
func argumentTokens(value any) []string {
	var tokens []string
	add := func(text string) {
		for _, word := range strings.Fields(text) {
			tokens = append(tokens, strings.Trim(word, `"';`))
		}
	}
	switch typed := value.(type) {
	case string:
		add(typed)
	case []any:
		for _, item := range typed {
			if text, ok := item.(string); ok {
				add(text)
			}
		}
	}
	return tokens
}

// extraArgTokens writes kubeadm extraArgs, in the map form or the list form,
// as --name=value tokens.
func extraArgTokens(value any) []string {
	var tokens []string
	add := func(name string, raw any) {
		text, ok := raw.(string)
		if !ok {
			tokens = append(tokens, "--"+name)
			return
		}
		tokens = append(tokens, "--"+name+"="+strings.ReplaceAll(text, " ", ""))
	}
	switch typed := value.(type) {
	case map[string]any:
		for name, raw := range typed {
			add(name, raw)
		}
	case []any:
		for _, item := range typed {
			entry, _ := item.(map[string]any)
			if name, _ := entry["name"].(string); name != "" {
				add(name, entry["value"])
			}
		}
	}
	return tokens
}

// removedArgumentUses reads long options, "--name=value" or "--name value". An
// underscore in a name is read as a dash, as Kubernetes components read it.
func removedArgumentUses(tokens []string, field string) []removedUse {
	var uses []removedUse
	for index, token := range tokens {
		if !strings.HasPrefix(token, "--") {
			continue
		}
		name, value, attached := strings.Cut(token[2:], "=")
		name = strings.ReplaceAll(name, "_", "-")
		if when, removed := removedServerFlags[name]; removed {
			uses = append(uses, removedUse{what: "--" + name, field: field, when: when})
		}
		if !slices.Contains(admissionPluginFlags, name) {
			continue
		}
		if !attached && index+1 < len(tokens) && !strings.HasPrefix(tokens[index+1], "-") {
			value = tokens[index+1]
		}
		// A shell or Kubernetes variable: which plugins it names is unknown.
		if strings.Contains(value, "$") {
			uses = append(uses, removedUse{what: "--" + name, field: field, when: unreadPluginSet})
		}
		for _, entry := range strings.Split(value, ",") {
			plugin := strings.Trim(entry, ` "'`)
			if when, removed := removedAdmissionPlugins[plugin]; removed {
				uses = append(uses, removedUse{what: "admission plugin " + plugin, field: field, when: when})
			}
		}
	}
	return uses
}
