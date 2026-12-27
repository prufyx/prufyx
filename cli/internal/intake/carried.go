// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/validation"
)

// This file notes configuration of nodes and components that stands where it is
// not read: in the text of a file that is not a manifest (Terraform, cloud-init,
// a script) or of a document that is not a Kubernetes object. Nothing of it is
// read as settings: it can only keep an answer open.

var (
	// nodeTextRE finds the keys and the paths of a k3s or RKE2 configuration.
	// A disable key counts only where it is written as a key: the words alone
	// are options of other programs too.
	nodeTextRE = regexp.MustCompile(`(?m)\b(?:kube-apiserver|kube-controller-manager|kube-scheduler|kubelet|kube-proxy)-arg\b` +
		`|^[ \t]*disable-(?:apiserver|controller-manager|scheduler|kube-proxy|agent)[ \t]*[:=]` +
		`|\betc/rancher/(?:k3s|rke2)/config\.yaml`)
	// componentAPIRE finds the API groups of the component configurations.
	componentAPIRE = regexp.MustCompile(`\bkubeadm\.k8s\.io\b|\b(?:kubelet|kubeproxy|kubescheduler|kubecontrollermanager)\.config\.k8s\.io\b`)
	// clusterWordRE finds the kind that names the image registry of kubeadm.
	clusterWordRE = regexp.MustCompile(`\bClusterConfiguration\b`)
	// explicitNullRE finds a key that is written with a null. In a merge patch
	// that removes the key; an empty value is not matched.
	explicitNullRE = regexp.MustCompile(`(?m)(?:^[ \t]*(?:- )?|[{,][ \t]*)["']?([A-Za-z0-9_-]+)["']?[ \t]*:[ \t]*(?:null|Null|NULL|~)[ \t]*(?:$|[,}#\r])`)
)

// NamesNodeSettings reports whether text carries keys or paths of a k3s or RKE2
// configuration.
func NamesNodeSettings(text string) bool { return nodeTextRE.MatchString(text) }

// NamesComponentAPI reports whether text carries the API group of a component
// configuration.
func NamesComponentAPI(text string) bool { return componentAPIRE.MatchString(text) }

// explicitNulls are the keys that raw writes with a null.
func explicitNulls(raw []byte) map[string]bool {
	var out map[string]bool
	for _, match := range explicitNullRE.FindAllSubmatch(raw, -1) {
		if out == nil {
			out = map[string]bool{}
		}
		out[string(match[1])] = true
	}
	return out
}

// identified reports a mapping that names an apiVersion or a kind.
func identified(value any) bool {
	object, _ := value.(map[string]any)
	_, api := object["apiVersion"]
	_, kind := object["kind"]
	return api || kind
}

// eachString calls visit on every string value, not on keys.
func eachString(value any, visit func(string)) {
	switch typed := value.(type) {
	case string:
		visit(typed)
	case map[string]any:
		for _, child := range typed {
			eachString(child, visit)
		}
	case []any:
		for _, child := range typed {
			eachString(child, visit)
		}
	}
}

// noteCarried records a file whose text writes node or component configuration
// that is not read.
func (w *Workspace) noteCarried(source Source, texts []string) {
	var node, component, cluster bool
	for _, text := range texts {
		node = node || nodeTextRE.MatchString(text)
		component = component || componentAPIRE.MatchString(text)
		cluster = cluster || clusterWordRE.MatchString(text)
	}
	if !node && !component {
		return
	}
	w.CarriedConfigs = append(w.CarriedConfigs, source)
	if node {
		w.UnreadNodes = append(w.UnreadNodes, source)
	}
	if component && cluster {
		w.UnreadClusters = append(w.UnreadClusters, source)
	}
}

// noteUnreadCluster records a file with a templated document that may be a
// kubeadm cluster configuration, so which registry it names is not known.
func (w *Workspace) noteUnreadCluster(source Source, raw []byte) {
	if !clusterWordRE.Match(raw) {
		return
	}
	for _, omission := range w.Omissions {
		if omission.Reason != ReasonTemplated {
			continue
		}
		switch omission.Kind {
		case "", "ClusterConfiguration", "ConfigMap":
			w.UnreadClusters = append(w.UnreadClusters, source)
			return
		}
	}
}

// carriesText reports a file that is not read as a manifest and whose text is
// searched: Terraform, cloud-init user data, scripts and templates.
func carriesText(name string) bool {
	lower := strings.ToLower(name)
	switch filepath.Ext(lower) {
	case ".tf", ".tfvars", ".hcl", ".cfg", ".sh":
		return true
	}
	switch lower {
	case "user-data", "userdata", "cloud-config", "cloud-init":
		return true
	}
	return mayBeNodeConfig(lower, ReasonNotManifestName)
}

// search looks through a file that is left unread. One that cannot be read
// whole is taken to carry such configuration.
func (o *opener) search(dir *os.File, name, display string) {
	source := Source{Display: display, Item: -1}
	var raw []byte
	file, err := validation.OpenEntryFile(dir, name)
	if err == nil {
		defer file.Close()
		raw, err = io.ReadAll(io.LimitReader(file, o.limits.FileBytes+1))
	}
	if err != nil || int64(len(raw)) > o.limits.FileBytes {
		o.out.CarriedConfigs = append(o.out.CarriedConfigs, source)
		o.out.UnreadNodes = append(o.out.UnreadNodes, source)
		return
	}
	o.out.noteCarried(source, []string{string(raw)})
}
