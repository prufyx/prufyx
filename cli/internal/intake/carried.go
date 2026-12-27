// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/validation"
)

// This file notes configuration of nodes and components that stands where it is
// not read: in the text of a file that is not a manifest (Terraform, Nix,
// cloud-init, a script) or of a document that is not a Kubernetes object.
// Nothing of it is read as settings: it can only keep an answer open.

var (
	// nodeTextRE finds the keys and the paths of a k3s or RKE2 configuration.
	// A disable key counts only where it is written as a key: the words alone
	// are options of other programs too.
	nodeTextRE = regexp.MustCompile(`(?m)\b(?:kube-apiserver|kube-controller-manager|kube-scheduler|kubelet|kube-proxy)-arg\b` +
		`|(?:^|[{,])[ \t]*["']?disable-(?:apiserver|controller-manager|scheduler|kube-proxy|agent)["']?[ \t]*[:=]` +
		`|\betc/rancher/(?:k3s|rke2)/config\.yaml`)
	// componentAPIRE finds the API groups of the component configurations.
	componentAPIRE = regexp.MustCompile(`\bkubeadm\.k8s\.io\b|\b(?:kubelet|kubeproxy|kubescheduler|kubecontrollermanager)\.config\.k8s\.io\b`)
	// clusterWordRE finds the kind that names the image registry of kubeadm.
	clusterWordRE = regexp.MustCompile(`\bClusterConfiguration\b`)
	// clusterSectionRE also finds the section of that name in a Cluster API
	// object.
	clusterSectionRE = regexp.MustCompile(`\b[cC]lusterConfiguration\b`)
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

// eachString calls visit on every string value, and on every key below the top
// written as "key:". The keys at the top are those of a node file itself, which
// retainNodeConfig reads.
func eachString(value any, depth int, visit func(string)) {
	switch typed := value.(type) {
	case string:
		visit(typed)
	case map[string]any:
		for key, child := range typed {
			if depth > 0 {
				visit(key + ":")
			}
			eachString(child, depth+1, visit)
		}
	case []any:
		for _, child := range typed {
			eachString(child, depth+1, visit)
		}
	}
}

// noteNode records a file that may carry the settings of a node and was not
// read: it is named as configuration that is not read, and holds a block.
func (w *Workspace) noteNode(source Source) {
	w.CarriedConfigs = append(w.CarriedConfigs, source)
	w.UnreadNodes = append(w.UnreadNodes, source)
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
	if node {
		w.noteNode(source)
	} else {
		w.CarriedConfigs = append(w.CarriedConfigs, source)
	}
	if component && cluster {
		w.UnreadClusters = append(w.UnreadClusters, source)
	}
}

// noteUnreadCluster records a file with a templated document that may be or
// hold a kubeadm cluster configuration, so which registry it names is not
// known. A Cluster API object of kubeadm may take the section from its values,
// so it counts without the word.
func (w *Workspace) noteUnreadCluster(source Source, raw []byte) {
	named := clusterSectionRE.Match(raw)
	for _, omission := range w.Omissions {
		if omission.Reason != ReasonTemplated {
			continue
		}
		may := false
		switch omission.Kind {
		case "KubeadmControlPlane", "KubeadmControlPlaneTemplate", "KubeadmConfig", "KubeadmConfigTemplate":
			may = true
		case "", "ClusterConfiguration", "ConfigMap", "List", "HelmRelease", "Kustomization", "Application":
			may = named
		}
		if may {
			w.UnreadClusters = append(w.UnreadClusters, source)
			return
		}
	}
}

// carriesText reports a file that is not read as a manifest and whose text is
// searched: Terraform, Nix, cloud-init user data, scripts and templates.
func carriesText(name string) bool {
	lower := strings.ToLower(name)
	switch filepath.Ext(lower) {
	case ".tf", ".tfvars", ".hcl", ".cfg", ".sh", ".nix":
		return true
	}
	switch lower {
	case "user-data", "userdata", "cloud-config", "cloud-init":
		return true
	}
	return mayBeNodeConfig(lower, ReasonNotManifestName)
}

// Bounds of the searched files over one Open call, apart from those of the
// manifests; a lower Limits lowers them.
const (
	maxSearchedFiles       = 1024
	maxSearchedBytes int64 = 32 << 20
)

// search looks through a file that is left unread. Its bytes are part of the
// input digest. One that the permission policy of the manifests would refuse,
// that cannot be read whole, or is past a bound, is not used and is taken to
// carry such configuration: a file that is not a manifest refuses no input.
// One whose text holds a mark of a template, a comment included, is not read
// whole either: it is taken to carry such configuration, and its omission says
// so (ReasonTemplated). The returned reason is that of the omission.
func (o *opener) search(dir *os.File, name, display string) Reason {
	source := Source{Display: display, Item: -1}
	held := func() {
		o.out.CarriedConfigs = append(o.out.CarriedConfigs, source)
		o.out.UnreadNodes = append(o.out.UnreadNodes, source)
		o.out.UnreadClusters = append(o.out.UnreadClusters, source)
	}
	maxFiles, maxBytes := min(maxSearchedFiles, o.limits.Files), min(maxSearchedBytes, o.limits.TotalBytes)
	if len(o.searched) >= maxFiles || o.searchedBytes >= maxBytes {
		held()
		return ReasonNotManifestName
	}
	file, err := validation.OpenEntryFile(dir, name)
	if err != nil {
		held()
		return ReasonNotManifestName
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		held()
		return ReasonNotManifestName
	}
	if _, err := permit(o.opts.Permissions, info, display); err != nil {
		held()
		return ReasonNotManifestName
	}
	bound := min(o.limits.FileBytes, maxBytes-o.searchedBytes)
	raw, err := io.ReadAll(io.LimitReader(file, bound+1))
	o.searchedBytes += int64(len(raw))
	if err != nil || int64(len(raw)) > bound {
		held()
		return ReasonNotManifestName
	}
	sum := sha256.Sum256(raw)
	o.searched = append(o.searched, "sha256:"+hex.EncodeToString(sum[:]))
	if renderMarkRE.Match(raw) {
		held()
		return ReasonTemplated
	}
	o.out.noteCarried(source, []string{string(raw)})
	return ReasonNotManifestName
}
