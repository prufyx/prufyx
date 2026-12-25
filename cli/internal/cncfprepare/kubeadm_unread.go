// SPDX-License-Identifier: AGPL-3.0-only

package cncfprepare

import (
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

// This file names the fields of a kubeadm ClusterConfiguration that carry
// settings and that no rule reads. A field is only ever named: nothing under it
// (no flag, variable or value) leaves this file.

// KubeadmUnreadSetting is one such field and the program it configures.
type KubeadmUnreadSetting struct {
	Field     string
	Component string
}

var kubeadmUnreadFields = []KubeadmUnreadSetting{
	{"etcd.local.extraArgs", "etcd"},
	{"etcd.local.extraEnvs", "etcd"},
	{"apiServer.extraEnvs", K8sScopeAPIServer},
	{"controllerManager.extraEnvs", K8sScopeControllerManager},
	{"scheduler.extraEnvs", K8sScopeScheduler},
}

// KubeadmUnreadSettings returns the unread fields that a ClusterConfiguration
// sets, in a fixed order.
func KubeadmUnreadSettings(clusterConfiguration map[string]any) []KubeadmUnreadSetting {
	var set []KubeadmUnreadSetting
	for _, field := range kubeadmUnreadFields {
		if kubeadmFieldSet(clusterConfiguration, strings.Split(field.Field, ".")) {
			set = append(set, field)
		}
	}
	return set
}

// kubeadmFieldSet reports whether value holds something at the path. It fails
// closed: a key is matched in any letter case, and something other than an
// object on the way counts as set. A null, an absent key, and an empty object,
// list or text do not.
func kubeadmFieldSet(value any, path []string) bool {
	switch typed := value.(type) {
	case nil:
		return false
	case map[string]any:
		if len(path) == 0 {
			return len(typed) > 0
		}
		for key, child := range typed {
			if strings.EqualFold(key, path[0]) && kubeadmFieldSet(child, path[1:]) {
				return true
			}
		}
		return false
	case []any:
		return len(typed) > 0
	case string:
		return typed != ""
	default:
		return true
	}
}

// kubeadmUnreadIn returns the unread fields of every ClusterConfiguration in
// the documents, at any depth: a document of its own, an item of a list, the
// clusterConfiguration of a Cluster API object, or the text a ConfigMap holds
// (a "${" variable in it does not hide the field). It reads whatever the
// routing refuses, so a refusal never hides a name. A field may be returned
// more than once.
func kubeadmUnreadIn(documents []any) []KubeadmUnreadSetting {
	var set []KubeadmUnreadSetting
	var walk func(value any)
	walk = func(value any) {
		switch typed := value.(type) {
		case []any:
			for _, child := range typed {
				walk(child)
			}
		case map[string]any:
			api, kind, ok := kubernetesGVK(typed)
			if group, _, _ := strings.Cut(api, "/"); ok && group == "kubeadm.k8s.io" && kind == "ClusterConfiguration" {
				set = append(set, KubeadmUnreadSettings(typed)...)
			}
			if ok && kind == "ConfigMap" {
				data, _ := typed["data"].(map[string]any)
				if text, isText := data["ClusterConfiguration"].(string); isText {
					if embedded, err := intake.DecodeDocuments([]byte(text)); err == nil {
						walk(embedded)
					}
				}
			}
			for key, child := range typed {
				if section, isMap := child.(map[string]any); isMap && key == "clusterConfiguration" {
					set = append(set, KubeadmUnreadSettings(section)...)
				}
				walk(child)
			}
		}
	}
	walk(documents)
	return set
}
