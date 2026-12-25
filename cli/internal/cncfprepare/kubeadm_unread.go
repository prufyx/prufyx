// SPDX-License-Identifier: AGPL-3.0-only

package cncfprepare

import "strings"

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
// object on the way counts as set. Only a null, empty or absent value does not.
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
		return len(path) > 0 || len(typed) > 0
	case string:
		return len(path) > 0 || typed != ""
	default:
		return true
	}
}

// kubeadmUnreadIn returns the unread fields of the ClusterConfiguration
// documents, including one held in a ConfigMap. It reads every document, so a
// document that cannot be routed never hides a later one.
func kubeadmUnreadIn(documents []any) []KubeadmUnreadSetting {
	var set []KubeadmUnreadSetting
	for _, document := range documents {
		object, ok := document.(map[string]any)
		if !ok {
			continue
		}
		api, kind, ok := kubernetesGVK(object)
		if ok && api == "v1" && kind == "ConfigMap" {
			if object, ok = k8sConfigMapDocument(object, "ClusterConfiguration"); !ok {
				continue
			}
			api, kind, ok = kubernetesGVK(object)
		}
		if group, _, _ := strings.Cut(api, "/"); ok && group == "kubeadm.k8s.io" && kind == "ClusterConfiguration" {
			set = append(set, KubeadmUnreadSettings(object)...)
		}
	}
	return set
}
