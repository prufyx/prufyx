// SPDX-License-Identifier: AGPL-3.0-only

package fixedfields

import (
	"slices"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

// The reader keeps a rendered document that holds braces or `${` inside a
// string. In a field this package compares, such a string is not a value: two
// equal ones prove no equality and two different ones no change. Such a field
// is named, and no finding is given for its object.

// comparedMembers lists, per kind, the fields whose value decides an answer.
// A kind whose every spec member can decide it has "spec", less the members
// that may change.
var comparedMembers = map[string][]place{
	"apps/Deployment":  {at("spec", "selector")},
	"apps/DaemonSet":   {at("spec", "selector")},
	"apps/ReplicaSet":  {at("spec", "selector")},
	"apps/StatefulSet": {at("spec")},
	"batch/Job": {at("spec", "selector"), at("spec", "completions"), at("spec", "parallelism"),
		at("spec", "completionMode"), at("spec", "podFailurePolicy"), at("spec", "backoffLimitPerIndex"),
		at("spec", "managedBy"), at("spec", "successPolicy"), at("spec", "ttlSecondsAfterFinished")},
	"/Service": {at("spec", "type"), at("spec", "clusterIP"), at("spec", "clusterIPs"), at("spec", "ipFamilies"),
		at("spec", "ipFamilyPolicy"), at("spec", "loadBalancerClass"), at("spec", "externalTrafficPolicy"),
		at("spec", "healthCheckNodePort")},
	"/PersistentVolume":                             {at("spec")},
	"/PersistentVolumeClaim":                        {at("spec"), at("metadata", "annotations", storageClassAnnotation)},
	"/Pod":                                          {at("spec")},
	"/Secret":                                       {at("type"), at("immutable")},
	"/ConfigMap":                                    {at("immutable")},
	"storage.k8s.io/StorageClass":                   {at("parameters"), at("provisioner"), at("reclaimPolicy"), at("volumeBindingMode")},
	"storage.k8s.io/CSIDriver":                      {at("spec")},
	"networking.k8s.io/IngressClass":                {at("spec", "controller")},
	"rbac.authorization.k8s.io/RoleBinding":         {at("roleRef")},
	"rbac.authorization.k8s.io/ClusterRoleBinding":  {at("roleRef")},
	"scheduling.k8s.io/PriorityClass":               {at("value"), at("preemptionPolicy")},
	"apiextensions.k8s.io/CustomResourceDefinition": {at("spec", "group"), at("spec", "names"), at("spec", "scope")},
}

// mutableMembers are the spec members that may change, of the kinds listed
// with their whole spec.
var mutableMembers = map[string][]string{
	"apps/StatefulSet": {"template", "updateStrategy"},
}

// everyObject lists what decides an answer in an object of any kind.
var everyObject = []place{
	at("metadata", "uid"),
	at("metadata", "annotations", "argocd.argoproj.io/sync-options"),
	at("metadata", "annotations", "kustomize.toolkit.fluxcd.io/force"),
}

// holdsText reports whether the field at path, or what stands where one of its
// parents would, holds template text.
func holdsText(value any, path place) bool {
	for _, element := range path {
		object, ok := value.(map[string]any)
		if !ok {
			break
		}
		value, ok = object[element.(string)]
		if !ok {
			return false
		}
	}
	return mentions(value, "{{") || mentions(value, "${")
}

// templated returns the compared fields that hold template text in one of the
// documents.
func templated(kind string, documents ...intake.Document) []place {
	paths := append(slices.Clip(everyObject), comparedMembers[kind]...)
	for _, document := range documents {
		// The payload of an immutable ConfigMap is fixed.
		if kind == "/ConfigMap" && get(document, at("immutable")) == true {
			paths = append(paths, at("data"), at("binaryData"))
			break
		}
	}
	var out []place
	held := map[string]bool{}
	add := func(path place) {
		if !held[path.String()] {
			held[path.String()] = true
			out = append(out, path)
		}
	}
	for _, path := range paths {
		for _, document := range documents {
			if !holdsText(document.Value, path) {
				continue
			}
			// A whole spec is named by the members that hold the text.
			spec, ok := document.Value["spec"].(map[string]any)
			if len(path) != 1 || path[0] != "spec" || !ok {
				add(path)
				continue
			}
			names := make([]string, 0, len(spec))
			for name := range spec {
				names = append(names, name)
			}
			slices.Sort(names)
			for _, name := range names {
				if !slices.Contains(mutableMembers[kind], name) && holdsText(spec, at(name)) {
					add(at("spec", name))
				}
			}
		}
	}
	return out
}

// dropTemplated names the compared fields of the object that hold template
// text and takes back the findings of the object, the first of which is at
// index from: what decides one field can stand in another.
func (p *pair) dropTemplated(second *intake.Document, from int) {
	documents := []intake.Document{p.old, p.next}
	if second != nil {
		documents = append(documents, *second)
	}
	paths := templated(pairingGroup(p.next.APIVersion, p.next.Kind)+"/"+p.next.Kind, documents...)
	if len(paths) == 0 {
		return
	}
	for _, path := range paths {
		p.gap(path, "", TemplateText)
	}
	for _, finding := range p.result.Findings[from:] {
		p.result.NotChecked = append(p.result.NotChecked, Gap{Object: finding.Object, Path: finding.Path, Rule: finding.Rule, Reason: TemplateText})
	}
	p.result.Findings = p.result.Findings[:from]
}
