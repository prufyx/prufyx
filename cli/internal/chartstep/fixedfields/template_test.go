// SPDX-License-Identifier: AGPL-3.0-only

package fixedfields

import (
	"slices"
	"testing"
)

// A fixed field that holds template text is named as not compared, on either
// side, and gives no finding.
func TestTemplateTextInFixedFields(t *testing.T) {
	const reason = Reason("TEMPLATE_TEXT")
	for name, tc := range map[string]struct {
		old, next, path string
	}{
		"selector, equal":      {deployment(`"${A}"`), deployment(`"${A}"`), "spec.selector"},
		"selector, new side":   {deployment("a"), deployment(`"{{ x }}"`), "spec.selector"},
		"plain half value":     {deployment("a"), deployment(`a-{{ .x }}`), "spec.selector"},
		"spec as text":         {obj("apps/v1", "Deployment", "web", `spec: "{{ x }}"`+"\n"), deployment("a"), "spec.selector"},
		"service address":      {service("  clusterIP: 10.0.0.1\n"), service(`  clusterIP: "${IP}"` + "\n"), "spec.clusterIP"},
		"service type":         {service(`  type: "${T}"` + "\n"), service("  type: ClusterIP\n"), "spec.type"},
		"volume claim":         {pvc(`  storageClassName: "${SC}"` + "\n"), pvc(`  storageClassName: "${SC}"` + "\n"), "spec.storageClassName"},
		"role reference":       {obj("rbac.authorization.k8s.io/v1", "RoleBinding", "r", `roleRef: {name: "${R}"}`+"\n"), obj("rbac.authorization.k8s.io/v1", "RoleBinding", "r", "roleRef: {name: a}\n"), "roleRef"},
		"immutable config map": {obj("v1", "ConfigMap", "c", "immutable: true\ndata:\n  a: \"${A}\"\n"), obj("v1", "ConfigMap", "c", "immutable: true\ndata:\n  a: b\n"), "data"},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := Compare(Input{Old: []byte(tc.old), OldAgain: []byte(tc.old), New: []byte(tc.next), Target: "1.33", RenderedFor: "1.33"})
			if err != nil {
				t.Fatal(err)
			}
			if len(r.Findings) != 0 {
				t.Errorf("findings: %+v", r.Findings)
			}
			if !slices.ContainsFunc(r.NotChecked, func(g Gap) bool { return g.Reason == reason && g.Path == tc.path }) {
				t.Errorf("not named: %+v", r.NotChecked)
			}
		})
	}
}

// Text in a field that may change leaves nothing open.
func TestTemplateTextElsewhere(t *testing.T) {
	for name, doc := range map[string]string{
		"dashboard":  obj("v1", "ConfigMap", "c", "data:\n  a: |\n    ${datasource} {{pod}}\n"),
		"annotation": obj("apps/v1", "Deployment", "d", "spec:\n  template:\n    metadata:\n      annotations:\n        a: \"{{ x }}\"\n"),
	} {
		r, err := Compare(Input{Old: []byte(doc), OldAgain: []byte(doc), New: []byte(doc), Target: "1.33", RenderedFor: "1.33"})
		if err != nil || len(r.NotChecked) != 0 || len(r.Checked) != 1 {
			t.Errorf("%s: %v %+v", name, err, r)
		}
	}
}
