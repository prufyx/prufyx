// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// The name of a list entry is printed for the lists of a written closed list
// only. These tests plant a made-up word as the name of an entry of every other
// list: MARK is a field of the entry that changes.
func unnamedEntries() map[string]func(entries string) string {
	pod := func(more string) func(string) string {
		return func(entries string) string { return valuesHead + more + ": " + entries + "\n" }
	}
	beside := func(head string) func(string) string {
		return func(entries string) string { return valuesHead + "---\n" + head + entries + "\n" }
	}
	return map[string]func(string) string{
		"pull secrets":            pod("      imagePullSecrets"),
		"service account secrets": beside("apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: a, namespace: shop}\nsecrets: "),
		"service account pulls":   beside("apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: a, namespace: shop}\nimagePullSecrets: "),
		"role binding subjects": beside("apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata: {name: b, namespace: shop}\n" +
			"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: r}\nsubjects: "),
		"cluster role binding subjects": beside("apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata: {name: cb}\n" +
			"roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: r}\nsubjects: "),
		"owner references":        beside("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: owned\n  namespace: shop\n  ownerReferences: "),
		"undefined field":         beside("apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: other, namespace: shop}\nspec:\n  loginItems: "),
		"a listed word elsewhere": beside("apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: other, namespace: shop}\nspec:\n  env: "),
		"containers of a service": beside("apiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: shop}\nspec:\n  containers: "),
		"header names":            pod("      hostAliases"),
	}
}

// A word planted as such a name appears in no output: changed, added, removed
// and in an entry whose field is made anew.
func TestCompareEntryNamesOffTheListAreNotPrinted(t *testing.T) {
	switchCompare(t)
	entry := func(name, mark string) string { return "{kind: User, name: " + name + ", mark: " + mark + "}" }
	list := func(entries ...string) string { return "[" + strings.Join(entries, ", ") + "]" }
	for name, side := range unnamedEntries() {
		stays := entry("zqxwstays", "a")
		for change, sides := range map[string][3]string{
			"changed":   {list(stays), list(stays), list(entry("zqxwstays", "c"))},
			"replaced":  {list(entry("zqxwold", "a")), list(entry("zqxwold", "a")), list(entry("zqxwnew", "a"))},
			"added":     {list(stays), list(stays), list(stays, entry("zqxwnew", "a"))},
			"removed":   {list(stays, entry("zqxwold", "a")), list(stays, entry("zqxwold", "a")), list(stays)},
			"made anew": {list(entry("zqxwstays", "a")), list(entry("zqxwstays", "b")), list(entry("zqxwstays", "c"))},
		} {
			for _, format := range []string{"human", "json", "markdown"} {
				_, out := countedRun(t, side(sides[0]), side(sides[1]), side(sides[2]), "--format", format)
				if strings.Contains(out, "zqxw") {
					t.Errorf("%s, %s, %s:\n%s", name, change, format, out)
				}
			}
		}
	}
}

// The lists of the closed list still name their entries.
func TestCompareEntryNamesOfTheListArePrinted(t *testing.T) {
	switchCompare(t)
	workload := func(mode, port, host string) string {
		return valuesHead + "        env: [{name: ZQXW_ENV, value: " + mode + "}]\n" +
			"---\napiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: shop}\nspec: {ports: [{name: zqxwport, port: " + port + "}]}\n" +
			"---\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingWebhookConfiguration\nmetadata: {name: h}\n" +
			"webhooks: [{name: zqxw.example.com, timeoutSeconds: " + host + "}]\n"
	}
	_, out := countedRun(t, workload("a", "80", "1"), workload("a", "80", "1"), workload("b", "81", "2"))
	for _, want := range []string{"ZQXW_ENV", "[zqxwport].port 80 -> 81", "[zqxw.example.com].timeoutSeconds 1 -> 2"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
}
