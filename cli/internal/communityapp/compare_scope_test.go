// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// The first lines of a report stand beside a list of what was compared, so they
// say what was compared and what was not checked.
func TestCompareHeadlineNamesWhatWasNotChecked(t *testing.T) {
	switchCompare(t)
	old, next := customResource("Widget", "w", "  a: 1\n"), customResource("Widget", "w", "  a: 2\n")
	for name, tc := range map[string]struct {
		extra []string
		first string
	}{
		"definitions declared": {[]string{"--renders-include-crds"},
			"UNKNOWN: the two sides were compared for what differs. Not checked in full: fields that may not change; API versions the target serves. NOT every application checked"},
		"definitions not declared": {nil,
			"UNKNOWN: the two sides were compared for what differs. Not checked in full: fields that may not change; API versions the target serves; custom resource definitions. NOT every application checked"},
	} {
		code, report, stdout := compareForm(t, stepArgs(t, old, next, tc.extra...)...)
		if code != ExitUnknown || report.Verdict != "UNKNOWN" || !strings.HasPrefix(report.Headline, tc.first) {
			t.Errorf("%s: %d\n%s", name, code, stdout)
		}
		for _, format := range []string{"human", "markdown"} {
			_, text, _ := compareRun(t, append(stepArgs(t, old, next, tc.extra...), "--format", format)...)
			if !strings.Contains(text, tc.first) || strings.Contains(text, "no check could be done") {
				t.Errorf("%s, %s:\n%s", name, format, text)
			}
		}
	}
}

// scoped is one object of a built-in kind; an empty namespace writes none.
func scoped(apiVersion, kind, namespace, name, body string) string {
	if namespace != "" {
		namespace = "  namespace: " + namespace + "\n"
	}
	return "---\napiVersion: " + apiVersion + "\nkind: " + kind + "\nmetadata:\n  name: " + name + "\n" + namespace + body
}

var clusterScopedKinds = [][2]string{
	{"v1", "Namespace"}, {"v1", "Node"}, {"v1", "PersistentVolume"},
	{"admissionregistration.k8s.io/v1", "MutatingWebhookConfiguration"},
	{"admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration"},
	{"admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicy"},
	{"admissionregistration.k8s.io/v1", "ValidatingAdmissionPolicyBinding"},
	{"apiextensions.k8s.io/v1", "CustomResourceDefinition"},
	{"apiregistration.k8s.io/v1", "APIService"},
	{"certificates.k8s.io/v1", "CertificateSigningRequest"},
	{"flowcontrol.apiserver.k8s.io/v1", "FlowSchema"},
	{"flowcontrol.apiserver.k8s.io/v1", "PriorityLevelConfiguration"},
	{"networking.k8s.io/v1", "IngressClass"},
	{"node.k8s.io/v1", "RuntimeClass"},
	{"policy/v1beta1", "PodSecurityPolicy"},
	{"rbac.authorization.k8s.io/v1", "ClusterRole"},
	{"rbac.authorization.k8s.io/v1", "ClusterRoleBinding"},
	{"scheduling.k8s.io/v1", "PriorityClass"},
	{"storage.k8s.io/v1", "StorageClass"},
	{"storage.k8s.io/v1", "CSIDriver"},
	{"storage.k8s.io/v1", "CSINode"},
	{"storage.k8s.io/v1", "VolumeAttachment"},
}

// A cluster-scoped object has no namespace: one written on one side only, on
// either side, is neither printed nor read as a difference or a second object.
func TestCompareClusterScopedHasNoNamespace(t *testing.T) {
	switchCompare(t)
	var with, without strings.Builder
	for _, each := range clusterScopedKinds {
		with.WriteString(scoped(each[0], each[1], "zz-stray", "n-"+strings.ToLower(each[1]), ""))
		without.WriteString(scoped(each[0], each[1], "", "n-"+strings.ToLower(each[1]), ""))
	}
	for name, sides := range map[string][2]string{
		"written on the old side": {compareDeployment + with.String(), compareDeployment + without.String() + "# new\n"},
		"written on the new side": {compareDeployment + without.String(), compareDeployment + with.String()},
	} {
		for _, format := range []string{"json", "human"} {
			_, stdout, stderr := compareRun(t, append(blockedArgs(t, sides[0], sides[1]), "--format", format)...)
			for _, never := range []string{"zz-stray", "render only", ", new)", ", gone", "other changes", "in one render only"} {
				if stdout == "" || strings.Contains(stdout, never) {
					t.Errorf("%s, %s: %q in\n%s\n%s", name, format, never, stdout, stderr)
				}
			}
		}
	}
}

// A finding about a cluster-scoped object names it without a namespace, and the
// command to look at it gives none.
func TestCompareClusterScopedFindingAndCommand(t *testing.T) {
	switchCompare(t)
	binding := func(namespace, role string) string {
		return scoped("rbac.authorization.k8s.io/v1", "ClusterRoleBinding", namespace, "bind",
			"roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: "+role+"\n")
	}
	old, next := compareDeployment+binding("zz-stray", "a"), compareDeployment+binding("", "b")
	_, report, stdout := compareForm(t, stepArgs(t, old, next, "--renders-include-crds")...)
	if report.findings("fixed-fields") != 1 || strings.Contains(stdout, "zz-stray") {
		t.Fatalf("%s", stdout)
	}
	if !strings.Contains(stdout, "kubectl get ClusterRoleBinding bind -o yaml") || strings.Contains(stdout, "-n NS") {
		t.Errorf("%s", stdout)
	}
	_, human, _ := compareRun(t, stepArgs(t, old, next, "--renders-include-crds")...)
	if !strings.Contains(human, "- ClusterRoleBinding bind, ") {
		t.Errorf("%s", human)
	}
}

// A custom kind, whose scope is not known, keeps what the file says: its
// namespace when one is written, none otherwise, even under the name of a
// built-in cluster-scoped kind.
func TestCompareCustomKindKeepsNamespaceAsWritten(t *testing.T) {
	switchCompare(t)
	objects := func(value string) string {
		return scoped("example.io/v1", "Widget", "", "bare", "spec:\n  a: "+value+"\n") +
			scoped("example.io/v1", "ClusterRole", "team", "own", "spec:\n  a: "+value+"\n")
	}
	_, human, _ := compareRun(t, stepArgs(t, compareDeployment+objects("1"), compareDeployment+objects("2"))...)
	for _, want := range []string{"Widget bare", "ClusterRole team/own"} {
		if !strings.Contains(human, want) {
			t.Errorf("no %q in\n%s", want, human)
		}
	}
	_, _, raw := compareForm(t, stepArgs(t, compareDeployment+objects("1"), compareDeployment+objects("2"))...)
	if strings.Contains(human, "default/") || strings.Contains(raw, `"namespace": "default"`) {
		t.Errorf("%s", human)
	}
}
