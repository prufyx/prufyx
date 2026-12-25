// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A literal ${...} or {{pod}} in ConfigMap data does not turn a Kubernetes
// answer into UNKNOWN, and never hides a removed API beside it. The same text
// in a workload stays UNKNOWN and the sentence says where it was found.
func TestScanLiteralVariablesInConfigMapData(t *testing.T) {
	const dashboard = "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: dashboard}\ndata:\n  d.json: '{\"uid\": \"${datasource}\", \"legendFormat\": \"{{pod}}\"}'\n"
	const workload = "---\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d}\nspec:\n  template:\n    spec:\n      containers:\n      - {name: c, args: ['--x=${X}']}\n"
	for name, tc := range map[string]struct {
		input string
		exit  int
	}{
		"literal data passes":     {cronjobV1 + dashboard, scanreport.ExitPass},
		"literal data blocks":     {cronjobV1beta1 + dashboard, scanreport.ExitBlocked},
		"workload stays unknown":  {cronjobV1 + dashboard + workload, scanreport.ExitUnknown},
		"blocked beside unknown":  {cronjobV1beta1 + workload, scanreport.ExitBlocked},
		"helm in data is unknown": {cronjobV1 + "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\ndata: {k: '{{ .Values.x }}'}\n", scanreport.ExitUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			dir, _ := files(t, map[string]string{"applyset.yaml": tc.input})
			inDir(t, dir, func() {
				result := mustScan(t, nil, args([]string{"applyset.yaml"}, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.16", "--kubelet-version-min", "1.24.17")...)
				if result.Exit != tc.exit {
					t.Fatalf("exit %d, want %d: %v", result.Exit, tc.exit, gapReasons(result.Report))
				}
				said := ""
				for _, gap := range result.Report.Gaps {
					if strings.HasPrefix(gap.Reason, scanreport.ReasonDocumentsTemplated) {
						said = gap.Detail + " | " + gap.Action
					}
				}
				if strings.Contains(tc.input, "kind: Deployment") && !strings.Contains(said, "Deployment spec.template.spec.containers[].args[]") {
					t.Fatalf("the gap does not say where: %q", said)
				}
				if !strings.Contains(tc.input, "kind: Deployment") && !strings.Contains(tc.input, ".Values") && said != "" {
					t.Fatalf("literal data is called templated: %q", said)
				}
			})
		})
	}
}

// A ConfigMap value that is, or may render to, a component configuration or a
// kubeconfig is decoded by the Kubernetes check, so a variable in it leaves the
// ConfigMap unread. A value that cannot become one is still literal text.
func TestScanVariablesInConfigMapConfiguration(t *testing.T) {
	const head = "apiVersion: kubeproxy.config.k8s.io/v1alpha1\nkind: KubeProxyConfiguration\n"
	configMap := func(value string) string {
		return "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: kube-proxy}\ndata:\n  config.conf: |\n    " +
			strings.ReplaceAll(value, "\n", "\n    ") + "\n"
	}
	inline := func(value string) string {
		return "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: kube-proxy}\ndata:\n  config.conf: " + value + "\n"
	}
	run := func(t *testing.T, input string, exit int) {
		dir, _ := files(t, map[string]string{"applyset.yaml": cronjobV1 + input})
		inDir(t, dir, func() {
			result := mustScan(t, nil, args([]string{"applyset.yaml"}, "--from", "kubernetes=1.25.16", "--to", "kubernetes=1.26.15", "--kubelet-version-min", "1.25.16")...)
			if result.Exit != exit {
				t.Fatalf("exit %d, want %d: %v", result.Exit, exit, gapReasons(result.Report))
			}
		})
	}
	for name, input := range map[string]string{
		"variable in a named kind":    configMap(head + "mode: ${PROXY_MODE}"),
		"placeholder in a named kind": configMap(head + `mode: "{{ kube_proxy_mode }}"`),
		"variable feature gates":      configMap(head + "featureGates: ${GATES}"),
		"whole value is a variable":   inline("${KUBE_PROXY_CONFIG}"),
		"whole value is quoted":       inline(`"{{ kube_proxy_config }}"`),
		"whole block is a variable":   configMap("${KUBE_PROXY_CONFIG}"),
		"a line is a variable":        configMap("mode: iptables\n${REST}"),
		"templated kind":              configMap("apiVersion: kubeproxy.config.k8s.io/v1alpha1\nkind: ${KIND}"),
		"partly templated kind":       configMap("kind: Kube${X}Configuration\nmode: ipvs"),
		"templated kind key":          configMap("${K}: KubeProxyConfiguration"),
		"templated kubeconfig":        configMap("apiVersion: v1\nkind: Config\nclusters: ${CLUSTERS}"),
		"templated JSON kind":         inline(`'{"kind": "{{ kind }}", "mode": "ipvs"}'`),
		"templated API group only":    configMap("apiVersion: kubeproxy.config.k8s.io/v1alpha1\nmode: ${PROXY_MODE}"),
		"unbraced kind":               configMap("apiVersion: ${API}\nkind: $KIND\nmode: userspace"),
		"folded templated kind":       configMap("apiVersion: ${API}\nkind: >-\n  Kube${P}Configuration\nmode: userspace"),
		"aliased kind":                configMap("x: &k ${KIND}\napiVersion: ${API}\nkind: *k\nmode: userspace"),
		"unbraced kubeconfig kind":    configMap("apiVersion: v1\nkind: $KIND\nusers:\n- name: a\n  user:\n    auth-provider: {name: gcp, config: {x: '${X}'}}"),
		"any kind":                    configMap("kind: $KIND\nmode: userspace\nx: ${X}"),
		"any apiVersion":              configMap("apiVersion: $API\nmode: userspace\nx: ${X}"),
		"line, tab before comment":    configMap("mode: userspace\n${REST}\t# more"),
		"line starts unbraced":        configMap("$HEADER\nmode: userspace\nx: ${X}"),
		"variable keys and values":    configMap("${K1}: ${V1}\n${K2}: ${V2}\nmode: userspace"),
		"list item is a variable":     configMap("mode: userspace\nitems:\n- ${REST}"),
		"flow starts with variable":   configMap("{${REST}, mode: userspace}"),
	} {
		t.Run(name, func(t *testing.T) { run(t, input, scanreport.ExitUnknown) })
	}
	// The check reads these keys of any map, data included.
	for name, data := range map[string]string{
		"args read from data":    "{args: 'kube-apiserver ${EXTRA}'}",
		"command read from data": "{command: 'kube-apiserver ${EXTRA}'}",
		"component name in data": "{name: 'kube-${C}', args: '--feature-gates=X=true'}",
		"image in data":          "{image: 'reg/${I}', args: '--feature-gates=X=true'}",
		"removed API in data":    "{apiVersion: 'policy/${V}', kind: PodSecurityPolicy}",
	} {
		t.Run(name, func(t *testing.T) {
			run(t, "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\ndata: "+data+"\n", scanreport.ExitUnknown)
		})
	}
	// Every kind the check decodes is one whose variables are not set aside.
	for kind := range componentConfigKinds {
		t.Run("decoded kind "+kind, func(t *testing.T) {
			run(t, configMap("kind: "+kind+"\nvalue: ${X}"), scanreport.ExitUnknown)
		})
	}
	for name, input := range map[string]string{
		"variable in a script":     configMap("export A=\"${A}\"\necho ${A} done"),
		"configuration, no syntax": configMap(head + "mode: ipvs"),
	} {
		t.Run(name, func(t *testing.T) { run(t, input, scanreport.ExitPass) })
	}
}
