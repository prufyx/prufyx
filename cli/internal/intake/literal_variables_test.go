// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"reflect"
	"strings"
	"testing"
)

const (
	literalConfigMapHead = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata:\n  k: "
	literalRuleHead      = "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata: {name: r}\nspec:\n  groups:\n  - name: g\n    rules:\n    - alert: A\n      expr: up == 0\n      annotations:\n        description: "
	literalDeployHead    = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: d}\nspec:\n  template:\n    spec:\n      containers:\n      - name: c\n        "
)

// Excerpts of public rendered manifests: prometheus-operator/kube-prometheus,
// manifests/grafana-dashboardDefinitions.yaml and
// manifests/kubernetesControlPlane-prometheusRule.yaml, and a shell variable as
// a Valkey start script reads it.
const (
	publicDashboard = `apiVersion: v1
data:
  apiserver.json: |-
    {"datasource": {"type": "prometheus", "uid": "${datasource}"},
     "targets": [{"expr": "up", "legendFormat": "{{pod}}"}, {"legendFormat": "{{ instance }} - {{code}}"}]}
kind: ConfigMap
metadata:
  name: grafana-dashboard-apiserver
  namespace: monitoring
`
	publicScript = `apiVersion: v1
kind: ConfigMap
metadata: {name: valkey-init-scripts}
data:
  valkey-start.sh: |-
    #!/bin/sh
    export REDISCLI_AUTH="${VALKEY_PASSWORD}"
  nginx.conf: |
    proxy_set_header Host ${host};
`
	publicRule = `apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata: {name: kubernetes-monitoring-rules, namespace: monitoring}
spec:
  groups:
  - name: kubernetes-storage
    rules:
    - alert: KubePersistentVolumeFillingUp
      annotations:
        description: The PersistentVolume claimed by {{ $labels.persistentvolumeclaim }} in Namespace {{ $labels.namespace }} {{ with $labels.cluster -}} on Cluster {{ . }} {{- end }} is only {{ $value | humanizePercentage }} free.
      expr: kubelet_volume_stats_available_bytes < 0.03
    - alert: PrometheusDuplicateTimestamps
      annotations:
        description: Prometheus {{$labels.namespace}}/{{$labels.pod}} is dropping {{ printf "%.4g" $value  }} samples/s.
        summary: 'no progress for {{ "43200" | humanizeDuration }}'
        queue: more than the max of {{ printf ` + "`" + `shards_max{instance="%s",job="prometheus"}` + "`" + ` $labels.instance | query | first | value }}.
      expr: label_replace(up, "a", "${1}", "b", "(.*)")
`
)

// Literal text that only a container or a rule reads is not an unrendered
// template: the document is read.
func TestDecodeLiteralVariablesAreNotTemplates(t *testing.T) {
	for name, in := range map[string]string{
		"public dashboard":          publicDashboard,
		"public scripts":            publicScript,
		"public rule":               publicRule,
		"block scalar variable":     literalConfigMapHead + "|\n    a=${A}\n    b=${B:-x}\n",
		"legend with spaces":        literalConfigMapHead + "'pod {{ pod }}/{{ container }}'\n",
		"rule label variable":       "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata: {name: r}\nspec:\n  groups:\n  - name: g\n    rules:\n    - {record: a, expr: up, labels: {cluster: '${cluster}'}}\n",
		"variable in annotation":    literalRuleHead + "'${X} and {{ $labels.a }}'\n",
		"with else free with block": literalRuleHead + "'{{ with $labels.a }}{{ . }}{{ end }}'\n",
	} {
		w, err := Decode("t.yaml", []byte(in))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(w.Omissions) != 0 || len(w.Documents) != 1 {
			t.Errorf("%s: not read: %q", name, summary(w))
		}
	}
}

// Everything that can decide what an object is, or that a rule reads, stays
// unread.
func TestDecodeUnresolvedTextStaysTemplated(t *testing.T) {
	for name, in := range map[string]string{
		// A List is checked as one object, so its items stay unread.
		"list item config map":      "apiVersion: v1\nkind: List\nitems:\n- {apiVersion: v1, kind: ConfigMap, metadata: {name: a}, data: {k: '${X}'}}\n",
		"apiVersion variable":       "apiVersion: ${V}\nkind: ConfigMap\nmetadata: {name: a}\ndata: {k: v}\n",
		"apiVersion action":         "apiVersion: '{{pod}}'\nkind: ConfigMap\nmetadata: {name: a}\n",
		"kind variable":             "apiVersion: v1\nkind: ${K}\nmetadata: {name: a}\ndata: {k: v}\n",
		"name variable":             "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: '${X}'}\n",
		"name placeholder":          "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: '{{pod}}'}\n",
		"label variable":            "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, labels: {app: '${X}'}}\n",
		"annotation variable":       "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, annotations: {note: '${X}'}}\n",
		"data key":                  "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {'${K}': v}\n",
		"data args":                 "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {args: 'kube-apiserver ${X}'}\n",
		"data command":              "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {command: 'run ${X}'}\n",
		"data image":                "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {image: 'reg/${X}'}\n",
		"data name":                 "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {name: 'kube-{{pod}}'}\n",
		"data apiVersion":           "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {apiVersion: 'policy/${X}'}\n",
		"data kind":                 "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {kind: 'Pod${X}'}\n",
		"rule label args":           "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata: {name: a}\nspec: {groups: [{rules: [{expr: up, labels: {args: 'kube-apiserver ${X}'}}]}]}\n",
		"rule annotation command":   "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata: {name: a}\nspec: {groups: [{rules: [{expr: up, annotations: {command: 'run ${X}'}}]}]}\n",
		"rule annotation name":      "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata: {name: a}\nspec: {groups: [{rules: [{expr: up, annotations: {name: 'kube-${X}'}}]}]}\n",
		"binaryData":                "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\nbinaryData: {k: '${X}'}\n",
		"data list":                 "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: [{k: '${X}'}]\n",
		"nested data":               "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {k: {x: '${X}'}}\n",
		"other group config map":    "apiVersion: example.com/v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {k: '${X}'}\n",
		"secret":                    "apiVersion: v1\nkind: Secret\nmetadata: {name: a}\nstringData: {k: '${X}'}\n",
		"configuration variable":    literalConfigMapHead + "|\n    kind: KubeProxyConfiguration\n    mode: ${MODE}\n",
		"configuration placeholder": literalConfigMapHead + "|\n    kind: KubeletConfiguration\n    x: '{{pod}}'\n",
		"kubeconfig variable":       literalConfigMapHead + "|\n    kind: Config\n    server: ${SERVER}\n",
		"kubeconfig quoted":         literalConfigMapHead + "'{\"kind\": \"Config\", \"server\": \"${SERVER}\"}'\n",
		"config API group":          literalConfigMapHead + "|\n    apiVersion: kubeadm.k8s.io/v1beta3\n    x: ${X}\n",
		"templated kind inside":     literalConfigMapHead + "|\n    kind: ${K}\n",
		"tagged templated kind":     literalConfigMapHead + "|\n    kind: !!str ${K}\n",
		"block scalar kind":         literalConfigMapHead + "|\n    kind: >-\n      ${K}\n",
		"whole value variable":      literalConfigMapHead + "'${CFG}'\n",
		"whole value placeholder":   literalConfigMapHead + "'{{pod}}'\n",
		"legend at line start":      literalConfigMapHead + "'{{ pod }}/{{ container }}'\n",
		"any kind key":              literalConfigMapHead + "|\n    kind: Thing\n    x: ${X}\n",
		"any apiVersion key":        literalConfigMapHead + "'{\"apiVersion\": \"v1\", \"x\": \"${X}\"}'\n",
		"unbraced line start":       literalConfigMapHead + "|\n    $HEADER\n    x: ${X}\n",
		"tagged variable line":      literalConfigMapHead + "|\n    !!map ${REST}\n",
		"two variables":             literalConfigMapHead + "'${A} ${B}'\n",
		"nested default":            literalConfigMapHead + "'${A:-${B}}'\n",
		"open variable line":        literalConfigMapHead + "|\n    ${A:-\n    x}\n",
		"variable line":             literalConfigMapHead + "|\n    a: b\n    ${REST} # more\n",
		"variable document":         literalConfigMapHead + "|\n    --- ${REST}\n",
		"carriage return line":      literalConfigMapHead + "\"a: b\\r${REST}\"\n",
		"helm value":                literalConfigMapHead + "'{{ .Values.x }}'\n",
		"helm release":              literalConfigMapHead + "'{{ .Release.Name }}'\n",
		"include":                   literalConfigMapHead + "'{{ include \"x\" . }}'\n",
		"if block":                  literalConfigMapHead + "'{{- if .Values.on }}x{{- end }}'\n",
		"end":                       literalConfigMapHead + "'{{ end }}'\n",
		"else":                      literalConfigMapHead + "'{{else}}'\n",
		"trimmed placeholder":       literalConfigMapHead + "'{{- pod }}'\n",
		"nested placeholder":        literalConfigMapHead + "'{{ {{pod}} }}'\n",
		"placeholder then helm":     literalConfigMapHead + "'{{pod}} {{ .Values.x }}'\n",
		"braces joined by removal":  literalConfigMapHead + "'{{{pod}}{ .Values.x }}'\n",
		"expression variable":       literalConfigMapHead + "'${{ .Values.x }}'\n",
		"deployment arg":            literalDeployHead + "args: ['--x=${X}']\n",
		"deployment image":          literalDeployHead + "image: 'repo/app:${TAG}'\n",
		"deployment env":            literalDeployHead + "env: [{name: A, value: '${X}'}]\n",
		"custom resource field":     "apiVersion: example.com/v1\nkind: Thing\nmetadata: {name: a}\nspec: {mode: '${MODE}'}\n",
		"rule wrong group":          "apiVersion: example.com/v1\nkind: PrometheusRule\nmetadata: {name: a}\nspec: {groups: [{rules: [{expr: '${X}'}]}]}\n",
		"rule name":                 "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata: {name: '${X}'}\nspec: {groups: []}\n",
		"rule alert name":           "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata: {name: a}\nspec: {groups: [{rules: [{alert: '${X}', expr: up}]}]}\n",
		"rule group name":           "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata: {name: a}\nspec: {groups: [{name: '${X}', rules: []}]}\n",
		"rule for":                  "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata: {name: a}\nspec: {groups: [{rules: [{expr: up, for: '${X}'}]}]}\n",
		"rule expr action":          "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata: {name: a}\nspec: {groups: [{rules: [{expr: 'up == {{ $value }}'}]}]}\n",
		"rule spec key spoof":       "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata: {name: a}\nspec: {'groups.rules.expr': '${X}'}\n",
		"rule printf helm":          literalRuleHead + "'{{ printf \"%s\" .Values.x }}'\n",
		"rule with values":          literalRuleHead + "'{{ with .Values.x }}{{ . }}{{ end }}'\n",
		"rule dot without with":     literalRuleHead + "'{{ . }}'\n",
		"rule end without with":     literalRuleHead + "'{{ end }}'\n",
		"rule with left open":       literalRuleHead + "'{{ with $labels.a }}x'\n",
		"rule unclosed action":      literalRuleHead + "'{{ $labels.a'\n",
		"rule helm after variable":  literalRuleHead + "'${X} {{ .Values.x }}'\n",
		"rule literal then helm fn": literalRuleHead + "'{{ \"x\" | nindent 2 }}'\n",
	} {
		w, err := Decode("t.yaml", []byte(in))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := summary(w); len(w.Documents) != 0 || !reflect.DeepEqual(got, []string{"omit 0/-1 TEMPLATED"}) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// An unread document says where the syntax was found: the field path, never the
// value and never a key a user chose.
func TestDecodeTemplatedSaysWhere(t *testing.T) {
	for in, want := range map[string]string{
		literalDeployHead + "args: ['--token=hunter2-${X}']\n":                          "Deployment spec.template.spec.containers[].args[] (line 1)",
		"apiVersion: v1\nkind: Secret\nmetadata: {name: a}\nstringData: {pw: '${X}'}\n": "Secret stringData.* (line 1)",
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: '{{ .N }}'}\n":               "ConfigMap metadata.name (line 1)",
		"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata: {'${K}': v}\n":     "ConfigMap data (a key) (line 1)",
		"apiVersion: v1\nkind: Pod\nspec: {nodeSelector: {hunter2: '${X}'}}\n":          "Pod spec.nodeSelector.* (line 1)",
	} {
		w, err := Decode("t.yaml", []byte(in))
		if err != nil {
			t.Fatal(err)
		}
		if len(w.Omissions) != 1 || w.Omissions[0].Where != want {
			t.Errorf("where %+v, want %q", w.Omissions, want)
		}
		if strings.Contains(w.Omissions[0].Where, "hunter2") {
			t.Errorf("a value is in %q", w.Omissions[0].Where)
		}
	}
}
