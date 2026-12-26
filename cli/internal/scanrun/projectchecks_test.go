// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const projectCheckNow = "2026-12-25T08:00:00Z"

const (
	grafanaBlockRule   = "grafana.legacy-alerting-config.10-4-to-11-0"
	lokiSharedRule     = "loki.compactor-shared-store.2-9-to-3-0"
	lokiSchemaRule     = "loki.structured-metadata-tsdb-v13.2-9-8-to-3-0-0"
	argoBaseHrefRule   = "argo-workflows.server-basehref.3-5-to-3-6"
	mariaMaxScaleRule  = "mariadb-operator.removed-field-embedded-max-scale.25-8-4-to-25-10-4"
	grafanaLegacyINI   = "[alerting]\nenabled = true\n"
	grafanaDisabledINI = "[alerting]\nenabled = false\n"
)

// indent shifts every non-empty line of text by n spaces.
func indent(text string, n int) string {
	var out strings.Builder
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		out.WriteString(strings.Repeat(" ", n) + line + "\n")
	}
	return out.String()
}

func configMapYAML(name, namespace, key, content string) string {
	return "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: " + name + ", namespace: " + namespace + "}\ndata:\n  " + key + ": |\n" + indent(content, 4)
}

// workloadYAML is a workload with one container; container and volumes are
// YAML at column 0.
func workloadYAML(kind, name, namespace, container, volumes string) string {
	text := "apiVersion: apps/v1\nkind: " + kind + "\nmetadata: {name: " + name + ", namespace: " + namespace + "}\nspec:\n  template:\n    spec:\n      containers:\n      - name: main\n" + indent(container, 8)
	if volumes != "" {
		text += "      volumes:\n" + indent(volumes, 6)
	}
	return text
}

const (
	grafanaContainer = "image: grafana/grafana:11.0.0\nvolumeMounts:\n- {name: config, mountPath: /etc/grafana}\n"
	grafanaVolume    = "- name: config\n  configMap: {name: grafana}\n"
)

func grafanaWorkload(container, volumes string) string {
	return workloadYAML("Deployment", "grafana", "monitoring", container, volumes)
}

func grafanaBundle(ini string) string {
	return grafanaWorkload(grafanaContainer, grafanaVolume) + "---\n" + configMapYAML("grafana", "monitoring", "grafana.ini", ini)
}

var grafanaUpgrade = []string{"--from", "grafana=10.4.0", "--to", "grafana=11.0.0"}

func projectScan(t *testing.T, manifests map[string]string, extra ...string) Result {
	t.Helper()
	_, paths := files(t, manifests)
	result, err := scan(t, nil, append(append(append([]string{}, paths...), "--now", projectCheckNow), extra...)...)
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, result.Report)
	if result.Exit == scanreport.ExitPass || result.Report.Verdict == scanreport.VerdictPass {
		t.Fatal("a scan of a project check alone passed")
	}
	if len(result.Report.Passes) != 0 {
		t.Fatalf("a project check gave a pass: %+v", result.Report.Passes)
	}
	for _, component := range result.Report.Inventory {
		if component.Covered {
			t.Fatalf("%s is reported as covered", component.Name)
		}
	}
	return result
}

func findingIDs(report scanreport.Report) []string {
	var out []string
	for _, finding := range report.Findings {
		out = append(out, finding.RuleID)
	}
	slices.Sort(out)
	return out
}

func projectGapText(report scanreport.Report) string {
	var out strings.Builder
	for _, gap := range report.Gaps {
		out.WriteString(gap.Component + " " + gap.Reason + ": " + gap.Detail + " | " + gap.Action + "\n")
	}
	return out.String()
}

func requireBlocked(t *testing.T, result Result, rules ...string) {
	t.Helper()
	slices.Sort(rules)
	if result.Exit != scanreport.ExitBlocked || result.Report.Verdict != scanreport.VerdictBlocked || !slices.Equal(findingIDs(result.Report), rules) {
		t.Fatalf("exit %d findings %v, want BLOCKED %v\n%s", result.Exit, findingIDs(result.Report), rules, projectGapText(result.Report))
	}
	for _, finding := range result.Report.Findings {
		if len(finding.Locations) == 0 || finding.Title == "" || finding.Fix == "" || len(finding.Citations) == 0 || finding.RuleDigest == "" {
			t.Fatalf("finding is incomplete: %+v", finding)
		}
	}
}

// requireUnread holds an UNKNOWN with no finding whose gaps say want.
func requireUnread(t *testing.T, result Result, want ...string) {
	t.Helper()
	if result.Exit != scanreport.ExitUnknown || len(result.Report.Findings) != 0 {
		t.Fatalf("exit %d findings %v, want UNKNOWN", result.Exit, findingIDs(result.Report))
	}
	text := projectGapText(result.Report)
	for _, part := range want {
		if !strings.Contains(text, part) {
			t.Fatalf("the gaps do not say %q:\n%s", part, text)
		}
	}
}

func TestScanRunsTheGrafanaCheckOnTheMountedConfig(t *testing.T) {
	t.Parallel()
	subPath := "image: docker.io/grafana/grafana:10.4.0\nvolumeMounts:\n- {name: config, mountPath: /etc/grafana/grafana.ini, subPath: grafana.ini}\n"
	items := "- name: config\n  configMap:\n    name: grafana\n    items:\n    - {key: main.ini, path: grafana.ini}\n"
	for name, manifest := range map[string]string{
		"directory mount":           grafanaBundle(grafanaLegacyINI),
		"subPath mount":             grafanaWorkload(subPath, grafanaVolume) + "---\n" + configMapYAML("grafana", "monitoring", "grafana.ini", grafanaLegacyINI),
		"items mapping":             grafanaWorkload(grafanaContainer, items) + "---\n" + configMapYAML("grafana", "monitoring", "main.ini", grafanaLegacyINI),
		"variable over a false key": grafanaWorkload(grafanaContainer+"env:\n- {name: GF_ALERTING_ENABLED, value: \"true\"}\n", grafanaVolume) + "---\n" + configMapYAML("grafana", "monitoring", "grafana.ini", grafanaDisabledINI),
	} {
		result := projectScan(t, map[string]string{"a.yaml": manifest}, grafanaUpgrade...)
		t.Run(name, func(t *testing.T) {
			requireBlocked(t, result, grafanaBlockRule)
			if result.Report.Findings[0].Component != "grafana" {
				t.Fatalf("component %q", result.Report.Findings[0].Component)
			}
			// The rest of the upgrade stays open beside the blocker.
			if !strings.Contains(projectGapText(result.Report), "only the project checks of grafana") {
				t.Fatalf("gaps:\n%s", projectGapText(result.Report))
			}
		})
	}
}

// crdDescribing is a definition that is read, with text in a schema description.
func crdDescribing(text string) string {
	return "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: things.example.com}\nspec:\n  group: example.com\n  names: {kind: Thing, plural: things}\n  scope: Namespaced\n  versions:\n  - name: v1\n    served: true\n    storage: true\n    schema:\n      openAPIV3Schema:\n        type: object\n        description: |\n          " + text + "\n"
}

// A document dropped for template syntax, or a template action in a comment,
// may change what is applied: the setting that was read decides nothing.
func TestScanProjectCheckDoesNotBlockBesideTemplateSyntax(t *testing.T) {
	t.Parallel()
	bundle := grafanaBundle(grafanaLegacyINI)
	// The identity cases hold only actions that write no YAML of their own, so
	// that it is the declared object that decides them.
	templated := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: grafana, namespace: monitoring}\ndata:\n  grafana.ini: \"{{ ini }}\"\n"
	action := "# {{- if .Values.enabled }}\n"
	for name, manifests := range map[string]map[string]string{
		"action in comments":             {"a.yaml": action + bundle + "# {{- end }}\n"},
		"action in comments of one file": {"a.yaml": bundle, "b.yaml": action + listedConfigMap + "# {{- end }}\n"},
		"include in a comment":           {"a.yaml": bundle + "# {{ include \"extra\" . }}\n"},
		"value in a comment":             {"a.yaml": bundle + "# {{- .Values.extraObjects }}\n"},
		"unclosed action in a comment":   {"a.yaml": bundle + "# {{ toYaml\n"},
	} {
		t.Run(name, func(t *testing.T) {
			requireUnread(t, projectScan(t, manifests, grafanaUpgrade...), "not rendered", "prufyx check project --project grafana --effective-config FILE")
		})
	}
	for name, beside := range map[string]string{
		"same ConfigMap name":         templated,
		"same name, no namespace":     strings.Replace(templated, ", namespace: monitoring", "", 1),
		"templated name":              strings.Replace(templated, "name: grafana,", "name: \"{{ .Release.Name }}\",", 1),
		"templated namespace":         strings.Replace(templated, "namespace: monitoring", "namespace: \"${NS}\"", 1),
		"generated name":              "apiVersion: v1\nkind: ConfigMap\nmetadata: {generateName: g-}\ndata: {a: \"{{x}}\"}\n",
		"templated kind":              "apiVersion: v1\nkind: \"{{ kind }}\"\nmetadata: {name: other}\n",
		"templated kind alone":        "kind: \"{{ kind }}\"\n",
		"templated key":               "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: other}\n\"{{ k }}\": x\n",
		"template text document":      "\"{{ extra }}\"\n",
		"second grafana Deployment":   workloadYAML("Deployment", "grafana-canary", "monitoring", "image: grafana/grafana:11.0.0\nenv:\n- {name: A, value: \"${A}\"}\n", ""),
		"grafana StatefulSet":         workloadYAML("StatefulSet", "other", "other", "image: docker.io/grafana/grafana-oss:9.0.0\nargs: [\"{{ a }}\"]\n", ""),
		"templated image":             workloadYAML("Deployment", "other", "monitoring", "image: \"{{ image }}\"\n", ""),
		"templated containers":        "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: other}\nspec: {template: {spec: {containers: \"{{ c }}\"}}}\n",
		"open control action":         "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: other}\ndata: {a: \"{{ if .x }}\"}\n",
		"List with the ConfigMap":     "apiVersion: v1\nkind: List\nitems:\n- {apiVersion: v1, kind: ConfigMap, metadata: {name: other}, data: {a: \"{{x}}\"}}\n- {apiVersion: v1, kind: ConfigMap, metadata: {name: grafana, namespace: monitoring}}\n",
		"List with an unnamed item":   "apiVersion: v1\nkind: List\nitems:\n- {apiVersion: v1, kind: ConfigMap, metadata: {name: other}, data: {a: \"{{x}}\"}}\n- \"{{ item }}\"\n",
		"object with items of a kind": "apiVersion: v1\nkind: Bundle\nmetadata: {name: other}\nitems: [{a: \"{{x}}\"}]\n",
	} {
		t.Run(name, func(t *testing.T) {
			result := projectScan(t, map[string]string{"a.yaml": bundle, "b.yaml": beside}, grafanaUpgrade...)
			requireUnread(t, result, "prufyx check project --project grafana --effective-config FILE")
		})
	}
	// An action in a string that can write YAML may add the very object that
	// was read, whatever the document itself declares.
	extra := func(value string) string {
		return "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: extra, namespace: monitoring}\ndata:\n  a: |\n    " + value + "\n"
	}
	for name, beside := range map[string]string{
		"a literal document": extra(`{{- "\n---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: grafana, namespace: monitoring}\ndata: {grafana.ini: \"[alerting]\\nenabled = false\\n\"}" | nindent 0 }}`),
		"an include":         extra(`{{ include "x" . | nindent 0 }}`),
		"a file":             extra(`{{ .Files.Get "extra.yaml" }}`),
		"a value":            extra(`{{ .Values.extra }}`),
		"a printed text":     extra(`{{ printf "a\n---\n" }}`),
		"a templated key":    "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: extra}\ndata: {\"{{ toYaml .x }}\": a}\n",
		"a Secret value":     "apiVersion: v1\nkind: Secret\nmetadata: {name: extra}\nstringData: {a: '{{ include \"x\" . }}'}\n",
		"a List item":        "apiVersion: v1\nkind: List\nitems:\n- {apiVersion: v1, kind: ConfigMap, metadata: {name: other}, data: {a: '{{ tpl .x . }}'}}\n",
		"a real comment":     "kind: ConfigMap # {{ include \"x\" . }}\napiVersion: v1\nmetadata: {name: other}\n",
		"a file that declares no object": "extra: |\n  {{- \"\\n---\\nkind: ConfigMap\" | nindent 0 }}\n",
		"a description of a kept CRD":    crdDescribing(`{{- include "x" . | nindent 0 }}`),
		"a newline in a CRD description": crdDescribing(`{{ print "a\n---\n" }}`),
	} {
		t.Run("emits "+name, func(t *testing.T) {
			result := projectScan(t, map[string]string{"a.yaml": bundle, "b.yaml": beside}, grafanaUpgrade...)
			requireUnread(t, result, "prufyx check project --project grafana --effective-config FILE")
		})
	}
	dashboard := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: grafana-dashboards, namespace: monitoring}\ndata:\n  d.json: '{\"color\": \"#C4162A\", \"legendFormat\": \"{{pod}} {{ container }}\", \"datasource\": \"${datasource}\"}'\n"
	for name, beside := range map[string]string{
		"dashboard ConfigMap":     dashboard,
		"script ConfigMap":        "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: scripts, namespace: monitoring}\ndata:\n  run.sh: |\n    # home\n    echo ${HOME}\n",
		"same name elsewhere":     strings.Replace(templated, "namespace: monitoring", "namespace: other", 1),
		"Secret of another name":  "apiVersion: v1\nkind: Secret\nmetadata: {name: other, namespace: monitoring}\nstringData: {a: \"${A}\"}\n",
		"another program":         workloadYAML("Deployment", "proxy", "monitoring", "image: nginx:1.27\nargs: [\"${PORT}\"]\n", ""),
		"List of others":          "apiVersion: v1\nkind: List\nitems:\n- {apiVersion: v1, kind: ConfigMap, metadata: {name: other}, data: {a: \"{{x}}\"}}\n",
		"values file":             "legend: \"{{pod}}\"\n",
		"CRD with literal braces": crdDescribing(`Written as {{ .Name }} or {{workflow.name}}, to include a value.`),
		"rule with a mark":        "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata: {name: queues, namespace: monitoring}\nspec:\n  groups:\n  - name: q\n    rules:\n    - alert: Full\n      expr: up\n      annotations:\n        summary: \"queue #{{ $labels.queue }} full\"\n",
		"alert channel":           "apiVersion: monitoring.coreos.com/v1alpha1\nkind: AlertmanagerConfig\nmetadata: {name: slack, namespace: monitoring}\nspec:\n  receivers:\n  - name: s\n    slackConfigs:\n    - channel: '#{{ .CommonLabels.channel }}'\n",
		"alert channel in a file": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: alertmanager, namespace: monitoring}\ndata:\n  am.yaml: |\n    # channel\n    channel: '#{{ .CommonLabels.channel }}'\n    title: '{{ $labels.alertname }} {{ $value | humanize }} {{ .Status }}'\n",
	} {
		t.Run(name, func(t *testing.T) {
			requireBlocked(t, projectScan(t, map[string]string{"a.yaml": bundle, "b.yaml": beside}, grafanaUpgrade...), grafanaBlockRule)
		})
	}
	// A comment that names only the release changes nothing.
	requireBlocked(t, projectScan(t, map[string]string{"a.yaml": "# {{ .Release.Name }}\n" + bundle}, grafanaUpgrade...), grafanaBlockRule)
}

// Each of these holds the blocking setting somewhere, or looks like it, and
// scan must not block: it cannot show that the workload reads it.
func TestScanGrafanaCheckDoesNotBlockWhatItCannotShowIsRead(t *testing.T) {
	t.Parallel()
	configMap := configMapYAML("grafana", "monitoring", "grafana.ini", grafanaLegacyINI)
	with := func(extra string) string {
		return grafanaWorkload(grafanaContainer+extra, grafanaVolume) + "---\n" + configMap
	}
	cases := map[string]struct {
		manifests map[string]string
		want      string
	}{
		"disabled":            {map[string]string{"a.yaml": grafanaBundle(grafanaDisabledINI)}, "found nothing to block"},
		"config map alone":    {map[string]string{"a.yaml": configMap}, "no workload"},
		"not mounted":         {map[string]string{"a.yaml": grafanaWorkload("image: grafana/grafana:11.0.0\n", "") + "---\n" + configMap}, "no ConfigMap is mounted"},
		"other namespace":     {map[string]string{"a.yaml": grafanaWorkload(grafanaContainer, grafanaVolume) + "---\n" + configMapYAML("grafana", "other", "grafana.ini", grafanaLegacyINI)}, "ConfigMap is not in the input"},
		"other key":           {map[string]string{"a.yaml": grafanaWorkload(grafanaContainer, grafanaVolume) + "---\n" + configMapYAML("grafana", "monitoring", "other.ini", grafanaLegacyINI)}, "ConfigMap is not in the input"},
		"other version":       {map[string]string{"a.yaml": grafanaWorkload(strings.Replace(grafanaContainer, "11.0.0", "9.5.0", 1), grafanaVolume) + "---\n" + configMap}, "no workload"},
		"other image":         {map[string]string{"a.yaml": grafanaWorkload(strings.Replace(grafanaContainer, "grafana/grafana:", "registry.example.com/grafana/grafana:", 1), grafanaVolume) + "---\n" + configMap}, "no workload"},
		"digest only":         {map[string]string{"a.yaml": grafanaWorkload(strings.Replace(grafanaContainer, ":11.0.0", "@sha256:"+strings.Repeat("a", 64), 1), grafanaVolume) + "---\n" + configMap}, "no workload"},
		"args":                {map[string]string{"a.yaml": with("args: [\"cfg:default.alerting.enabled=false\"]\n")}, "command or arguments"},
		"command":             {map[string]string{"a.yaml": with("command: [\"/bin/start\"]\n")}, "command or arguments"},
		"envFrom":             {map[string]string{"a.yaml": with("envFrom:\n- secretRef: {name: s}\n")}, "environment"},
		"env false":           {map[string]string{"a.yaml": with("env:\n- {name: GF_ALERTING_ENABLED, value: \"false\"}\n")}, "found nothing to block"},
		"env from a secret":   {map[string]string{"a.yaml": with("env:\n- {name: GF_ALERTING_ENABLED, valueFrom: {secretKeyRef: {name: s, key: k}}}\n")}, "environment"},
		"env config path":     {map[string]string{"a.yaml": with("env:\n- {name: GF_PATHS_CONFIG, value: /tmp/x.ini}\n")}, "environment"},
		"env file":            {map[string]string{"a.yaml": with("env:\n- {name: GF_ALERTING_ENABLED__FILE, value: /tmp/x}\n")}, "environment"},
		"secret volume":       {map[string]string{"a.yaml": grafanaWorkload(grafanaContainer, "- name: config\n  secret: {secretName: grafana}\n") + "---\napiVersion: v1\nkind: Secret\nmetadata: {name: grafana, namespace: monitoring}\nstringData:\n  grafana.ini: |\n    [alerting]\n    enabled = true\n"}, "not a ConfigMap volume"},
		"deeper mount":        {map[string]string{"a.yaml": with("- {name: other, mountPath: /etc/grafana/grafana.ini}\n")}, "mount"},
		"two workloads named": {map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI), "b.yaml": grafanaWorkload(grafanaContainer, grafanaVolume)}, "more than once"},
		"two config maps":     {map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI), "b.yaml": configMapYAML("grafana", "monitoring", "grafana.ini", grafanaDisabledINI)}, "more than once"},
		"kustomization":       {map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI), "kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: [a.yaml]\n"}, "not rendered"},
		"chart":               {map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI), "Chart.yaml": "apiVersion: v2\nname: x\nversion: 1.0.0\n"}, "not rendered"},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			result := projectScan(t, test.manifests, grafanaUpgrade...)
			requireUnread(t, result, test.want, "prufyx check project --project grafana --effective-config FILE")
		})
	}
}

// Grafana applies GF_ALERTING_ENABLED only over an [alerting] enabled key its
// configuration already holds, and its defaults hold none. The variable alone
// decides nothing: no blocker, no pass, and a gap that says why.
func TestScanGrafanaVariableNeedsTheKeyInTheReadFile(t *testing.T) {
	t.Parallel()
	const (
		noKey  = "has no [alerting] enabled key for it to override"
		noFile = "GF_ALERTING_ENABLED takes effect only over an [alerting] enabled key"
	)
	variable := func(value string) string {
		return grafanaContainer + "env:\n- {name: GF_ALERTING_ENABLED, value: \"" + value + "\"}\n"
	}
	with := func(value, ini string) string {
		return grafanaWorkload(variable(value), grafanaVolume) + "---\n" + configMapYAML("grafana", "monitoring", "grafana.ini", ini)
	}
	for name, test := range map[string]struct{ manifest, want string }{
		"no file at all":          {grafanaWorkload("image: grafana/grafana:11.0.0\nenv:\n- {name: GF_ALERTING_ENABLED, value: \"true\"}\n", ""), noFile},
		"ConfigMap not in input":  {grafanaWorkload(variable("true"), grafanaVolume), noFile},
		"false without a file":    {grafanaWorkload("image: grafana/grafana:11.0.0\nenv:\n- {name: GF_ALERTING_ENABLED, value: \"false\"}\n", ""), noFile},
		"no alerting section":     {with("true", "[server]\nroot_url = /\n"), noKey},
		"false, no section":       {with("false", "[server]\nroot_url = /\n"), noKey},
		"section without the key": {with("true", "[alerting]\nexecute_alerts = true\n"), noKey},
		"unified alerting only":   {with("true", "[unified_alerting]\nenabled = true\n"), noKey},
		"commented key":           {with("true", "[alerting]\n;enabled = true\n"), noKey},
		"empty file":              {with("true", "\n"), noKey},
		"empty value":             {with("true", "[alerting]\nenabled =\n"), "cannot read it exactly"},
		"other case key":          {with("true", "[alerting]\nEnabled = true\n"), "cannot read it exactly"},
		"false over a true key":   {with("false", grafanaLegacyINI), "found nothing to block"},
		"no variable, no key":     {grafanaBundle("[server]\nroot_url = /\n"), "found nothing to block"},
	} {
		t.Run(name, func(t *testing.T) {
			result := projectScan(t, map[string]string{"a.yaml": test.manifest}, grafanaUpgrade...)
			requireUnread(t, result, test.want, "prufyx check project --project grafana --effective-config FILE")
		})
	}
}

// Where the project checks ran, no line says the component is not evaluated.
func TestScanListedComponentSaysOnlyTheProjectChecksRan(t *testing.T) {
	t.Parallel()
	for name, ini := range map[string]string{"blocker": grafanaLegacyINI, "gap": grafanaDisabledINI} {
		t.Run(name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"a.yaml": grafanaBundle(ini)})
			result, err := scan(t, knownKnowledge{embeddedKnowledge(t)}, append(append(append([]string{}, paths...), "--now", projectCheckNow), grafanaUpgrade...)...)
			if err != nil {
				t.Fatal(err)
			}
			checkInvariants(t, result.Report)
			text := projectGapText(result.Report)
			if strings.Contains(text, "is not evaluated by scan yet") || strings.Count(text, "only the project checks of grafana") != 1 {
				t.Fatalf("gaps:\n%s", text)
			}
		})
	}
	// A check that was not run leaves the component as not evaluated.
	_, paths := files(t, map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI)})
	result, err := scan(t, knownKnowledge{embeddedKnowledge(t)}, append(append([]string{}, paths...), "--now", projectCheckNow, "--to", "grafana=11.0.0")...)
	if err != nil {
		t.Fatal(err)
	}
	if text := projectGapText(result.Report); !strings.Contains(text, "is not evaluated by scan yet") || strings.Contains(text, "only the project checks") {
		t.Fatalf("gaps:\n%s", text)
	}
}

func lokiConfig(shared, allow string) string {
	text := "schema_config:\n  configs:\n  - from: \"2022-01-01\"\n    store: boltdb-shipper\n    object_store: filesystem\n    schema: v11\n    index: {prefix: index_, period: 24h}\n"
	if shared != "" {
		text += "compactor:\n  shared_store: " + shared + "\n"
	}
	if allow != "" {
		text += "limits_config:\n  allow_structured_metadata: " + allow + "\n"
	}
	return text
}

func lokiBundle(args, config string) string {
	container := "image: grafana/loki:3.0.0\n" + args + "volumeMounts:\n- {name: config, mountPath: /etc/loki/config}\n"
	return workloadYAML("StatefulSet", "loki", "logging", container, "- name: config\n  configMap: {name: loki}\n") + "---\n" + configMapYAML("loki", "logging", "config.yaml", config)
}

const lokiArgs = "args: [\"-config.file=/etc/loki/config/config.yaml\", \"-target=all\"]\n"

var lokiUpgrade = []string{"--from", "loki=2.9.8", "--to", "loki=3.0.0"}

func TestScanRunsBothLokiChecksOnTheMountedConfig(t *testing.T) {
	t.Parallel()
	both := projectScan(t, map[string]string{"a.yaml": lokiBundle(lokiArgs, lokiConfig("filesystem", "true"))}, lokiUpgrade...)
	requireBlocked(t, both, lokiSharedRule, lokiSchemaRule)
	split := projectScan(t, map[string]string{"a.yaml": lokiBundle("args: [-config.file, /etc/loki/config/config.yaml]\n", lokiConfig("", "true"))}, lokiUpgrade...)
	requireBlocked(t, split, lokiSchemaRule)
	// The target default is never assumed.
	defaulted := projectScan(t, map[string]string{"a.yaml": lokiBundle(lokiArgs, lokiConfig("", ""))}, lokiUpgrade...)
	requireUnread(t, defaulted, "--loki-schema-config FILE", "--effective-config FILE")
}

func TestScanLokiCheckDoesNotBlockWhatItCannotShowIsRead(t *testing.T) {
	t.Parallel()
	config := lokiConfig("filesystem", "true")
	cases := map[string]struct{ args, want string }{
		"override flag": {"args: [\"-config.file=/etc/loki/config/config.yaml\", \"-validation.allow-structured-metadata=false\"]\n", "command or arguments"},
		"other file":    {"args: [\"-config.file=/etc/loki/other/config.yaml\"]\n", "no ConfigMap is mounted"},
		"default file":  {"", "no ConfigMap is mounted"},
		"two files":     {"args: [\"-config.file=/etc/loki/config/config.yaml\", \"-config.file=/x.yaml\"]\n", "command or arguments"},
		"variable":      {"args: [\"-config.file=$(CONFIG)\"]\n", "command or arguments"},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			requireUnread(t, projectScan(t, map[string]string{"a.yaml": lokiBundle(test.args, config)}, lokiUpgrade...), test.want, "--loki-schema-config FILE")
		})
	}
}

// lokiImageBundle mounts the ConfigMap where the image's default command reads
// its file.
func lokiImageBundle(args, config string) string {
	container := "image: grafana/loki:2.9.8\n" + args + "volumeMounts:\n- {name: config, mountPath: /etc/loki}\n"
	return workloadYAML("StatefulSet", "loki", "logging", container, "- name: config\n  configMap: {name: loki}\n") + "---\n" + configMapYAML("loki", "logging", "local-config.yaml", config)
}

// The image's default file is read only when the image's default command and
// arguments run: any argument replaces them.
func TestScanLokiImageDefaultFileNeedsTheDefaultArguments(t *testing.T) {
	t.Parallel()
	config := lokiConfig("filesystem", "true")
	for _, args := range []string{"", "args: []\n"} {
		requireBlocked(t, projectScan(t, map[string]string{"a.yaml": lokiImageBundle(args, config)}, lokiUpgrade...), lokiSharedRule, lokiSchemaRule)
	}
	for _, args := range []string{"args: [\"-target=all\"]\n", "args: [\"-config.expand-env=true\"]\n"} {
		requireUnread(t, projectScan(t, map[string]string{"a.yaml": lokiImageBundle(args, config)}, lokiUpgrade...), "command or arguments")
	}
}

// knownKnowledge is knowledge that lists a component for which it has no
// custom-resource run, as a knowledge database can.
type knownKnowledge struct{ Knowledge }

func (k knownKnowledge) Component(slug string) (string, bool) {
	if slug == "grafana" {
		return "pkg:github/grafana/grafana", true
	}
	return k.Knowledge.Component(slug)
}

func TestScanRunsProjectChecksOfAComponentTheKnowledgeLists(t *testing.T) {
	t.Parallel()
	_, paths := files(t, map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI)})
	result, err := scan(t, knownKnowledge{embeddedKnowledge(t)}, append(append(append([]string{}, paths...), "--now", projectCheckNow), grafanaUpgrade...)...)
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, result.Report)
	requireBlocked(t, result, grafanaBlockRule)
	if len(result.Report.Inventory) != 1 || result.Report.Inventory[0].Covered {
		t.Fatalf("inventory: %+v", result.Report.Inventory)
	}
}

// An argo-server Deployment that cannot be read is named beside one that is.
func TestScanNamesTheArgoServerItCannotRead(t *testing.T) {
	t.Parallel()
	upgrade := []string{"--from", "argo-workflows=3.5.0", "--to", "argo-workflows=3.6.0"}
	read := argoServer("quay.io/argoproj/argocli:v3.6.0", "[server, --basehref=/argo/]")
	other := strings.Replace(read, "namespace: argo}", "namespace: b}", 1) + "        env:\n        - {name: A, value: b}\n"
	result := projectScan(t, map[string]string{"a.yaml": read, "b.yaml": other}, upgrade...)
	requireBlocked(t, result, argoBaseHrefRule)
	if text := projectGapText(result.Report); !strings.Contains(text, "cannot read it exactly") {
		t.Fatalf("the unread server is not named:\n%s", text)
	}
}

// The reviewed shared-store rule reads the compactor mapping only. The same
// setting under a shipper is named as not read, never silently left.
func TestScanNamesTheLokiShipperSharedStoreItDoesNotRead(t *testing.T) {
	t.Parallel()
	shipper := "storage_config:\n  boltdb_shipper:\n    shared_store: filesystem\n"
	for name, config := range map[string]string{
		"without compactor":      lokiConfig("", "") + shipper,
		"with another compactor": lokiConfig("", "") + shipper + "compactor:\n  working_directory: /x\n",
	} {
		t.Run(name, func(t *testing.T) {
			result := projectScan(t, map[string]string{"a.yaml": lokiBundle(lokiArgs, config)}, lokiUpgrade...)
			requireUnread(t, result, "loki sets storage_config.boltdb_shipper.shared_store, which no reviewed check reads")
			if n := strings.Count(projectGapText(result.Report), "which no reviewed check reads"); n != 1 {
				t.Fatalf("named %d times:\n%s", n, projectGapText(result.Report))
			}
		})
	}
	other := projectScan(t, map[string]string{"a.yaml": lokiBundle(lokiArgs, lokiConfig("", ""))}, lokiUpgrade...)
	if text := projectGapText(other.Report); strings.Contains(text, "no reviewed check reads") {
		t.Fatalf("an unset field is named:\n%s", text)
	}
}

// The closing line of a report that blocks says what was evaluated.
func TestScanProjectCheckBlockerIsNotCalledNothingEvaluated(t *testing.T) {
	t.Parallel()
	result := projectScan(t, map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI)}, grafanaUpgrade...)
	requireBlocked(t, result, grafanaBlockRule)
	said := false
	for _, format := range scanreport.Formats() {
		out, err := scanreport.Render(result.Report, format, scanreport.RenderOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(out), "(nothing evaluated)") {
			t.Fatalf("%s says nothing was evaluated:\n%s", format, out)
		}
		said = said || strings.Contains(string(out), "partially evaluated: the checks that found a problem in grafana")
	}
	if !said {
		t.Fatal("no output says what was evaluated")
	}
}

// With only the target declared, one line says what happened.
func TestScanTargetOnlySaysOneThingAboutAProjectCheck(t *testing.T) {
	t.Parallel()
	result := projectScan(t, map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI)}, "--to", "grafana=11.0.0")
	requireUnread(t, result, "was not run, because the current version is not declared", "--from grafana=VERSION")
	var lines []string
	for _, gap := range result.Report.Gaps {
		if gap.Component == "grafana" {
			lines = append(lines, gap.Detail)
		}
	}
	if len(lines) != 1 || len(result.Report.Inventory) != 1 {
		t.Fatalf("lines %q, inventory %+v", lines, result.Report.Inventory)
	}
}

func argoServer(image, args string) string {
	return "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: argo-server, namespace: argo}\nspec:\n  template:\n    spec:\n      containers:\n      - name: argo-server\n        image: " + image + "\n        args: " + args + "\n"
}

func TestScanRunsTheArgoWorkflowsCheckOnTheServerWorkload(t *testing.T) {
	t.Parallel()
	upgrade := []string{"--from", "argo-workflows=3.5.0", "--to", "argo-workflows=3.6.0"}
	blocked := projectScan(t, map[string]string{"a.yaml": argoServer("quay.io/argoproj/argocli:v3.6.0", "[server, --basehref=/argo/]")}, upgrade...)
	requireBlocked(t, blocked, argoBaseHrefRule)
	for _, manifest := range []string{
		argoServer("quay.io/argoproj/argocli:v3.6.0", "[server, --base-href=/argo/]"),
		argoServer("quay.io/argoproj/argocli:v3.5.0", "[server, --basehref=/argo/]"),
		listedConfigMap,
	} {
		requireUnread(t, projectScan(t, map[string]string{"a.yaml": manifest}, upgrade...), "--workload FILE")
	}
}

func TestScanRunsTheMariaDBOperatorFieldChecksOnTheResource(t *testing.T) {
	t.Parallel()
	upgrade := []string{"--from", "mariadb-operator=25.8.4", "--to", "mariadb-operator=25.10.4"}
	resource := func(spec string) string {
		return "apiVersion: k8s.mariadb.com/v1alpha1\nkind: MariaDB\nmetadata: {name: db, namespace: data}\nspec: " + spec + "\n"
	}
	requireBlocked(t, projectScan(t, map[string]string{"a.yaml": resource("{maxScale: {enabled: true}}")}, upgrade...), mariaMaxScaleRule)
	// The pair's order limit withholds every pass, so a clean resource is read
	// and left open.
	requireUnread(t, projectScan(t, map[string]string{"a.yaml": resource("{replicas: 3}")}, upgrade...), "neither blocked nor passed", "--mariadb-resource FILE")
	requireUnread(t, projectScan(t, map[string]string{"a.yaml": listedConfigMap}, upgrade...), "--mariadb-resource FILE")
}

// A check whose facts manifests do not carry names the command and the flag.
func TestScanNamesTheFlagOfACheckItCannotFeed(t *testing.T) {
	t.Parallel()
	for slug, test := range map[string]struct{ from, to, flag string }{
		"airflow":    {"3.0.6", "3.1.0", "--effective-config FILE"},
		"ceph":       {"17.2.7", "18.2.0", "--selected-osd-metadata FILE"},
		"fluent-bit": {"3.2.0", "4.0.0", "--effective-config FILE"},
		"kibana":     {"8.18.0", "9.0.0", "--effective-config FILE"},
		"mariadb":    {"10.11.8", "11.4.2", "--effective-config FILE"},
		"opensearch": {"2.19.7", "3.0.0", "--effective-config FILE"},
	} {
		result := projectScan(t, map[string]string{"a.yaml": listedConfigMap}, "--from", slug+"="+test.from, "--to", slug+"="+test.to)
		requireUnread(t, result, "prufyx check project --project "+slug+" "+test.flag, "--from "+test.from+" --to "+test.to)
	}
}

func TestScanProjectCheckNeedsBothDeclaredVersions(t *testing.T) {
	t.Parallel()
	manifests := map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI)}
	requireUnread(t, projectScan(t, manifests, "--to", "grafana=11.0.0"), "--from grafana=VERSION")
	// A pair without a reviewed check is answered as before.
	other := projectScan(t, manifests, "--from", "grafana=10.4.1", "--to", "grafana=11.0.0")
	requireUnread(t, other, "scan has no knowledge about grafana yet")
}

// An expired or not yet reviewed rule blocks nothing.
func TestScanProjectCheckOutsideItsReviewWindowBlocksNothing(t *testing.T) {
	t.Parallel()
	_, paths := files(t, map[string]string{"a.yaml": grafanaBundle(grafanaLegacyINI)})
	for _, at := range []string{"2027-06-01T00:00:00Z", "2026-01-01T00:00:00Z"} {
		result, err := scan(t, nil, append(append(append([]string{}, paths...), "--now", at), grafanaUpgrade...)...)
		if err != nil {
			t.Fatal(err)
		}
		if result.Exit != scanreport.ExitUnknown || len(result.Report.Findings) != 0 || !strings.Contains(projectGapText(result.Report), grafanaBlockRule) {
			t.Fatalf("%s: exit %d\n%s", at, result.Exit, projectGapText(result.Report))
		}
	}
}

// Nothing of a config, a variable or a Secret reaches any output, not even a
// digest; --redact hides the names too.
func TestScanProjectCheckPrintsNoConfigurationValue(t *testing.T) {
	t.Parallel()
	ini := grafanaLegacyINI + "[database]\npassword = hunter2-ini\n"
	container := grafanaContainer + "env:\n- {name: GF_SECURITY_ADMIN_PASSWORD, value: hunter2-env}\n"
	manifest := grafanaWorkload(container, grafanaVolume) + "---\n" + configMapYAML("grafana", "monitoring", "grafana.ini", ini)
	sum := sha256.Sum256([]byte(ini))
	for _, extra := range [][]string{nil, {"--redact"}} {
		result := projectScan(t, map[string]string{"a.yaml": manifest}, append(append([]string{}, grafanaUpgrade...), extra...)...)
		requireBlocked(t, result, grafanaBlockRule)
		for _, format := range scanreport.Formats() {
			out, err := scanreport.Render(result.Report, format, scanreport.RenderOptions{Verbose: true, ShowPasses: true})
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"hunter2", hex.EncodeToString(sum[:])} {
				if strings.Contains(string(out), secret) {
					t.Fatalf("%s prints %q", format, secret)
				}
			}
			if len(extra) > 0 && strings.Contains(string(out), "monitoring") {
				t.Fatalf("%s prints a name under --redact", format)
			}
		}
	}
}
