// SPDX-License-Identifier: AGPL-3.0-only

package valuechecks

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The fixtures follow the shapes of public charts (cert-manager, matrix-stack,
// external-secrets, librenms), cut down to the lines that matter.

func chart(chartYAML string, files map[string]string) Chart {
	c := Chart{"Chart.yaml": []byte("apiVersion: v2\nname: demo\nversion: 1.0.0\n" + chartYAML)}
	for name, text := range files {
		c[name] = []byte(text)
	}
	return c
}

// monitor is the ServiceMonitor shape of cert-manager.
const oldMonitor = `apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
spec:
  endpoints:
  - targetPort: {{ .Values.prometheus.servicemonitor.targetPort }}
    path: {{ .Values.prometheus.servicemonitor.path }}
    interval: {{ .Values.prometheus.servicemonitor.interval }}
`

const newMonitor = `apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
spec:
  endpoints:
  - targetPort: http-metrics
    interval: {{ .Values.prometheus.servicemonitor.interval }}
`

const monitorDefaults = `prometheus:
  servicemonitor:
    targetPort: 9402
    path: /metrics
    interval: 60s
`

const monitorValues = `prometheus:
  servicemonitor:
    path: /m
    interval: 30s
`

const monitorSchema = `{"type": "object", "properties": {"prometheus": {"$ref": "#/definitions/p"}},
 "definitions": {"p": {"type": "object", "additionalProperties": false, "properties": {
   "servicemonitor": {"type": "object", "additionalProperties": false, "properties": {"interval": {"type": "string"}}}}}},
 "additionalProperties": false}`

func monitorPair() Input {
	return Input{
		Old: chart("", map[string]string{"values.yaml": monitorDefaults, "templates/servicemonitor.yaml": oldMonitor}),
		New: chart("kubeVersion: '>= 1.22.0-0'\n", map[string]string{
			"values.yaml":                   "prometheus:\n  servicemonitor:\n    interval: 60s\n",
			"values.schema.json":            monitorSchema,
			"templates/servicemonitor.yaml": newMonitor,
		}),
		Values:     []byte(monitorValues),
		Kubernetes: "1.30.2",
	}
}

func run(t *testing.T, in Input) Result {
	t.Helper()
	res, err := Compare(in)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func found(res Result, rule, path string) bool {
	for _, f := range res.Findings {
		if f.Rule == rule && f.Path == path {
			return true
		}
	}
	return false
}

func gap(res Result, rule string, reason Reason, path string) bool {
	for _, g := range res.NotChecked {
		if g.Rule == rule && g.Reason == reason && g.Path == path {
			return true
		}
	}
	return false
}

func checked(res Result, rule, path string) bool {
	for _, c := range res.Checked {
		if c.Rule == rule && c.Path == path {
			return true
		}
	}
	return false
}

func count(res Result, rule string) (n int) {
	for _, f := range res.Findings {
		if f.Rule == rule {
			n++
		}
	}
	return n
}

// wantUnknown fails when the path got a finding, was called compared, or lacks
// the gap.
func wantUnknown(t *testing.T, res Result, rule string, reason Reason, path string) {
	t.Helper()
	if !gap(res, rule, reason, path) || found(res, rule, path) || checked(res, rule, path) {
		t.Fatalf("want %s %q not checked for %s, got %+v", rule, path, reason, res)
	}
}

func TestDroppedValue(t *testing.T) {
	res := run(t, monitorPair())
	if !found(res, RuleDroppedValue, "prometheus.servicemonitor.path") || count(res, RuleDroppedValue) != 1 {
		t.Fatalf("findings %+v", res.Findings)
	}
	for _, f := range res.Findings {
		if f.Rule == RuleDroppedValue && (f.Values.Line != 3 || f.Old.File != "templates/servicemonitor.yaml") {
			t.Fatalf("places %+v", f)
		}
	}
	if !checked(res, RuleDroppedValue, "prometheus.servicemonitor.interval") {
		t.Fatalf("interval not listed: %+v", res.Checked)
	}
	// Text reading is never an answer that nothing is dropped.
	if !gap(res, RuleDroppedValue, NotRendered, "") {
		t.Fatalf("gaps %+v", res.NotChecked)
	}
}

func TestDroppedParentNamedOnce(t *testing.T) {
	in := monitorPair()
	in.New["templates/servicemonitor.yaml"] = []byte("kind: ServiceMonitor\n")
	in.Values = []byte("prometheus:\n  servicemonitor:\n    path: /m\n    interval: 30s\n")
	res := run(t, in)
	if !found(res, RuleDroppedValue, "prometheus") || count(res, RuleDroppedValue) != 1 {
		t.Fatalf("findings %+v", res.Findings)
	}
}

// pair builds two one-template charts and user values.
func pair(oldTemplate, newTemplate, values string) Input {
	return Input{
		Old:        chart("", map[string]string{"values.yaml": "{}\n", "templates/a.yaml": oldTemplate}),
		New:        chart("", map[string]string{"values.yaml": "{}\n", "templates/a.yaml": newTemplate}),
		Values:     []byte(values),
		Kubernetes: "1.30",
	}
}

func TestStillRead(t *testing.T) {
	for name, newTemplate := range map[string]string{
		"direct":         "a: {{ .Values.a.b }}\n",
		"with":           "{{ with .Values.a }}b: {{ .b }}{{ end }}\n",
		"alias":          "{{ $v := .Values }}b: {{ $v.a.b }}\n",
		"index":          `b: {{ index .Values "a" "b" }}` + "\n",
		"root":           "{{ range .Values.l }}{{ $.Values.a.b }}{{ end }}\n",
		"define":         `{{ define "x" }}{{ .Values.a.b }}{{ end }}{{ include "x" . }}`,
		"rebuilt":        `{{ include "x" (dict "Values" .Values) }}{{ .Values.a.b }}`,
		"value of a tpl": "{{ tpl .Values.t . }}{{ .Values.a.b }}\n",
		"tpl of elements": "{{ range .Values.l }}{{ tpl (toYaml .) $ }}{{ end }}" +
			"{{ range $k, $v := .Values.m }}{{ tpl $v $ }}{{ end }}{{ .Values.a.b }}",
	} {
		t.Run(name, func(t *testing.T) {
			res := run(t, pair("{{ .Values.a.b }}", newTemplate, "a:\n  b: 1\n"))
			if count(res, RuleDroppedValue) != 0 || !checked(res, RuleDroppedValue, "a.b") {
				t.Fatalf("%+v", res)
			}
		})
	}
}

func TestDroppedKeyUnknown(t *testing.T) {
	old := "{{ .Values.a.b }}"
	for name, tc := range map[string]struct {
		new    string
		reason Reason
	}{
		"toYaml of a parent":  {"{{ toYaml .Values.a }}", WholeObject},
		"range over a parent": {"{{ range .Values.a }}{{ . }}{{ end }}", WholeObject},
		"dot inside with":     {"{{ with .Values.a }}{{ toYaml . }}{{ end }}", WholeObject},
		"all values":          {"{{ toYaml .Values }}", WholeObject},
		"root to a function":  {"{{ toYaml . }}", WholeObject},
		"computed index":      {"{{ index .Values.a .Values.k }}", TemplatedKey},
		"computed top index":  {"{{ $k := \"a\" }}{{ index .Values $k }}", TemplatedKey},
		"built tpl":           {`{{ tpl (printf "{{ .Values.%s }}" "a.b") . }}`, TemplatedKey},
		"tpl of a chart file": {`{{ tpl (.Files.Get "c") . }}`, TemplatedKey},
		"does not parse":      {"{{ if }}", TemplateUnreadable},
		"unclosed action":     {"{{ .Values.x", TemplateUnreadable},
	} {
		t.Run(name, func(t *testing.T) {
			res := run(t, pair(old, tc.new, "a:\n  b: 1\n"))
			wantUnknown(t, res, RuleDroppedValue, tc.reason, "a.b")
		})
	}
}

func TestDroppedKeyNotSeenBefore(t *testing.T) {
	res := run(t, pair("x: 1\n", "x: 1\n", "typo: 1\n"))
	wantUnknown(t, res, RuleDroppedValue, NotReadByInstalled, "typo")
}

func TestDroppedKeyNamedInValueString(t *testing.T) {
	in := pair("{{ .Values.a }}", "{{ tpl .Values.t . }}", "a: 1\nt: '{{ .Values.a }}'\n")
	res := run(t, in)
	if found(res, RuleDroppedValue, "a") || !checked(res, RuleDroppedValue, "a") {
		t.Fatalf("%+v", res)
	}
}

func TestDroppedKeyOnlyInNotes(t *testing.T) {
	in := pair("{{ .Values.a }}", "x: 1\n", "a: 1\n")
	in.New["templates/NOTES.txt"] = []byte("{{ if .Values.a }}a is gone{{ end }}\n")
	wantUnknown(t, run(t, in), RuleDroppedValue, NotesOnly, "a")
}

func TestSubcharts(t *testing.T) {
	in := pair("{{ .Values.redis.port }} {{ .Values.global.x }} {{ .Values.own }}", "x: 1\n",
		"redis:\n  port: 1\nglobal:\n  x: 1\nown: 1\n")
	for _, c := range []Chart{in.Old, in.New} {
		c["Chart.yaml"] = []byte("apiVersion: v2\nname: demo\ndependencies:\n- name: redis\n")
		c["charts/redis/Chart.yaml"] = []byte("apiVersion: v2\nname: redis\nkubeVersion: '>=1.20.0'\n")
		c["charts/redis/values.yaml"] = []byte("port: 2\n")
		c["charts/redis/templates/a.yaml"] = []byte("{{ .Values.port }}")
	}
	in.New["values.schema.json"] = []byte("{}")
	res := run(t, in)
	wantUnknown(t, res, RuleDroppedValue, Subchart, "redis.port")
	wantUnknown(t, res, RuleDroppedValue, Subchart, "global.x")
	// The parent's own key is still answered.
	if !found(res, RuleDroppedValue, "own") {
		t.Fatalf("%+v", res)
	}
	wantUnknown(t, res, RuleValuesSchema, Subchart, "redis.port")
	wantUnknown(t, res, RuleKubeVersion, NoKubeVersion, "kubeVersion")
}

func TestReadByALibraryChartOnly(t *testing.T) {
	in := pair(`{{ include "lib.all" . }}`, "x: 1\n", "a: 1\n")
	for _, c := range []Chart{in.Old, in.New} {
		c["charts/common/Chart.yaml"] = []byte("apiVersion: v2\nname: common\ntype: library\n")
	}
	in.Old["charts/common/templates/_a.tpl"] = []byte(`{{ define "lib.all" }}{{ .Values.a }}{{ end }}`)
	wantUnknown(t, run(t, in), RuleDroppedValue, Subchart, "a")
}

func TestDependencyNotCarried(t *testing.T) {
	for name, file := range map[string]string{"declared only": "", "archive": "charts/redis-1.0.0.tgz"} {
		t.Run(name, func(t *testing.T) {
			in := pair("{{ .Values.a }}", "x: 1\n", "a: 1\n")
			in.New["Chart.yaml"] = []byte("apiVersion: v2\nname: demo\ndependencies:\n- name: redis\n")
			if file != "" {
				in.New[file] = []byte("x")
			}
			wantUnknown(t, run(t, in), RuleDroppedValue, DependencyNotRead, "a")
		})
	}
}

func TestSchemaRefusesUsersKey(t *testing.T) {
	res := run(t, monitorPair())
	if !found(res, RuleValuesSchema, "prometheus.servicemonitor.path") || count(res, RuleValuesSchema) != 1 {
		t.Fatalf("%+v", res.Findings)
	}
	if !gap(res, RuleValuesSchema, SchemaValuesNotChecked, "") {
		t.Fatalf("%+v", res.NotChecked)
	}
}

func schemaPair(schema, values string) Input {
	in := pair("x: 1\n", "x: 1\n", values)
	if schema != "<none>" {
		in.New["values.schema.json"] = []byte(schema)
	}
	return in
}

// matrix-stack shape: a closed object that no longer lists the key.
func TestSchemaRefusesNestedKey(t *testing.T) {
	schema := `{"properties": {"synapse": {"type": "object", "additionalProperties": false,
	  "properties": {"enabled": {"type": "boolean"}}}}}`
	res := run(t, schemaPair(schema, "synapse:\n  redis:\n    enabled: true\n"))
	if !found(res, RuleValuesSchema, "synapse.redis") || count(res, RuleValuesSchema) != 1 {
		t.Fatalf("%+v", res.Findings)
	}
}

func TestSchemaUnknown(t *testing.T) {
	closed := `{"additionalProperties": false, "properties": {}}`
	for name, tc := range map[string]struct {
		schema, values string
		reason         Reason
		path           string
	}{
		"no schema":     {"<none>", "a: 1\n", SchemaAbsent, ""},
		"empty file":    {"", "a: 1\n", SchemaUnreadable, ""},
		"not json":      {"{", "a: 1\n", SchemaUnreadable, ""},
		"not an object": {"[]", "a: 1\n", SchemaUnreadable, ""},
		"combination":   {`{"allOf": [], "additionalProperties": false}`, "a: 1\n", SchemaNotFollowed, "a"},
		"remote ref":    {`{"$ref": "https://example.invalid/s.json"}`, "a: 1\n", SchemaNotFollowed, "a"},
		"ref + sibling": {`{"$ref": "#/d", "additionalProperties": false, "d": {}}`, "a: 1\n", SchemaNotFollowed, "a"},
		"bad pattern":   {`{"patternProperties": {"(?!x)": {}}, "additionalProperties": false}`, "a: 1\n", SchemaNotFollowed, "a"},
		"null value":    {closed, "a: null\n", NullValue, "a"},
	} {
		t.Run(name, func(t *testing.T) {
			res := run(t, schemaPair(tc.schema, tc.values))
			if !gap(res, RuleValuesSchema, tc.reason, tc.path) || count(res, RuleValuesSchema) != 0 {
				t.Fatalf("%+v", res)
			}
		})
	}
}

func TestSchemaThatRefusesItsOwnDefault(t *testing.T) {
	in := schemaPair(`{"additionalProperties": false, "properties": {}}`, "a: 2\n")
	in.New["values.yaml"] = []byte("a: 1\n")
	wantUnknown(t, run(t, in), RuleValuesSchema, SchemaRefusesDefault, "a")
}

func kubePair(constraint, version string) Input {
	in := pair("x: 1\n", "x: 1\n", "a: 1\n")
	if constraint != "" {
		in.New["Chart.yaml"] = []byte("apiVersion: v2\nname: demo\nkubeVersion: \"" + constraint + "\"\n")
	}
	in.Kubernetes = version
	return in
}

func TestKubeVersion(t *testing.T) {
	for _, tc := range []struct {
		constraint, version string
		refused             bool
	}{
		{">= 1.30.0-0", "1.29.4", true},
		{">= 1.30.0-0", "1.29", true},
		{">=1.26.0-0", "v1.25.9+k3s1", true},
		{">= 1.22.0-0", "1.22.0", false},
		{">= 1.22.0-0", "1.33", false},
		{">=1.19.0", "1.30.1", false},
		{">=1.25", "1.24.0", true},
		{">=1.19.0-0, >=1.25.0-0", "1.24.0", true},
	} {
		res := run(t, kubePair(tc.constraint, tc.version))
		if found(res, RuleKubeVersion, "kubeVersion") != tc.refused || checked(res, RuleKubeVersion, "kubeVersion") == tc.refused {
			t.Errorf("%q %q: %+v", tc.constraint, tc.version, res)
		}
	}
}

func TestKubeVersionUnknown(t *testing.T) {
	for _, tc := range []struct {
		constraint, version string
		reason              Reason
	}{
		{"", "1.30.0", NoKubeVersion},
		{">=1.22.0-0", "", VersionNotGiven},
		{">=1.22.0-0", "latest", VersionNotUnderstood},
		{">=1.22.0-0", "2.0.0", VersionNotUnderstood},
		{">=1.22.0-0", "1.30.0-rc.1", VersionPreRelease},
		{">=1.22.0-0", "v1.21.3-eks-adc7111", VersionPreRelease},
		{">=1.22.0-0", "v1.21.3-gke.100", VersionPreRelease},
		{">=1.30.2-0", "1.30", VersionPatchNotGiven},
		{"~1.30", "1.29.0", ConstraintNotUnderstood},
		{"^1.30.0", "1.29.0", ConstraintNotUnderstood},
		{"<1.31.0-0", "1.32.0", ConstraintNotUnderstood},
		{">=1.22.0-0 || >=1.19.0", "1.18.0", ConstraintNotUnderstood},
		{">=1.22.x", "1.18.0", ConstraintNotUnderstood},
		{">=1.22.0-alpha", "1.18.0", ConstraintNotUnderstood},
		{"nonsense", "1.18.0", ConstraintNotUnderstood},
	} {
		res := run(t, kubePair(tc.constraint, tc.version))
		if !gap(res, RuleKubeVersion, tc.reason, "kubeVersion") || count(res, RuleKubeVersion) != 0 ||
			checked(res, RuleKubeVersion, "kubeVersion") {
			t.Errorf("%q %q: want %s, got %+v", tc.constraint, tc.version, tc.reason, res)
		}
	}
}

// librenms shape: only the subcharts declare a kubeVersion.
func TestSubchartKubeVersion(t *testing.T) {
	in := kubePair(">=1.19.0-0", "1.30.0")
	in.New["charts/redis/Chart.yaml"] = []byte("apiVersion: v2\nname: redis\nkubeVersion: '>=1.99.0'\n")
	wantUnknown(t, run(t, in), RuleKubeVersion, SubchartKubeVersion, "kubeVersion")
}

// none reports a rule that could be read as a pass.
func none(t *testing.T, res Result, rules ...string) {
	t.Helper()
	for _, rule := range rules {
		gapped := false
		for _, g := range res.NotChecked {
			gapped = gapped || g.Rule == rule
		}
		if !gapped {
			t.Errorf("%s has no gap: %+v", rule, res)
		}
		for _, c := range res.Checked {
			if c.Rule == rule {
				t.Errorf("%s says it compared %q: %+v", rule, c.Path, res)
			}
		}
		if count(res, rule) != 0 {
			t.Errorf("%s has a finding: %+v", rule, res.Findings)
		}
	}
}

func TestEmptyInputs(t *testing.T) {
	all := []string{RuleDroppedValue, RuleValuesSchema, RuleKubeVersion}
	none(t, run(t, Input{}), all...)

	for name, values := range map[string]string{"nothing": "", "comment": "# x\n", "map": "{}\n", "null": "~\n"} {
		t.Run("values "+name, func(t *testing.T) {
			in := monitorPair()
			in.Values = []byte(values)
			res := run(t, in)
			none(t, res, RuleDroppedValue, RuleValuesSchema)
			if !gap(res, RuleDroppedValue, ValuesEmpty, "") || !gap(res, RuleValuesSchema, ValuesEmpty, "") {
				t.Fatalf("%+v", res.NotChecked)
			}
		})
	}
	for _, side := range []string{"old", "new"} {
		t.Run("chart "+side, func(t *testing.T) {
			in := monitorPair()
			if side == "old" {
				in.Old = Chart{}
				res := run(t, in)
				none(t, res, RuleDroppedValue)
			} else {
				in.New = nil
				none(t, run(t, in), all...)
			}
		})
		t.Run("no templates "+side, func(t *testing.T) {
			in := monitorPair()
			c := in.Old
			if side == "new" {
				c = in.New
			}
			delete(c, "templates/servicemonitor.yaml")
			res := run(t, in)
			if count(res, RuleDroppedValue) != 0 || !gap(res, RuleDroppedValue, NoTemplates, "") {
				t.Fatalf("%+v", res)
			}
		})
	}
	t.Run("schema", func(t *testing.T) {
		in := monitorPair()
		in.New["values.schema.json"] = []byte{}
		none(t, run(t, in), RuleValuesSchema)
	})
	t.Run("version", func(t *testing.T) {
		in := monitorPair()
		in.Kubernetes = ""
		none(t, run(t, in), RuleKubeVersion)
	})
}

func TestUnreadableInputs(t *testing.T) {
	for name, values := range map[string]string{
		"not a map": "- a\n", "two documents": "a: 1\n---\nb: 1\n", "duplicate key": "a: 1\na: 2\n",
		"alias": "a: &x {b: 1}\nc: *x\n", "broken": "a: [\n",
	} {
		t.Run(name, func(t *testing.T) {
			in := monitorPair()
			in.Values = []byte(values)
			res := run(t, in)
			none(t, res, RuleDroppedValue, RuleValuesSchema)
			if !gap(res, RuleDroppedValue, ValuesUnreadable, "") {
				t.Fatalf("%+v", res.NotChecked)
			}
		})
	}
	in := monitorPair()
	in.New["values.yaml"] = []byte("a: [\n")
	res := run(t, in)
	none(t, res, RuleDroppedValue, RuleValuesSchema)
	if !gap(res, RuleDroppedValue, DefaultsUnreadable, "") {
		t.Fatalf("%+v", res.NotChecked)
	}
}

func TestBounds(t *testing.T) {
	in := monitorPair()
	in.Values = []byte(strings.Repeat("#", MaxFileBytes+1))
	if _, err := Compare(in); !errors.Is(err, ErrInput) {
		t.Fatal(err)
	}
	in = monitorPair()
	in.New["templates/big.yaml"] = []byte(strings.Repeat("#", MaxFileBytes+1))
	in.New["templates/servicemonitor.yaml"] = []byte("x: 1\n")
	res := run(t, in)
	if count(res, RuleDroppedValue) != 0 || !gap(res, RuleDroppedValue, TemplateUnreadable, "prometheus.servicemonitor.path") {
		t.Fatalf("%+v", res)
	}
}

func TestNoValueIsCopied(t *testing.T) {
	in := monitorPair()
	in.Values = []byte("prometheus:\n  servicemonitor:\n    path: hunter2\n")
	findings := run(t, in).Findings
	if len(findings) == 0 {
		t.Fatal("no finding to look at")
	}
	for _, f := range findings {
		if strings.Contains(f.Path+f.Old.File+f.New.File+f.Values.File, "hunter2") {
			t.Fatalf("%+v", f)
		}
	}
}

// A range variable is an element, not the object it walks.
func TestRangeVariableIsNotTheSource(t *testing.T) {
	for name, newTemplate := range map[string]string{
		"one variable":  "{{ range $s := .Values.sidecars }}{{ $s.image }}{{ end }}",
		"two variables": "{{ range $k, $s := .Values.sidecars }}{{ $s.image }}{{ end }}",
	} {
		t.Run(name, func(t *testing.T) {
			in := pair("{{ .Values.sidecars.web.image }}", newTemplate, "sidecars:\n  web:\n    image: x\n")
			res := run(t, in)
			wantUnknown(t, res, RuleDroppedValue, WholeObject, "sidecars.web")
			wantUnknown(t, res, RuleDroppedValue, WholeObject, "sidecars.web.image")
		})
	}
}

func TestWithVariableStillMovesTheDot(t *testing.T) {
	res := run(t, pair("{{ .Values.a.b }}", "{{ with $x := .Values.a }}{{ .b }}{{ end }}", "a:\n  b: 1\n"))
	if count(res, RuleDroppedValue) != 0 || !checked(res, RuleDroppedValue, "a.b") {
		t.Fatalf("%+v", res)
	}
}

func TestTextBuiltBehindATpl(t *testing.T) {
	for name, newTemplate := range map[string]string{
		"assigned inside if":   `{{ $t := .Values.t }}{{ if .Values.c }}{{ $t = join "" .Values.parts }}{{ end }}{{ tpl $t . }}`,
		"assigned inside with": `{{ $t := .Values.t }}{{ with .Values.c }}{{ $t = join "" . }}{{ end }}{{ tpl $t . }}`,
		"dot over chart files": `{{ range .Files.Lines "t" }}{{ tpl . $ }}{{ end }}`,
		"dot of a chart file":  `{{ with .Files.Get "t" }}{{ tpl . $ }}{{ end }}`,
		"a helper's data":      `{{ define "x" }}{{ tpl . $ }}{{ end }}`,
		"set then tpl":         `{{ $_ := set .Values.x "t" (printf "{{ .Values.%s }}" "a.b") }}{{ tpl .Values.x.t . }}`,
		"set joined then tpl":  `{{ $_ := set .Values.x "t" (join "" .Values.parts) }}{{ tpl .Values.x.t . }}`,
	} {
		t.Run(name, func(t *testing.T) {
			res := run(t, pair("{{ .Values.a.b }}", newTemplate, "a:\n  b: 1\n"))
			wantUnknown(t, res, RuleDroppedValue, TemplatedKey, "a.b")
		})
	}
}

// A string with "{{" is text unless the chart evaluates strings.
func TestStringsCountOnlyWithTpl(t *testing.T) {
	t.Run("default value", func(t *testing.T) {
		in := pair("x: 1\n", "x: 1\n", "a: 1\n")
		in.Old["values.yaml"] = []byte("note: '{{ .Values.a }}'\n")
		wantUnknown(t, run(t, in), RuleDroppedValue, NotReadByInstalled, "a")
	})
	t.Run("user value", func(t *testing.T) {
		res := run(t, pair("x: 1\n", "x: 1\n", "a: 1\nt: '{{ .Values.a }}'\n"))
		wantUnknown(t, res, RuleDroppedValue, NotReadByInstalled, "a")
	})
}

// A string is not seen to be evaluated, so a key that only a string of the old
// chart names is never reported as dropped.
func TestReadOnlyInAStringIsNotADrop(t *testing.T) {
	const oldT, newT = "{{ tpl .Values.other . }}", "{{ .Values.other }}"
	example := pair(oldT, newT, "x: 1\n")
	example.Old["values.yaml"] = []byte("example: \"{{ .Values.x }}\"\n")
	for name, in := range map[string]Input{
		"default value":         example,
		"user value":            pair(oldT, newT, "x: 1\nnote: \"{{ .Values.x }}\"\n"),
		"literal in a template": pair("{{ tpl .Values.other . }}{{ fail \"set {{ .Values.x }}\" }}", newT, "x: 1\n"),
	} {
		t.Run(name, func(t *testing.T) {
			wantUnknown(t, run(t, in), RuleDroppedValue, Reason("READ_ONLY_IN_A_STRING"), "x")
		})
	}
}

// YAML maps with keys that are not strings, and the keys themselves, hold
// strings the chart may evaluate.
func TestEveryStringOfTheValuesIsRead(t *testing.T) {
	const overValues = "{{ range .Values.ports }}{{ tpl . $ }}{{ end }}"
	const overKeys = "{{ range $k, $v := .Values.ports }}{{ tpl $k $ }}{{ end }}"
	for name, tc := range map[string]struct{ defaults, template, user string }{
		"number key":       {"ports: {80: '{{ .Values.a }}'}\n", overValues, "a: 1\n"},
		"bool key, nested": {"ports: {x: {true: ['{{ .Values.a }}']}}\n", overValues, "a: 1\n"},
		"default key":      {"ports: {'{{ .Values.a }}': 1}\n", overKeys, "a: 1\n"},
		"user key":         {"{}\n", overKeys, "a: 1\nports: {'{{ .Values.a }}': 1}\n"},
	} {
		t.Run(name, func(t *testing.T) {
			in := pair("{{ .Values.a }}", tc.template, tc.user)
			in.New["values.yaml"] = []byte(tc.defaults)
			res := run(t, in)
			if found(res, RuleDroppedValue, "a") || !checked(res, RuleDroppedValue, "a") {
				t.Fatalf("%+v", res)
			}
		})
	}
}

func TestDefaultUnderANumberKeyIsADefault(t *testing.T) {
	in := schemaPair(`{"properties": {"a": {"additionalProperties": false, "properties": {}}}}`, "a: {x: 2, 80: 2}\n")
	in.New["values.yaml"] = []byte("a: {80: 1, x: 1}\n")
	res := run(t, in)
	wantUnknown(t, res, RuleValuesSchema, SchemaRefusesDefault, "a.x")
	wantUnknown(t, res, RuleValuesSchema, SchemaRefusesDefault, "a.80")
}

func TestAliasedStringIsReadOnce(t *testing.T) {
	in := pair("{{ .Values.b }}", "{{ tpl .Values.s . }}", "b: 1\n")
	in.New["values.yaml"] = []byte("s: &s \"" + strings.Repeat(`{{ .Values.b }}\n`, 2000) +
		"\"\nl: [" + strings.Repeat("*s,", 20000) + "]\n")
	start := time.Now()
	res := run(t, in)
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("took %s", took)
	}
	if found(res, RuleDroppedValue, "b") || !checked(res, RuleDroppedValue, "b") {
		t.Fatalf("%+v", res)
	}
}

func TestTooManyValueNodes(t *testing.T) {
	in := pair("{{ .Values.a }}", "{{ tpl .Values.t . }}", "a: 1\n")
	in.New["values.yaml"] = []byte("l: [" + strings.Repeat("1,", 250000) + "]\n")
	wantUnknown(t, run(t, in), RuleDroppedValue, TooManyReads, "a")
}

func TestOversizedRequirements(t *testing.T) {
	in := pair("{{ .Values.a }}", "x: 1\n", "a: 1\n")
	in.New["requirements.yaml"] = []byte("# " + strings.Repeat("x", MaxFileBytes) + "\ndependencies: []\n")
	wantUnknown(t, run(t, in), RuleDroppedValue, DependencyNotRead, "a")
}

func TestTooManyReads(t *testing.T) {
	long := "{{ .Values" + strings.Repeat(".p", 100) + " }}"
	for name, newTemplate := range map[string]string{
		"many": strings.Repeat("{{.Values.z}}", 60000),
		"deep": long,
	} {
		t.Run(name, func(t *testing.T) {
			res := run(t, pair("{{ .Values.a }}", newTemplate, "a: 1\n"))
			wantUnknown(t, res, RuleDroppedValue, Reason("TOO_MANY_READS"), "a")
		})
	}
}

// A chart and values made to be slow are still read in bounded time.
func TestHostileChartIsReadQuickly(t *testing.T) {
	var values strings.Builder
	for i := range 19000 {
		fmt.Fprintf(&values, "k%d: 1\n", i)
	}
	in := pair("x: 1\n", "x: 1\n", values.String())
	for i := range 8 {
		in.New[fmt.Sprintf("templates/f%d.yaml", i)] = []byte(strings.Repeat("{{.Values.z}}\n", 70000))
	}
	start := time.Now()
	res := run(t, in)
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("took %s", took)
	}
	if count(res, RuleDroppedValue) != 0 {
		t.Fatalf("%d findings", count(res, RuleDroppedValue))
	}
}
