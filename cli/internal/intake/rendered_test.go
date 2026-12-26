// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"reflect"
	"strings"
	"testing"
)

// The rendered mode keeps what holds markers only as text, and the default
// reader, which scan uses, answers as before for every case.
func TestDecodeRendered(t *testing.T) {
	const (
		kept    = "kept"
		dropped = "dropped"
	)
	configMap := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\ndata:\n"
	definition := "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: w.example.com}\nspec:\n  group: example.com\n  scope: Namespaced\n  names: {kind: W, plural: w}\n  versions:\n  - name: v1\n    served: true\n    storage: true\n"
	for name, tc := range map[string]struct{ in, want string }{
		"alert annotations":   {promRuleHead + "      annotations:\n        summary: \"{{ $labels.x | nindent 4 }}\"\n", dropped},
		"alert on any kind":   {configMap + "  a: \"{{ $labels.x }}\"\n", kept},
		"single quoted":       {configMap + "  a: '{{ x }}'\n", kept},
		"dashboard block":     {configMap + "  d.json: |\n    {\"datasource\":\"${datasource}\"}\n", kept},
		"folded script":       {configMap + "  a: >\n    echo ${HOME}\n", kept},
		"JSON":                {`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"c"},"data":{"a":"${datasource}"}}`, kept},
		"later substitution":  {configMap + "  a: \"${VAR}\"\n", kept},
		"values in a block":   {configMap + "  a: |\n    {{ .Values.x }}\n", kept},
		"quoted values":       {configMap + "  a: \"{{ .Values.x }}\"\n", dropped},
		"quoted release":      {configMap + "  a: \"x-{{ .Release.Name }}\"\n", dropped},
		"quoted include":      {configMap + "  a: '{{ include \"a\" . }}'\n", dropped},
		"plain half-rendered": {configMap + "  a: repo:{{ .Values.tag }}\n", dropped},
		"plain alert text":    {configMap + "  a: x {{ $labels.a }}\n", kept},
		"plain alert lines":   {configMap + "  a: Pod {{ $labels.a }} is\n    {{ with $labels.b }}down{{ end }}\n", kept},
		"plain mid variable":  {configMap + "  a: x-${VAR}\n", kept},
		"plain include":       {configMap + "  a: x {{ include \"a\" . }}\n", dropped},
		"plain substitution":  {configMap + "  a: ${VAR}\n", dropped},
		"plain over lines":    {configMap + "  a: x\n    {{ end }}\n", dropped},
		"open control":        {configMap + "  a: \"{{ if x }}\"\n", dropped},
		"open control block":  {configMap + "  a: |\n    {{- end }}\n", dropped},
		"key":                 {configMap + "  \"${K}\": v\n", dropped},
		"apiVersion":          {"apiVersion: \"v${V}\"\nkind: ConfigMap\nmetadata: {name: c}\n", dropped},
		"kind":                {"apiVersion: v1\nkind: \"${K}\"\nmetadata: {name: c}\n", dropped},
		"name":                {"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: \"${N}\"}\n", dropped},
		"namespace":           {"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: \"{{ x }}\"}\n", dropped},
		"generateName":        {"apiVersion: v1\nkind: ConfigMap\nmetadata: {generateName: \"${N}\"}\n", dropped},
		"label":               {"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, labels: {a: \"${A}\"}}\n", dropped},
		"metadata as text":    {"apiVersion: v1\nkind: ConfigMap\nmetadata: \"{{ x }}\"\n", dropped},
		"list item name":      {"apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: ConfigMap\n  metadata: {name: \"${N}\"}\n", dropped},
		"list item data":      {"apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: ConfigMap\n  metadata: {name: c}\n  data: {a: \"${N}\"}\n", kept},
		"definition text":     {definition + "    schema:\n      openAPIV3Schema:\n        description: \"{{ x }}\"\n", kept},
		"definition plain":    {definition + "    schema:\n      openAPIV3Schema:\n        description: use {{ x }}\n", kept},
		"definition version":  {strings.Replace(definition, "name: v1\n", "name: \"${V}\"\n", 1), dropped},
		"definition served":   {strings.Replace(definition, "served: true", "served: \"${S}\"", 1), dropped},
		"definition group":    {strings.Replace(definition, "group: example.com", "group: \"${G}\"", 1), dropped},
		"definition kind":     {strings.Replace(definition, "kind: W,", "kind: \"${K}\",", 1), dropped},
	} {
		w, err := DecodeRendered("t.yaml", []byte(tc.in))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got := dropped
		if len(w.Omissions) == 0 && len(w.Documents) == 1 {
			got = kept
		} else if len(w.Documents) != 0 {
			got = "partly: " + strings.Join(summary(w), "; ")
		}
		if got != tc.want {
			t.Errorf("%s: %s, want %s", name, got, tc.want)
		}
		// The default reader leaves out every one of these but the two
		// descriptions of a definition and three ConfigMap values in which no
		// line starts with the variable: those it reads as literal text.
		strict, err := Decode("t.yaml", []byte(tc.in))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		literal := name == "folded script" || name == "dashboard block" || name == "plain mid variable"
		if wantStrict := literal || strings.HasPrefix(name, "definition text") || name == "definition plain"; wantStrict != (len(strict.Omissions) == 0) {
			t.Errorf("%s: default reader: %q", name, summary(strict))
		}
	}
}

// A template file that was never rendered does not parse, in either mode.
func TestDecodeRenderedTemplateFile(t *testing.T) {
	raw := []byte("{{- if .Values.on }}\napiVersion: v1\nkind: Service\nmetadata:\n  name: {{ include \"x\" . }}\n{{- end }}\n")
	strict, strictErr := Decode("t.yaml", raw)
	rendered, err := DecodeRendered("t.yaml", raw)
	if err != nil || strictErr != nil || len(rendered.Documents) != 0 || !reflect.DeepEqual(strict, rendered) ||
		len(rendered.Omissions) != 1 || rendered.Omissions[0].Reason != ReasonUnparseable {
		t.Fatalf("%v %v %+v", err, strictErr, rendered)
	}
}
