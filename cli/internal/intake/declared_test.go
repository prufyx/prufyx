// SPDX-License-Identifier: AGPL-3.0-only

package intake

import "testing"

// Only a real YAML comment is judged: a mark inside a quoted string or a block
// scalar is text.
func TestCommentActionsAreJudgedOnlyInRealComments(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"double quoted":          "summary: \"queue #{{ $labels.queue }} full\"\n",
		"single quoted":          "channel: '#{{ .CommonLabels.channel }}'\n",
		"quoted over two lines":  "a: \"x\n  # {{ include \\\"y\\\" . }}\"\n",
		"doubled single quote":   "a: 'it''s # {{ include \"y\" . }}'\n",
		"block scalar":           "a: |\n  # {{ include \"y\" . }}\n\n  # {{ toYaml .Values }}\nb: c\n",
		"folded in a sequence":   "a:\n- b: >-\n    # {{ .Values.x }}\n  c: d\n",
		"sequence block scalar":  "a:\n- |\n  # {{ .Values.x }}\n",
		"flow sequence":          "a: [x, \"# {{ .Values.x }}\"]\n",
		"tagged string":          "a: !!str \"# {{ .Values.x }}\"\n",
		"mark inside a word":     "a: x#{{ .Values.x }}\n",
		"json":                   "{\"a\": \"#{{ .Values.x }}\"}\n",
		"release name":           "# {{ .Release.Name }}\n",
		"comment without action": "a: \"b\" # see # 2\n",
	} {
		if commentMayEmit([]byte(raw)) {
			t.Errorf("%s: held", name)
		}
	}
	for name, raw := range map[string]string{
		"whole line":                    "# {{ include \"y\" . }}\n",
		"after a plain value":           "a: b # {{ include \"y\" . }}\n",
		"after a quoted value":          "a: \"b\" # {{ .Values.x }}\n",
		"after an apostrophe":           "a: don't # {{ .Values.x }}\n",
		"after a comma outside flow":    "a: x, 'y # {{ .Values.x }}\n",
		"after a block scalar":          "a: |\n  text\n# {{ .Values.x }}\n",
		"beside a sequence block":       "a:\n- b: |\n    text\n  # {{ .Values.x }}\n",
		"block scalar header":           "a: | # {{ .Values.x }}\n  text\n",
		"after a document mark":         "a: |\n  text\n--- # {{ .Values.x }}\nb: c\n",
		"carriage return line end":      "a: b\r# {{ .Values.x }}\r",
		"control action":                "a: b # {{- end }}\n",
		"control action, one bare word": "# {{ else }}\n",
		"unclosed":                      "# {{ toYaml\n",
	} {
		if !commentMayEmit([]byte(raw)) {
			t.Errorf("%s: not held", name)
		}
	}
}

// A Secret item of a templated list keeps no payload.
func TestTemplatedListSecretItemsKeepNoPayload(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"List", "SecretList"} {
		item := map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]any{"name": "s"}, "stringData": map[string]any{"k": "{{ x }}"}, "data": map[string]any{"k": "eA=="}}
		if kind == "SecretList" {
			delete(item, "apiVersion")
			delete(item, "kind")
		}
		var w Workspace
		w.add(Source{Item: -1}, map[string]any{"apiVersion": "v1", "kind": kind, "items": []any{item}}, nil, "", "", nil)
		if len(w.Omissions) != 1 || w.Omissions[0].Reason != ReasonTemplated {
			t.Fatalf("%s: %+v", kind, w.Omissions)
		}
		if _, held := item["stringData"]; held {
			t.Errorf("%s: stringData is kept", kind)
		}
		if _, held := item["data"]; held {
			t.Errorf("%s: data is kept", kind)
		}
	}
}
