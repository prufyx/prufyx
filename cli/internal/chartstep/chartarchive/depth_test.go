// SPDX-License-Identifier: AGPL-3.0-only

package chartarchive

import (
	"errors"
	"strings"
	"testing"
)

func TestTooDeep(t *testing.T) {
	flat := strings.Repeat("{{ if .a }}x{{ else }}y{{ end }}\n  a: [1, {b: (c)}]\n", 500)
	if TooDeep([]byte(flat)) {
		t.Error("a long flat text is refused")
	}
	for name, text := range map[string]string{
		"brackets":   strings.Repeat("[", MaxBrackets+1),
		"parens":     strings.Repeat("(", MaxBrackets+1),
		"line start": strings.Repeat("- ", MaxLead),
		"blocks":     strings.Repeat("{{- range .a }}", MaxBlocks+1),
		"else chain": "{{if .a}}" + strings.Repeat("{{else if .a}}", MaxBlocks) + "{{end}}",
	} {
		if !TooDeep([]byte(text)) {
			t.Errorf("%s is admitted", name)
		}
	}
}

func TestReadRefusesDeepNesting(t *testing.T) {
	files, err := Read(pack(t, []string{"demo/Chart.yaml", "demo/templates/a.yaml"}, strings.Repeat("[", MaxBrackets+1)))
	if !errors.Is(err, ErrTooDeep) || files != nil {
		t.Fatalf("%d %v", len(files), err)
	}
}
