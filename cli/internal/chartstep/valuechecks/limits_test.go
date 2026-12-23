// SPDX-License-Identifier: AGPL-3.0-only

package valuechecks

import (
	"fmt"
	"strings"
	"testing"
)

// The nesting bound holds for a string after it is decoded: escapes hide the
// brackets from a count over the file.
func TestDecodedStringsAreBounded(t *testing.T) {
	deep := strings.Repeat(`\x28`, 200) + ".Values.a" + strings.Repeat(`\x29`, 200)
	for name, chart := range map[string]Chart{
		"values string": {
			"Chart.yaml":       []byte("apiVersion: v2\nname: demo\nversion: 1.0.0\n"),
			"values.yaml":      []byte("a: \"{{ " + deep + " }}\"\n"),
			"templates/a.yaml": []byte("x: {{ tpl .Values.a . }}\n"),
		},
		"template literal": {
			"Chart.yaml":       []byte("apiVersion: v2\nname: demo\nversion: 1.0.0\n"),
			"templates/a.yaml": []byte("x: {{ tpl \"{{ " + deep + " }}\" . }}\n"),
		},
	} {
		if p := load(chart, nil); !p.badString {
			t.Errorf("%s: a string nested beyond the bounds was parsed", name)
		}
	}
}

// A schema with more patterns than the bound is not followed, so it refuses no
// key.
func TestSchemaPatternsAreBounded(t *testing.T) {
	schema := func(count int) string {
		var patterns []string
		for i := range count {
			patterns = append(patterns, fmt.Sprintf(`"^zz%d$":{}`, i))
		}
		return `{"type":"object","additionalProperties":false,"patternProperties":{` + strings.Join(patterns, ",") + `}}`
	}
	for count, findings := range map[int]int{3: 1, 1000: 0} {
		out, err := Compare(Input{
			Old:    Chart{"Chart.yaml": []byte("apiVersion: v2\nname: demo\nversion: 1.0.0\n")},
			New:    Chart{"Chart.yaml": []byte("apiVersion: v2\nname: demo\nversion: 2.0.0\n"), "values.schema.json": []byte(schema(count))},
			Values: []byte("foo: 1\n"),
		})
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, f := range out.Findings {
			if f.Rule == RuleValuesSchema {
				found++
			}
		}
		if found != findings {
			t.Errorf("%d patterns: %d findings, want %d", count, found, findings)
		}
	}
}
