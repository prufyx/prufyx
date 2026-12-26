// SPDX-License-Identifier: AGPL-3.0-only

package constraintengine

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpgradePassLimit(t *testing.T) {
	t.Parallel()
	const volcano, kubemod, strimzi = "pkg:github/volcano-sh/volcano", "pkg:github/kubemod/kubemod", "pkg:github/strimzi/strimzi-kafka-operator"
	const keda = "pkg:github/kedacore/keda"
	for _, test := range []struct {
		component, from, to string
		want                string // part of the sentence, "" for no limit
	}{
		{volcano, "1.13.5", "1.14.6", "55da8dc0c54b"},
		{volcano, "1.14.6", "1.15.3", "d2dd7024f4af"},
		{volcano, "1.13.5", "1.15.3", "d2dd7024f4af"},
		{volcano, "v1.13.5", "v1.14.0", "volcano-admission-init"},
		{volcano, "1.14.0-rc.1", "1.14.0", "volcano-admission-init"},
		{volcano, "1.13.0", "1.14.0-rc.1", "volcano-admission-init"},
		{volcano, "one", "1.14.0", "volcano-admission-init"},
		{volcano, "1.13.0", "", "volcano-admission-init"},
		{volcano, "1.12.0", "1.13.0", "943b8c23d402"},
		{volcano, "1.12.4", "1.13.5", "943b8c23d402"},
		{volcano, "1.13.0", "1.13.5", ""},
		{kubemod, "0.17.0", "0.18.0", ""},
		{volcano, "1.14.0", "1.14.6", ""},
		{volcano, "0.4.2", "1.0.0", "v1.0.0"},
		{volcano, "1.9.0", "1.10.0", "c601aed1f0bb"},
		{volcano, "1.10.2", "1.11.0", "f1141171980b"},
		{volcano, "1.11.0", "1.12.0", "d24c04ca1a28"},
		{volcano, "1.11.2", "1.12.4", "d24c04ca1a28"},
		// installer/volcano-development.yaml of v1.15.4, lines 231-255: Job
		// volcano-admission-init has no ttlSecondsAfterFinished, so it stays. In
		// v1.16.0, lines 234-259, the Job of that name has another image. The
		// time to live at line 246 is on the new Job only.
		{volcano, "1.15.0", "1.16.0", "blob/v1.16.0/"},
		{volcano, "1.15.4", "1.16.1", "blob/v1.16.0/"},
		{volcano, "1.16.0", "1.16.1", ""},
		{volcano, "1.16.0", "1.17.0", ""},
		{kubemod, "0.18.1", "0.19.1", "kubemod-crt-job"},
		{kubemod, "0.19.0", "0.19.1", ""},
		{kubemod, "0.19.1", "0.20.0", ""},
		{strimzi, "0.51.0", "1.0.0", "status.storedVersions"},
		{strimzi, "0.45.0", "1.1.0", "status.storedVersions"},
		{strimzi, "1.0.0", "1.1.0", ""},
		{strimzi, "0.50.0", "0.51.0", ""},
		{keda, "2.17.0", "2.18.0", "cpu_memory_scaler.go#L24"},
		{keda, "2.16.1", "2.19.0", "cpu_memory_scaler.go#L24"},
		{keda, "2.18.0-rc.1", "2.18.0", "cpu_memory_scaler.go#L24"},
		{keda, "2.16.0", "2.17.2", ""},
		{keda, "2.18.0", "2.19.0", ""},
		{"pkg:github/dapr/dapr", "0.1.0", "9.0.0", ""},
	} {
		why, open := UpgradePassLimit(test.component, test.from, test.to)
		if open != (test.want != "") || !strings.Contains(why, test.want) {
			t.Errorf("%s %s -> %s: %v %q", test.component, test.from, test.to, open, why)
		}
	}
}

// A chart pair is read as a release pair only for the component's own release
// chart on both sides; every other chart declaration reaches the matter.
func TestPassLimitOnChartClaims(t *testing.T) {
	t.Parallel()
	const keda, strimzi = "pkg:github/kedacore/keda", "pkg:github/strimzi/strimzi-kafka-operator"
	own := &ChartRef{Source: "https://kedacore.github.io/charts", Name: "keda"}
	mirror := &ChartRef{Source: "https://charts.example.com", Name: "keda"}
	other := &ChartRef{Source: "https://kedacore.github.io/charts", Name: "keda-add-ons-http"}
	for name, test := range map[string]struct {
		component         string
		from, to          string
		current, proposed *ChartRef
		want              string
	}{
		"below the release":   {keda, "2.15.0", "2.16.0", own, own, "PASS"},
		"into the release":    {keda, "2.17.0", "2.18.0", own, own, "UNKNOWN"},
		"past the release":    {keda, "2.16.0", "2.19.0", own, own, "UNKNOWN"},
		"unread version":      {keda, "two", "2.16.0", own, own, "UNKNOWN"},
		"mirror":              {keda, "2.15.0", "2.16.0", mirror, mirror, "UNKNOWN"},
		"other chart":         {keda, "2.15.0", "2.16.0", other, other, "UNKNOWN"},
		"chart on one side":   {keda, "2.15.0", "2.16.0", own, nil, "UNKNOWN"},
		"chart changes":       {keda, "2.15.0", "2.16.0", mirror, own, "UNKNOWN"},
		"no release chart":    {strimzi, "0.50.0", "0.51.0", own, own, "UNKNOWN"},
		"no chart, below":     {keda, "2.16.0", "2.17.0", nil, nil, "PASS"},
		"no chart, into 2.18": {keda, "2.17.0", "2.18.0", nil, nil, "UNKNOWN"},
	} {
		input := inputDocument{
			Current:  inputSide{Components: []inputComponent{{Component: test.component, Version: test.from, Chart: test.current}}},
			Proposed: inputSide{Components: []inputComponent{{Component: test.component, Version: test.to, Chart: test.proposed}}},
		}
		if got := withholdUnconfirmed(input, test.component, Claim{Status: "PASS"}); got.Status != test.want {
			t.Errorf("%s: %s %q, want %s", name, got.Status, got.NextAction, test.want)
		}
	}
}

// Every entry's sentence is whole: it names its source and fits the engine.
func TestPassLimitSentences(t *testing.T) {
	t.Parallel()
	for _, limit := range passLimits {
		sentence := limit.sentence()
		if !publicText(sentence) || !strings.Contains(sentence, limit.open) || !strings.HasSuffix(sentence, limit.source) || !OrderLimitText(sentence) {
			t.Errorf("%s: %q", limit.component, sentence)
		}
	}
}

// Evaluate is for an extractor proving its own rules. An answer about a
// user's upgrade is EvaluateUpgrade's: no other package calls Evaluate.
func TestOnlyExtractorsEvaluateWithoutOpenMatters(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	seen := 0
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(file, func(node ast.Node) bool {
			selector, ok := node.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "Evaluate" {
				return true
			}
			if name, ok := selector.X.(*ast.Ident); ok && name.Name == "constraintengine" {
				seen++
				if !strings.Contains(filepath.ToSlash(path), "internal/extract/") {
					t.Errorf("%s calls constraintengine.Evaluate", path)
				}
			}
			return true
		})
		return nil
	})
	if err != nil || seen == 0 {
		t.Fatalf("walk: %v, %d calls seen", err, seen)
	}
}
