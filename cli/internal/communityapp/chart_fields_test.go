// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func chartFieldsDeployment(app string) string {
	return "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\nspec:\n  selector:\n    matchLabels:\n      app: " + app + "\n"
}

// chartFieldsArgs writes the three renders and returns the whole command line.
func chartFieldsArgs(t *testing.T, old, again, next string, more ...string) []string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	args := []string{"check", "chart-fields", "--old", write("old.yaml", old), "--old-again", write("old-again.yaml", again), "--new", write("new.yaml", next), "--kube-minor", "1.33", "--rendered-for", "1.33"}
	return append(args, more...)
}

func chartFieldsRun(args []string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := RunCLI(context.Background(), args, &stdout, &stderr, "test")
	return code, stdout.String(), stderr.String()
}

func TestChartFieldsNamesAFieldThatMayNotChange(t *testing.T) {
	t.Parallel()
	before, after := chartFieldsDeployment("shop-old"), chartFieldsDeployment("shop-new")
	for _, strict := range [][]string{nil, {"--strict-exit"}} {
		code, out, errout := chartFieldsRun(chartFieldsArgs(t, before, before, after, strict...))
		if code != ExitBlocked {
			t.Fatalf("code=%d stdout=%q stderr=%q", code, out, errout)
		}
		for _, want := range []string{"BLOCKED", "Deployment", "web", "spec.selector", "pkg/", "normal update", "Whole upgrade: not proven."} {
			if !strings.Contains(out, want) {
				t.Fatalf("missing %q in:\n%s", want, out)
			}
		}
		if strings.Contains(out, "shop-old") || strings.Contains(out, "shop-new") || strings.Contains(out, "PASS") {
			t.Fatalf("a value or a pass in:\n%s", out)
		}
	}
}

func TestChartFieldsNeverPasses(t *testing.T) {
	t.Parallel()
	same := chartFieldsDeployment("shop")
	custom := func(size string) string {
		return "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: w\nspec:\n  size: " + size + "\n"
	}
	for name, c := range map[string]struct {
		old, again, next string
		want             []string
	}{
		"no change":        {same, same, same, []string{"UNKNOWN", "no changed fixed field"}},
		"custom resource":  {custom("one"), custom("one"), custom("two"), []string{"UNKNOWN", "not covered", "Widget"}},
		"old renders move": {chartFieldsDeployment("r1"), chartFieldsDeployment("r2"), chartFieldsDeployment("r3"), []string{"UNKNOWN", "OLD_RENDERS_DIFFER"}},
		"new render empty": {same, same, "---\n", []string{"UNKNOWN", "removed"}},
	} {
		for _, strict := range [][]string{nil, {"--strict-exit"}} {
			code, out, errout := chartFieldsRun(chartFieldsArgs(t, c.old, c.again, c.next, strict...))
			if code != ExitUnknown || strings.Contains(out, "PASS") || strings.Contains(out, "BLOCKED") {
				t.Fatalf("%s: code=%d stdout=%q stderr=%q", name, code, out, errout)
			}
			for _, want := range c.want {
				if !strings.Contains(out, want) {
					t.Fatalf("%s: missing %q in:\n%s", name, want, out)
				}
			}
		}
	}
}

func TestChartFieldsJSON(t *testing.T) {
	t.Parallel()
	before := chartFieldsDeployment("shop-old")
	code, out, errout := chartFieldsRun(chartFieldsArgs(t, before, before, chartFieldsDeployment("shop-new"), "--format", "json"))
	var report struct {
		Decision     string `json:"decision"`
		WholeUpgrade string `json:"wholeUpgrade"`
		Result       struct {
			Findings []struct {
				Path string `json:"path"`
			} `json:"findings"`
			NotChecked []any `json:"notChecked"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatalf("code=%d stdout=%q stderr=%q: %v", code, out, errout, err)
	}
	if code != ExitBlocked || report.Decision != "BLOCKED" || report.WholeUpgrade != "UNKNOWN" || len(report.Result.Findings) == 0 || !strings.HasPrefix(report.Result.Findings[0].Path, "spec.selector") {
		t.Fatalf("code=%d report=%+v", code, report)
	}
	if report.Result.NotChecked == nil || strings.Contains(out, "shop-") {
		t.Fatalf("null list or a value: %s", out)
	}
}

func TestChartFieldsRefusals(t *testing.T) {
	t.Parallel()
	before, after := chartFieldsDeployment("a"), chartFieldsDeployment("b")
	full := func() []string { return chartFieldsArgs(t, before, before, after) }
	without := func(flag string) []string {
		args := full()
		for i, a := range args {
			if a == flag {
				return append(args[:i], args[i+2:]...)
			}
		}
		t.Fatalf("no %s", flag)
		return nil
	}
	with := func(flag, value string) []string {
		args := full()
		for i, a := range args {
			if a == flag {
				args[i+1] = value
				return args
			}
		}
		t.Fatalf("no %s", flag)
		return nil
	}
	cases := map[string][]string{
		"no old":            without("--old"),
		"no second old":     without("--old-again"),
		"no new":            without("--new"),
		"no kube minor":     without("--kube-minor"),
		"no rendered for":   without("--rendered-for"),
		"rendered for else": with("--rendered-for", "1.32"),
		"minor not covered": with("--kube-minor", "1.99"),
		"missing file":      with("--new", filepath.Join(t.TempDir(), "none.yaml")),
		"unreadable render": chartFieldsArgs(t, before, before, "a: [\n"),
		"empty render":      chartFieldsArgs(t, before, before, ""),
		"repeated flag":     append(full(), "--kube-minor", "1.33"),
		"positional":        append(full(), "extra"),
		"unknown format":    append(full(), "--format", "yaml"),
	}
	for name, args := range cases {
		code, out, errout := chartFieldsRun(args)
		if code != ExitUsage || out != "" || errout == "" {
			t.Fatalf("%s: code=%d stdout=%q stderr=%q", name, code, out, errout)
		}
	}
}

func TestChartFieldsHelp(t *testing.T) {
	t.Parallel()
	code, out, _ := chartFieldsRun([]string{"check", "chart-fields", "--help"})
	if code != ExitOK || !strings.Contains(out, "--old-again") {
		t.Fatalf("code=%d out=%q", code, out)
	}
	if _, out, _ := chartFieldsRun([]string{"check", "--help"}); !strings.Contains(out, "chart-fields") {
		t.Fatalf("check help lacks the route:\n%s", out)
	}
}
