// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const partlyCronJob = `apiVersion: batch/v1beta1
kind: CronJob
metadata:
  name: nightly
spec:
  schedule: "0 1 * * *"
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: job
              image: example.invalid/job:1
              command: ["sh", "-c", "echo ${DATE}"]
          restartPolicy: Never
`

const partlyDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  selector:
    matchLabels: {app: web}
  template:
    metadata:
      labels: {app: web}
    spec:
      containers:
        - name: web
          image: example.invalid/web:1
          args: ["${PORT}"]
`

const partlyConfigMap = `apiVersion: v1
kind: ConfigMap
metadata:
  name: plain
data:
  a: b
`

func partlyScan(t *testing.T, manifests map[string]string, extra ...string) (Result, Request) {
	t.Helper()
	_, paths := files(t, manifests)
	args := append(append(append([]string{}, paths...), declared...), "--now", testNow, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.16")
	args = append(args, extra...)
	request, err := ParseArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	return mustScan(t, nil, args...), request
}

func gapReasons(report scanreport.Report) string {
	var out []string
	for _, gap := range report.Gaps {
		out = append(out, gap.Reason)
	}
	return strings.Join(out, ",")
}

// A removed API version in a document that holds `${...}` blocks, and fails
// the run under --fail-on blocked.
func TestPartlyReadRemovedAPIBlocks(t *testing.T) {
	for name, manifests := range map[string]map[string]string{
		"alone":            {"cron.yaml": partlyCronJob},
		"beside read":      {"cron.yaml": partlyCronJob, "cm.yaml": partlyConfigMap},
		"template marker":  {"cron.yaml": strings.Replace(partlyCronJob, "echo ${DATE}", "echo {{ .Values.date }}", 1)},
		"core list":        {"list.yaml": "apiVersion: v1\nkind: List\nitems:\n  - " + strings.ReplaceAll(strings.TrimSuffix(partlyCronJob, "\n"), "\n", "\n    ") + "\n"},
		"list, other item": {"list.yaml": "apiVersion: v1\nkind: List\nitems:\n  - apiVersion: \"{{ .V }}\"\n    kind: ConfigMap\n  - " + strings.ReplaceAll(strings.TrimSuffix(partlyCronJob, "\n"), "\n", "\n    ") + "\n"},
	} {
		result, request := partlyScan(t, manifests, "--fail-on", "blocked")
		if result.Report.Verdict != scanreport.VerdictBlocked || request.ExitCode(result.Report, result.Exit) != scanreport.ExitBlocked {
			t.Errorf("%s: verdict %s exit %d, gaps %s", name, result.Report.Verdict, result.Exit, gapReasons(result.Report))
		}
		if len(result.Report.Passes) != 0 && name == "alone" {
			t.Errorf("%s: passes drawn from a dropped document: %+v", name, result.Report.Passes)
		}
	}
}

// A literal document with no removed version adds no gap, is named, and is
// not counted as read.
func TestPartlyReadCleanAddsNoUnknown(t *testing.T) {
	base, _ := partlyScan(t, map[string]string{"cm.yaml": partlyConfigMap})
	result, request := partlyScan(t, map[string]string{"cm.yaml": partlyConfigMap, "web.yaml": partlyDeployment}, "--fail-on", "blocked")
	if got, want := gapReasons(result.Report), gapReasons(base.Report); got != want || result.Report.Verdict != base.Report.Verdict {
		t.Fatalf("gaps %q verdict %s, without the document %q %s", got, result.Report.Verdict, want, base.Report.Verdict)
	}
	summary := result.Report.Summary
	if summary.DocumentsRead != 1 || summary.UnrenderedDocuments != 0 || len(result.Report.Omitted) != 1 {
		t.Fatalf("summary %+v omitted %+v", summary, result.Report.Omitted)
	}
	if entry := result.Report.Omitted[0]; !entry.PartlyRead || entry.APIVersion != "apps/v1" || entry.Kind != "Deployment" {
		t.Fatalf("omitted %+v", entry)
	}
	human := string(scanreport.Human(result.Report, scanreport.HumanOptions{}))
	if !strings.Contains(human, "apps/v1 Deployment   partly read: removed-API check only") || strings.Contains(human, "${PORT}") {
		t.Fatalf("human:\n%s", human)
	}
	if code := request.ExitCode(result.Report, result.Exit); code != scanreport.ExitPass {
		t.Fatalf("exit %d", code)
	}
}

// Dropped documents alone never pass.
func TestPartlyReadAloneNeverPasses(t *testing.T) {
	result, _ := partlyScan(t, map[string]string{"web.yaml": partlyDeployment})
	if result.Report.Verdict != scanreport.VerdictUnknown || len(result.Report.Passes) != 0 || !strings.Contains(gapReasons(result.Report), scanreport.ReasonDocumentsTemplated) {
		t.Fatalf("verdict %s gaps %s passes %+v", result.Report.Verdict, gapReasons(result.Report), result.Report.Passes)
	}
}

// A document whose apiVersion or kind is not literal, or that may never be
// rendered, is UNKNOWN with the next step, keeps exit 11 under blocked and
// never blocks.
func TestPartlyReadNotReadIsUnknown(t *testing.T) {
	removed := func(old, new string) string { return strings.Replace(partlyCronJob, old, new, 1) }
	for name, content := range map[string]string{
		"templated apiVersion": removed("batch/v1beta1", `"{{ .Capabilities.batch }}"`),
		"templated kind":       removed("kind: CronJob", `kind: "${KIND}"`),
		"templated key":        `"{{ .K }}": x` + "\n" + partlyCronJob,
		"unparseable":          "{{- if .Values.cron }}\n" + partlyCronJob + "{{- end }}\n",
		"action in a comment":  "#{{- if .Values.cron }}\n" + partlyCronJob + "#{{- end }}\n",
		"action left open":     removed("echo ${DATE}", "{{ if .Values.x }}"),
		"test hook":            removed("name: nightly", "name: nightly\n  annotations:\n    helm.sh/hook: test"),
		"templated hook":       removed("name: nightly", "name: nightly\n  annotations:\n    helm.sh/hook: \"{{ .H }}\""),
	} {
		result, request := partlyScan(t, map[string]string{"cron.yaml": content, "cm.yaml": partlyConfigMap}, "--fail-on", "blocked")
		if result.Report.Verdict != scanreport.VerdictUnknown || len(result.Report.Findings) != 0 {
			t.Errorf("%s: verdict %s findings %d", name, result.Report.Verdict, len(result.Report.Findings))
			continue
		}
		if code := request.ExitCode(result.Report, result.Exit); code != scanreport.ExitUnknown || result.Report.Summary.UnrenderedDocuments != 1 {
			t.Errorf("%s: exit %d, unrendered %d", name, code, result.Report.Summary.UnrenderedDocuments)
		}
		human := string(scanreport.Human(result.Report, scanreport.HumanOptions{}))
		if !strings.Contains(human, "not read (") || !strings.Contains(human, "render it (for example with helm template)") {
			t.Errorf("%s: human:\n%s", name, human)
		}
		if none, noneRequest := partlyScan(t, map[string]string{"cron.yaml": content, "cm.yaml": partlyConfigMap}, "--fail-on", "none"); noneRequest.ExitCode(none.Report, none.Exit) == scanreport.ExitBlocked {
			t.Errorf("%s: blocked under none", name)
		}
	}
}

// Without a Kubernetes upgrade nothing reads the document.
func TestPartlyReadNeedsTheCheck(t *testing.T) {
	_, paths := files(t, map[string]string{"web.yaml": partlyDeployment, "cm.yaml": partlyConfigMap})
	args := append(append([]string{}, paths...), "--now", testNow, "--from", "cert-manager=1.14.0", "--to", "cert-manager=1.15.0", "--fail-on", "blocked")
	request, err := ParseArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	result := mustScan(t, nil, args...)
	if result.Report.Summary.UnrenderedDocuments != 1 || request.ExitCode(result.Report, result.Exit) != scanreport.ExitUnknown {
		t.Fatalf("exit %d summary %+v", result.Exit, result.Report.Summary)
	}
}
