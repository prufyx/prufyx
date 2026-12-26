// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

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

func joinedGaps(report scanreport.Report) string {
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
			t.Errorf("%s: verdict %s exit %d, gaps %s", name, result.Report.Verdict, result.Exit, joinedGaps(result.Report))
		}
		if len(result.Report.Passes) != 0 && name == "alone" {
			t.Errorf("%s: passes drawn from a dropped document: %+v", name, result.Report.Passes)
		}
	}
}

// wantUnread asserts that a run is UNKNOWN and keeps exit 11 under blocked.
func wantUnread(t *testing.T, name string, manifests map[string]string) Result {
	t.Helper()
	result, request := partlyScan(t, manifests, "--fail-on", "blocked")
	if code := request.ExitCode(result.Report, result.Exit); result.Report.Verdict != scanreport.VerdictUnknown || code != scanreport.ExitUnknown ||
		result.Report.Summary.UnrenderedDocuments != 1 || !strings.Contains(joinedGaps(result.Report), scanreport.ReasonDocumentsTemplated) {
		t.Errorf("%s: verdict %s, exit %d, unrendered %d, gaps %s", name, result.Report.Verdict, code, result.Report.Summary.UnrenderedDocuments, joinedGaps(result.Report))
	}
	return result
}

// wantPartly asserts that dropped documents with a literal apiVersion and kind
// leave the run UNKNOWN, are all named as partly read, keep exit 11 by default
// and exit 0 under blocked.
func wantPartly(t *testing.T, name string, manifests map[string]string) Result {
	t.Helper()
	result, request := partlyScan(t, manifests, "--fail-on", "blocked")
	if code := request.ExitCode(result.Report, result.Exit); result.Report.Verdict != scanreport.VerdictUnknown || code != scanreport.ExitPass ||
		result.Exit != scanreport.ExitUnknown || result.Report.Summary.UnrenderedDocuments != 0 || !strings.Contains(joinedGaps(result.Report), scanreport.ReasonDocumentsTemplated) {
		t.Errorf("%s: verdict %s, exit %d under blocked, %d by default, unrendered %d, gaps %s", name, result.Report.Verdict, code, result.Exit, result.Report.Summary.UnrenderedDocuments, joinedGaps(result.Report))
	}
	if len(result.Report.Omitted) == 0 {
		t.Errorf("%s: no dropped document named", name)
	}
	for _, entry := range result.Report.Omitted {
		if !entry.PartlyRead {
			t.Errorf("%s: omitted %+v", name, entry)
		}
	}
	return result
}

// A rendered chart keeps exit 0 under blocked. Its shell text in ConfigMap
// data and its alert template text are literal, so those documents are read in
// full; only the Deployment with a variable argument is dropped, partly read.
func TestPartlyReadRenderStaysExitZero(t *testing.T) {
	render := "---\n# Source: stack/templates/cm.yaml\n" + partlyConfigMap +
		"---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: scripts}\ndata:\n  run.sh: 'echo ${HOME}'\n" +
		"---\napiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata: {name: rules}\nspec:\n  groups: [{name: g, rules: [{alert: A, expr: 'up{job=\"${JOB}\"} == 0', annotations: {summary: '{{ $labels.instance }} down'}}]}]\n" +
		"---\n" + partlyDeployment
	result := wantPartly(t, "render", map[string]string{"render.yaml": render})
	if len(result.Report.Omitted) != 1 || result.Report.Summary.DocumentsRead != 3 || len(result.Report.Findings) != 0 {
		t.Fatalf("summary %+v omitted %+v findings %+v", result.Report.Summary, result.Report.Omitted, result.Report.Findings)
	}
	if entry := result.Report.Omitted[0]; entry.APIVersion != "apps/v1" || entry.Kind != "Deployment" {
		t.Fatalf("omitted %+v", entry)
	}
}

// A literal document with no removed version is named and keeps the run
// UNKNOWN: only the removed-API check read it.
func TestPartlyReadCleanStaysUnknown(t *testing.T) {
	result := wantPartly(t, "deployment beside read", map[string]string{"cm.yaml": partlyConfigMap, "web.yaml": partlyDeployment})
	summary := result.Report.Summary
	if summary.DocumentsRead != 1 || len(result.Report.Findings) != 0 || len(result.Report.Omitted) != 1 {
		t.Fatalf("summary %+v omitted %+v", summary, result.Report.Omitted)
	}
	if entry := result.Report.Omitted[0]; !entry.PartlyRead || entry.APIVersion != "apps/v1" || entry.Kind != "Deployment" {
		t.Fatalf("omitted %+v", entry)
	}
	human := string(scanreport.Human(result.Report, scanreport.HumanOptions{}))
	if !strings.Contains(human, "apps/v1 Deployment   partly read: removed-API check only") || strings.Contains(human, "${PORT}") {
		t.Fatalf("human:\n%s", human)
	}
}

// wantPartlyAlone asserts that a run holding only partly read documents is
// UNKNOWN and keeps exit 11 under blocked: nothing of the input was checked.
// The documents themselves are not counted as unread.
func wantPartlyAlone(t *testing.T, name string, manifests map[string]string) Result {
	t.Helper()
	result, request := partlyScan(t, manifests, "--fail-on", "blocked")
	if code := request.ExitCode(result.Report, result.Exit); result.Report.Verdict != scanreport.VerdictUnknown || code != scanreport.ExitUnknown ||
		!result.Report.Summary.NothingChecked || result.Report.Summary.UnrenderedDocuments != 0 {
		t.Errorf("%s: verdict %s, exit %d, summary %+v", name, result.Report.Verdict, code, result.Report.Summary)
	}
	for _, entry := range result.Report.Omitted {
		if !entry.PartlyRead {
			t.Errorf("%s: omitted %+v", name, entry)
		}
	}
	return result
}

// A partly read document on its own is UNKNOWN, never a pass, and keeps exit 11
// under blocked.
func TestPartlyReadSingleDocument(t *testing.T) {
	served := strings.Replace(partlyCronJob, "batch/v1beta1", "batch/v1", 1)
	wantPartlyAlone(t, "served CronJob alone", map[string]string{"cron.yaml": served})
	wantPartlyAlone(t, "Deployment alone", map[string]string{"web.yaml": partlyDeployment})
}

// The other checks do not read a dropped document, so it never passes,
// whatever it holds.
func TestPartlyReadUnreadByOtherChecks(t *testing.T) {
	for name, content := range map[string]string{
		"removed volume type":   "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec:\n  template:\n    spec:\n      volumes: [{name: g, gitRepo: {repository: r}}]\n      containers: [{name: web, image: 'example.invalid/web:${TAG}'}]\n",
		"kubeadm configuration": "apiVersion: kubeadm.k8s.io/v1beta3\nkind: ClusterConfiguration\napiServer:\n  extraArgs: {feature-gates: \"${GATES}\"}\n",
		"ConfigMap":             "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\ndata: {args: 'kube-apiserver ${EXTRA}'}\n",
		"custom kind":           "apiVersion: example.invalid/v1\nkind: Widget\nmetadata: {name: '${NAME}'}\n",
	} {
		wantPartly(t, name, map[string]string{"cm.yaml": partlyConfigMap, "other.yaml": content})
	}
}

// Template text anywhere in what may be a Kubernetes object, with a kind that
// is not a literal string, is not read: exit 11 under blocked.
func TestPartlyReadKindNotAString(t *testing.T) {
	for name, content := range map[string]string{
		"kind is a map":         "apiVersion: v1\nkind: {name: \"${KIND}\"}\nmetadata: {name: n}\n",
		"kind is a list":        "apiVersion: v1\nkind: [\"${KIND}\"]\nmetadata: {name: n}\n",
		"kind is empty":         "apiVersion: batch/v1beta1\nkind:\nmetadata: {name: \"${N}\"}\n",
		"no kind":               "apiVersion: batch/v1beta1\nmetadata: {name: \"{{ .N }}\"}\n",
		"templated keys":        "\"${A}\": batch/v1beta1\n\"${K}\": CronJob\n",
		"template text only":    "\"{{ include \\\"app.cronjob\\\" . }}\"\n",
		"list of templates":     "- \"${DOC}\"\n",
		"apiVersion is a map":   "apiVersion: {v: \"${V}\"}\nkind: CronJob\n",
		"kind is a flow marker": "apiVersion: v1\nkind: {{ .Values.kind }}\n",
	} {
		wantUnread(t, name, map[string]string{"cm.yaml": partlyConfigMap, "other.yaml": content})
	}
}

// Dropped documents alone never pass.
func TestPartlyReadAloneNeverPasses(t *testing.T) {
	result := wantPartlyAlone(t, "alone", map[string]string{"web.yaml": partlyDeployment})
	if len(result.Report.Passes) != 0 {
		t.Fatalf("passes %+v", result.Report.Passes)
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

// A file that does not parse at all (a raw template) is not read: alone or
// beside a read document it keeps exit 11 under blocked, with the next step.
func TestPartlyReadUnparseableFile(t *testing.T) {
	raw := "{{- if .Values.cron }}\n" + partlyCronJob + "{{- end }}\n"
	for name, manifests := range map[string]map[string]string{
		"alone":       {"cron.yaml": raw},
		"beside read": {"cron.yaml": raw, "cm.yaml": partlyConfigMap},
	} {
		result, request := partlyScan(t, manifests, "--fail-on", "blocked")
		if code := request.ExitCode(result.Report, result.Exit); result.Report.Verdict != scanreport.VerdictUnknown || code != scanreport.ExitUnknown {
			t.Errorf("%s: verdict %s, exit %d", name, result.Report.Verdict, code)
		}
		if human := string(scanreport.Human(result.Report, scanreport.HumanOptions{})); !strings.Contains(human, "not read (UNPARSEABLE): render it") {
			t.Errorf("%s: human:\n%s", name, human)
		}
	}
}

// A version removed at or before the current line is no rule finding of this
// upgrade: it is UNKNOWN with exit 11 under blocked, not BLOCKED, exactly as
// for a document that is read in full.
func TestPartlyReadRemovedBeforeCurrentLine(t *testing.T) {
	for name, content := range map[string]string{
		"partly read": partlyCronJob,
		"read":        strings.Replace(partlyCronJob, "echo ${DATE}", "date", 1),
	} {
		_, paths := files(t, map[string]string{"cron.yaml": content, "cm.yaml": partlyConfigMap})
		args := append(append(append([]string{}, paths...), declared...), "--now", testNow, "--from", "kubernetes=1.34.0", "--to", "kubernetes=1.35.0", "--fail-on", "blocked")
		request, err := ParseArgs(args)
		if err != nil {
			t.Fatal(err)
		}
		result := mustScan(t, nil, args...)
		code := request.ExitCode(result.Report, result.Exit)
		if result.Report.Verdict != scanreport.VerdictUnknown || code != scanreport.ExitUnknown || !strings.Contains(joinedGaps(result.Report), scanreport.ReasonAPIVersionNotServed) {
			t.Errorf("%s: verdict %s, exit %d, gaps %s", name, result.Report.Verdict, code, joinedGaps(result.Report))
		}
	}
}

// A partly read document is not an object that was checked, also when the
// served list of the target names its apiVersion and kind. The same object
// read in full is.
func TestPartlyReadIsNotChecked(t *testing.T) {
	for name, c := range map[string]struct {
		content string
		nothing bool
	}{
		"partly read": {partlyDeployment, true},
		"read":        {strings.Replace(partlyDeployment, `args: ["${PORT}"]`, `args: ["8080"]`, 1), false},
	} {
		result, _ := partlyScan(t, map[string]string{"web.yaml": c.content})
		if result.Report.Summary.NothingChecked != c.nothing {
			t.Errorf("%s: nothingChecked %v, gaps %s", name, result.Report.Summary.NothingChecked, joinedGaps(result.Report))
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
