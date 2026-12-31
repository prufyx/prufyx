// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The tip statement of the gate: --base-is-tip is passed by the workflow only
// when the live tip of main equals the commit the gate compares against. These
// tests pin the Go side (the flag is off unless it is given exactly, and
// without it no bot approval is admitted) and run the workflow's own guard
// text against a stub of the one command it reads the live tip with.

const tipRefusal = "tip of the base branch"

// verifyCLI runs `gate verify` over a bot-signed rule change and returns the
// exit code, the report text and the error output.
func verifyCLI(t *testing.T, extra ...string) (int, string, string) {
	t.Helper()
	f := newBotRuleRun(t)
	f.both(f.head, f.bot, f.record(botA))
	raw, err := os.ReadFile(filepath.Join(f.base.Root, filepath.FromSlash(f.layout.ApprovalKeysPath)))
	if err != nil {
		t.Fatal(err)
	}
	report := filepath.Join(t.TempDir(), "report.json")
	args := append([]string{"verify", "--base", f.base.Root, "--head", f.head.Root, "--now", gateNow.Format("2006-01-02T15:04:05Z"),
		"--approval-keys-digest", pinnedDigest(raw), "--report", report}, extra...)
	var stdout, stderr bytes.Buffer
	code := mainWith(args, func(string) string { return "" }, &stdout, &stderr, DefaultLayout())
	text, err := os.ReadFile(report)
	if err != nil {
		text = nil // a rejected command writes no report
	}
	return code, string(text), stderr.String()
}

func TestBaseIsTipFlag(t *testing.T) {
	t.Parallel()
	t.Run("absent: bot approvals are refused", func(t *testing.T) {
		t.Parallel()
		code, report, _ := verifyCLI(t)
		if code == 0 || !strings.Contains(report, tipRefusal) {
			t.Fatalf("exit %d, report without the tip refusal: %.300s", code, report)
		}
	})
	t.Run("stated false: bot approvals are refused", func(t *testing.T) {
		t.Parallel()
		code, report, _ := verifyCLI(t, "--base-is-tip=false")
		if code == 0 || !strings.Contains(report, tipRefusal) {
			t.Fatalf("exit %d, report without the tip refusal: %.300s", code, report)
		}
	})
	t.Run("stated: the tip refusal is gone", func(t *testing.T) {
		t.Parallel()
		code, report, stderr := verifyCLI(t, "--base-is-tip")
		if report == "" {
			t.Fatalf("exit %d, no report: %s", code, stderr)
		}
		if strings.Contains(report, tipRefusal) {
			t.Fatalf("the statement was not read: %.300s", report)
		}
	})
	t.Run("anything but a bool is rejected before the gate runs", func(t *testing.T) {
		t.Parallel()
		for _, extra := range [][]string{{"--base-is-tip=maybe"}, {"--base-is-tip=yes"}, {"--base-is-tip", "true"}, {"--base-is-tip=", ""}, {"--base-is-tip=1", "--base-is-tip=x"}} {
			code, report, _ := verifyCLI(t, extra...)
			if code != 2 || report != "" {
				t.Fatalf("%q: exit %d, report %.100s", extra, code, report)
			}
		}
	})
}

// The gate itself, without the command line: the option is read from nothing
// else, and an unset option refuses with the reason.
func TestBotApprovalWithoutTipStatement(t *testing.T) {
	t.Parallel()
	f := newBotRuleRun(t)
	f.both(f.head, f.bot, f.record(botA))
	requireFail(t, f.run(t, func(o *Options) { o.BotBaseIsTip = false }), tipRefusal)
	// Control: stated, the bot checks of the same change pass.
	requireBotChecksPass(t, f.run(t, nil))
}

const (
	tipBegin = "# base-is-tip:begin"
	tipEnd   = "# base-is-tip:end"
)

func workflowText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "knowledge-gate.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// The statement is made in one place of the workflow, before the gate runs.
func TestBaseIsTipWorkflowShape(t *testing.T) {
	t.Parallel()
	text := workflowText(t)
	if n := strings.Count(text, tipBegin); n != 1 || strings.Count(text, tipEnd) != 1 {
		t.Fatalf("want exactly one guarded block, got %d begin markers", n)
	}
	begin, end := strings.Index(text, tipBegin), strings.Index(text, tipEnd)
	if begin > end {
		t.Fatal("the block ends before it begins")
	}
	if n := strings.Count(text, "--base-is-tip"); n != 1 {
		t.Fatalf("the flag appears %d times, want once, inside the guard", n)
	}
	if at := strings.Index(text, "--base-is-tip"); at < begin || at > end {
		t.Fatal("the flag is outside the guarded block")
	}
	if strings.Contains(strings.ToLower(text), "base_is_tip") {
		t.Fatal("the statement is also carried by a variable")
	}
	if run := strings.Index(text, `"${RUNNER_TEMP}/prufyx-maintainer" "${args[@]}"`); run < end {
		t.Fatal("the guard does not come before the gate invocation")
	}
}

// guardRun runs the workflow's own guarded block with the live-tip command
// replaced by a stub, and returns the arguments it added.
func guardRun(t *testing.T, event, baseSHA, mode, tip string) []string {
	t.Helper()
	text := workflowText(t)
	begin, end := strings.Index(text, tipBegin), strings.Index(text, tipEnd)
	if begin < 0 || end < begin {
		t.Fatal("no guarded block")
	}
	script := "set -euo pipefail\nargs=(gate verify)\n" + text[begin:end] + "\nprintf '%s\\n' \"${args[@]}\"\n"
	dir := t.TempDir()
	repo := "example/repo"
	if mode == "norepo" {
		repo = "" // the stub answers, but there is no repository to name
	}
	// The stub answers only the exact question the block must ask: the main
	// branch of the repository named by GITHUB_REPOSITORY.
	stub := "#!/bin/sh\n[ \"$#\" = 3 ] && [ \"$1\" = ls-remote ] && [ \"$2\" = https://github.com/example/repo.git ] && [ \"$3\" = refs/heads/main ] || exit 1\ncase \"$STUB_MODE\" in\n  fail) exit 1 ;;\n  two) printf '%s\\trefs/heads/main\\n%s\\trefs/heads/main\\n' \"$STUB_TIP\" \"$STUB_TIP\" ;;\n  *) printf '%s\\trefs/heads/main\\n' \"$STUB_TIP\" ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(dir, "git"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, "-c", script)
	cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH"), "GITHUB_EVENT_NAME=" + event, "GITHUB_REPOSITORY=" + repo,
		"BASE_SHA=" + baseSHA, "STUB_MODE=" + mode, "STUB_TIP=" + tip}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("guard script: %v\n%s", err, out)
	}
	return strings.Fields(string(out))
}

func TestBaseIsTipWorkflowGuard(t *testing.T) {
	t.Parallel()
	a, b := strings.Repeat("a", 40), strings.Repeat("b", 40)
	cases := []struct {
		name, event, base, mode, tip string
		want                         bool
	}{
		{"pull request, base is the live tip", "pull_request_target", a, "ok", a, true},
		{"merge queue, group base is the live tip", "merge_group", a, "ok", a, true},
		{"pull request, main moved", "pull_request_target", a, "ok", b, false},
		{"merge queue, main moved", "merge_group", a, "ok", b, false},
		{"the tip cannot be read", "pull_request_target", a, "fail", "", false},
		{"no answer for the ref", "pull_request_target", a, "ok", "", false},
		{"tip and base both empty", "pull_request_target", "", "ok", "", false},
		{"equal but not a commit id", "pull_request_target", "main", "ok", "main", false},
		{"equal but short", "pull_request_target", a[:39], "ok", a[:39], false},
		{"equal but upper case", "pull_request_target", strings.ToUpper(a), "ok", strings.ToUpper(a), false},
		{"equal but too long", "pull_request_target", a + "a", "ok", a + "a", false},
		{"two answer lines, both the base", "pull_request_target", a, "two", a, false},
		{"empty repository name", "pull_request_target", a, "norepo", a, false},
		{"scheduled run", "schedule", a, "ok", a, false},
		{"manual run", "workflow_dispatch", a, "ok", a, false},
		{"no event", "", a, "ok", a, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := guardRun(t, c.event, c.base, c.mode, c.tip)
			has := len(got) == 3 && got[2] == "--base-is-tip"
			if c.want && !has || !c.want && len(got) != 2 {
				t.Fatalf("arguments %q, want the statement %v", got, c.want)
			}
		})
	}
}
