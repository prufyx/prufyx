// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const scanCronJob = "apiVersion: batch/v1beta1\nkind: CronJob\nmetadata:\n  name: nightly-report\n  namespace: default\n"

func runScan(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(context.Background(), floorNowArgs(append([]string{"scan"}, args...)), &stdout, &stderr, "test")
	return code, stdout.String(), stderr.String()
}

// TestScanCommand: the command maps the scan outcome to output and exit
// codes: 10 for a blocker, 11 for gaps, 2 for input it does not accept.
func TestScanCommand(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "applyset.yaml")
	if err := os.WriteFile(path, []byte(scanCronJob), 0o600); err != nil {
		t.Fatal(err)
	}
	declared := []string{"--distribution", "official_upstream", "--resource-scope-complete", "--target-api-apply-required", "--now", supersedeids.ClockString()}
	code, stdout, stderr := runScan(t, append([]string{path, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3"}, declared...)...)
	if code != ExitBlocked || !strings.HasPrefix(stdout, "BLOCKED: 1 problem must be fixed; ") || !strings.Contains(strings.SplitN(stdout, "\n", 2)[0], " not checked") || !strings.Contains(stdout, "CronJob default/nightly-report") || !quietOrAgeNote(stderr) {
		t.Fatalf("blocked: %d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, _ = runScan(t, append([]string{path, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--format", "json"}, declared...)...)
	report, err := scanreport.DecodeJSON([]byte(stdout))
	if code != ExitBlocked || err != nil || report.Verdict != scanreport.VerdictBlocked || report.Provenance.NetworkUsed {
		t.Fatalf("json: %d %v", code, err)
	}
	// An upgrade that skips release lines is planned line by line under the
	// reviewed Kubernetes path policy, and blocks on the reviewed removal of
	// the line it enters (it used to answer "NO BLOCKERS FOUND").
	code, stdout, _ = runScan(t, append([]string{path, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.30.4"}, declared...)...)
	// No kubelet version is declared: the one area not checked before is
	// joined by the kubelet skew of each of the six steps.
	if code != ExitBlocked || !strings.HasPrefix(stdout, "BLOCKED: 1 problem must be fixed; 7 areas were not checked\n") || !strings.Contains(stdout, "kubernetes 1.24.17 -> 1.30.4: 6 hops (path policy sequential_minor)") {
		t.Fatalf("skipped lines: %d\n%s", code, stdout)
	}
	for _, step := range []string{"1.24.17 -> 1.25", "1.25 -> 1.26", "1.26 -> 1.27", "1.27 -> 1.28", "1.28 -> 1.29", "1.29 -> 1.30.4"} {
		if !strings.Contains(stdout, "kubernetes "+step+"   the kubelet version skew of this step is not checked") {
			t.Fatalf("no kubelet gap for %s:\n%s", step, stdout)
		}
	}
	// Removed at or before the current line: no rule decides it, and the
	// answer names it instead of "no blockers".
	code, stdout, _ = runScan(t, append([]string{path, "--from", "kubernetes=1.25.2", "--to", "kubernetes=1.30.4"}, declared...)...)
	// Over several minor versions the first line names the steps first.
	// No kubelet version is declared, so no step is decided and the line
	// does not say the steps are judged.
	if code != ExitUnknown || !strings.HasPrefix(stdout, "UNKNOWN: not one step, go through 1.26, 1.27, 1.28, 1.29, 1.30; manifests use API versions the target does not serve; ") || !strings.HasSuffix(strings.SplitN(stdout, "\n", 2)[0], " other areas were not checked") || strings.Contains(stdout, "NO BLOCKERS FOUND") {
		t.Fatalf("unknown: %d\n%s", code, stdout)
	}
	code, _, stderr = runScan(t, path, "--to", "kubernets=1.30.4")
	if code != ExitUsage || !strings.HasPrefix(stderr, "prufyx: unknown component") || !strings.Contains(stderr, "kubernetes") {
		t.Fatalf("usage: %d %s", code, stderr)
	}
	code, stdout, _ = runScan(t, "--help")
	if code != ExitOK || !strings.HasPrefix(stdout, "Usage: prufyx scan") {
		t.Fatalf("help: %d %s", code, stdout)
	}
	previous := scanStdin
	scanStdin = strings.NewReader(scanCronJob)
	defer func() { scanStdin = previous }()
	code, stdout, _ = runScan(t, append([]string{"-", "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--redact"}, declared...)...)
	if code != ExitBlocked || strings.Contains(stdout, "nightly-report") {
		t.Fatalf("stdin: %d\n%s", code, stdout)
	}
	var help bytes.Buffer
	Run(context.Background(), nil, &help, &bytes.Buffer{}, "test")
	// intentionally changed: the root overview lists scan; its usage is in scan help
	if !strings.Contains(help.String(), "  scan  ") {
		t.Fatal("root help does not list scan")
	}
}

func scanFormatsFixture(t *testing.T) (string, []string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "applyset.yaml")
	if err := os.WriteFile(path, []byte(scanCronJob), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, []string{"--distribution", "official_upstream", "--resource-scope-complete", "--target-api-apply-required", "--now", supersedeids.ClockString()}
}

// TestScanFormatsExitCodes: human, json, sarif and markdown exit the same
// for a blocked scan (10), also over skipped lines, and a scan with
// unchecked areas (11); the passing
// case needs line reviews the embedded knowledge does not carry, so it is
// covered at the scan level with test knowledge.
func TestScanFormatsExitCodes(t *testing.T) {
	t.Parallel()
	path, declared := scanFormatsFixture(t)
	for name, tc := range map[string]struct {
		from, to string
		exit     int
	}{
		"blocked":               {"kubernetes=1.24.17", "kubernetes=1.25.3", ExitBlocked},
		"blocked skipped lines": {"kubernetes=1.24.17", "kubernetes=1.30.4", ExitBlocked},
		"unknown":               {"kubernetes=1.25.2", "kubernetes=1.30.4", ExitUnknown},
	} {
		for _, format := range []string{"human", "json", "sarif", "markdown"} {
			code, stdout, stderr := runScan(t, append([]string{path, "--from", tc.from, "--to", tc.to, "--format", format}, declared...)...)
			if code != tc.exit || stdout == "" || !quietOrAgeNote(stderr) {
				t.Errorf("%s/%s: exit %d, stdout %d bytes, stderr %q", name, format, code, len(stdout), stderr)
			}
		}
	}
}

// TestScanFormatsDeterministic: two runs print the same bytes.
func TestScanFormatsDeterministic(t *testing.T) {
	t.Parallel()
	path, declared := scanFormatsFixture(t)
	for _, format := range []string{"human", "json", "sarif", "markdown"} {
		command := append([]string{path, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--format", format}, declared...)
		_, first, _ := runScan(t, command...)
		_, second, _ := runScan(t, command...)
		if first != second || !strings.HasSuffix(first, "\n") {
			t.Errorf("%s differs between runs", format)
		}
	}
}

// TestScanRedactFormats: --redact removes the file, namespace and name from
// every format, SARIF and Markdown included, and keeps the exit code.
func TestScanRedactFormats(t *testing.T) {
	t.Parallel()
	path, declared := scanFormatsFixture(t)
	for _, format := range []string{"human", "json", "sarif", "markdown"} {
		code, stdout, _ := runScan(t, append([]string{path, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--format", format, "--redact", "--verbose"}, declared...)...)
		if code != ExitBlocked {
			t.Errorf("%s: exit %d", format, code)
		}
		for _, secret := range []string{"applyset", "nightly-report", filepath.Dir(path), "default/"} {
			if strings.Contains(stdout, secret) {
				t.Errorf("%s leaks %q:\n%s", format, secret, stdout)
			}
		}
	}
	_, stdout, _ := runScan(t, append([]string{path, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--format", "sarif"}, declared...)...)
	if !strings.Contains(stdout, `"uri": "`+filepath.Base(path)+`"`) && !strings.Contains(stdout, filepath.Base(path)) {
		t.Fatalf("unredacted sarif lacks the path:\n%s", stdout)
	}
}

// TestScanFormatRejected: an unknown format is a usage error with nothing
// on standard output.
func TestScanFormatRejected(t *testing.T) {
	t.Parallel()
	path, declared := scanFormatsFixture(t)
	for _, format := range []string{"xml", "SARIF", "sarif2", ""} {
		code, stdout, stderr := runScan(t, append([]string{path, "--to", "kubernetes=1.25.3", "--format", format}, declared...)...)
		if code != ExitUsage || stdout != "" || !strings.HasPrefix(stderr, "prufyx: ") {
			t.Errorf("%q: exit %d stdout %q stderr %q", format, code, stdout, stderr)
		}
	}
}

// quietOrAgeNote reports whether stderr is empty or only the one-line note
// that embedded knowledge expires soon. The mechanical Kubernetes rules are
// reviewed after the 30-day window of the older rules begins, so a clock at
// which they are current is inside it.
func quietOrAgeNote(stderr string) bool {
	return stderr == "" || (strings.HasPrefix(stderr, "prufyx: note: ") && strings.Count(strings.TrimRight(stderr, "\n"), "\n") == 0)
}

// TestScanFailOnNoteAndNotServed: --fail-on none reports a blocked scan as
// exit 0 and says on standard error that this is not a pass; the not-served
// gap (CronJob batch/v1beta1 past its removal, 1.25 to 1.26) keeps exit 11
// under every --fail-on value and prints no note; the flag never changes the
// report.
func TestScanFailOnNoteAndNotServed(t *testing.T) {
	t.Parallel()
	path, declared := scanFormatsFixture(t)
	run := func(from, to, failOn string) (int, string, string) {
		return runScan(t, append([]string{path, "--from", from, "--to", to, "--fail-on", failOn}, declared...)...)
	}
	code, out, stderr := run("kubernetes=1.24.17", "kubernetes=1.25.3", "none")
	if code != 0 || !strings.Contains(stderr, "prufyx: note: verdict BLOCKED (exit 10) reported as exit 0 by --fail-on none; this is not a PASS") {
		t.Errorf("none/blocked: exit %d stderr %q", code, stderr)
	}
	if plain, plainOut, _ := runScan(t, append([]string{path, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3"}, declared...)...); plain != ExitBlocked || plainOut != out {
		t.Errorf("--fail-on changed the report or default exit %d", plain)
	}
	for _, failOn := range []string{"unknown", "blocked", "none"} {
		code, out, stderr := run("kubernetes=1.25.3", "kubernetes=1.26.15", failOn)
		if code == 0 || strings.Contains(stderr, "this is not a PASS") {
			t.Errorf("--fail-on %s not-served: exit %d stderr %q", failOn, code, stderr)
		}
		if !strings.Contains(out, "does not serve") {
			t.Errorf("--fail-on %s: report lacks the not-served text: %s", failOn, out)
		}
	}
}
