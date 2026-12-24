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
	"github.com/prufyx/prufyx/cli/internal/projectcheck"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A project that Prufyx lists but that scan has no knowledge for: exit 11 in
// every format, never a PASS; a name no list holds: exit 2.
func TestScanListedNameCommand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "applyset.yaml")
	if err := os.WriteFile(path, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, namespace: default}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	declared := []string{"--distribution", "official_upstream", "--resource-scope-complete", "--target-api-apply-required", "--now", supersedeids.ClockString()}
	base := append([]string{path, "--from", "traefik=3.8.1", "--to", "traefik=3.8.2"}, declared...)
	code, stdout, stderr := runScan(t, base...)
	if code != ExitUnknown || !strings.HasPrefix(stdout, "UNKNOWN: ") || !strings.Contains(stdout, "COMPONENT_NOT_COVERED") && !strings.Contains(stdout, "scan has no knowledge about traefik") || strings.Contains(stdout, "NO BLOCKERS FOUND") {
		t.Fatalf("human: %d\n%s\n%s", code, stdout, stderr)
	}
	for _, format := range scanreport.Formats() {
		code, stdout, stderr = runScan(t, append(append([]string{}, base...), "--format", format)...)
		if code != ExitUnknown || !strings.Contains(stdout, "traefik") {
			t.Fatalf("%s: %d\n%s\n%s", format, code, stdout, stderr)
		}
	}
	code, stdout, _ = runScan(t, append(append([]string{}, base...), "--format", "json")...)
	report, err := scanreport.DecodeJSON([]byte(stdout))
	if code != ExitUnknown || err != nil || report.Verdict != scanreport.VerdictUnknown {
		t.Fatalf("json: %d %v", code, err)
	}
	// Nothing of the input was checked here, so blocked keeps the exit code and
	// says why; only none turns it into exit 0.
	code, stdout, stderr = runScan(t, append(append([]string{}, base...), "--fail-on", "blocked", "--format", "json")...)
	report, err = scanreport.DecodeJSON([]byte(stdout))
	if code != ExitUnknown || err != nil || !report.Summary.NothingChecked || !strings.Contains(stderr, "nothing of the input was read or checked") {
		t.Fatalf("fail-on blocked: %d %v %s", code, err, stderr)
	}
	code, stdout, stderr = runScan(t, append(append([]string{}, base...), "--fail-on", "none", "--format", "json")...)
	report, err = scanreport.DecodeJSON([]byte(stdout))
	if code != ExitOK || err != nil || report.Verdict != scanreport.VerdictUnknown || !strings.Contains(stderr, "this is not a PASS") {
		t.Fatalf("fail-on none: %d %v %s", code, err, stderr)
	}
	code, _, _ = runScan(t, append(append([]string{}, base...), "--redact")...)
	if code != ExitUnknown {
		t.Fatalf("redact: %d", code)
	}
	for _, slug := range []string{"cillium", "authentik", "kube-prometheus-stack"} {
		code, _, stderr = runScan(t, append([]string{path, "--to", slug + "=1.0.0"}, declared...)...)
		if code != ExitUsage || !strings.HasPrefix(stderr, "prufyx: unknown component") {
			t.Fatalf("%s: %d %s", slug, code, stderr)
		}
	}
}

// Every project the next step of scan sends the user to has that separate
// command, and it is accepted.
func TestScanSeparateCheckCommandExists(t *testing.T) {
	projects, err := projectcheck.Projects()
	if err != nil || len(projects) == 0 {
		t.Fatalf("projects: %v %v", projects, err)
	}
	for _, slug := range projects {
		var stdout, stderr bytes.Buffer
		code := Run(context.Background(), []string{"check", "project", "--project", slug, "--help"}, &stdout, &stderr, "test")
		if code != ExitOK || stdout.Len() == 0 {
			t.Errorf("prufyx check project --project %s --help: exit %d: %s", slug, code, stderr.String())
		}
	}
}
