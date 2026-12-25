// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The Action takes the inputs of the scan and compare with its three inputs, and
// nothing else: no input, output, step, script or command of an update check.
func TestActionAcceptsExactlyTheReleasedInputs(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var action struct {
		Inputs  map[string]any
		Outputs map[string]any
	}
	if err := yaml.Unmarshal(raw, &action); err != nil {
		t.Fatal(err)
	}
	inputs := []string{
		"archive-sha256", "compare", "compare-cluster-matches-old", "compare-fail-on", "compare-format",
		"config", "distribution", "fail-on", "format", "from", "knowledge-db", "kubelet-version-max",
		"kubelet-version-min", "paths", "redact", "require-basis", "resource-scope-complete",
		"target-api-apply-required", "to", "verify-attestation", "version",
	}
	if got := slices.Sorted(maps.Keys(action.Inputs)); !slices.Equal(got, inputs) {
		t.Errorf("inputs: %q", got)
	}
	outputs := []string{"compare-report", "exit-code", "report-file", "verdict"}
	if got := slices.Sorted(maps.Keys(action.Outputs)); !slices.Equal(got, outputs) {
		t.Errorf("outputs: %q", got)
	}
	// With compare and no paths, a declared kubelet version still runs the scan.
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.Contains(line, "inputs.compare != 'true'") {
			continue
		}
		for _, name := range []string{"kubelet-version-min", "kubelet-version-max"} {
			if !strings.Contains(line, "inputs."+name+" != ''") {
				t.Errorf("the Scan step ignores %s when compare is on", name)
			}
		}
	}
	if !strings.Contains(string(raw), "inputs.compare != 'true' || inputs.paths != ''") {
		t.Error("the Scan step has no compare condition")
	}
	if text := string(raw); strings.Contains(text, "update-") || strings.Contains(text, "PRUFYX_IN_UPDATE") {
		t.Error("the Action still names an update check")
	}
	scripts, err := filepath.Glob(filepath.Join("..", "..", "..", "scripts", "action", "*update*"))
	if err != nil || len(scripts) != 0 {
		t.Errorf("scripts of an update check: %q %v", scripts, err)
	}
	for _, command := range []string{"update-pr", "update-render-plan"} {
		out, note, code := runArgs(command)
		if code != 2 || out != "" || !strings.Contains(note, "unknown command") {
			t.Errorf("%s: %d %q %q", command, code, out, note)
		}
	}
}
