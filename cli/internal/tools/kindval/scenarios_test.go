// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var hex64 = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// checkScenario applies the scenario rules to one file's bytes.
func checkScenario(data []byte) error {
	var c Claims
	if err := decodeJSON(data, &c); err != nil {
		return err
	}
	if c.Schema != ClaimsSchemaV4 || len(c.Lines) != 0 || len(c.Claims) == 0 {
		return errScenario("schema v4, no lines, at least one claim")
	}
	if err := c.validate(false); err != nil {
		return err
	}
	if holdsMember(data, "data", "stringData") {
		return errScenario("holds a data or stringData member")
	}
	for _, cl := range c.Claims {
		if cl.Kind != KindAddonHop || cl.Control != "" {
			return errScenario("only addon-hop claims")
		}
		s := cl.Subject
		if s.Profile != "chart-defaults" || string(s.Values) != "{}" {
			return errScenario("profile chart-defaults with no values")
		}
		for _, raw := range []json.RawMessage{s.From, s.To} {
			e, err := hopEnd(raw)
			if err != nil {
				return err
			}
			if !strings.HasPrefix(e.Chart.Repository, "https://") || !validChartRepository(e.Chart.Repository, false) || !hex64.MatchString(e.Chart.SHA256) || e.Chart.Version == "" {
				return errScenario("public https repository, version and 64 hex digest on both ends")
			}
		}
		if len(s.Probes) < 2 {
			return errScenario("more than one probe")
		}
	}
	return nil
}

type errScenario string

func (e errScenario) Error() string { return string(e) }

func scenarioFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("scenarios", "*", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no scenario files: %v", err)
	}
	return files
}

func TestScenarioFilesDecodeStrictly(t *testing.T) {
	files := scenarioFiles(t)
	have := map[string]bool{}
	for _, f := range files {
		have[filepath.ToSlash(f)] = true
	}
	// A required minimum, not a total: later batches add files beside these.
	for _, want := range []string{
		"coredns/1.12-to-1.13", "coredns/1.13-to-1.14",
		"kube-state-metrics/2.18-to-2.19", "kube-state-metrics/2.19-to-2.20",
		"metrics-server/0.7-to-0.8", "metrics-server/0.8-to-0.9",
		"fluent-bit/4.2-to-5.0", "fluent-bit/5.0-to-5.1",
		"ingress-nginx/1.13-to-1.14", "ingress-nginx/1.14-to-1.15",
	} {
		if !have["scenarios/"+want+".json"] {
			t.Errorf("required scenario file %s.json is missing", want)
		}
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkScenario(data); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestScenarioFilesRefuseViolations(t *testing.T) {
	data, err := os.ReadFile(scenarioFiles(t)[0])
	if err != nil {
		t.Fatal(err)
	}
	good := string(data)
	if err := checkScenario(data); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	digest := regexp.MustCompile(`sha256:[0-9a-f]{64}`).FindString(good)
	repo := regexp.MustCompile(`"repository": "[^"]+"`).FindString(good)
	cases := map[string]string{
		"data member":       strings.Replace(good, `"labels"`, `"data": {"k": "v"}, "labels"`, 1),
		"stringData member": strings.Replace(good, `"labels"`, `"stringData": {"k": "v"}, "labels"`, 1),
		"nested data":       strings.Replace(good, `"app": "hop-probe"`, `"app": "hop-probe", "x": {"data": 1}`, 1),
		"http repository":   strings.Replace(good, repo, `"repository": "http://charts.example.io"`, 1),
		"ip repository":     strings.Replace(good, repo, `"repository": "https://10.0.0.1"`, 1),
		"numeric host":      strings.Replace(good, repo, `"repository": "https://0x7f.0.0.1"`, 1),
		"wildcard dns":      strings.Replace(good, repo, `"repository": "https://10-0-0-1.sslip.io"`, 1),
		"localhost":         strings.Replace(good, repo, `"repository": "https://localhost"`, 1),
		"digest dropped":    strings.Replace(good, `"sha256": "`+digest+`"`, `"name2": "x"`, 1),
		"digest short":      strings.Replace(good, digest, digest[:len(digest)-1], 1),
		"digest upper":      strings.Replace(good, digest, strings.ToUpper(digest), 1),
		"profile":           strings.Replace(good, `"chart-defaults"`, `"tuned"`, 1),
		"values override":   strings.Replace(good, `"values": {}`, `"values": {"replicaCount": 2}`, 1),
		"unknown member":    strings.Replace(good, `"expect"`, `"extra": 1, "expect"`, 1),
	}
	for name, bad := range cases {
		if bad == good {
			t.Errorf("%s: mutation did not change the file", name)
			continue
		}
		if err := checkScenario([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
