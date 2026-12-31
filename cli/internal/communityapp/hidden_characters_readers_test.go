// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// hiddenCharacters are characters a reader of the text does not see and that
// can make a key, or a line, differ from what stands on the screen.
var hiddenCharacters = map[string]string{
	"byte order mark":     "\ufeff",
	"line separator":      "\u2028",
	"paragraph separator": "\u2029",
	"next line":           "\u0085",
	"nul":                 "\x00",
	"lone return":         "\r",
}

// yamlReaderNames are the cases of byteOrderMarkCases whose input is YAML.
var yamlReaderNames = []string{
	"argo-cd resource exclusions", "cilium config map", "custom resources", "prometheus alertmanager",
	"prometheus remote write", "prometheus scrape", "tekton",
}

// yamlReaderCases holds, for each YAML reader of check cncf, an input that is
// BLOCKED.
func yamlReaderCases(t *testing.T) []readerCase {
	var cases []readerCase
	for _, tc := range byteOrderMarkCases() {
		if slices.Contains(yamlReaderNames, tc.name) {
			cases = append(cases, tc)
		}
	}
	if len(cases) != len(yamlReaderNames) {
		t.Fatalf("readers found: %d of %d", len(cases), len(yamlReaderNames))
	}
	for _, tc := range byteOrderMarkCases() {
		switch tc.name {
		case "opentelemetry":
			tc.files = map[string]string{"in": "exporters:\n  debug: {}\n  logging:\n    verbosity: detailed\n"}
			cases = append(cases, tc)
		case "kubernetes manifests":
			tc.files = map[string]string{"in": "apiVersion: flowcontrol.apiserver.k8s.io/v1beta3\nkind: FlowSchema\nmetadata:\n  name: a\n"}
			cases = append(cases, tc)
		}
	}
	return cases
}

// A hidden character anywhere after the start of a YAML input must never turn
// an answer into PASS.
func TestNoYAMLReaderPassesBehindAHiddenCharacter(t *testing.T) {
	t.Parallel()
	for _, tc := range yamlReaderCases(t) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "in")
			args := strings.Fields(tc.line)
			for i, arg := range args {
				if arg == "@in" {
					args[i] = path
				}
			}
			run := func(body string) (int, string) {
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				var stdout, stderr bytes.Buffer
				code := Run(t.Context(), floorNowArgs(append(slices.Clone(args), "--format", "json")), &stdout, &stderr, "test")
				return code, stdout.String() + stderr.String()
			}
			text := tc.files["in"]
			if code, out := run(text); code != tc.want {
				t.Fatalf("plain: exit=%d want=%d %s", code, tc.want, out)
			}
			for name, hidden := range hiddenCharacters {
				var passed []int
				for at := 1; at <= len(text); at++ {
					// A return in front of a line feed is an ordinary line end.
					if hidden == "\r" && at < len(text) && text[at] == '\n' {
						continue
					}
					if code, _ := run(text[:at] + hidden + text[at:]); code == ExitOK {
						passed = append(passed, at)
					}
				}
				if len(passed) != 0 {
					t.Errorf("%s: PASS at byte offsets %v of %q", name, passed, text)
				}
			}
		})
	}
}
