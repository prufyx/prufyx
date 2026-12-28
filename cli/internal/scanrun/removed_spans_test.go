// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"
)

// TestConditionAcrossDocumentsHoldsThem: a condition in comments that opens
// before one "---" and closes after a later one may drop every document
// between them, so none of those blocks: the answer is UNKNOWN and the gap
// names the file.
func TestConditionAcrossDocumentsHoldsThem(t *testing.T) {
	t.Parallel()
	const args = "    args: [\"--insecure-port=8080\"]\n"
	pod := func(name string) string {
		return strings.Replace(layoutServerHead, "name: kube-apiserver,", "name: "+name+",", 1) + args
	}
	for name, mark := range map[string][2]string{
		"an action of Go":      {"# {{- if .Values.legacy }}", "# {{- end }}"},
		"a statement of Jinja": {"# {% if legacy %}", "# {% endif %}"},
	} {
		for layout, file := range map[string]string{
			"one document between the marks": mark[0] + "\n---\n" + pod("kube-apiserver") + "---\n" + mark[1] + "\n",
			"a document between marked ones": mark[0] + "\n---\n" + pod("first") + "---\n" + pod("second") + "---\n" + pod("third") + mark[1] + "\n",
		} {
			for mode, extra := range map[string][]string{"default": nil, "fail-on blocked": {"--fail-on", "blocked"}} {
				t.Run(name+"/"+layout+"/"+mode, func(t *testing.T) {
					t.Parallel()
					wantUnknownNaming(t, turnScan(t, map[string]string{"pod.yaml": file}, "1.23.17", "1.24.0", "official_upstream", extra...), "pod.yaml", "--insecure-port")
				})
			}
		}
	}
}

// TestOrdinaryFilesChangeNoAnswer: a script with the shell forms ${#name} and
// %{http_code}, and the config.yaml of an application with ${VAR} and no key of
// a node, are no templates: the exit under --fail-on blocked and a block beside
// them are those of the input without the file.
func TestOrdinaryFilesChangeNoAnswer(t *testing.T) {
	t.Parallel()
	for name, file := range map[string][2]string{
		"a length in a shell script":     {"run.sh", "#!/bin/sh\necho ${#list[@]} ${#name}\n"},
		"a format of curl":               {"run.sh", "#!/bin/sh\ncurl -s -w '%{http_code}' http://localhost/healthz\n"},
		"the config of an application":   {"app/config.yaml", "database:\n  url: ${DATABASE_URL}\n"},
		"a config with a value of a set": {"app/config.yaml", "greeting: \"{{ user }}\"\n"},
	} {
		t.Run(name+"/clean", func(t *testing.T) {
			t.Parallel()
			request := Request{FailOn: FailOnBlocked}
			exit := func(input map[string]string) (int, Result) {
				result := turnScan(t, input, "1.23.17", "1.24.0", "official_upstream")
				return request.ExitCode(result.Report, result.Exit), result
			}
			without, _ := exit(map[string]string{"other.yaml": otherObject})
			with, result := exit(map[string]string{"other.yaml": otherObject, file[0]: file[1]})
			if with != without {
				t.Fatalf("exit %d with the file, %d without it\n%s", with, without, gapText(result.Report, ""))
			}
		})
		t.Run(name+"/block", func(t *testing.T) {
			t.Parallel()
			pod := layoutServerHead + "    args: [\"--insecure-port=8080\"]\n"
			wantBlock(t, turnScan(t, map[string]string{"pod.yaml": pod, file[0]: file[1]}, "1.23.17", "1.24.0", "official_upstream"), "flag.kube-apiserver.insecure-port")
		})
	}
}
