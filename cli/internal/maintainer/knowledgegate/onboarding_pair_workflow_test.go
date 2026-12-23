// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The workflow gives the flag on a pull request only, in one guarded place
// before the gate runs.
func TestSignedPairGraceWorkflow(t *testing.T) {
	t.Parallel()
	const flag = "--signed-pair-grace"
	const begin, end = "# signed-pair-grace:begin", "# signed-pair-grace:end"
	text := workflowText(t)
	from, to := strings.Index(text, begin), strings.Index(text, end)
	if strings.Count(text, begin) != 1 || strings.Count(text, end) != 1 || from > to {
		t.Fatal("want exactly one guarded block")
	}
	if at := strings.Index(text, flag); strings.Count(text, flag) != 1 || at < from || at > to {
		t.Fatal("the flag is not exactly once, inside the guard")
	}
	if run := strings.Index(text, `"${RUNNER_TEMP}/prufyx-maintainer" "${args[@]}"`); run < to {
		t.Fatal("the guard does not come before the gate invocation")
	}
	for event, want := range map[string]bool{"pull_request_target": true, "merge_group": false, "schedule": false, "workflow_dispatch": false, "pull_request": false, "": false} {
		cmd := exec.Command("bash", "-c", "set -euo pipefail\nargs=(gate verify)\n"+text[from:to]+"\nprintf '%s\\n' \"${args[@]}\"\n")
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GITHUB_EVENT_NAME=" + event}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%q: %v %s", event, err, out)
		}
		got := strings.Fields(string(out))
		if has := len(got) == 3 && got[2] == flag; has != want || (!want && len(got) != 2) {
			t.Fatalf("%q: arguments %q", event, got)
		}
	}
}
