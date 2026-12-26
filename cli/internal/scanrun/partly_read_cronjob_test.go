// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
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

// A removed API version in a document that holds `${DATE}` is found, and the
// run does not exit 0 under --fail-on blocked.
func TestScanRemovedAPIInDocumentWithShellVariable(t *testing.T) {
	_, paths := files(t, map[string]string{"cron.yaml": partlyCronJob})
	args := append(append(append([]string{}, paths...), declared...), "--now", testNow, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.16", "--fail-on", "blocked")
	request, err := ParseArgs(args)
	if err != nil {
		t.Fatal(err)
	}
	result := mustScan(t, nil, args...)
	if code := request.ExitCode(result.Report, result.Exit); result.Report.Verdict != scanreport.VerdictBlocked || code != scanreport.ExitBlocked {
		t.Fatalf("verdict %s, exit %d under --fail-on blocked", result.Report.Verdict, code)
	}
}
