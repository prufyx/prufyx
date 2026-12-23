// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

// TestCompareMeasure runs compare over folders of renders that the caller
// names, and writes what it answered. Without the variables it does nothing.
//
// PRUFYX_COMPARE_ROOT holds one folder per step with old-1.yaml, old-2.yaml and
// new.yaml; PRUFYX_COMPARE_STEPS names the folders, separated by commas;
// PRUFYX_COMPARE_OUT is the folder the answers are written to;
// PRUFYX_COMPARE_FLAGS are the further flags of every run.
func TestCompareMeasure(t *testing.T) {
	root, out := os.Getenv("PRUFYX_COMPARE_ROOT"), os.Getenv("PRUFYX_COMPARE_OUT")
	if root == "" || out == "" {
		t.Skip("no renders are named")
	}
	compareEnabled = true
	t.Cleanup(func() { compareEnabled = compareReleased })
	if err := os.MkdirAll(out, 0o700); err != nil {
		t.Fatal(err)
	}
	var summary strings.Builder
	for _, step := range strings.Split(os.Getenv("PRUFYX_COMPARE_STEPS"), ",") {
		path := func(name string) string { return filepath.Join(root, step, name+".yaml") }
		sizes, complete := []string{}, true
		for _, name := range []string{"old-1", "old-2", "new"} {
			raw, err := os.ReadFile(path(name))
			if err != nil {
				complete = false
				sizes = append(sizes, name+"=missing")
				continue
			}
			documents, unread := -1, 0
			if workspace, err := intake.DecodeRendered("render", raw); err == nil {
				documents, unread = len(workspace.Documents)+len(workspace.Omissions), len(workspace.Omissions)
			}
			sizes = append(sizes, fmt.Sprintf("%s=%dKiB/%ddocs/%dunread", name, len(raw)>>10, documents, unread))
		}
		if !complete {
			fmt.Fprintf(&summary, "STEP %s not run: %s\n", step, strings.Join(sizes, " "))
			continue
		}
		args := []string{"compare", "--old", path("old-1"), "--old-again", path("old-2"), "--new", path("new"), "--format", "json"}
		args = append(args, strings.Fields(os.Getenv("PRUFYX_COMPARE_FLAGS"))...)
		var stdout, stderr bytes.Buffer
		started := time.Now()
		code := Run(context.Background(), args, &stdout, &stderr, "measure")
		elapsed := time.Since(started)
		if err := os.WriteFile(filepath.Join(out, step+".json"), stdout.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&summary, "STEP %s exit=%d ms=%d %s\n", step, code, elapsed.Milliseconds(), strings.Join(sizes, " "))
		var report struct {
			ChecksDone string `json:"checksDone"`
			Checks     []struct {
				ID       string   `json:"id"`
				Done     bool     `json:"done"`
				Reasons  []string `json:"reasons"`
				Findings []struct {
					Blocked bool `json:"blocked"`
					Object  struct {
						Kind      string `json:"kind"`
						Namespace string `json:"namespace"`
						Name      string `json:"name"`
					} `json:"object"`
					Field string `json:"field"`
				} `json:"findings"`
				Images []struct {
					Before string `json:"before"`
					After  string `json:"after"`
				} `json:"images"`
			} `json:"checks"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
			fmt.Fprintf(&summary, " ERR %s\n", strings.TrimSpace(stderr.String()))
			continue
		}
		fmt.Fprintf(&summary, " %s\n", report.ChecksDone)
		for _, check := range report.Checks {
			for _, reason := range check.Reasons {
				if len(reason) > 230 {
					reason = reason[:230] + "..."
				}
				fmt.Fprintf(&summary, " NOTDONE %s: %s\n", check.ID, reason)
			}
			advisory := map[string]int{}
			for _, finding := range check.Findings {
				object := finding.Object.Kind + " " + finding.Object.Namespace + "/" + finding.Object.Name
				if finding.Blocked {
					fmt.Fprintf(&summary, " BLOCKED %s: %s %s\n", check.ID, object, finding.Field)
					continue
				}
				advisory[finding.Object.Kind+" "+finding.Field]++
			}
			if len(advisory) > 0 {
				fmt.Fprintf(&summary, " FINDING %s: %v\n", check.ID, advisory)
			}
			changed := 0
			for _, image := range check.Images {
				if image.Before != image.After {
					changed++
				}
			}
			if len(check.Images) > 0 {
				fmt.Fprintf(&summary, " IMAGES %d containers, %d changed\n", len(check.Images), changed)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(out, "summary.txt"), []byte(summary.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}
