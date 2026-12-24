// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
)

// When the end dates cannot be read, a --now in the past gives no PASS.
func TestPinnedNowWithUnreadableEndsGivesNoPass(t *testing.T) {
	wall := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	setWallClock(t, wall)
	broken := func() ([]knowledgeage.Source, error) { return nil, errors.New("unreadable end") }
	for _, test := range []struct {
		name   string
		now    time.Time
		inner  int
		want   int
		output bool
	}{
		{"past, pass", wall.Add(-24 * time.Hour), ExitOK, ExitUnknown, false},
		{"past, blocked", wall.Add(-24 * time.Hour), ExitBlocked, ExitBlocked, true},
		{"past, unknown", wall.Add(-24 * time.Hour), ExitUnknown, ExitUnknown, true},
		{"the real time", wall, ExitOK, ExitOK, true},
	} {
		var out, errs bytes.Buffer
		code := runtime{stdout: &out, stderr: &errs}.pinnedNowGuard([]string{"--now", test.now.Format(time.RFC3339)}, broken, func(r runtime, _ []string) int {
			fmt.Fprint(r.stdout, "report")
			return test.inner
		})
		if code != test.want || strings.Contains(out.String(), "report") != test.output {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", test.name, code, out.String(), errs.String())
		}
	}
}
