// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/hoprecord"
)

// A panic anywhere under the command is one line and exit 1, never Go's exit 2
// with an empty stdout. The seam is vfVerify, the one call into the checker.
func TestHopVerifyPanicIsOneErrorLine(t *testing.T) {
	s := newHvSetup(t)
	saved := vfVerify
	t.Cleanup(func() { vfVerify = saved })
	vfVerify = func([]byte, hoprecord.Run, hoprecord.Run, hoprecord.Pins) hoprecord.Verdict {
		panic("injected")
	}
	rc, out, errs := s.call(nil, nil)
	if rc != hvExitError || out != "ERROR internal\n" || errs != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q; want exit 1, %q and nothing else", rc, out, errs, "ERROR internal\n")
	}
	// The seam restored, the same inputs admit again: nothing was left half done.
	vfVerify = saved
	if rc, out, _ := s.call(nil, nil); rc != hvExitAdmit || hvAdmitLine.FindString(out) == "" {
		t.Fatalf("exit %d, stdout %q", rc, out)
	}
}
