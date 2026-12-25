// SPDX-License-Identifier: AGPL-3.0-only

package knowledgeauto

import (
	"strings"
	"testing"
)

// The refusal names the directory to remove and says what removing it costs.
func TestRefusedMessageNamesTheDirectoryAndWhatRemovingCosts(t *testing.T) {
	data := t.TempDir()
	t.Setenv("XDG_DATA_HOME", data)
	root, ok := DefaultRoot()
	if !ok {
		t.Fatal("no default root")
	}
	msg := (&Refused{Reason: "verification failed"}).Error()
	for _, want := range []string{
		"remove the directory " + root,
		"the program then forgets which knowledge was the newest it had, so an older signed package is accepted again",
		"a database made by another prufyx version",
		"refuses a damaged one",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q: %s", want, msg)
		}
	}
	if strings.Contains(msg, "an older prufyx made") {
		t.Errorf("message keeps the inexact wording: %s", msg)
	}
}
