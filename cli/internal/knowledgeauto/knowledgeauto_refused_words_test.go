// SPDX-License-Identifier: AGPL-3.0-only

package knowledgeauto

import (
	"strings"
	"testing"
)

// The way out that costs nothing comes first; the one that deletes the database
// says what is lost, and for which database it is safe.
func TestRefusedMessageSaysWhatRemovingLoses(t *testing.T) {
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	msg := (&Refused{Reason: "verification failed"}).Error()
	embedded := strings.Index(msg, "--knowledge=embedded")
	remove := strings.Index(msg, "remove the directory ")
	if embedded < 0 || remove < 0 || embedded > remove {
		t.Fatalf("--knowledge=embedded must come before removing: %s", msg)
	}
	for _, want := range []string{
		"the program then forgets which knowledge was the newest it had, so an older signed package is accepted again",
		"a database you made with `prufyx db update`",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q: %s", want, msg)
		}
	}
	if strings.Contains(msg, "resets the protection against older knowledge") {
		t.Errorf("message keeps the unclear wording: %s", msg)
	}
}
