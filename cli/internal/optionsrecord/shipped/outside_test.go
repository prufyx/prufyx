// SPDX-License-Identifier: AGPL-3.0-only

package shipped

import (
	"os"
	"testing"
)

// TestOutsideFile reads a file that is not built into the program, to see that
// the reader takes it. Without PRUFYX_SHIPPED_FILE there is nothing to read.
func TestOutsideFile(t *testing.T) {
	path := os.Getenv("PRUFYX_SHIPPED_FILE")
	if path == "" {
		t.Skip("PRUFYX_SHIPPED_FILE is not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	set, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Records()) == 0 {
		t.Fatal("no records")
	}
	t.Logf("loaded %d records", len(set.Records()))
}
