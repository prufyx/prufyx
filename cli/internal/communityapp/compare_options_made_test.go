// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/optionsrecord"
)

// madeRecordsVariable names a directory of records as their maker wrote them.
// The test below is skipped without it.
const madeRecordsVariable = "PRUFYX_MADE_OPTION_RECORDS"

// madeRecords copies every file of the maker's output, bytes unchanged, into a
// directory that holds records only, and counts them. Only the maker's own
// summary at the top is left out: the reader refuses it.
func madeRecords(t *testing.T, source string) (string, int) {
	t.Helper()
	records := filepath.Join(t.TempDir(), "records")
	copied := 0
	err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		relative, err := filepath.Rel(source, path)
		if err != nil || relative == "summary.json" {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(records, relative)), 0o700); err != nil {
			return err
		}
		copied++
		return os.WriteFile(filepath.Join(records, relative), raw, 0o600)
	})
	if err != nil || copied == 0 {
		t.Fatal(copied, err)
	}
	return records, copied
}

// listRefused logs every record the reader does not take, with why.
func listRefused(t *testing.T, records string) {
	t.Helper()
	err := filepath.WalkDir(records, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		relative, err := filepath.Rel(records, path)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if _, err := optionsrecord.Parse(raw); err != nil {
			t.Logf("%s: %v", relative, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestCompareOptionsWithRecordsAsTheirMakerWroteThem(t *testing.T) {
	source := os.Getenv(madeRecordsVariable)
	if source == "" {
		t.Skip(madeRecordsVariable + " is not set")
	}
	records, files := madeRecords(t, source)
	set, err := optionsrecord.Load(records)
	if err != nil {
		listRefused(t, records)
		t.Fatalf("%d files, none loaded: %v", files, err)
	}
	if len(set.Records()) != files {
		t.Fatalf("%d of %d files loaded", len(set.Records()), files)
	}
	t.Logf("%d of %d records load", len(set.Records()), files)
	render := func(image string, command []any, args ...any) string {
		members := map[string]any{"image": image, "args": append([]any{}, args...)}
		if command != nil {
			members["command"] = command
		}
		return demoRender(t, members)
	}
	thanos, cortex := []any{"thanos"}, []any{"cortex"}
	oldThanos := render("quay.io/thanos/thanos:v0.37.2", thanos, "query", "--store=a:1")
	newThanos := func(command []any, args ...any) string {
		return render("quay.io/thanos/thanos:v0.38.0", command, append([]any{"query"}, args...)...)
	}
	const flag = "--querier.at-modifier-enabled=true"
	oldCortex := render("quay.io/cortexproject/cortex:v1.17.2", cortex, flag)
	newCortex := func(command []any, args ...any) string {
		return render("quay.io/cortexproject/cortex:v1.18.1", command, args...)
	}
	for name, test := range map[string]struct {
		old, next     string
		blocked, done bool
		reason        string
	}{
		"thanos store": {oldThanos, newThanos(thanos, "--store=a:1"), true, true, ""},
		"cortex flag":  {oldCortex, newCortex(cortex, flag), true, true, ""},
		// The start of the image is not known.
		"thanos args only": {oldThanos, newThanos(nil, "--store=a:1"), false, false, "not seen to start a recorded program"},
		"cortex args only": {oldCortex, newCortex(nil, flag), false, false, "not seen to start a recorded program"},
		// The spellings are not known.
		"cortex one dash": {oldCortex, newCortex(cortex, "-querier.at-modifier-enabled=true"), false, false, "one dash"},
		// Whether an option takes a value is not known.
		"cortex after a word":  {oldCortex, newCortex(cortex, "--auth.enabled", "false", flag), false, false, "may stop reading options"},
		"cortex before a word": {oldCortex, newCortex(cortex, "--querier.at-modifier-enabled", "true"), true, false, "may not be its value"},
	} {
		got := runOptions(t, records, test.old, test.next)
		if test.blocked != (got.code == ExitBlocked) || test.blocked != slices.Contains(got.blocked, true) || test.done != got.done ||
			!strings.Contains(got.reasons, test.reason) {
			t.Errorf("%s: %d done=%v blocked=%v\n%s", name, got.code, got.done, got.blocked, got.out)
			continue
		}
		t.Logf("%s: exit %d, done=%v, findings %v blocked %v", name, got.code, got.done, got.findings, got.blocked)
	}
}
