// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A release written with a leading v matches a tag written with or without it.
func TestCompareOptionsReleaseWrittenWithV(t *testing.T) {
	older, newer := oldRecord(), newRecord()
	older["release"], newer["release"] = "v1.0.0", "v2.0.0"
	records := writeRecords(t, older, newer)
	for _, tags := range [][2]string{{"v1.0.0", "v2.0.0"}, {"1.0.0", "2.0.0"}} {
		old := demoRender(t, map[string]any{"image": "registry.example/demo:" + tags[0], "args": []any{"serve", "--gone=1"}})
		next := demoRender(t, map[string]any{"image": "registry.example/demo:" + tags[1], "args": []any{"serve", "--gone=1"}})
		got := runOptions(t, records, old, next)
		if got.code != ExitBlocked || !got.done || !slices.Equal(got.blocked, []bool{true}) {
			t.Fatalf("%v: %d\n%s", tags, got.code, got.out)
		}
	}
	for _, tag := range []string{"vv2.0.0", "V2.0.0", "v", "v2.0.0-debug"} {
		next := demoRender(t, map[string]any{"image": "registry.example/demo:" + tag, "args": []any{"serve", "--gone=1"}})
		got := runOptions(t, records, oldDemo(t), next)
		if got.done || got.code != ExitUnknown || len(got.findings) != 0 {
			t.Fatalf("%s: %d\n%s", tag, got.code, got.out)
		}
	}
}

// A release that carries the project's name matches the tag with or without it.
// Another name before the version is not guessed at.
func TestCompareOptionsReleaseWrittenWithTheProjectName(t *testing.T) {
	older, newer := oldRecord(), newRecord()
	older["release"], newer["release"] = "demo-1.0.0", "demo-v2.0.0"
	records := writeRecords(t, older, newer)
	render := func(tag string) string {
		return demoRender(t, map[string]any{"image": "registry.example/demo:" + tag, "args": []any{"serve", "--gone=1"}})
	}
	for _, tags := range [][2]string{{"1.0.0", "2.0.0"}, {"v1.0.0", "v2.0.0"}, {"demo-1.0.0", "demo-2.0.0"}} {
		got := runOptions(t, records, render(tags[0]), render(tags[1]))
		if got.code != ExitBlocked || !got.done || !slices.Equal(got.blocked, []bool{true}) {
			t.Fatalf("%v: %d\n%s", tags, got.code, got.out)
		}
	}
	for _, tag := range []string{"other-2.0.0", "demo-demo-2.0.0", "vdemo-2.0.0", "demo_2.0.0", "demo-2.0.0-debug"} {
		got := runOptions(t, records, oldDemo(t), render(tag))
		if got.done || got.code != ExitUnknown || len(got.findings) != 0 {
			t.Fatalf("%s: %d\n%s", tag, got.code, got.out)
		}
	}
	got := runOptions(t, writeRecords(t, older, newer, newRecord()), oldDemo(t), render("2.0.0"))
	if got.done || len(got.findings) != 0 || !strings.Contains(got.reasons, "more than one record matches") {
		t.Fatalf("%d\n%s", got.code, got.out)
	}
}

// One release written with and without the v is one release: two records of it
// are one too many, and nothing is decided.
func TestCompareOptionsOneReleaseTwiceIsNotDone(t *testing.T) {
	again := newRecord()
	again["release"] = "v2.0.0"
	got := runOptions(t, writeRecords(t, oldRecord(), newRecord(), again), oldDemo(t), newDemo(t, "--gone=1"))
	if got.done || got.code != ExitUnknown || len(got.findings) != 0 || !strings.Contains(got.reasons, "more than one record matches") {
		t.Fatalf("%d\n%s", got.code, got.out)
	}
}

// A program may stop reading options at a word that is no option and no value.
// What follows such a word never blocks.
func TestCompareOptionsNothingAfterAStrayWordBlocks(t *testing.T) {
	withOneDash := func(record map[string]any) map[string]any {
		record["forms"].(map[string]any)["oneDash"] = true
		return record
	}
	noSeparate := newRecord()
	noSeparate["forms"].(map[string]any)["separateValue"] = nil
	unknownArity := newRecord()
	unknownArity["accepted"] = []any{option("dir", nil), option("flag", false), option("kept", true), option("new-name", true)}
	usual := writeRecords(t, oldRecord(), newRecord())
	for name, test := range map[string]struct {
		records string
		args    []any
	}{
		"word after boolean":          {usual, []any{"--flag", "false", "--gone=1"}},
		"word after unknown option":   {usual, []any{"--mystery", "false", "--gone=1"}},
		"word after negated boolean":  {usual, []any{"--no-flag", "false", "--gone=1"}},
		"second word":                 {usual, []any{"--kept=1", "x", "--gone=1"}},
		"second word after value":     {usual, []any{"--dir", "a", "b", "--gone=1"}},
		"single dash word":            {usual, []any{"--flag", "-", "--gone=1"}},
		"argument file":               {usual, []any{"--kept=1", "@/etc/flags", "--gone=1"}},
		"variable as a word":          {usual, []any{"--kept=1", "$(EXTRA)", "--gone=1"}},
		"word after a possible value": {usual, []any{"--dir", "--kept", "x", "--gone=1"}},
		"word after a bad name":       {usual, []any{"--kept x", "y", "--gone=1"}},
		"word after one dash":         {usual, []any{"-dir", "x", "--gone=1"}},
		"arity only in the old":       {writeRecords(t, oldRecord(), unknownArity), []any{"--dir", "x", "--gone=1"}},
		"separate value not known":    {writeRecords(t, oldRecord(), noSeparate), []any{"--dir", "x", "--gone=1"}},
		"one dash program":            {writeRecords(t, withOneDash(oldRecord()), withOneDash(newRecord())), []any{"-kept=all", "x", "-gone=1"}},
	} {
		got := runOptions(t, test.records, oldDemo(t), newDemo(t, test.args...))
		if got.done || got.code != ExitUnknown || slices.Contains(got.blocked, true) ||
			!slices.Contains(got.findings, "container app, option "+strings.Split(test.args[len(test.args)-1].(string), "=")[0]) ||
			!strings.Contains(got.reasons, "may stop reading options") {
			t.Fatalf("%s: %d done=%v %v\n%s", name, got.code, got.done, got.blocked, got.out)
		}
	}
	// A variable before the subcommand is skipped when the subcommand is read,
	// and still ends the options.
	early := demoRender(t, map[string]any{"image": "registry.example/demo:v2.0.0", "args": []any{"$(EXTRA)", "serve", "--gone=1"}})
	if got := runOptions(t, usual, oldDemo(t), early); got.done || got.code != ExitUnknown || slices.Contains(got.blocked, true) {
		t.Fatalf("a variable before the subcommand: %d\n%s", got.code, got.out)
	}
	// An empty word is no subcommand: the program stops there.
	older, newer := oldRecord(), newRecord()
	older["subcommand"], newer["subcommand"] = nil, nil
	whole := writeRecords(t, older, newer)
	line := func(args ...any) string {
		return demoRender(t, map[string]any{"image": "registry.example/demo:v2.0.0", "command": []any{"demo"}, "args": args})
	}
	if got := runOptions(t, whole, oldDemo(t), line("--gone=1")); got.code != ExitBlocked {
		t.Fatalf("no subcommand: %d\n%s", got.code, got.out)
	}
	if got := runOptions(t, whole, oldDemo(t), line("", "--gone=1")); got.done || got.code != ExitUnknown || slices.Contains(got.blocked, true) {
		t.Fatalf("an empty word before the options: %d\n%s", got.code, got.out)
	}
	// What stands before the word, and what follows a value, still blocks.
	for name, args := range map[string][]any{
		"before the word":      {"--gone=1", "x"},
		"after a value":        {"--dir", "x", "--gone=1"},
		"after a bare boolean": {"--flag", "--gone=1"},
	} {
		got := runOptions(t, usual, oldDemo(t), newDemo(t, args...))
		if got.code != ExitBlocked || !slices.Equal(got.blocked, []bool{true}) {
			t.Fatalf("%s: %d\n%s", name, got.code, got.out)
		}
	}
}

// The whole entrypoint of an image is taken for the program only when it is the
// program alone, not a launcher.
func TestCompareOptionsEntrypointMustBeTheProgram(t *testing.T) {
	for name, test := range map[string]struct {
		entrypoint []any
		command    string
		blocked    bool
	}{
		"the program":             {[]any{"/bin/demo"}, "/bin/demo", true},
		"the program by name":     {[]any{"/scripts/launch.sh"}, "demo", true},
		"a launcher":              {[]any{"/scripts/launch.sh"}, "/scripts/launch.sh", false},
		"the program with a word": {[]any{"/bin/demo", "serve"}, "/bin/demo", false},
		"an init before it":       {[]any{"/bin/init", "/bin/demo"}, "/bin/init", false},
	} {
		older, newer := oldRecord(), newRecord()
		for _, record := range []map[string]any{older, newer} {
			record["start"] = map[string]any{"entrypoint": test.entrypoint, "args": []any{}}
		}
		next := demoRender(t, map[string]any{"image": "registry.example/demo:v2.0.0", "command": []any{test.command}, "args": []any{"serve", "--gone=1"}})
		got := runOptions(t, writeRecords(t, older, newer), oldDemo(t), next)
		if test.blocked != (got.code == ExitBlocked) || !test.blocked && (got.done || len(got.findings) != 0 || !strings.Contains(got.reasons, "not seen to start")) {
			t.Fatalf("%s: %d\n%s", name, got.code, got.out)
		}
	}
}

// A BLOCKED names both records it rests on.
func TestCompareOptionsBlockedNamesBothRecords(t *testing.T) {
	got := runOptions(t, writeRecords(t, oldRecord(), newRecord()), oldDemo(t), newDemo(t, "--gone=1"))
	for _, record := range []string{"option record of demo 2.0.0 (sha256:", "option record of demo 1.0.0 (sha256:"} {
		if got.code != ExitBlocked || !strings.Contains(got.out, record) {
			t.Fatalf("%s is not named: %d\n%s", record, got.code, got.out)
		}
	}
}

// testdata/option-records has the shape of records made from a published image,
// shortened: the release has a v, and the start of the image, the spellings and
// whether an option takes a value are not known.
func TestCompareOptionsRecordsAsTheyAreMade(t *testing.T) {
	records := filepath.Join(t.TempDir(), "records")
	for _, release := range []string{"v0.37.2", "v0.38.0"} {
		file := filepath.Join("thanos", release, "thanos.query.linux-amd64.json")
		raw, err := os.ReadFile(filepath.Join("testdata", "option-records", file))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(records, file)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(records, file), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	render := func(tag string, command []any, args ...any) string {
		members := map[string]any{"image": "quay.io/thanos/thanos:" + tag, "args": append([]any{"query"}, args...)}
		if command != nil {
			members["command"] = command
		}
		return demoRender(t, members)
	}
	thanos := []any{"thanos"}
	old := render("v0.37.2", thanos, "--store=1")

	// Decided: an option the new release refuses and the old one takes.
	got := runOptions(t, records, old, render("v0.38.0", thanos, "--log.level=info", "--store=1"))
	if got.code != ExitBlocked || !got.done || !slices.Equal(got.blocked, []bool{true}) || !strings.Contains(got.notes, "options: 2 of 2 checked") {
		t.Fatalf("%d\n%s", got.code, got.out)
	}
	for name, test := range map[string]struct {
		next, reason string
		findings     int
	}{
		"no command":               {render("v0.38.0", nil, "--store=1"), "not seen to start a recorded program", 0},
		"the program by its path":  {render("v0.38.0", []any{"/bin/thanos"}, "--store=1"), "not seen to start a recorded program", 0},
		"one dash":                 {render("v0.38.0", thanos, "-store=1"), "one dash", 0},
		"value in the next word":   {render("v0.38.0", thanos, "--log.level", "info", "--store=1"), "may stop reading options", 1},
		"after a flag without one": {render("v0.38.0", thanos, "--query.partial-response", "--store=1"), "may be its value", 0},
	} {
		got := runOptions(t, records, old, test.next)
		if got.done || got.code != ExitUnknown || slices.Contains(got.blocked, true) || len(got.findings) != test.findings || !strings.Contains(got.reasons, test.reason) {
			t.Fatalf("%s: %d done=%v\n%s", name, got.code, got.done, got.out)
		}
	}
}
