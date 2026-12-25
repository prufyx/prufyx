// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The records and renders of these tests are made up: no real program is meant.

const (
	optionsOldDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	optionsNewDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	userValue        = "VALUE-FROM-THE-USER"
)

func option(name string, takesValue any) map[string]any {
	return map[string]any{"name": name, "takesValue": takesValue, "default": nil, "allowed": nil, "proof": "help"}
}

func refused(name string, newName any) map[string]any {
	return map[string]any{"name": name, "newName": newName}
}

// demoRecord is a record of the program demo, subcommand serve.
func demoRecord(release, digest string, accepted, refusedNames []any) map[string]any {
	return map[string]any{
		"schema": "prufyx.io/program-options/v1", "project": "demo", "release": release, "program": "demo", "subcommand": "serve",
		"image":    map[string]any{"repository": "registry.example/demo", "digest": digest, "platform": "linux/amd64"},
		"accepted": accepted, "refused": refusedNames, "deprecated": []any{},
		"forms":  map[string]any{"oneDash": false, "twoDashes": true, "equals": true, "separateValue": true, "noPrefix": true},
		"start":  map[string]any{"entrypoint": []any{"/bin/demo"}, "args": []any{}},
		"moving": nil, "tool": map[string]any{"reader": "own-flags", "version": "1"},
	}
}

func oldRecord() map[string]any {
	return demoRecord("1.0.0", optionsOldDigest, []any{option("both-gone-later", true), option("dir", true), option("flag", false), option("gone", true),
		option("kept", true), option("old-name", true)}, []any{refused("never", nil)})
}

func newRecord() map[string]any {
	return demoRecord("2.0.0", optionsNewDigest, []any{option("dir", true), option("flag", false), option("kept", true), option("new-name", true)},
		[]any{refused("gone", nil), refused("never", nil), refused("old-name", "new-name")})
}

func writeRecords(t *testing.T, records ...map[string]any) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "records")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, record := range records {
		raw, err := json.MarshalIndent(record, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		folder := filepath.Join(dir, record["project"].(string), record["release"].(string))
		if err := os.MkdirAll(folder, 0o700); err != nil {
			t.Fatal(err)
		}
		name := record["program"].(string)
		if sub, _ := record["subcommand"].(string); sub != "" {
			name += "." + sub
		}
		if err := os.WriteFile(filepath.Join(folder, name+".linux-amd64.json"), append(raw, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// demoRender is a Deployment whose one container has the given members.
func demoRender(t *testing.T, members map[string]any) string {
	t.Helper()
	container := map[string]any{"name": "app"}
	for key, value := range members {
		container[key] = value
	}
	raw, err := json.Marshal(map[string]any{"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": "web", "namespace": "shop"},
		"spec": map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"app": "web"}},
			"template": map[string]any{"metadata": map[string]any{"labels": map[string]any{"app": "web"}},
				"spec": map[string]any{"containers": []any{container}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw) + "\n"
}

func oldDemo(t *testing.T) string {
	return demoRender(t, map[string]any{"image": "registry.example/demo:v1.0.0", "args": []any{"serve", "--gone=" + userValue}})
}

func newDemo(t *testing.T, args ...any) string {
	return demoRender(t, map[string]any{"image": "registry.example/demo:v2.0.0", "args": append([]any{"serve"}, args...)})
}

type optionsAnswer struct {
	code     int
	out      string
	done     bool
	reasons  string
	notes    string
	findings []string
	blocked  []bool
	report   compareJSON
}

func runOptions(t *testing.T, records, old, next string, args ...string) optionsAnswer {
	t.Helper()
	switchCompare(t)
	code, report, out := compareReport(t, old, "", next, append(append([]string{"--option-records", records}, compareBase...), args...)...)
	check := report.Checks[checkOf(t, report, "options")]
	var noted struct {
		Checks []struct {
			ID    string   `json:"id"`
			Notes []string `json:"notes"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(out), &noted); err != nil {
		t.Fatal(err)
	}
	answer := optionsAnswer{code: code, out: out, done: check.Done, reasons: strings.Join(check.Reasons, "\n"), report: report}
	for _, each := range noted.Checks {
		if each.ID == "options" {
			answer.notes = strings.Join(each.Notes, "\n")
		}
	}
	for _, finding := range check.Findings {
		answer.findings = append(answer.findings, finding.Field)
		answer.blocked = append(answer.blocked, finding.Blocked)
	}
	if strings.Contains(out, userValue) {
		t.Fatalf("a value of the input is printed:\n%s", out)
	}
	if strings.Contains(out, "PASS") {
		t.Fatalf("a pass is written:\n%s", out)
	}
	return answer
}

func TestCompareOptionsBlocksARefusedOptionTheOldVersionTakes(t *testing.T) {
	records := writeRecords(t, oldRecord(), newRecord())
	got := runOptions(t, records, oldDemo(t), newDemo(t, "--gone="+userValue, "--old-name="+userValue, "--kept="+userValue))
	if got.code != ExitBlocked || got.report.Verdict != "BLOCKED" || !got.done || !slices.Equal(got.blocked, []bool{true, true}) ||
		got.report.Headline != "BLOCKED: a program does not start with an option you set. 1 of 1 application NOT checked." ||
		!slices.Equal(got.findings, []string{"container app, option --gone", "container app, option --old-name"}) ||
		!strings.Contains(got.out, "write --new-name instead of --old-name") || !strings.Contains(got.out, "no new name is known") ||
		!strings.Contains(got.notes, "options: 3 of 3 checked") || !strings.Contains(got.notes, "matched by tag only") {
		t.Fatalf("%d\n%s", got.code, got.out)
	}
}

func TestCompareOptionsHumanReport(t *testing.T) {
	switchCompare(t)
	code, stdout, stderr := compareRun(t, "--old", renderFile(t, "old.yaml", oldDemo(t)),
		"--new", renderFile(t, "new.yaml", newDemo(t, "--gone="+userValue, "--mystery=1")),
		"--to", "kubernetes=1.34.0", "--rendered-for", "1.34", "--option-records", writeRecords(t, oldRecord(), newRecord()))
	// What changes comes first, the verdict on the line after it.
	if code != ExitBlocked || !strings.HasPrefix(stdout, "With your files ") ||
		!strings.Contains(stdout, "\nBLOCKED: a program does not start with an option you set. 1 of 1 application NOT checked.\n") ||
		!strings.Contains(stdout, "- BLOCKED: Deployment shop/web, container app, option --gone\n") ||
		!strings.Contains(stdout, "- options of the program: not done\n") || strings.Contains(stdout, userValue) {
		t.Fatalf("%d %q\n%s", code, stderr, stdout)
	}
	t.Log("\n" + stdout)
}

// Refused in the new version and not taken by the old one, or no old record: a
// finding, never BLOCKED.
func TestCompareOptionsRefusedWithoutTheOldVersionTakingItIsOnlyAFinding(t *testing.T) {
	for name, records := range map[string]string{
		"refused by both": writeRecords(t, oldRecord(), newRecord()),
		"no old record":   writeRecords(t, newRecord()),
	} {
		got := runOptions(t, records, oldDemo(t), newDemo(t, "--never="+userValue))
		if got.code != ExitUnknown || !got.done || !slices.Equal(got.blocked, []bool{false}) || !strings.Contains(got.out, "is --old the version you run?") {
			t.Fatalf("%s: %d\n%s", name, got.code, got.out)
		}
	}
}

func TestCompareOptionsNothingFoundIsNotAPass(t *testing.T) {
	got := runOptions(t, writeRecords(t, oldRecord(), newRecord()), oldDemo(t), newDemo(t, "--kept="+userValue, "--flag", "--dir", userValue, "--no-flag"))
	if got.code != ExitUnknown || got.report.Verdict != "UNKNOWN" || !got.done || len(got.findings) != 0 ||
		!strings.Contains(got.notes, "options: 4 of 4 checked") || !strings.Contains(got.notes, "nothing found for the options set") {
		t.Fatalf("%d\n%s", got.code, got.out)
	}
}

func TestCompareOptionsNameInNeitherListIsNotDone(t *testing.T) {
	got := runOptions(t, writeRecords(t, oldRecord(), newRecord()), oldDemo(t), newDemo(t, "--mystery="+userValue, "--kept=1"))
	// A name no record holds may be a value: its place is given, not the word.
	if got.done || len(got.findings) != 0 || !strings.Contains(got.reasons, "not done for the option in word 2 of command and args") ||
		!strings.Contains(got.reasons, "check that option by hand: see whether the help or the notes of demo 2.0.0 list it") || strings.Contains(got.reasons, "docker") ||
		strings.Contains(got.out, "mystery") ||
		!strings.Contains(got.notes, "options: 1 of 2 checked") || strings.Contains(got.notes, "nothing found") {
		t.Fatalf("%s", got.out)
	}
}

// The place counts the words of command and args from 1; where one of them is
// no word, no place is given and the name is still not printed.
func TestCompareOptionsPlaceOfAnUnknownName(t *testing.T) {
	records := writeRecords(t, oldRecord(), newRecord())
	for name, test := range map[string]struct {
		members map[string]any
		said    string
	}{
		"with a command": {map[string]any{"command": []any{"demo"}, "args": []any{"serve", "--kept=1", "--mystery=1"}}, "the option in word 4 of command and args"},
		"not all words":  {map[string]any{"args": []any{"serve", 7, "--mystery=1"}}, "an option of command or args"},
	} {
		test.members["image"] = "registry.example/demo:v2.0.0"
		got := runOptions(t, records, oldDemo(t), demoRender(t, test.members))
		if got.done || !strings.Contains(got.reasons, "not done for "+test.said) || strings.Contains(got.out, "mystery") {
			t.Fatalf("%s: %s", name, got.out)
		}
	}
}

// Every way the answer must stay open: not done, and nothing BLOCKED.
func TestCompareOptionsNotDone(t *testing.T) {
	records := writeRecords(t, oldRecord(), newRecord())
	gone := []any{"serve", "--gone=1"}
	container := func(image string, more map[string]any) string {
		members := map[string]any{"image": image, "args": gone}
		for key, value := range more {
			members[key] = value
		}
		return demoRender(t, members)
	}
	const tagged = "registry.example/demo:v2.0.0"
	for name, test := range map[string]struct{ next, reason string }{
		"another tag":          {container("registry.example/demo:v9.9.9", nil), "no linux/amd64 record is of this image repository"},
		"suffixed tag":         {container(tagged+"-debug", nil), "no linux/amd64 record is of this image repository"},
		"mirror by tag":        {container("mirror.example/demo:v2.0.0", nil), "no linux/amd64 record is of this image repository"},
		"other digest":         {container(tagged+"@sha256:"+strings.Repeat("9", 64), nil), "holds the digest"},
		"other subcommand":     {container(tagged, map[string]any{"args": []any{"query", "--gone=1"}}), "no record is of the subcommand"},
		"no subcommand":        {container(tagged, map[string]any{"args": []any{"--gone=1"}}), "no record is of the subcommand"},
		"wrapper":              {container(tagged, map[string]any{"command": []any{"/scripts/demo"}}), "not seen to start a recorded program"},
		"shell":                {container(tagged, map[string]any{"command": []any{"/bin/sh", "-c"}, "args": []any{"demo serve --gone=1"}}), "not seen to start a recorded program"},
		"volume over program":  {container(tagged, map[string]any{"volumeMounts": []any{map[string]any{"name": "v", "mountPath": "/bin"}}}), "not seen to start a recorded program"},
		"argument file":        {container(tagged, map[string]any{"args": []any{"serve", "--kept=1", "@/etc/flags"}}), "not read in full"},
		"variable as a word":   {container(tagged, map[string]any{"args": []any{"serve", "--kept=1", "$(EXTRA)"}}), "not read in full"},
		"two options one word": {container(tagged, map[string]any{"args": []any{"serve", "--kept=1 --gone=2"}}), "more than one option"},
		"name and value word":  {container(tagged, map[string]any{"args": []any{"serve", "--kept " + userValue}}), "not an option name"},
		"after double dash":    {container(tagged, map[string]any{"args": []any{"serve", "--kept=1", "--", "--gone=1"}}), "not read in full"},
		"word after boolean":   {container(tagged, map[string]any{"args": []any{"serve", "--flag", userValue}}), "may not be its value"},
		"value with a dash":    {container(tagged, map[string]any{"args": []any{"serve", "--kept", "--" + userValue}}), "may be its value"},
		"value after unknown":  {container(tagged, map[string]any{"args": []any{"serve", "--mystery", "--gone"}}), "may be its value"},
		"one dash":             {container(tagged, map[string]any{"args": []any{"serve", "-p" + userValue}}), "one dash"},
	} {
		got := runOptions(t, records, oldDemo(t), test.next)
		if got.done || got.code != ExitUnknown || slices.Contains(got.blocked, true) || !strings.Contains(got.reasons, test.reason) {
			t.Fatalf("%s: %d done=%v\n%s", name, got.code, got.done, got.out)
		}
	}
}

func TestCompareOptionsByDigestOnAMirror(t *testing.T) {
	next := demoRender(t, map[string]any{"image": "mirror.example/copy@" + optionsNewDigest, "command": []any{"demo"}, "args": []any{"serve", "--gone=1"}})
	got := runOptions(t, writeRecords(t, oldRecord(), newRecord()), oldDemo(t), next)
	if got.code != ExitBlocked || !got.done || !strings.Contains(got.notes, "image matched by digest") {
		t.Fatalf("%d\n%s", got.code, got.out)
	}
}

// Variables are named, never counted with the options, and no value is shown.
func TestCompareOptionsNamesTheVariables(t *testing.T) {
	next := demoRender(t, map[string]any{"image": "registry.example/demo:v2.0.0", "args": []any{"serve", "--kept=$(TOKEN)"},
		"env":     []any{map[string]any{"name": "TOKEN", "value": userValue}, map[string]any{"name": "MODE", "value": userValue}},
		"envFrom": []any{map[string]any{"secretRef": map[string]any{"name": "credentials"}}}})
	records := writeRecords(t, oldRecord(), newRecord())
	got := runOptions(t, records, oldDemo(t), next)
	if !got.done || !strings.Contains(got.notes, "options: 1 of 1 checked. Environment variables: 2 set, NOT checked: TOKEN, MODE. "+
		"Environment variables: all of 1 imported source (envFrom), not read") || strings.Contains(got.out, "credentials") {
		t.Fatalf("%s", got.out)
	}
	got = runOptions(t, records, oldDemo(t), next, "--redact")
	if strings.Contains(got.out, "TOKEN") || strings.Contains(got.out, "credentials") || strings.Contains(got.out, "shop") {
		t.Fatalf("%s", got.out)
	}
}

func TestCompareOptionsRedactHidesUnknownNamesAndImage(t *testing.T) {
	got := runOptions(t, writeRecords(t, oldRecord(), newRecord()), oldDemo(t), newDemo(t, "--private-name=1"), "--redact")
	if got.done || strings.Contains(got.out, "private-name") || strings.Contains(got.out, "registry.example") ||
		!strings.Contains(got.reasons, "the option in word 2 of command and args") || !strings.Contains(got.reasons, "check that option by hand") {
		t.Fatalf("%s", got.out)
	}
}

func TestCompareOptionsWithoutARecordIsNotDone(t *testing.T) {
	got := runOptions(t, writeRecords(t), oldDemo(t), newDemo(t, "--gone=1"))
	if got.done || got.code != ExitUnknown || len(got.findings) != 0 || !strings.Contains(got.reasons, "no container of the new render is of a program with a record") {
		t.Fatalf("%s", got.out)
	}
}

func TestCompareOptionsIsOffWithoutTheFlag(t *testing.T) {
	switchCompare(t)
	_, report, out := compareReport(t, oldDemo(t), "", newDemo(t, "--gone=1"), compareBase...)
	for _, check := range report.Checks {
		if check.ID == "options" {
			t.Fatalf("the check ran without records:\n%s", out)
		}
	}
	if !strings.Contains(out, "against a record of each program (not built yet)") {
		t.Fatalf("%s", out)
	}
}

func TestCompareOptionsRefusesABadDirectory(t *testing.T) {
	switchCompare(t)
	bad := newRecord()
	bad["extra"] = true
	old := renderFile(t, "old.yaml", oldDemo(t))
	next := renderFile(t, "new.yaml", newDemo(t, "--gone=1"))
	for name, value := range map[string]string{
		"unknown field": writeRecords(t, bad),
		"missing":       filepath.Join(t.TempDir(), "absent"),
		"empty value":   "",
	} {
		code, stdout, stderr := compareRun(t, "--old", old, "--new", next, "--to", "kubernetes=1.34.0", "--option-records="+value)
		if code != ExitUsage || stdout != "" || stderr == "" {
			t.Fatalf("%s: %d %q %q", name, code, stdout, stderr)
		}
	}
}
