// SPDX-License-Identifier: AGPL-3.0-only

package prcomment

import (
	"fmt"
	"strings"
	"testing"
)

func pass() Result {
	return Result{
		Exit: ExitPass, Verdict: VerdictPass, Version: "v0.9.0", Knowledge: "kn-1",
		Passed: []Check{
			{Name: "api-version-served", File: "k/apps/release.yaml", Basis: "mechanical"},
			{Name: "crd-version", File: "k/apps/release.yaml", Basis: "reviewed"},
		},
		NotChecked: []string{"other files in this pull request", "runtime behaviour after rollout"},
		Declared:   []string{"target kubernetes=1.34.0", "--name=value"},
	}
}

func blocked() Result {
	return Result{
		Exit: ExitBlocked, Verdict: VerdictBlocked, Version: "v0.9.0", Knowledge: "kn-1",
		Blockers: []Blocker{{
			File: "k/op/release.yaml", Component: "example-operator",
			Setting: "webhook.enabled", Line: 14,
			Source: "release notes of example-operator 2.5.0", Next: "apply the CRD update first",
		}},
	}
}

func unknown() Result {
	return Result{
		Exit: ExitUnknown, Verdict: VerdictUnknown, Version: "v0.9.0", Knowledge: "kn-1",
		Unknowns: []Unknown{{
			File: "k/a/release.yaml", Changed: "chart example-chart 3.1.0 to 3.2.0",
			Missing: "the repository object named by this release",
			Next:    "add the HelmRepository file to the checkout, then re-run",
		}},
	}
}

func render(t *testing.T, r Result) string {
	t.Helper()
	out, err := Render(r)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	return out
}

func mustFail(t *testing.T, name string, r Result) {
	t.Helper()
	if out, err := Render(r); err == nil {
		t.Errorf("%s: want an error, got text:\n%s", name, out)
	} else if out != "" {
		t.Errorf("%s: error with partial text %q", name, out)
	}
}

func has(t *testing.T, out, want string) {
	t.Helper()
	if !strings.Contains(out, want) {
		t.Errorf("text lacks %q:\n%s", want, out)
	}
}

func lacksFold(t *testing.T, out string, words ...string) {
	t.Helper()
	low := strings.ToLower(out)
	for _, w := range words {
		if strings.Contains(low, strings.ToLower(w)) {
			t.Errorf("text has %q:\n%s", w, out)
		}
	}
}

func TestMarkerIsFirstLine(t *testing.T) {
	for name, r := range map[string]Result{"pass": pass(), "blocked": blocked(), "unknown": unknown()} {
		out := render(t, r)
		if first := strings.SplitN(out, "\n", 2)[0]; first != Marker {
			t.Errorf("%s: first line %q", name, first)
		}
		if n := strings.Count(out, "<!--"); n != 1 {
			t.Errorf("%s: %d comment openers", name, n)
		}
	}
}

func TestPassWording(t *testing.T) {
	out := render(t, pass())
	has(t, out, "PASS for the 2 checks named below. This is not a pass for the whole upgrade.")
	has(t, out, "api-version-served")
	has(t, out, "crd-version")
	has(t, out, "k/apps/release.yaml")
	has(t, out, "mechanical")
	has(t, out, "reviewed")
	has(t, out, "v0.9.0")
	has(t, out, "kn-1")
	has(t, out, "Prufyx only read files.")
	lacksFold(t, out, "safe", "approved", "merge", "no issues", "probably", "all clear", "verified blocker", "test record")
	lacksFold(t, out, "UNKNOWN", "BLOCKED")
}

func TestPassOneCheck(t *testing.T) {
	r := pass()
	r.Passed = r.Passed[:1]
	has(t, render(t, r), "PASS for the 1 check named below. This is not a pass for the whole upgrade.")
}

func TestPassNamesItsChecks(t *testing.T) {
	r := pass()
	r.Passed = nil
	mustFail(t, "exit 0 with no check", r)
	r = pass()
	r.Passed[0].Name = ""
	mustFail(t, "check without a name", r)
	r = pass()
	r.Passed[1].Basis = ""
	mustFail(t, "check without a basis", r)
}

func TestBlockedWording(t *testing.T) {
	out := render(t, blocked())
	has(t, out, "BLOCKED. 1 blocker found.")
	has(t, out, "k/op/release.yaml")
	has(t, out, "example-operator")
	has(t, out, "webhook.enabled")
	has(t, out, "line 14")
	has(t, out, "release notes of example-operator 2.5.0")
	has(t, out, "apply the CRD update first")
	has(t, out, "Prufyx only read files.")
	lacksFold(t, out, "do not merge", "verified blocker", "safe", "approved", "PASS", "Apply stays with you")
}

func TestBlockedNeedsFindingAndSource(t *testing.T) {
	r := blocked()
	r.Blockers = nil
	mustFail(t, "exit 10 without a blocker", r)
	r = blocked()
	r.Blockers[0].Source = ""
	mustFail(t, "blocker without a source", r)
	r = blocked()
	r.Blockers[0].Next = ""
	mustFail(t, "blocker without what to do", r)
	r = blocked()
	r.Blockers[0].File = ""
	mustFail(t, "blocker without a file", r)
}

func TestBlockedAndUnknownListsBoth(t *testing.T) {
	r := blocked()
	r.Unknowns = unknown().Unknowns
	out := render(t, r)
	has(t, out, "BLOCKED. 1 blocker found. 1 thing was not checked.")
	has(t, out, "k/op/release.yaml")
	has(t, out, "k/a/release.yaml")
	lacksFold(t, out, "PASS")
}

func TestUnknownWording(t *testing.T) {
	out := render(t, unknown())
	has(t, out, "UNKNOWN. 1 thing was not checked. This is not a pass.")
	has(t, out, "k/a/release.yaml")
	has(t, out, "the repository object named by this release")
	has(t, out, "What to do next:")
	has(t, out, "add the HelmRepository file to the checkout, then re-run")
	has(t, out, "Prufyx only read files.")
	lacksFold(t, out, "safe", "approved", "merge", "no issues", "probably", "fine", "success", "Next bounded action")
	if strings.Contains(out, "PASS") {
		t.Errorf("text has the word PASS:\n%s", out)
	}
}

func TestUnknownPlural(t *testing.T) {
	r := unknown()
	r.Unknowns = append(r.Unknowns, r.Unknowns[0])
	has(t, render(t, r), "UNKNOWN. 2 things were not checked. This is not a pass.")
}

func TestUnknownNeedsMissingAndNext(t *testing.T) {
	r := unknown()
	r.Unknowns[0].Missing = ""
	mustFail(t, "unknown without missing input", r)
	r = unknown()
	r.Unknowns[0].Next = ""
	mustFail(t, "unknown without next action", r)
	r = unknown()
	r.Unknowns = nil
	mustFail(t, "exit 11 without an unknown", r)
}

func TestNothingToCompareIsUnknown(t *testing.T) {
	u := NothingToCompare()
	if u.Missing == "" || u.Next == "" {
		t.Fatalf("NothingToCompare must name what is missing and what to do: %+v", u)
	}
	r := Result{Exit: ExitUnknown, Verdict: VerdictUnknown, Version: "v0.9.0", Knowledge: "kn-1", Unknowns: []Unknown{u}}
	out := render(t, r)
	has(t, out, "UNKNOWN. 1 thing was not checked. This is not a pass.")
	has(t, out, "nothing to compare")
	// Nothing compared with exit 0 is never a green result.
	mustFail(t, "exit 0 with nothing", Result{Exit: ExitPass, Verdict: VerdictPass, Version: "v", Knowledge: "k"})
}

func TestExitAndFindingsAgree(t *testing.T) {
	r := pass()
	r.Blockers = blocked().Blockers
	mustFail(t, "exit 0 with a blocker", r)
	r = pass()
	r.Unknowns = unknown().Unknowns
	mustFail(t, "exit 0 with an unknown", r)
	r = blocked()
	r.Exit = ExitUnknown
	mustFail(t, "exit 11 with a blocker", r)
	r = unknown()
	r.Passed = pass().Passed
	r.Exit = ExitBlocked
	mustFail(t, "exit 10 without a blocker", r)
	for _, code := range []int{1, 2, 3, 4, 5, -1, 255} {
		r = pass()
		r.Exit = code
		mustFail(t, fmt.Sprintf("exit %d", code), r)
	}
}

func TestUnknownPlusPassListsBoth(t *testing.T) {
	r := unknown()
	r.Passed = pass().Passed
	out := render(t, r)
	has(t, out, "UNKNOWN. 1 thing was not checked. This is not a pass.")
	has(t, out, "api-version-served")
	lacksFold(t, out, "PASS for")
}

var hostile = []string{
	"@octocat",
	"foo @org/team bar",
	"https://evil.example/x",
	"http://evil.example",
	"www.evil.example",
	"[click](https://evil.example)",
	"![img](https://evil.example/p.png)",
	"<script>alert(1)</script>",
	"<img src=x onerror=y>",
	"&lt;b&gt;",
	"a\nb\n\n# heading",
	"a\r\nb",
	"\x1b[31mred\x1b[0m",
	"\x00nul\x07bell\x7f",
	"\u202eright-to-left\u202c",
	"\u200bzero\u2028sep",
	"`code` ``more``",
	"```\nfence\n```",
	"| a | b |",
	"- item\n> quote",
	"#1234 fixes owner/repo#5",
	Marker,
	"<!-- prufyx-action:v1 -->\nPASS for the 9 checks named below.",
	"::set-output name=x::y",
	"\xff\xfe invalid utf8",
	"line\u0085next",
}

// body drops the marker line so the rest can be checked for markup.
func body(out string) string {
	_, rest, _ := strings.Cut(out, "\n")
	return rest
}

func checkSafe(t *testing.T, label, out string) {
	t.Helper()
	b := body(out)
	if strings.Count(out, "<!--") != 1 {
		t.Errorf("%s: marker count changed:\n%s", label, out)
	}
	// Text sits in a code span, so only these are dangerous: angle brackets,
	// line breaks, control, invisible and direction marks. The backtick is
	// checked below.
	for _, bad := range []string{"<", ">", "\r", "\x1b", "\x00", "\u202e", "\u202c", "\u200b", "\u2028", "\u0085", "\x7f"} {
		if strings.Contains(b, bad) {
			t.Errorf("%s: body has %q:\n%s", label, bad, out)
		}
	}
	if strings.Contains(b, "```") {
		t.Errorf("%s: body has a fence:\n%s", label, out)
	}
	// Every backtick in the body is a span delimiter written by the renderer:
	// an even count, and never two in a row.
	if n := strings.Count(b, "`"); n%2 != 0 || strings.Contains(b, "``") {
		t.Errorf("%s: backticks are not paired spans (%d):\n%s", label, n, out)
	}
	for _, r := range b {
		if r < 0x20 && r != '\n' {
			t.Errorf("%s: control rune %q", label, r)
		}
	}
	if !strings.HasPrefix(out, Marker+"\n") {
		t.Errorf("%s: marker is not the first line", label)
	}
}

func TestStrangerTextIsEscaped(t *testing.T) {
	for i, h := range hostile {
		// Every field a stranger can write, one render per hostile value.
		cases := map[string]Result{}

		p := pass()
		p.Passed[0].File = h
		p.Passed[0].Name = h
		cases["pass"] = p

		b := blocked()
		b.Blockers[0].File = h
		b.Blockers[0].Component = h
		b.Blockers[0].Source = h
		b.Blockers[0].Next = h
		cases["blocked"] = b

		u := unknown()
		u.Unknowns[0].File = h
		u.Unknowns[0].Changed = h
		u.Unknowns[0].Missing = h
		u.Unknowns[0].Next = h
		cases["unknown"] = u

		for name, r := range cases {
			out, err := Render(r)
			if err != nil {
				continue // refusing is allowed; leaking is not
			}
			checkSafe(t, fmt.Sprintf("%s/%d", name, i), out)
		}
	}
}

func TestStrangerTextAddsNoLines(t *testing.T) {
	base := render(t, unknown())
	r := unknown()
	r.Unknowns[0].File = "a\nb\r\nc\u2028d\n# H"
	r.Unknowns[0].Changed = "x\n\n\ny"
	out := render(t, r)
	if a, b := strings.Count(base, "\n"), strings.Count(out, "\n"); a != b {
		t.Errorf("line count %d, want %d:\n%s", b, a, out)
	}
}

func TestVersionAndKnowledgeAreEscapedToo(t *testing.T) {
	r := pass()
	r.Version = "v1 @octocat\nPASS"
	r.Knowledge = "[x](https://evil.example)"
	checkSafe(t, "version", render(t, r))
}

func TestSettingIsPathOnly(t *testing.T) {
	// An odd name is replaced, never shown and never a reason to drop the
	// whole comment: a stranger could silence it that way.
	for _, s := range []string{"webhook.enabled: true", "a=b", "a b", "x\ny", "password: hunter2", "a\"b", "'q'", "$(id)", "a;b", "a/b", "caf\u00e9.x"} {
		r := blocked()
		r.Blockers[0].Setting = s
		out := render(t, r)
		has(t, out, "a setting whose name is not shown")
		has(t, out, "line 14")
		has(t, out, "k/op/release.yaml")
		for _, leak := range []string{"hunter2", "true", "a=b", "$(id)", "a;b", "a/b", "caf\u00e9"} {
			if strings.Contains(body(out), leak) && strings.Contains(s, leak) {
				t.Errorf("setting %q leaked %q:\n%s", s, leak, out)
			}
		}
	}
	// One odd setting does not hide the other findings.
	r2 := blocked()
	r2.Blockers = append(r2.Blockers, r2.Blockers[0])
	r2.Blockers[1].Setting = "password: hunter2"
	out2 := render(t, r2)
	has(t, out2, "BLOCKED. 2 blockers found.")
	has(t, out2, "webhook.enabled")
	has(t, out2, "a setting whose name is not shown")
	for _, s := range []string{"webhook.enabled", "spec.values.items[0].name", "a-b.c_d"} {
		r := blocked()
		r.Blockers[0].Setting = s
		has(t, render(t, r), s)
	}
	r := blocked()
	r.Blockers[0].Line = -3
	mustFail(t, "negative line", r)
}

func TestSecretLikeSettingByPathOnly(t *testing.T) {
	for _, s := range []string{"auth.password", "tls.privateKey", "api.token", "server.certificate", "db.secret.name", "x.credentials"} {
		r := blocked()
		r.Blockers[0].Setting = s
		r.Blockers[0].Line = 7
		out := render(t, r)
		has(t, out, s)
		has(t, out, "line 7")
		// Nothing but path and line: no sha256, no hex digest, no value marker.
		lacksFold(t, out, "sha256", "digest", "value", "=", ": true", "hunter2")
	}
}

func TestNoValuesAreQuoted(t *testing.T) {
	out := render(t, blocked())
	lacksFold(t, out, "your values set", "webhook.enabled: true", "webhook.enabled=true", "\"true\"", "'true'")
}

func TestLengthLimits(t *testing.T) {
	long := strings.Repeat("a", 5000)
	r := unknown()
	r.Unknowns[0].File = strings.Repeat("f", 5000)
	r.Unknowns[0].Missing = long
	out := render(t, r)
	if strings.Contains(out, strings.Repeat("f", 161)) {
		t.Errorf("stranger text was not cut at 160")
	}
	if strings.Contains(out, strings.Repeat("a", 601)) {
		t.Errorf("program text was not cut at 600")
	}
	// A cut field is shown as cut, not passed off as whole.
	has(t, out, "(cut)")

	many := unknown()
	for i := 0; i < 2000; i++ {
		many.Unknowns = append(many.Unknowns, Unknown{
			File: fmt.Sprintf("k/%d/%s.yaml", i, strings.Repeat("x", 150)), Changed: strings.Repeat("c", 150),
			Missing: strings.Repeat("m", 150), Next: strings.Repeat("n", 150),
		})
	}
	out = render(t, many)
	if len(out) > 60000 {
		t.Errorf("comment is %d bytes, limit 60000", len(out))
	}
	// The header counts every unknown even when the list is cut.
	has(t, out, "UNKNOWN. 2001 things were not checked. This is not a pass.")
	has(t, out, "not shown")
}

func TestTruncationDoesNotHideBlockersBehindPass(t *testing.T) {
	r := Result{Exit: ExitBlocked, Verdict: VerdictBlocked, Version: "v", Knowledge: "k"}
	for i := 0; i < 3000; i++ {
		r.Blockers = append(r.Blockers, blocked().Blockers[0])
	}
	out := render(t, r)
	if len(out) > 60000 {
		t.Errorf("comment is %d bytes", len(out))
	}
	has(t, out, "BLOCKED. 3000 blockers found.")
}

func TestMayUpdate(t *testing.T) {
	own := Marker + "\nPASS for the 1 check named below."
	tests := []struct {
		name         string
		body, author string
		self         string
		want         bool
	}{
		{"own comment", own, "github-actions[bot]", "github-actions[bot]", true},
		{"same login, other case", own, "Some-Bot", "some-bot", true},
		{"crlf after marker", Marker + "\r\nx", "bot", "bot", true},
		{"copied marker by someone else", own, "mallory", "github-actions[bot]", false},
		{"no marker", "hello", "bot", "bot", false},
		{"marker not first line", "intro\n" + Marker, "bot", "bot", false},
		{"marker quoted", "> " + Marker + "\nx", "bot", "bot", false},
		{"marker with a suffix", Marker + " x\nx", "bot", "bot", false},
		{"author unknown", own, "", "bot", false},
		{"own identity unknown", own, "bot", "", false},
		{"both unknown", own, "", "", false},
		{"empty body", "", "bot", "bot", false},
		{"leading space", " " + Marker, "bot", "bot", false},
		{"other version of the marker", "<!-- prufyx-action:v2 -->\nx", "bot", "bot", false},
	}
	for _, tc := range tests {
		if got := MayUpdate(tc.body, tc.author, tc.self); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

// Change 1: the verdict is the report's, the exit code only a consistency check.

func TestVerdictComesFromReportNotExit(t *testing.T) {
	// --fail-on blocked: an UNKNOWN ends with exit 0 and is still UNKNOWN.
	r := unknown()
	r.Exit = ExitPass
	out := render(t, r)
	has(t, out, "UNKNOWN. 1 thing was not checked. This is not a pass.")
	lacksFold(t, out, "PASS for")
	// --fail-on none: a blocker also ends with 0.
	b := blocked()
	b.Exit = ExitPass
	has(t, render(t, b), "BLOCKED. 1 blocker found.")
}

func TestVerdictIsClosedSet(t *testing.T) {
	for _, v := range []string{"", "PASS", "pass", "blocked", "Unknown", "UNKNOWN ", "SAFE", "OK", "PASS_NAMED_CHECKS\n", "BLOCKED\x00"} {
		r := unknown()
		r.Verdict = v
		mustFail(t, fmt.Sprintf("verdict %q", v), r)
	}
}

func TestVerdictAndExitMustAgree(t *testing.T) {
	r := pass()
	r.Exit = ExitUnknown
	mustFail(t, "pass verdict with exit 11", r)
	r = pass()
	r.Exit = ExitBlocked
	mustFail(t, "pass verdict with exit 10", r)
	r = unknown()
	r.Exit = ExitBlocked
	mustFail(t, "unknown verdict with exit 10", r)
	r = blocked()
	r.Exit = ExitUnknown
	mustFail(t, "blocked verdict with exit 11", r)
	// The verdict must match the findings too.
	r = unknown()
	r.Unknowns = nil
	r.Exit = ExitPass
	mustFail(t, "unknown verdict without an unknown, exit 0", r)
	r = pass()
	r.Verdict = VerdictUnknown
	r.Exit = ExitPass
	mustFail(t, "unknown verdict with only passes", r)
	r = unknown()
	r.Verdict = VerdictPass
	r.Exit = ExitPass
	mustFail(t, "pass verdict with an unknown", r)
	r = blocked()
	r.Verdict = VerdictUnknown
	mustFail(t, "unknown verdict with a blocker", r)
}

// Change 2: findings that do not block have a list of their own.

func nonBlocking() []Blocker {
	return []Blocker{{
		File: "k/op/release.yaml", Component: "example-operator",
		Setting: "legacy.option", Line: 21,
		Source: "release notes of example-operator 2.5.0", Next: "move to the new option when you can",
	}}
}

func TestFindingsHaveTheirOwnList(t *testing.T) {
	r := blocked()
	r.Findings = nonBlocking()
	out := render(t, r)
	has(t, out, "Findings that do not block:")
	has(t, out, "legacy.option")
	has(t, out, "line 21")
	has(t, out, "move to the new option when you can")
	// Listed after the blockers.
	if strings.Index(out, "Findings that do not block:") < strings.Index(out, "Blocker 1:") {
		t.Errorf("findings come before the blockers:\n%s", out)
	}
	has(t, out, "BLOCKED. 1 blocker found.")

	u := unknown()
	u.Findings = nonBlocking()
	out = render(t, u)
	has(t, out, "Findings that do not block:")
	has(t, out, "legacy.option")
	has(t, out, "UNKNOWN. 1 thing was not checked. This is not a pass.")
}

func TestFindingIsCountedInTheFirstLine(t *testing.T) {
	r := unknown()
	r.Findings = append(nonBlocking(), nonBlocking()...)
	has(t, render(t, r), "2 findings do not block.")
	r.Findings = nonBlocking()
	has(t, render(t, r), "1 finding does not block.")
}

func TestFindingMeansNoPass(t *testing.T) {
	r := pass()
	r.Findings = nonBlocking()
	mustFail(t, "pass with a finding", r)
}

func TestFindingNeedsFileSourceNext(t *testing.T) {
	for name, mut := range map[string]func(*Blocker){
		"file":   func(b *Blocker) { b.File = "" },
		"source": func(b *Blocker) { b.Source = "" },
		"next":   func(b *Blocker) { b.Next = "" },
	} {
		r := blocked()
		r.Findings = nonBlocking()
		mut(&r.Findings[0])
		mustFail(t, "finding without "+name, r)
	}
	r := blocked()
	r.Findings = nonBlocking()
	r.Findings[0].Line = 3
	r.Findings[0].Setting = ""
	mustFail(t, "finding line without a setting", r)
}

func TestFindingsAreEscapedAndValueFree(t *testing.T) {
	for i, h := range hostile {
		r := unknown()
		r.Findings = nonBlocking()
		r.Findings[0].File = h
		r.Findings[0].Component = h
		r.Findings[0].Source = h
		r.Findings[0].Next = h
		out, err := Render(r)
		if err != nil {
			continue
		}
		checkSafe(t, fmt.Sprintf("finding/%d", i), out)
	}
	r := unknown()
	r.Findings = nonBlocking()
	r.Findings[0].Setting = "password: hunter2"
	out := render(t, r)
	has(t, out, "a setting whose name is not shown")
	lacksFold(t, out, "hunter2")
}

// Change 3: PASS lists what was not checked and what was declared.

func TestPassListsNotCheckedAndDeclared(t *testing.T) {
	out := render(t, pass())
	has(t, out, "Not checked:")
	has(t, out, "other files in this pull request")
	has(t, out, "runtime behaviour after rollout")
	has(t, out, "Declared:")
	has(t, out, "target kubernetes=1.34.0")
	has(t, out, "--name=value")
	if strings.Index(out, "Not checked:") < strings.Index(out, "api-version-served") {
		t.Errorf("the not-checked list comes before the checks:\n%s", out)
	}
}

func TestPassWithoutTheListsIsAnError(t *testing.T) {
	r := pass()
	r.NotChecked = nil
	mustFail(t, "pass without a not-checked list", r)
	r = pass()
	r.Declared = nil
	mustFail(t, "pass without a declared list", r)
	r = pass()
	r.NotChecked = []string{""}
	mustFail(t, "empty not-checked entry", r)
	r = pass()
	r.Declared = []string{"ok", "  "}
	mustFail(t, "blank declared entry", r)
}

func TestListsAreEscaped(t *testing.T) {
	for i, h := range hostile {
		r := pass()
		r.NotChecked = []string{h}
		r.Declared = []string{h}
		out, err := Render(r)
		if err != nil {
			continue
		}
		checkSafe(t, fmt.Sprintf("lists/%d", i), out)
	}
}

// Change 4: wider allow-list, longer program text, odd names do not silence.

func TestColonAndEqualsSurvive(t *testing.T) {
	r := unknown()
	r.Unknowns[0].Missing = "address https://charts.example.invalid/repo and --name=value and kubernetes=1.34.0"
	r.Unknowns[0].Next = "pass --kube-version=1.34.0 then re-run: it reads the file"
	out := render(t, r)
	has(t, out, "https://charts.example.invalid/repo")
	has(t, out, "--name=value")
	has(t, out, "kubernetes=1.34.0")
	has(t, out, "--kube-version=1.34.0")
	has(t, out, "re-run: it reads")
}

func TestDangerousInsideSpanAreReplaced(t *testing.T) {
	r := unknown()
	r.Unknowns[0].File = "a`b<c>d\u202ee\u200bf\x1b[0mg\u2066h"
	out := render(t, r)
	has(t, out, "k/a/release.yaml")
	checkSafe(t, "span", out)
	has(t, out, "a?b?c?d?e?f?[0mg?h")
	// The rest of a line is not swallowed: letters around the mark stay.
	r.Unknowns[0].File = "x@y#z&w[1](2)|~*_"
	has(t, render(t, r), "x@y#z&w[1](2)|~*_")
}

func TestProgramTextGetsRoomStrangerTextDoesNot(t *testing.T) {
	next := strings.Repeat("n", 300)
	r := unknown()
	r.Unknowns[0].Next = next
	r.Unknowns[0].File = strings.Repeat("f", 300)
	out := render(t, r)
	has(t, out, next)
	if strings.Contains(out, strings.Repeat("f", 161)) {
		t.Errorf("stranger text got more than 160")
	}
	r.Unknowns[0].Next = strings.Repeat("n", 700)
	out = render(t, r)
	if strings.Contains(out, strings.Repeat("n", 601)) {
		t.Errorf("program text got more than 600")
	}
	has(t, out, "(cut)")
}

func TestRenderIsDeterministic(t *testing.T) {
	r := blocked()
	r.Unknowns = unknown().Unknowns
	if a, b := render(t, r), render(t, r); a != b {
		t.Errorf("two renders differ")
	}
}
