// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// bindFixture is the gadget claims with one crd-field claim on the pair, the
// pin set of the claims and a good run file.
func bindFixture(t *testing.T) (Claims, pinSet, CRDRun) {
	t.Helper()
	data := pinnedGadgetBytes(t, true)
	var claims Claims
	if err := decodeJSON(data, &claims); err != nil {
		t.Fatal(err)
	}
	set, err := runPinSet(data, claims)
	if err != nil {
		t.Fatal(err)
	}
	claims.Claims = append(claims.Claims, Claim{ID: "field.x", Kind: KindCRDField, Subject: Subject{Project: "fixture", Repo: "github.com/fixture/fixture", From: rawObject(gadgetFrom), To: rawObject(gadgetTo)}})
	return claims, set, gadgetRun(t, data)
}

func bound(t *testing.T, claims Claims, set pinSet, run CRDRun) CRDRun {
	t.Helper()
	runs := &Runs{CRD: []CRDRun{run}}
	if err := bindRunsToPins(claims, set, runs); err != nil {
		t.Fatalf("bind: %v", err)
	}
	return runs.CRD[0]
}

func voided(msg, reason string) bool {
	return reason == ReasonManifestPinMismatch && strings.Contains(msg, ReasonManifestPinMismatch)
}

// N1 (a): a pair with no error and no files decides nothing; so does a
// release installed on its own with no files.
func TestBindVoidsEmptyStatesWithoutError(t *testing.T) {
	claims, set, good := bindFixture(t)
	if p := bound(t, claims, set, good).Pairs[0]; p.Error != "" {
		t.Fatalf("a good pair was voided: %s", p.Error)
	}
	for name, mutate := range map[string]func(*CRDRun){
		"both states empty": func(r *CRDRun) { r.Pairs[0].From, r.Pairs[0].To = CRDReleaseState{}, CRDReleaseState{} },
		"from empty":        func(r *CRDRun) { r.Pairs[0].From = CRDReleaseState{} },
		"to empty":          func(r *CRDRun) { r.Pairs[0].To = CRDReleaseState{} },
	} {
		r := good
		r.Pairs = append([]CRDPairResult(nil), good.Pairs...)
		mutate(&r)
		if p := bound(t, claims, set, r).Pairs[0]; !voided(p.Error, p.Reason) {
			t.Errorf("%s: pair kept: %+v", name, p)
		}
	}
	// Through evaluate, a pair with empty states confirms no claim.
	data := pinnedGadgetBytes(t, true)
	empty := gadgetRun(t, data)
	empty.Pairs[0].From, empty.Pairs[0].To = CRDReleaseState{}, CRDReleaseState{}
	code, res, _ := evaluateRun(t, data, empty)
	if code != 0 || len(res.Claims) == 0 {
		t.Fatalf("exit %d, %d claims", code, len(res.Claims))
	}
	for _, c := range res.Claims {
		if c.Outcome == OutcomeConfirmed {
			t.Errorf("claim %s confirmed from empty states", c.ID)
		}
	}
	// A release on its own without files, without an error.
	// The release is one the claims name on its own (not covered by a pair).
	solo := CRDRelease{Tag: "v7.0.0", Commit: strings.Repeat("d", 40), Files: []string{"crds/gadgets.yaml"}}
	soloData, soloClaims := claimsWith(t, extraClaim(t, "solo.v1", "solo", solo, gadgetFrom))
	soloSet, err := runPinSet(soloData, soloClaims)
	if err != nil {
		t.Fatal(err)
	}
	claims, set = soloClaims, soloSet
	single := good
	single.Releases = []CRDReleaseResult{{ID: singleID("solo", solo.Tag), Project: "solo", Tag: solo.Tag}}
	if r := bound(t, claims, set, single).Releases[0]; !voided(r.Error, r.Reason) {
		t.Errorf("a release without files was kept: %+v", r)
	}
	// An unavailable release is left as it is: it decides nothing by itself.
	single.Releases = []CRDReleaseResult{{ID: singleID("solo", solo.Tag), Project: "solo", Tag: solo.Tag, Unavailable: "no files"}}
	if r := bound(t, claims, set, single).Releases[0]; r.Error != "" {
		t.Errorf("an unavailable release was changed: %+v", r)
	}
}

// N1 (c): the id of an entry is built from its project and releases.
func TestBindVoidsEntriesWithForeignIDs(t *testing.T) {
	claims, set, good := bindFixture(t)
	r := good
	r.Pairs = append([]CRDPairResult(nil), good.Pairs...)
	r.Pairs[0].ID = "fixture.other-to-pair"
	if p := bound(t, claims, set, r).Pairs[0]; !voided(p.Error, p.Reason) {
		t.Errorf("a pair with a foreign id was kept: %+v", p)
	}
	single := good
	single.Releases = []CRDReleaseResult{{ID: "fixture.other", Project: "fixture", Tag: gadgetFrom.Tag, State: good.Pairs[0].From}}
	if s := bound(t, claims, set, single).Releases[0]; !voided(s.Error, s.Reason) {
		t.Errorf("a release with a foreign id was kept: %+v", s)
	}
}

// N1 (b): a fields entry decides only through its bound pair of the same run
// file, for the pair its claim names.
func TestBindFieldsNeedTheirPair(t *testing.T) {
	claims, set, good := bindFixture(t)
	pair := good.Pairs[0].ID
	entry := CRDFieldResult{ID: "field.x", Pair: pair, Change: "field-removed", Detail: "kept"}
	r := good
	r.Fields = []CRDFieldResult{entry}
	if f := bound(t, claims, set, r).Fields[0]; f.Error != "" || f.Detail != "kept" {
		t.Fatalf("a bound field entry was voided: %+v", f)
	}
	cases := map[string]func(*CRDRun){
		"no pair entry": func(r *CRDRun) { r.Pairs = nil },
		"pair voided": func(r *CRDRun) {
			r.Pairs = []CRDPairResult{{ID: pair, Project: "fixture", FromTag: gadgetFrom.Tag, ToTag: gadgetTo.Tag}}
		},
		"another pair named": func(r *CRDRun) { r.Fields[0].Pair = "fixture.v1-to-v2" },
		"no claim of the id": func(r *CRDRun) { r.Fields[0].ID = "field.none" },
		"pair with an error, entry with answers": func(r *CRDRun) {
			r.Pairs = []CRDPairResult{{ID: pair, Project: "fixture", FromTag: gadgetFrom.Tag, ToTag: gadgetTo.Tag, Error: "x"}}
		},
		"entry of a claim kind": func(r *CRDRun) { r.Fields[0].ID = "from.v1" },
	}
	for name, mutate := range cases {
		x := good
		x.Pairs = append([]CRDPairResult(nil), good.Pairs...)
		x.Fields = append([]CRDFieldResult(nil), entry)
		mutate(&x)
		if f := bound(t, claims, set, x).Fields[0]; !voided(f.Error, f.Reason) {
			t.Errorf("%s: field entry kept: %+v", name, f)
		}
	}
}

// N5: a listed manifest is at the commit its claim names, in both lists alike
// (the control list against the control claims, see the delta tests).
func TestBindManifestCommits(t *testing.T) {
	claims, set, good := bindFixture(t)
	bad := good
	bad.Manifests = append([]ManifestRecord(nil), good.Manifests...)
	bad.Manifests[0].Commit = strings.Repeat("e", 40)
	if err := bindRunsToPins(claims, set, &Runs{CRD: []CRDRun{bad}}); err == nil || !strings.Contains(err.Error(), "commit") {
		t.Fatalf("a manifest at another commit: %v", err)
	}
	// One file listed in both lists with two commits.
	two := good
	two.ControlManifests = []ManifestRecord{good.Manifests[0]}
	two.ControlManifests[0].Commit = strings.Repeat("e", 40)
	if err := bindRunsToPins(claims, set, &Runs{CRD: []CRDRun{two}}); err == nil || !strings.Contains(err.Error(), "two different commits") {
		t.Fatalf("one file with two commits in two lists: %v", err)
	}
	// And through evaluate: exit 1, no results.
	data := pinnedGadgetBytes(t, true)
	r := gadgetRun(t, data)
	r.Manifests[0].Commit = strings.Repeat("e", 40)
	if code, res, _ := evaluateRun(t, data, r); code != 1 || len(res.Claims) != 0 {
		t.Fatalf("evaluate: exit %d, %d claims", code, len(res.Claims))
	}
	// The claims themselves may not name one file at two commits.
	other := claims
	other.Claims = append([]Claim(nil), claims.Claims...)
	moved := gadgetFrom
	moved.Commit = strings.Repeat("c", 40)
	other.Claims[0].Subject.Release = &moved
	if err := bindRunsToPins(other, set, &Runs{CRD: []CRDRun{good}}); err == nil || !strings.Contains(err.Error(), "two different commits") {
		t.Fatalf("one file at two commits in the claims: %v", err)
	}
}

// N4: the path form and the repository form are held when the claims load.
func TestClaimsRefuseBadPathAndRepoAtLoad(t *testing.T) {
	valid := func(c Claims) error { return c.Validate() }
	if err := valid(gadgetClaims(true)); err != nil {
		t.Fatalf("good claims: %v", err)
	}
	for _, p := range []string{"../a.yaml", "a.yaml?x=1", "a.yaml#f", "/a.yaml", "a//b.yaml", "a b.yaml", "a.yaml\n"} {
		c := gadgetClaims(true)
		rel := gadgetFrom
		rel.Files = []string{p}
		for i := range c.Claims {
			if c.Claims[i].Subject.Release != nil && c.Claims[i].Subject.Release.Tag == rel.Tag {
				r := rel
				c.Claims[i].Subject.Release = &r
			}
		}
		if err := valid(c); err == nil || !strings.Contains(err.Error(), "plain repository path") {
			t.Errorf("path %q: %v", p, err)
		}
	}
	for _, repo := range []string{"github.com/o/n?x=1", "github.com/o/n#f", "github.com/o/../n", "github.com/o", "github.com/o/n/x", "example.com/o/n", "github.com/o/n\n", "github.com/ /n", "r"} {
		c := gadgetClaims(true)
		for i := range c.Claims {
			c.Claims[i].Subject.Repo = repo
		}
		if err := valid(c); err == nil || !strings.Contains(err.Error(), "repo ") {
			t.Errorf("repo %q: %v", repo, err)
		}
		if _, err := httpFetcher(t.Context(), repo, strings.Repeat("a", 40), "a.yaml"); err == nil {
			t.Errorf("repo %q: the fetcher accepted it", repo)
		}
	}
	// A release in a pair is held the same way.
	c := gadgetClaims(true)
	for i := range c.Claims {
		if c.Claims[i].Kind == KindCRDRemoval {
			bad := gadgetFrom
			bad.Files = []string{"a.yaml#x"}
			c.Claims[i].Subject.From = rawObject(bad)
		}
	}
	if err := valid(c); err == nil {
		t.Error("a bad path in a pair release was accepted")
	}
}

func scriptFixture(t *testing.T) (bash, script, fakes, out, images string) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	fakes = t.TempDir()
	for _, tool := range []string{"kind", "kubectl", "docker"} {
		if err := os.WriteFile(filepath.Join(fakes, tool), []byte("#!/bin/sh\nexit 99\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script, err = filepath.Abs(filepath.Join("..", "..", "..", "scripts", "kind-val.sh"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	out = filepath.Join(dir, "out")
	images = filepath.Join(dir, "images")
	if err := os.WriteFile(images, []byte("1.37 img@sha256:"+strings.Repeat("a", 64)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return bash, script, fakes, out, images
}

// N7: without --kindval and without a binary beside the script, the tool is
// built and run as a file: its exit code 3 is the exit code of the script, not
// folded into 1. The go command here is a fake that writes a tool exiting 3.
// The fake tool exits 3 on its first call (claims), so this proves the route
// of the exit code, not the exit code of evaluate.
func TestScriptDefaultToolKeepsExit3(t *testing.T) {
	bash, script, fakes, out, images := scriptFixture(t)
	fakeGo := "#!/bin/sh\n" +
		"# go build -o FILE PKG\n" +
		"[ \"$1\" = build ] || exit 98\n" +
		"printf '#!/bin/sh\\nexit 3\\n' > \"$3\" && chmod 700 \"$3\"\n"
	if err := os.WriteFile(filepath.Join(fakes, "go"), []byte(fakeGo), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, script, "--images", images, "--out", out, "--prufyx", "p")
	cmd.Env = append(os.Environ(), "PATH="+fakes+string(os.PathListSeparator)+os.Getenv("PATH"))
	outp, err := cmd.CombinedOutput()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 3 {
		t.Fatalf("exit of the script: %v %s", err, outp)
	}
	if _, err := os.Stat(filepath.Join(out, ".kindval")); err == nil {
		t.Error("the tool was built into --out")
	}
}

// D3: the tool is built in a private temporary directory (mode 0700) that is
// gone when the run ends; a pre-existing .kindval or link in --out is refused.
func TestScriptBuildsInAPrivateDirectoryAndRefusesAPlantedTool(t *testing.T) {
	bash, script, fakes, out, images := scriptFixture(t)
	tmp := t.TempDir()
	mark := filepath.Join(tmp, "mode")
	fakeGo := "#!/bin/sh\n" +
		"[ \"$1\" = build ] || exit 98\n" +
		"stat -c %a \"$(dirname \"$3\")\" > '" + mark + "'\n" +
		"printf '#!/bin/sh\\nexit 3\\n' > \"$3\" && chmod 700 \"$3\"\n"
	if err := os.WriteFile(filepath.Join(fakes, "go"), []byte(fakeGo), 0o700); err != nil {
		t.Fatal(err)
	}
	env := append(os.Environ(), "PATH="+fakes+string(os.PathListSeparator)+os.Getenv("PATH"), "TMPDIR="+tmp)
	cmd := exec.Command(bash, script, "--images", images, "--out", out, "--prufyx", "p")
	cmd.Env = env
	if outp, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("exit 0: %s", outp)
	}
	if got, err := os.ReadFile(mark); err != nil || strings.TrimSpace(string(got)) != "700" {
		t.Errorf("mode of the build directory: %q %v", got, err)
	}
	left, err := filepath.Glob(filepath.Join(tmp, "kind-val-tool.*"))
	if err != nil || len(left) != 0 {
		t.Errorf("the build directory was not removed: %v %v", left, err)
	}
	// Negative: a planted file, then a planted link, in --out stop the run
	// with exit 2 before anything is built.
	if err := os.Remove(mark); err != nil {
		t.Fatal(err)
	}
	for name, plant := range map[string]func(string) error{
		"file": func(p string) error { return os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o700) },
		"link": func(p string) error { return os.Symlink(filepath.Join(tmp, "elsewhere"), p) },
	} {
		planted := filepath.Join(out, ".kindval")
		_ = os.Remove(planted)
		if err := plant(planted); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bash, script, "--images", images, "--out", out, "--prufyx", "p")
		cmd.Env = env
		outp, err := cmd.CombinedOutput()
		ee, ok := err.(*exec.ExitError)
		if !ok || ee.ExitCode() != 2 || !strings.Contains(string(outp), ".kindval exists") {
			t.Errorf("%s: %v %s", name, err, outp)
		}
		if _, err := os.Stat(mark); err == nil {
			t.Errorf("%s: the tool was built", name)
		}
		_ = os.Remove(planted)
	}
}

// D3: a --kindval path with a space is run as one word.
func TestScriptKindvalPathWithASpace(t *testing.T) {
	bash, script, fakes, out, images := scriptFixture(t)
	dir := filepath.Join(t.TempDir(), "a dir")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(dir, "kindval")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\nexit 3\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, script, "--images", images, "--out", out, "--prufyx", "p", "--kindval", tool)
	cmd.Env = append(os.Environ(), "PATH="+fakes+string(os.PathListSeparator)+os.Getenv("PATH"))
	outp, err := cmd.CombinedOutput()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 3 {
		t.Fatalf("exit of the script: %v %s", err, outp)
	}
}

// A build that fails stops the script with exit 2 before any claim is written.
func TestScriptStopsWhenTheToolCannotBeBuilt(t *testing.T) {
	bash, script, fakes, out, images := scriptFixture(t)
	if err := os.WriteFile(filepath.Join(fakes, "go"), []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, script, "--images", images, "--out", out, "--prufyx", "p")
	cmd.Env = append(os.Environ(), "PATH="+fakes+string(os.PathListSeparator)+os.Getenv("PATH"))
	outp, err := cmd.CombinedOutput()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 || !strings.Contains(string(outp), "cannot compile") {
		t.Fatalf("%v %s", err, outp)
	}
	if _, err := os.Stat(filepath.Join(out, "claims.json")); err == nil {
		t.Error("claims were written")
	}
}

// N2: exit 3 is also the exit when every own file was fetched and differs from
// its pin, or every pair was voided; the docs and the script say so.
func TestExit3IsDocumentedAsAny(t *testing.T) {
	for _, p := range [][]string{{"..", "..", "..", "docs", "kind-val.md"}, {"..", "..", "..", "scripts", "kind-val.sh"}} {
		raw, err := os.ReadFile(filepath.Join(p...))
		if err != nil {
			t.Fatal(err)
		}
		s := strings.Join(strings.Fields(string(raw)), " ")
		s = strings.ReplaceAll(s, "# ", "")
		for _, want := range []string{"differs from its pin", "voided by the binding"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s does not say %q", filepath.Join(p...), want)
			}
		}
	}
	// And the tool behaves so: every pair voided, own list empty, exit 3.
	data := pinnedGadgetBytes(t, true)
	r := gadgetRun(t, data)
	r.Manifests = nil
	r.Pairs[0].From, r.Pairs[0].To = CRDReleaseState{}, CRDReleaseState{}
	code, res, _ := evaluateRun(t, data, r, "--require-manifests")
	if code != exitNoManifests || len(res.Claims) == 0 {
		t.Fatalf("exit %d, %d claims", code, len(res.Claims))
	}
}
