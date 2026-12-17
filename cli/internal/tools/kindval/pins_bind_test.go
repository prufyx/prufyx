// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// gadgetRun is a crd run file of the gadget pair as the tool writes it: the
// states report the files with the digests of the pins, the manifests list them.
func gadgetRun(t *testing.T, claimsData []byte) CRDRun {
	t.Helper()
	var claims Claims
	if err := decodeJSON(claimsData, &claims); err != nil {
		t.Fatal(err)
	}
	pins, err := claimsPins(claimsData, claims)
	if err != nil {
		t.Fatal(err)
	}
	state := func(rel CRDRelease) CRDReleaseState {
		var files []FetchedFile
		for _, p := range rel.Files {
			files = append(files, FetchedFile{Path: p, SHA256: pins[pinKey{rel.Tag, p}]})
		}
		return CRDReleaseState{Files: files}
	}
	run := CRDRun{Schema: CRDRunSchema, Line: "1.37", Image: "img@sha256:" + strings.Repeat("c", 64),
		Pairs: []CRDPairResult{{ID: pairID("fixture", gadgetFrom.Tag, gadgetTo.Tag), Project: "fixture", FromTag: gadgetFrom.Tag, ToTag: gadgetTo.Tag, From: state(gadgetFrom), To: state(gadgetTo)}}}
	for _, rel := range []CRDRelease{gadgetFrom, gadgetTo} {
		for _, p := range rel.Files {
			run.Manifests = append(run.Manifests, ManifestRecord{Tag: rel.Tag, Commit: rel.Commit, Path: p, SHA256: pins[pinKey{rel.Tag, p}]})
		}
	}
	return run
}

// evaluateRun writes a fresh runs directory with one crd run and runs evaluate.
func evaluateRun(t *testing.T, claimsData []byte, runs CRDRun, extra ...string) (int, Results, string) {
	t.Helper()
	dir := t.TempDir()
	dirRuns := filepath.Join(dir, "runs")
	if err := os.Mkdir(dirRuns, 0o700); err != nil {
		t.Fatal(err)
	}
	claimsPath := filepath.Join(dir, "claims.json")
	if err := os.WriteFile(claimsPath, claimsData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(dirRuns, "crd-1.37.json"), runs); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "results.json")
	var stderr strings.Builder
	code := run(append([]string{"evaluate", "--claims", claimsPath, "--runs", dirRuns, "--out", out}, extra...), &strings.Builder{}, &stderr)
	var res Results
	if raw, err := os.ReadFile(out); err == nil {
		if err := json.Unmarshal(raw, &res); err != nil {
			t.Fatal(err)
		}
	}
	return code, res, stderr.String()
}

func countMismatch(res Results) int {
	n := 0
	for _, c := range res.Claims {
		if c.Outcome == OutcomeError && strings.Contains(c.Detail, ReasonManifestPinMismatch) {
			n++
		}
	}
	return n
}

func TestEvaluateBindsRunsToPins(t *testing.T) {
	data := pinnedGadgetBytes(t, true)
	good := gadgetRun(t, data)
	code, res, stderr := evaluateRun(t, data, good)
	if code != 0 || countMismatch(res) != 0 || len(res.Manifests) != 2 {
		t.Fatalf("bound run: exit %d, %d claims voided, %d manifests: %s", code, countMismatch(res), len(res.Manifests), stderr)
	}
	// An older tool's run file, or one of an earlier run, lists no manifests:
	// every claim it would decide is an error.
	old := good
	old.Manifests = nil
	code, res, _ = evaluateRun(t, data, old)
	if code != 0 || countMismatch(res) != len(res.Claims) || len(res.Claims) == 0 {
		t.Fatalf("run without manifests: exit %d, %d of %d claims voided", code, countMismatch(res), len(res.Claims))
	}
	// A state that reports another digest than the manifests, a file the state
	// leaves out, and a file the claims do not name each void the pair.
	digest := good
	digest.Pairs = []CRDPairResult{good.Pairs[0]}
	digest.Pairs[0].To = CRDReleaseState{Files: []FetchedFile{{Path: gadgetTo.Files[0], SHA256: digestOf([]byte("other bytes"))}}}
	code, res, _ = evaluateRun(t, data, digest)
	if code != 0 || countMismatch(res) != len(res.Claims) {
		t.Fatalf("state digest differs: exit %d, %d of %d voided", code, countMismatch(res), len(res.Claims))
	}
	missing := good
	missing.Pairs = []CRDPairResult{good.Pairs[0]}
	missing.Pairs[0].To = CRDReleaseState{Files: []FetchedFile{{Path: "crds/other.yaml", SHA256: good.Manifests[1].SHA256}}}
	code, res, _ = evaluateRun(t, data, missing)
	if code != 0 || countMismatch(res) != len(res.Claims) {
		t.Fatalf("state with another file: exit %d, %d of %d voided", code, countMismatch(res), len(res.Claims))
	}
	// A release installed on its own is bound the same way.
	single := good
	single.Pairs = []CRDPairResult{}
	single.Releases = []CRDReleaseResult{{ID: singleID("fixture", gadgetFrom.Tag), Project: "fixture", Tag: gadgetFrom.Tag, State: good.Pairs[0].From}}
	single.Manifests = nil
	code, res, _ = evaluateRun(t, data, single)
	if code != 0 || countMismatch(res) == 0 {
		t.Fatalf("single without manifests: exit %d, %d voided", code, countMismatch(res))
	}
}

func TestEvaluateRefusesManifestsThatAreNotTheirPins(t *testing.T) {
	data := pinnedGadgetBytes(t, true)
	cases := map[string]func(*CRDRun){
		"another digest": func(r *CRDRun) { r.Manifests[0].SHA256 = digestOf([]byte("not the pin")) },
		"an unpinned file": func(r *CRDRun) {
			r.Manifests = append(r.Manifests, ManifestRecord{Tag: "v0", Commit: strings.Repeat("d", 40), Path: "x.yaml", SHA256: digestOf([]byte("x"))})
		},
		"a control file in the claims' list without a control": func(r *CRDRun) {
			r.ControlManifests = []ManifestRecord{r.Manifests[0]}
		},
	}
	for name, mutate := range cases {
		r := gadgetRun(t, data)
		mutate(&r)
		code, res, stderr := evaluateRun(t, data, r)
		if code != 1 || len(res.Claims) != 0 || !strings.Contains(stderr, ReasonManifestPinMismatch) {
			t.Errorf("%s: exit %d, %d claims, %q", name, code, len(res.Claims), stderr)
		}
	}
}

// With --v2 the run has the reviewed controls: their files are in
// controlManifests, the claims' own files alone are in manifests.
func TestV2ManifestsAreTheClaimsOwnPinsAndControlsAreApart(t *testing.T) {
	dir := t.TempDir()
	pinned := filepath.Join(dir, "own.json")
	if err := os.WriteFile(pinned, pinnedGadgetBytes(t, true), 0o600); err != nil {
		t.Fatal(err)
	}
	merged := filepath.Join(dir, "claims.json")
	if code := run([]string{"claims", "--lines", "1.36,1.37", "--crd", pinned, "--schema", "v2", "--out", merged}, &strings.Builder{}, os.Stderr); code != 0 {
		t.Fatalf("claims: exit %d", code)
	}
	data, err := os.ReadFile(merged)
	if err != nil {
		t.Fatal(err)
	}
	var claims Claims
	if err := decodeJSON(data, &claims); err != nil {
		t.Fatal(err)
	}
	set, err := runPinSet(data, claims)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.own) != 2 || len(set.control) != 16 || len(set.all) != 18 {
		t.Fatalf("own %d, control %d, all %d", len(set.own), len(set.control), len(set.all))
	}
	// Every pin fetched: the ledger lists the claims' own files in records and
	// the controls' in controlRecords; no control file is in the first list.
	ledger := newManifestLedger(set.all).withSources(set.own, set.control)
	for key, digest := range set.all {
		ledger.seen[key] = ManifestRecord{Tag: key.Tag, Commit: strings.Repeat("a", 40), Path: key.Path, SHA256: digest}
	}
	own := ledger.records()
	if len(own) != 2 {
		t.Fatalf("manifests %d, want the claims' own 2: %+v", len(own), own)
	}
	for _, m := range own {
		if set.own[pinKey{m.Tag, m.Path}] != m.SHA256 {
			t.Fatalf("manifest %+v is not an own pin", m)
		}
	}
	if len(ledger.controlRecords()) != 16 {
		t.Fatalf("controlManifests %d, want 16", len(ledger.controlRecords()))
	}
	// A file both sources pin is in both lists.
	both := map[pinKey]string{{"v1", "a.yaml"}: digestOf([]byte("a"))}
	l2 := newManifestLedger(both).withSources(both, both)
	if _, err := l2.check("v1", strings.Repeat("a", 40), "a.yaml", []byte("a")); err != nil {
		t.Fatal(err)
	}
	if len(l2.records()) != 1 || len(l2.controlRecords()) != 1 {
		t.Fatalf("a file both pin: %d, %d", len(l2.records()), len(l2.controlRecords()))
	}
	// The shape: controlManifests is its own member, absent when empty.
	raw, _ := json.Marshal(CRDRun{Manifests: own, ControlManifests: ledger.controlRecords()})
	var back map[string]json.RawMessage
	if err := json.Unmarshal(raw, &back); err != nil || back["manifests"] == nil || back["controlManifests"] == nil {
		t.Fatalf("run shape: %v %s", err, raw)
	}
	if none, _ := json.Marshal(CRDRun{Manifests: own}); strings.Contains(string(none), "controlManifests") {
		t.Fatalf("an empty controlManifests is written: %s", none)
	}
	// evaluate accepts the reviewed controls' files, listed apart, only with
	// their reviewed digests.
	_, controlCommit, err := claimCommits(claims)
	if err != nil {
		t.Fatal(err)
	}
	// a reviewed control file that a control claim of the file names
	var anyKey pinKey
	for k := range set.control {
		if controlCommit[k] != "" {
			anyKey = k
			break
		}
	}
	if anyKey.Path == "" {
		t.Fatal("no reviewed control file is named by a control claim")
	}
	r := gadgetRun(t, pinnedGadgetBytes(t, true))
	rec := ManifestRecord{Tag: anyKey.Tag, Commit: controlCommit[anyKey], Path: anyKey.Path, SHA256: set.control[anyKey]}
	good := &Runs{CRD: []CRDRun{r}}
	good.CRD[0].ControlManifests = []ManifestRecord{rec}
	if err := bindRunsToPins(claims, set, good); err != nil {
		t.Fatalf("a reviewed control file: %v", err)
	}
	bad := &Runs{CRD: []CRDRun{r}}
	rec.SHA256 = digestOf([]byte("not the reviewed file"))
	bad.CRD[0].ControlManifests = []ManifestRecord{rec}
	if err := bindRunsToPins(claims, set, bad); err == nil {
		t.Fatal("a control file with another digest was accepted")
	}
	// A control file listed among the claims' own manifests is not an own pin.
	moved := &Runs{CRD: []CRDRun{r}}
	moved.CRD[0].Manifests = append(append([]ManifestRecord(nil), r.Manifests...), ManifestRecord{Tag: anyKey.Tag, Commit: controlCommit[anyKey], Path: anyKey.Path, SHA256: set.control[anyKey]})
	if err := bindRunsToPins(claims, set, moved); err == nil {
		t.Fatal("a control file in manifests was accepted")
	}
}

func TestEvaluateRequireManifests(t *testing.T) {
	data := pinnedGadgetBytes(t, true)
	good := gadgetRun(t, data)
	if code, _, stderr := evaluateRun(t, data, good, "--require-manifests"); code != 0 {
		t.Fatalf("manifests listed: exit %d %s", code, stderr)
	}
	none := good
	none.Manifests = nil
	code, res, stderr := evaluateRun(t, data, none, "--require-manifests")
	if code != exitNoManifests || len(res.Claims) == 0 || !strings.Contains(stderr, "no manifest file") {
		t.Fatalf("no manifests: exit %d, %d claims written, %q", code, len(res.Claims), stderr)
	}
	// Without the flag the results are written and the exit is 0.
	if code, _, _ := evaluateRun(t, data, none); code != 0 {
		t.Fatalf("without the flag: exit %d", code)
	}
	// Any other failure still exits 1, flag or not.
	bad := good
	bad.Manifests = []ManifestRecord{{Tag: "x"}}
	if code, _, _ := evaluateRun(t, data, bad, "--require-manifests"); code != 1 {
		t.Fatalf("malformed manifests: exit %d", code)
	}
}

func TestReleaseObjectsAreExactCase(t *testing.T) {
	good := `{"tag":"v1","commit":"` + strings.Repeat("a", 40) + `","files":["a.yaml"]}`
	var r CRDRelease
	if err := json.Unmarshal([]byte(good), &r); err != nil || r.Tag != "v1" || len(r.Files) != 1 {
		t.Fatalf("good release: %v %+v", err, r)
	}
	commit := strings.Repeat("a", 40)
	bad := map[string]string{
		"tag in another case":    `{"tag":"v1","Tag":"v2","commit":"` + commit + `","files":["a"]}`,
		"only another case":      `{"TAG":"v1","commit":"` + commit + `","files":["a"]}`,
		"commit another case":    `{"tag":"v1","Commit":"` + commit + `","files":["a"]}`,
		"files another case":     `{"tag":"v1","commit":"` + commit + `","Files":["a"]}`,
		"repeated tag":           `{"tag":"v1","tag":"v2","commit":"` + commit + `","files":["a"]}`,
		"repeated files":         `{"tag":"v1","commit":"` + commit + `","files":["a"],"files":["b"]}`,
		"repeated by an escape":  `{"tag":"v1","t\u0061g":"v2","commit":"` + commit + `","files":["a"]}`,
		"case variant by escape": `{"tag":"v1","\u0054ag":"v2","commit":"` + commit + `","files":["a"]}`,
		"unknown member":         `{"tag":"v1","commit":"` + commit + `","files":["a"],"extra":1}`,
		"data after the release": good + ` {}`,
	}
	for name, raw := range bad {
		// the release member of a crd-version claim (types.go)
		var s Subject
		if err := json.Unmarshal([]byte(`{"project":"p","repo":"r","release":`+raw+`}`), &s); err == nil {
			t.Errorf("%s: accepted as release", name)
		}
		// the from and to members of a removal or pair (claims.go)
		if _, err := releaseSubject(json.RawMessage(raw)); err == nil {
			t.Errorf("%s: accepted as from/to", name)
		}
		// and as a whole claims file
		file := `{"schema":"` + ClaimsSchema + `","claims":[{"id":"x","kind":"crd-pair","subject":{"project":"p","repo":"github.com/o/p","from":` + raw + `,"to":` + good + `}}]}`
		var c Claims
		if err := decodeJSON([]byte(file), &c); err == nil {
			if err := c.Validate(); err == nil {
				t.Errorf("%s: accepted in a claims file", name)
			}
		}
	}
	// Valid from and to members still read.
	if _, err := releaseSubject(json.RawMessage(good)); err != nil {
		t.Fatalf("good from/to: %v", err)
	}
}

func TestFetchPathForm(t *testing.T) {
	for _, p := range []string{"crds/a.yaml", "config/crd/bases/x.example.io_gadgets.yaml", "a_b-c/d.yml", "deploy.yaml"} {
		if !plainRepoPath(p) {
			t.Errorf("%q refused", p)
		}
	}
	for _, p := range []string{"", "/a.yaml", "a.yaml/", "a//b.yaml", "./a.yaml", "a/./b.yaml", "../a.yaml", "a/../b.yaml", "a..b.yaml",
		"a.yaml?x=1", "a.yaml#frag", "a%2e.yaml", "a%2Fb.yaml", "a b.yaml", "a\\b.yaml", "a.yaml\n", "a:b.yaml", "é.yaml"} {
		if plainRepoPath(p) {
			t.Errorf("%q accepted", p)
		}
		// The fetcher refuses before it opens a connection.
		if _, err := httpFetcher(t.Context(), "github.com/o/n", strings.Repeat("a", 40), p); err == nil || !strings.Contains(err.Error(), "plain repository path") {
			t.Errorf("%q: fetcher error %v", p, err)
		}
	}
}

// The script needs a fresh --out: a runs or corpus directory with files in it
// (an earlier run's, or another tool's) stops it before any claim is written.
func TestScriptRefusesStaleRunDirectories(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	fakes := t.TempDir()
	for _, tool := range []string{"kind", "kubectl", "docker"} {
		if err := os.WriteFile(filepath.Join(fakes, tool), []byte("#!/bin/sh\nexit 99\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "scripts", "kind-val.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"runs", "corpus"} {
		out := filepath.Join(t.TempDir(), "out")
		if err := os.MkdirAll(filepath.Join(out, sub), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(out, sub, "old.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bash, script, "--images", filepath.Join(out, "none"), "--out", out, "--prufyx", "p")
		cmd.Env = append(os.Environ(), "PATH="+fakes+string(os.PathListSeparator)+os.Getenv("PATH"))
		outp, err := cmd.CombinedOutput()
		ee, ok := err.(*exec.ExitError)
		if !ok || ee.ExitCode() != 2 || !strings.Contains(string(outp), "not empty") {
			t.Errorf("%s: %v %s", sub, err, outp)
		}
		if _, err := os.Stat(filepath.Join(out, "claims.json")); err == nil {
			t.Errorf("%s: claims were written", sub)
		}
	}
}
