// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// pinsFrom pins every file of the releases to what fetch returns for it.
func pinsFrom(fetch fetcher, repo string, rels ...CRDRelease) map[pinKey]string {
	pins := map[pinKey]string{}
	for _, rel := range rels {
		for _, path := range rel.Files {
			if data, err := fetch(context.Background(), repo, rel.Commit, path); err == nil {
				pins[pinKey{rel.Tag, path}] = digestOf(data)
			}
		}
	}
	return pins
}

// selfPinned gives a pair the ledger that pins its files to what fetch serves:
// for the tests that are about something else than the pins.
func selfPinned(fetch fetcher, p CRDPair) CRDPair {
	p.Pins = newManifestLedger(pinsFrom(fetch, p.Repo, p.From, p.To))
	return p
}

func selfPinnedSingle(fetch fetcher, s CRDSingle) CRDSingle {
	s.Pins = newManifestLedger(pinsFrom(fetch, s.Repo, s.Release))
	return s
}

// pinEvidence is the evidence of a claim that names the releases, pinned to
// what fetch serves.
func pinEvidence(fetch fetcher, repo string, rels ...CRDRelease) json.RawMessage {
	var list []map[string]string
	for _, rel := range rels {
		for _, path := range rel.Files {
			data, _ := fetch(context.Background(), repo, rel.Commit, path)
			list = append(list, map[string]string{"tag": rel.Tag, "path": path, "sha256": digestOf(data)})
		}
	}
	return rawObject(map[string]any{"manifestPins": list})
}

// pinnedGadgetClaims are the gadget claims with the pins of fixtureFetcher(false)
// on every custom-resource claim.
func pinnedGadgetClaims(removed bool) Claims {
	claims := gadgetClaims(removed)
	for i, cl := range claims.Claims {
		rels, err := claimReleases(cl)
		if err != nil {
			panic(err)
		}
		claims.Claims[i].Evidence = pinEvidence(fixtureFetcher(false), cl.Subject.Repo, rels...)
	}
	return claims
}

func pinnedGadgetBytes(t *testing.T, removed bool) []byte {
	t.Helper()
	data, err := json.Marshal(pinnedGadgetClaims(removed))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// pinsOfBytes runs the pin check on claims bytes the way a loader does.
func pinsOfBytes(data []byte) (map[pinKey]string, error) {
	var c Claims
	if err := decodeJSON(data, &c); err != nil {
		return nil, err
	}
	return claimsPins(data, c)
}

func TestClaimsPinsAccepted(t *testing.T) {
	pins, err := pinsOfBytes(pinnedGadgetBytes(t, true))
	if err != nil {
		t.Fatal(err)
	}
	if len(pins) != 2 || pins[pinKey{gadgetFrom.Tag, "crds/gadgets.yaml"}] == "" || pins[pinKey{gadgetTo.Tag, "crds/gadgets.yaml"}] == "" {
		t.Fatalf("pins %v", pins)
	}
	// A file without a custom-resource claim has no pins and needs none.
	plain := Claims{Schema: ClaimsSchema, Claims: []Claim{servedAPIClaim("1.32", "apps", "v1", "Deployment", ExpectServed, "t")}}
	data, _ := json.Marshal(plain)
	if pins, err := pinsOfBytes(data); err != nil || len(pins) != 0 {
		t.Fatalf("plain claims: %v %v", pins, err)
	}
}

func TestClaimsPinsRefused(t *testing.T) {
	good := string(pinnedGadgetBytes(t, true))
	sha := digestOf([]byte("other"))
	cases := map[string]func(string) string{
		"no evidence on a crd claim": func(s string) string {
			return strings.Replace(s, `"evidence":`, `"ignored":`, 1)
		},
		"claim member not in exact case": func(s string) string {
			return strings.Replace(s, `"evidence":`, `"Evidence":`, 1)
		},
		"evidence member not in exact case": func(s string) string {
			return strings.Replace(s, `"manifestPins":`, `"ManifestPins":`, 1)
		},
		"pin member not in exact case": func(s string) string {
			return strings.Replace(s, `"sha256":"sha256:`, `"SHA256":"sha256:`, 1)
		},
		"pin tag not in exact case": func(s string) string {
			return strings.Replace(s, `"tag":`, `"Tag":`, 1)
		},
		"repeated evidence member": func(s string) string {
			return strings.Replace(s, `"evidence":`, `"evidence":{"manifestPins":[]},"evidence":`, 1)
		},
		"repeated manifestPins member": func(s string) string {
			return strings.Replace(s, `{"manifestPins":`, `{"manifestPins":[],"manifestPins":`, 1)
		},
		"repeated pin member": func(s string) string {
			return strings.Replace(s, `"tag":`, `"tag":"x","tag":`, 1)
		},
		"repeated member written with an escape": func(s string) string {
			return strings.Replace(s, `"tag":`, `"tag":"x","tag":`, 1)
		},
		"repeated member of the subject": func(s string) string {
			return strings.Replace(s, `"subject":`, `"subject":{},"subject":`, 1)
		},
		"another member in the evidence": func(s string) string {
			return strings.Replace(s, `{"manifestPins":`, `{"source":"x","manifestPins":`, 1)
		},
		"another member in a pin": func(s string) string {
			return strings.Replace(s, `"tag":`, `"note":"x","tag":`, 1)
		},
		"digest not sha256 hex": func(s string) string {
			return strings.Replace(s, `"sha256":"sha256:`, `"sha256":"sha512:`, 1)
		},
		"digest in upper case": func(s string) string {
			i := strings.Index(s, `"sha256":"sha256:`) + len(`"sha256":"sha256:`)
			return s[:i] + strings.ToUpper(s[i:i+64]) + s[i+64:]
		},
		"empty pin list": func(s string) string {
			i := strings.Index(s, `"manifestPins":[`) + len(`"manifestPins":[`)
			j := strings.Index(s[i:], `]`) + i
			return s[:i] + s[j:]
		},
		"data after the document": func(s string) string { return s + `{}` },
	}
	for name, mutate := range cases {
		if _, err := pinsOfBytes([]byte(mutate(good))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A pin for a file no release of the claim names, and a pin twice.
	extra := Claims{Schema: ClaimsSchema}
	extra.Claims = append(extra.Claims, pinnedGadgetClaims(true).Claims...)
	last := &extra.Claims[len(extra.Claims)-1]
	var ev struct {
		Pins []map[string]string `json:"manifestPins"`
	}
	if err := json.Unmarshal(last.Evidence, &ev); err != nil {
		t.Fatal(err)
	}
	ev.Pins = append(ev.Pins, map[string]string{"tag": "v9.2.0", "path": "crds/gadgets.yaml", "sha256": sha})
	last.Evidence = rawObject(ev)
	data, _ := json.Marshal(extra)
	if _, err := pinsOfBytes(data); err == nil || !strings.Contains(err.Error(), "no release of the claim names") {
		t.Errorf("extra pin: %v", err)
	}
	ev.Pins = append(ev.Pins[:len(ev.Pins)-1], ev.Pins[0])
	last.Evidence = rawObject(ev)
	data, _ = json.Marshal(extra)
	if _, err := pinsOfBytes(data); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("duplicate pin: %v", err)
	}
	// A pin missing for one file of the claim.
	ev.Pins = ev.Pins[:1]
	last.Evidence = rawObject(ev)
	data, _ = json.Marshal(extra)
	if _, err := pinsOfBytes(data); err == nil || !strings.Contains(err.Error(), "has no pin") {
		t.Errorf("missing pin: %v", err)
	}
}

func TestClaimsPinsTwoDigestsForOneFile(t *testing.T) {
	claims := pinnedGadgetClaims(true)
	// Two claims of the same release pin its one file to two digests.
	var ev struct {
		Pins []map[string]string `json:"manifestPins"`
	}
	if err := json.Unmarshal(claims.Claims[0].Evidence, &ev); err != nil {
		t.Fatal(err)
	}
	ev.Pins[0]["sha256"] = digestOf([]byte("another file"))
	claims.Claims[0].Evidence = rawObject(ev)
	data, _ := json.Marshal(claims)
	if _, err := pinsOfBytes(data); err == nil || !strings.Contains(err.Error(), "two different digests") {
		t.Fatalf("two digests: %v", err)
	}
}

func TestPinTooManyDistinct(t *testing.T) {
	var claims Claims
	claims.Schema = ClaimsSchema
	for i := 0; i < maxManifestPins/8+2; i++ {
		files := make([]string, 8)
		var list []map[string]string
		for j := range files {
			files[j] = fmt.Sprintf("crds/f%d.yaml", j)
		}
		rel := CRDRelease{Tag: fmt.Sprintf("v%d.0.0", i), Commit: strings.Repeat("c", 40), Files: files}
		for _, f := range files {
			list = append(list, map[string]string{"tag": rel.Tag, "path": f, "sha256": digestOf([]byte(rel.Tag + f))})
		}
		claims.Claims = append(claims.Claims, Claim{ID: fmt.Sprintf("v%d", i), Kind: KindCRDVersion, Evidence: rawObject(map[string]any{"manifestPins": list}),
			Subject: Subject{Project: "fixture", Repo: "github.com/fixture/fixture", Release: &rel, CRD: "gadgets.fixture.example", Group: "fixture.example", Version: "v1", Kind: "Gadget", Served: boolPtr(true), Storage: boolPtr(true)}})
	}
	data, _ := json.Marshal(claims)
	if _, err := pinsOfBytes(data); err == nil || !strings.Contains(err.Error(), "distinct manifest pins") {
		t.Fatalf("too many pins: %v", err)
	}
}

func TestRepeatedMembersWalk(t *testing.T) {
	for _, ok := range []string{`{}`, `{"a":1,"b":[{"a":1},{"a":2}],"c":{"a":null}}`, `[1,{"a":1},{"a":1}]`} {
		if err := rejectRepeatedMembers([]byte(ok)); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{`{"a":1,"a":2}`, `{"a":{"b":1,"b":2}}`, `{"a":[{"x":1,"x":1}]}`, `{"a":1,"a":2}`, `{"a":1} {}`, `{"a":`, strings.Repeat("[", 100) + strings.Repeat("]", 100)} {
		if err := rejectRepeatedMembers([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}

func TestLedgerMatchRecordsAndOrder(t *testing.T) {
	a, b := []byte("file a"), []byte("file b")
	ledger := newManifestLedger(map[pinKey]string{{"v2", "z.yaml"}: digestOf(b), {"v1", "a.yaml"}: digestOf(a)})
	commit := strings.Repeat("d", 40)
	for _, c := range []struct {
		tag, path string
		data      []byte
	}{{"v2", "z.yaml", b}, {"v1", "a.yaml", a}, {"v1", "a.yaml", a}} {
		got, err := ledger.check(c.tag, commit, c.path, c.data)
		if err != nil || got != digestOf(c.data) {
			t.Fatalf("%s %s: %s %v", c.tag, c.path, got, err)
		}
	}
	// One entry per (tag, path), canonical order.
	want := []ManifestRecord{{"v1", commit, "a.yaml", digestOf(a)}, {"v2", commit, "z.yaml", digestOf(b)}}
	got := ledger.records()
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("records %+v", got)
	}
}

func TestLedgerRefusals(t *testing.T) {
	a := []byte("file a")
	commit := strings.Repeat("d", 40)
	pinned := func() *manifestLedger { return newManifestLedger(map[pinKey]string{{"v1", "a.yaml"}: digestOf(a)}) }
	if _, err := pinned().check("v1", commit, "a.yaml", []byte("changed")); err == nil || errorReason(err) != ReasonManifestPinMismatch || !strings.Contains(err.Error(), "differs from its pin") {
		t.Errorf("mismatch: %v", err)
	}
	if _, err := pinned().check("v1", commit, "other.yaml", a); err == nil || errorReason(err) != ReasonManifestPinMismatch || !strings.Contains(err.Error(), "not pinned") {
		t.Errorf("unpinned file: %v", err)
	}
	if _, err := pinned().check("v3", commit, "a.yaml", a); err == nil || errorReason(err) != ReasonManifestPinMismatch {
		t.Errorf("unpinned tag: %v", err)
	}
	var none *manifestLedger
	if _, err := none.check("v1", commit, "a.yaml", a); err == nil || errorReason(err) != ReasonManifestPinMismatch {
		t.Errorf("no ledger: %v", err)
	}
	if none.records() != nil {
		t.Error("records of no ledger")
	}
	// The same (tag, path) fetched twice with different bytes, or at another commit.
	l := pinned()
	if _, err := l.check("v1", commit, "a.yaml", a); err != nil {
		t.Fatal(err)
	}
	if _, err := l.check("v1", commit, "a.yaml", []byte("changed")); err == nil || !strings.Contains(err.Error(), "fetched twice") {
		t.Errorf("double fetch, other bytes: %v", err)
	}
	if _, err := l.check("v1", strings.Repeat("e", 40), "a.yaml", a); err == nil || !strings.Contains(err.Error(), "fetched twice") {
		t.Errorf("double fetch, other commit: %v", err)
	}
	if got := l.records(); len(got) != 1 || got[0].SHA256 != digestOf(a) {
		t.Errorf("records after a refusal %+v", got)
	}
}

// A fetcher that serves other bytes the second time a file is asked for.
func shiftingFetcher(first, second []byte) fetcher {
	calls := 0
	return func(ctx context.Context, repo, commit, path string) ([]byte, error) {
		calls++
		if calls == 1 {
			return first, nil
		}
		return second, nil
	}
}

func TestPairWithPinMismatchTouchesNoCluster(t *testing.T) {
	claims := gadgetClaims(true)
	pair := claims.Pairs()[0]
	// The pins say what fixtureFetcher(false) serves; the fetcher serves a different To.
	pair.Pins = newManifestLedger(pinsFrom(fixtureFetcher(false), pair.Repo, pair.From, pair.To))
	cluster := &fakeCluster{crds: map[string]CRDDef{}}
	res := runPair(context.Background(), kube{run: cluster.runner, kubeconfig: "kc"}, fixtureFetcher(true), pair)
	if res.Reason != ReasonManifestPinMismatch || !strings.HasPrefix(res.Error, "to: ") || !strings.Contains(res.Error, "differs from its pin") {
		t.Fatalf("result %+v", res)
	}
	if len(cluster.crds) != 0 || res.From.Error != "" || len(res.From.Files) != 0 {
		t.Fatalf("a pair that is refused installs nothing: %+v", res)
	}
	// The claims decided on it are errors with the reason, never confirmed.
	runs := crdRuns(res)
	out := Evaluate(claims, runs, Provenance{}, time.Unix(0, 0))
	for _, c := range out.Claims {
		if c.Kind == KindCRDRemoval || c.Kind == KindCRDVersion {
			if c.Outcome != OutcomeError || c.Reason != ReasonManifestPinMismatch {
				t.Errorf("%s: %s %s", c.ID, c.Outcome, c.Reason)
			}
		}
	}
}

func TestPairUnpinnedAndNoLedgerAreRefused(t *testing.T) {
	claims := gadgetClaims(true)
	for name, pins := range map[string]*manifestLedger{"no ledger": nil, "empty ledger": newManifestLedger(nil)} {
		pair := claims.Pairs()[0]
		pair.Pins = pins
		cluster := &fakeCluster{crds: map[string]CRDDef{}}
		res := runPair(context.Background(), kube{run: cluster.runner, kubeconfig: "kc"}, fixtureFetcher(false), pair)
		if res.Reason != ReasonManifestPinMismatch || res.Error == "" || len(res.From.Files) != 0 || len(res.To.Files) != 0 {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

func TestPairFetchedTwiceWithDifferentBytes(t *testing.T) {
	claims := gadgetClaims(true)
	pair := claims.Pairs()[0]
	// From and To name one file each; give both the same (tag, path) so the
	// second fetch is the second fetch of one file.
	pair.To.Tag = pair.From.Tag
	pair.To.Commit = pair.From.Commit
	pair.Pins = newManifestLedger(pinsFrom(fixtureFetcher(false), pair.Repo, pair.From))
	cluster := &fakeCluster{crds: map[string]CRDDef{}}
	res := runPair(context.Background(), kube{run: cluster.runner, kubeconfig: "kc"}, shiftingFetcher(gadget(true, false), gadget(false, false)), pair)
	if res.Reason != ReasonManifestPinMismatch || !strings.Contains(res.Error, "fetched twice") {
		t.Fatalf("result %+v", res)
	}
}

func TestSingleWithPinMismatchIsAnErrorNotUnavailable(t *testing.T) {
	for name, ledger := range map[string]*manifestLedger{
		"mismatch": newManifestLedger(map[pinKey]string{{gadgetFrom.Tag, "crds/gadgets.yaml"}: digestOf([]byte("not it"))}),
		"unpinned": newManifestLedger(nil),
		"none":     nil,
	} {
		single := CRDSingle{ID: "fixture." + gadgetFrom.Tag, Project: "fixture", Repo: "github.com/fixture/fixture", Release: gadgetFrom, Pins: ledger}
		cluster := &fakeCluster{crds: map[string]CRDDef{}}
		res := runSingle(context.Background(), kube{run: cluster.runner, kubeconfig: "kc"}, fixtureFetcher(true), single)
		if res.Reason != ReasonManifestPinMismatch || !strings.HasPrefix(res.Error, "pin: ") || res.Unavailable != "" || len(res.State.Files) != 0 {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

func TestPinnedPairRunsAndRecordsManifests(t *testing.T) {
	claims := gadgetClaims(true)
	pair := claims.Pairs()[0]
	pair.Pins = newManifestLedger(pinsFrom(fixtureFetcher(true), pair.Repo, pair.From, pair.To))
	cluster := &fakeCluster{crds: map[string]CRDDef{}}
	res := runPair(context.Background(), kube{run: cluster.runner, kubeconfig: "kc"}, fixtureFetcher(true), pair)
	if res.Error != "" || res.Reason != "" || len(res.From.Files) != 1 || len(res.To.Files) != 1 {
		t.Fatalf("result %+v", res)
	}
	if res.From.Files[0].SHA256 != digestOf(gadget(true, false)) {
		t.Fatalf("file digest %s", res.From.Files[0].SHA256)
	}
	got := pair.Pins.records()
	if len(got) != 2 || got[0].Tag != gadgetFrom.Tag || got[0].Commit != gadgetFrom.Commit || got[1].Tag != gadgetTo.Tag || got[1].SHA256 != res.To.Files[0].SHA256 {
		t.Fatalf("records %+v", got)
	}
}

func TestResultsManifestsShape(t *testing.T) {
	commit := strings.Repeat("a", 40)
	m := func(tag, path string) ManifestRecord {
		return ManifestRecord{Tag: tag, Commit: commit, Path: path, SHA256: digestOf([]byte(tag + path))}
	}
	run1 := CRDRun{Schema: CRDRunSchema, Line: "1.37", Image: "img@sha256:crd", Manifests: []ManifestRecord{m("v2", "b.yaml"), m("v1", "a.yaml")}}
	run2 := CRDRun{Schema: CRDRunSchema, Line: "1.37", Image: "img@sha256:crd", Manifests: []ManifestRecord{m("v1", "a.yaml"), m("v1", "0.yaml")}}
	list, err := manifestsOf(Runs{CRD: []CRDRun{run1, run2}})
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].Path != "0.yaml" || list[1].Path != "a.yaml" || list[2].Tag != "v2" {
		t.Fatalf("canonical order, one entry per file: %+v", list)
	}
	res := Results{Schema: ResultsSchemaV2, Manifests: list}
	raw, _ := json.Marshal(res)
	var back struct {
		Manifests []map[string]string `json:"manifests"`
	}
	if err := json.Unmarshal(raw, &back); err != nil || len(back.Manifests) != 3 {
		t.Fatalf("results: %v %s", err, raw)
	}
	for _, e := range back.Manifests {
		if len(e) != 4 || e["tag"] == "" || e["commit"] != commit || e["path"] == "" || !manifestDigestRE.MatchString(e["sha256"]) {
			t.Fatalf("entry %v: members are exactly tag, commit, path, sha256", e)
		}
	}
	// No run fetched a file: no manifests member at all.
	empty, _ := json.Marshal(Results{Schema: ResultsSchemaV2})
	if strings.Contains(string(empty), "manifests") {
		t.Fatalf("an empty list is not written: %s", empty)
	}
}

func TestResultsManifestsRefusals(t *testing.T) {
	commit := strings.Repeat("a", 40)
	good := ManifestRecord{Tag: "v1", Commit: commit, Path: "a.yaml", SHA256: digestOf([]byte("x"))}
	bad := map[string]ManifestRecord{
		"no tag":        {Commit: commit, Path: "a.yaml", SHA256: good.SHA256},
		"short commit":  {Tag: "v1", Commit: "abc", Path: "a.yaml", SHA256: good.SHA256},
		"no path":       {Tag: "v1", Commit: commit, SHA256: good.SHA256},
		"bad digest":    {Tag: "v1", Commit: commit, Path: "a.yaml", SHA256: "sha256:zz"},
		"bare digest":   {Tag: "v1", Commit: commit, Path: "a.yaml", SHA256: strings.TrimPrefix(good.SHA256, "sha256:")},
		"upper commit":  {Tag: "v1", Commit: strings.Repeat("A", 40), Path: "a.yaml", SHA256: good.SHA256},
		"other digest":  {Tag: "v1", Commit: commit, Path: "a.yaml", SHA256: digestOf([]byte("y"))},
		"other commit":  {Tag: "v1", Commit: strings.Repeat("b", 40), Path: "a.yaml", SHA256: good.SHA256},
		"empty digest":  {Tag: "v1", Commit: commit, Path: "a.yaml"},
		"padded digest": {Tag: "v1", Commit: commit, Path: "a.yaml", SHA256: good.SHA256 + "0"},
	}
	for name, m := range bad {
		runs := Runs{CRD: []CRDRun{{Manifests: []ManifestRecord{good}}, {Manifests: []ManifestRecord{m}}}}
		if _, err := manifestsOf(runs); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The commands: `claims --crd` refuses a custom-resource claim without its pins
// before anything runs; `evaluate` writes the manifests of the runs.
func TestClaimsCommandRefusesUnpinnedAndAcceptsPinned(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	unpinned, _ := json.Marshal(gadgetClaims(true))
	var stderr strings.Builder
	out := filepath.Join(dir, "out.json")
	if code := run([]string{"claims", "--lines", "1.31,1.32", "--crd", write("unpinned.json", unpinned), "--out", out}, os.Stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "no evidence.manifestPins") {
		t.Fatalf("unpinned: exit %d %s", code, stderr.String())
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a refused claims file wrote an output")
	}
	stderr.Reset()
	mutated := strings.Replace(string(pinnedGadgetBytes(t, true)), `"manifestPins":`, `"manifestPins":[],"manifestPins":`, 1)
	if code := run([]string{"claims", "--lines", "1.31,1.32", "--crd", write("repeated.json", []byte(mutated)), "--out", out}, os.Stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "repeated") {
		t.Fatalf("repeated member: exit %d %s", code, stderr.String())
	}
	if code := run([]string{"claims", "--lines", "1.31,1.32", "--crd", write("pinned.json", pinnedGadgetBytes(t, true)), "--out", out}, os.Stdout, os.Stderr); code != 0 {
		t.Fatalf("pinned: exit %d", code)
	}
	// The merged file keeps the pins; the crd command reads them from it.
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if pins, err := pinsOfBytes(data); err != nil || len(pins) != 2 {
		t.Fatalf("merged claims: %v %v", pins, err)
	}
}

func TestEvaluateWritesManifests(t *testing.T) {
	dir := t.TempDir()
	runs := filepath.Join(dir, "runs")
	if err := os.Mkdir(runs, 0o700); err != nil {
		t.Fatal(err)
	}
	claims := filepath.Join(dir, "claims.json")
	if err := writeJSON(claims, Claims{Schema: ClaimsSchema, Claims: []Claim{servedAPIClaim("1.32", "apps", "v1", "Deployment", ExpectServed, "t")}}); err != nil {
		t.Fatal(err)
	}
	commit := strings.Repeat("a", 40)
	ms := []ManifestRecord{{Tag: "v2", Commit: commit, Path: "b.yaml", SHA256: digestOf([]byte("b"))}, {Tag: "v1", Commit: commit, Path: "a.yaml", SHA256: digestOf([]byte("a"))}}
	if err := writeJSON(filepath.Join(runs, "crd-1.37.json"), CRDRun{Schema: CRDRunSchema, Line: "1.37", Image: "img@sha256:crd", Pairs: []CRDPairResult{}, Manifests: ms}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "results.json")
	if code := run([]string{"evaluate", "--claims", claims, "--runs", runs, "--out", out}, &strings.Builder{}, os.Stderr); code != 0 {
		t.Fatalf("exit %d", code)
	}
	raw, _ := os.ReadFile(out)
	var res Results
	if err := json.Unmarshal(raw, &res); err != nil || res.Schema != ResultsSchema || len(res.Manifests) != 2 || res.Manifests[0].Tag != "v1" || res.Manifests[1].Tag != "v2" {
		t.Fatalf("results %v: %s", err, raw)
	}
	// A run whose list is malformed is refused whole.
	ms[0].Commit = "x"
	if err := writeJSON(filepath.Join(runs, "crd-1.37.json"), CRDRun{Schema: CRDRunSchema, Line: "1.37", Image: "img@sha256:crd", Pairs: []CRDPairResult{}, Manifests: ms}); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"evaluate", "--claims", claims, "--runs", runs, "--out", filepath.Join(dir, "again.json")}, &strings.Builder{}, &strings.Builder{}); code != 1 {
		t.Fatalf("malformed manifests: exit %d", code)
	}
}

func TestReviewedControlsArePinned(t *testing.T) {
	pins, err := reviewedControlPins()
	if err != nil {
		t.Fatal(err)
	}
	if len(pins) != 16 {
		t.Fatalf("%d pins", len(pins))
	}
	var f controlsFile
	if err := decodeJSON(controlsJSON, &f); err != nil {
		t.Fatal(err)
	}
	drop := f
	drop.ManifestPins = f.ManifestPins[1:]
	if _, err := controlPins(drop); err == nil || !strings.Contains(err.Error(), "has no pin") {
		t.Errorf("missing pin: %v", err)
	}
	extra := f
	extra.ManifestPins = append(append([]controlPin(nil), f.ManifestPins...), controlPin{Tag: "v9", Path: "x.yaml", SHA256: digestOf([]byte("x"))})
	if _, err := controlPins(extra); err == nil || !strings.Contains(err.Error(), "no control names the file") {
		t.Errorf("extra pin: %v", err)
	}
	twice := f
	twice.ManifestPins = append(append([]controlPin(nil), f.ManifestPins...), f.ManifestPins[0])
	if _, err := controlPins(twice); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("repeated pin: %v", err)
	}
	bad := f
	bad.ManifestPins = append([]controlPin(nil), f.ManifestPins...)
	bad.ManifestPins[0].SHA256 = strings.ToUpper(bad.ManifestPins[0].SHA256)
	if _, err := controlPins(bad); err == nil {
		t.Error("upper-case digest accepted")
	}
}

func TestRunPinsAddTheReviewedControls(t *testing.T) {
	entries, err := loadControls()
	if err != nil {
		t.Fatal(err)
	}
	controls := ExpandControls(entries, []string{"1.36", "1.37"}, map[string]bool{KindCRDVersion: true})
	if len(controls) == 0 {
		t.Fatal("no crd controls")
	}
	claims := Claims{Schema: ClaimsSchemaV2, Lines: []string{"1.36", "1.37"}, Claims: controls}
	data, _ := json.Marshal(claims)
	pins, err := runPins(data, claims)
	if err != nil || len(pins) != 16 {
		t.Fatalf("pins %d, %v", len(pins), err)
	}
	// A claim of the file that pins a control's file to another digest refuses the run.
	own := pinnedGadgetClaims(true)
	rel := CRDRelease{Tag: "v6.0.1", Commit: strings.Repeat("e", 40), Files: []string{"client/config/crd/snapshot.storage.k8s.io_volumesnapshotclasses.yaml"}}
	clash := Claim{ID: "clash", Kind: KindCRDVersion, Subject: Subject{Project: "fixture", Repo: "github.com/fixture/fixture", Release: &rel, CRD: "gadgets.fixture.example", Group: "fixture.example", Version: "v1", Kind: "Gadget", Served: boolPtr(true), Storage: boolPtr(true)},
		Evidence: rawObject(map[string]any{"manifestPins": []map[string]string{{"tag": rel.Tag, "path": rel.Files[0], "sha256": digestOf([]byte("not the reviewed file"))}}})}
	own.Claims = append(own.Claims, clash)
	own.Claims = append(own.Claims, controls...)
	own.Schema, own.Lines = ClaimsSchemaV2, []string{"1.36", "1.37"}
	data, _ = json.Marshal(own)
	if _, err := runPins(data, own); err == nil || !strings.Contains(err.Error(), "two different digests") {
		t.Errorf("clash: %v", err)
	}
	// Without a control, the controls' pins are not added.
	plain, err := runPins(pinnedGadgetBytes(t, true), pinnedGadgetClaims(true))
	if err != nil || len(plain) != 2 {
		t.Fatalf("plain run pins %d, %v", len(plain), err)
	}
}

func TestReasonListNamesManifestPinMismatch(t *testing.T) {
	found := false
	for _, r := range Reasons {
		found = found || r == ReasonManifestPinMismatch
	}
	if !found || ReasonManifestPinMismatch != "manifest-pin-mismatch" {
		t.Fatal("reason missing from the closed list")
	}
}
