// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// extraClaim is a crd-version claim of another project for one release.
func extraClaim(t *testing.T, id, project string, rel CRDRelease, digestRel CRDRelease) Claim {
	t.Helper()
	r := rel
	// the pin of the release's own tag and files, with the bytes served at digestRel's commit
	pinned := CRDRelease{Tag: rel.Tag, Commit: digestRel.Commit, Files: rel.Files}
	return Claim{ID: id, Kind: KindCRDVersion, Evidence: pinEvidence(fixtureFetcher(false), "github.com/fixture/fixture", pinned),
		Subject: Subject{Project: project, Repo: "github.com/fixture/fixture", Release: &r, CRD: "gadgets.fixture.example", Group: "fixture.example", Version: "v1", Kind: "Gadget", Served: boolPtr(true), Storage: boolPtr(true)}}
}

// claimsWith are the pinned gadget claims with more claims, as bytes and loaded.
func claimsWith(t *testing.T, extra ...Claim) ([]byte, Claims) {
	t.Helper()
	c := pinnedGadgetClaims(true)
	c.Claims = append(c.Claims, extra...)
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var back Claims
	if err := decodeJSON(data, &back); err != nil {
		t.Fatal(err)
	}
	return data, back
}

// D1: a fields entry whose pair is bound but carries its own error keeps its
// real reason and install error when it carries an error or a skip itself; an
// entry that carries answers is voided; an unbound pair voids every entry.
func TestBindFieldsKeepTheRealReasonOfAnHonestFailure(t *testing.T) {
	claims, set, good := bindFixture(t)
	pair := good.Pairs[0].ID
	instErr := &InstallError{Lines: []string{"rejected"}}
	failures := map[string]func(*CRDRun){
		"fetch error": func(r *CRDRun) {
			r.Pairs[0] = CRDPairResult{ID: pair, Project: "fixture", FromTag: gadgetFrom.Tag, ToTag: gadgetTo.Tag, Error: "fetch failed"}
		},
		"from install rejected": func(r *CRDRun) {
			r.Pairs[0].From = CRDReleaseState{Error: "rejected"}
			r.Pairs[0].Error = "rejected"
		},
	}
	entries := []CRDFieldResult{
		{ID: "field.x", Pair: pair, Change: "field-removed", Error: "rejected", InstallError: instErr},
		{ID: "field.x", Pair: pair, Change: "field-removed", Skip: "pair-failed"},
	}
	for name, mutate := range failures {
		for i, entry := range entries {
			r := good
			r.Pairs = append([]CRDPairResult(nil), good.Pairs...)
			r.Fields = []CRDFieldResult{entry}
			mutate(&r)
			got := bound(t, claims, set, r).Fields[0]
			if got.Reason == ReasonManifestPinMismatch || got.Error != entry.Error || got.Skip != entry.Skip || (entry.InstallError != nil && got.InstallError == nil) {
				t.Errorf("%s, entry %d: the real reason was lost: %+v", name, i, got)
			}
		}
		// Negative: an entry that carries answers decides nothing under a failed pair.
		r := good
		r.Pairs = append([]CRDPairResult(nil), good.Pairs...)
		r.Fields = []CRDFieldResult{{ID: "field.x", Pair: pair, Change: "field-removed", Detail: "answers", InPlace: "applied"}}
		mutate(&r)
		if f := bound(t, claims, set, r).Fields[0]; !voided(f.Error, f.Reason) {
			t.Errorf("%s: an entry with answers was kept: %+v", name, f)
		}
	}
	// Negative: a voided pair or an unbound one voids an entry that has its own error.
	withError := CRDFieldResult{ID: "field.x", Pair: pair, Change: "field-removed", Error: "rejected", InstallError: instErr}
	unbound := map[string]func(*CRDRun){
		"no pair entry":  func(r *CRDRun) { r.Pairs = nil },
		"pair voided":    func(r *CRDRun) { r.Pairs[0].From, r.Pairs[0].To = CRDReleaseState{}, CRDReleaseState{} },
		"another pair":   func(r *CRDRun) { r.Fields[0].Pair = "fixture.v1-to-v2" },
		"no claim of id": func(r *CRDRun) { r.Fields[0].ID = "field.none" },
	}
	for name, mutate := range unbound {
		r := good
		r.Pairs = append([]CRDPairResult(nil), good.Pairs...)
		r.Fields = []CRDFieldResult{withError}
		mutate(&r)
		f := bound(t, claims, set, r).Fields[0]
		if !voided(f.Error, f.Reason) || f.InstallError != nil {
			t.Errorf("%s: an unbound entry kept its error: %+v", name, f)
		}
	}
}

// D2: a controlManifests entry is held to the commit of the control claims; a
// control-only file passes with no other commit.
func TestBindControlManifestsAreAtTheCommitOfTheControlClaims(t *testing.T) {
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
	_, controlCommit, err := claimCommits(claims)
	if err != nil || len(controlCommit) == 0 {
		t.Fatalf("control commits: %v, %d", err, len(controlCommit))
	}
	r := gadgetRun(t, pinnedGadgetBytes(t, true))
	for key, commit := range controlCommit {
		if set.control[key] == "" {
			continue
		}
		// Negative: an own claim that names the control's file at another
		// commit is refused when the pins are read.
		other := CRDRelease{Tag: key.Tag, Commit: strings.Repeat("9", 40), Files: []string{key.Path}}
		clash := claims
		clash.Claims = append(append([]Claim(nil), claims.Claims...), extraClaim(t, "clash.v1", "clash", other, gadgetFrom))
		if _, _, err := claimCommits(clash); err == nil || !strings.Contains(err.Error(), "two different commits") {
			t.Fatalf("own and control claims at two commits: %v", err)
		}
		rec := ManifestRecord{Tag: key.Tag, Commit: commit, Path: key.Path, SHA256: set.control[key]}
		ok := r
		ok.ControlManifests = []ManifestRecord{rec}
		if err := bindRunsToPins(claims, set, &Runs{CRD: []CRDRun{ok}}); err != nil {
			t.Fatalf("a control file at its claims' commit: %v", err)
		}
		rec.Commit = strings.Repeat("e", 40)
		bad := r
		bad.ControlManifests = []ManifestRecord{rec}
		if err := bindRunsToPins(claims, set, &Runs{CRD: []CRDRun{bad}}); err == nil || !strings.Contains(err.Error(), "control claims") {
			t.Fatalf("a control-only file at another commit: %v", err)
		}
		return
	}
}

// D5: an entry id is checked against the pairs and singles of the claims.
func TestBindEntriesAreOnlyThoseOfTheClaims(t *testing.T) {
	solo := CRDRelease{Tag: "v7.0.0", Commit: strings.Repeat("d", 40), Files: []string{"crds/gadgets.yaml"}}
	data, claims := claimsWith(t, extraClaim(t, "solo.v1", "solo", solo, gadgetFrom))
	set, err := runPinSet(data, claims)
	if err != nil {
		t.Fatal(err)
	}
	r := gadgetRun(t, data)
	sum := set.own[pinKey{solo.Tag, solo.Files[0]}]
	if sum == "" {
		t.Fatal("no pin for the single release")
	}
	r.Manifests = append(r.Manifests, ManifestRecord{Tag: solo.Tag, Commit: solo.Commit, Path: solo.Files[0], SHA256: sum})
	state := CRDReleaseState{Files: []FetchedFile{{Path: solo.Files[0], SHA256: sum}}}
	r.Releases = []CRDReleaseResult{{ID: singleID("solo", solo.Tag), Project: "solo", Tag: solo.Tag, State: state}}
	if s := bound(t, claims, set, r).Releases[0]; s.Error != "" {
		t.Fatalf("a single of the claims was voided: %+v", s)
	}
	if p := bound(t, claims, set, r).Pairs[0]; p.Error != "" {
		t.Fatalf("a pair of the claims was voided: %+v", p)
	}
	// Negative: ids that are built right from their own parts but are no pair
	// or single of the claims.
	swapped := r
	swapped.Pairs = []CRDPairResult{good2(r.Pairs[0])}
	if p := bound(t, claims, set, swapped).Pairs[0]; !voided(p.Error, p.Reason) {
		t.Errorf("a reversed pair was kept: %+v", p)
	}
	other := r
	other.Releases = []CRDReleaseResult{{ID: singleID("solo", gadgetFrom.Tag), Project: "solo", Tag: gadgetFrom.Tag, State: r.Pairs[0].From}}
	if s := bound(t, claims, set, other).Releases[0]; !voided(s.Error, s.Reason) {
		t.Errorf("a release the claims do not name was kept: %+v", s)
	}
	dotted := r
	dotted.Releases = []CRDReleaseResult{{ID: singleID("solo.v7", "0.0"), Project: "solo.v7", Tag: "0.0", State: state}}
	if s := bound(t, claims, set, dotted).Releases[0]; !voided(s.Error, s.Reason) {
		t.Errorf("a release with a joined id was kept: %+v", s)
	}
}

// good2 is the pair with its releases swapped and its id built from them.
func good2(p CRDPairResult) CRDPairResult {
	p.FromTag, p.ToTag = p.ToTag, p.FromTag
	p.From, p.To = p.To, p.From
	p.ID = pairID(p.Project, p.FromTag, p.ToTag)
	return p
}

// D6 and D4: one file at two commits in the claims (two projects sharing tag
// and path) is refused when the pins are read, so the crd command stops before
// any cluster work and evaluate exits 1; the wiring of main.go is exercised
// through run.
func TestOneFileAtTwoCommitsIsRefusedBeforeTheClusterRun(t *testing.T) {
	moved := gadgetFrom
	moved.Commit = strings.Repeat("c", 40)
	data, claims := claimsWith(t, extraClaim(t, "other.v1", "other", moved, gadgetFrom))
	if err := claims.Validate(); err != nil {
		t.Fatalf("the claims must be valid on their own: %v", err)
	}
	if _, err := runPinSet(data, claims); err == nil || !strings.Contains(err.Error(), "two different commits") {
		t.Fatalf("runPinSet: %v", err)
	}
	dir := t.TempDir()
	claimsPath := filepath.Join(dir, "claims.json")
	if err := os.WriteFile(claimsPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "crd.json")
	var stderr strings.Builder
	code := run([]string{"crd", "--kubeconfig", filepath.Join(dir, "no-such-kubeconfig"), "--line", "1.37", "--image", "img@sha256:" + strings.Repeat("a", 64), "--claims", claimsPath, "--out", out}, &strings.Builder{}, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "two different commits") {
		t.Fatalf("crd: exit %d %q", code, stderr.String())
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("crd wrote a run file")
	}
	if code, res, stderr := evaluateRun(t, data, gadgetRun(t, pinnedGadgetBytes(t, true))); code != 1 || len(res.Claims) != 0 || !strings.Contains(stderr, "two different commits") {
		t.Fatalf("evaluate: exit %d, %d claims, %q", code, len(res.Claims), stderr)
	}
}

// D4: a claims file whose own pin contradicts a reviewed control's pin is
// refused by both commands, through the wiring of main.go.
func TestControlPinConflictIsRefusedByCrdAndEvaluate(t *testing.T) {
	dir := t.TempDir()
	pinned := filepath.Join(dir, "own.json")
	if err := os.WriteFile(pinned, pinnedGadgetBytes(t, true), 0o600); err != nil {
		t.Fatal(err)
	}
	merged := filepath.Join(dir, "claims.json")
	if code := run([]string{"claims", "--lines", "1.36,1.37", "--crd", pinned, "--schema", "v2", "--out", merged}, &strings.Builder{}, os.Stderr); code != 0 {
		t.Fatalf("claims: exit %d", code)
	}
	raw, err := os.ReadFile(merged)
	if err != nil {
		t.Fatal(err)
	}
	var claims Claims
	if err := decodeJSON(raw, &claims); err != nil {
		t.Fatal(err)
	}
	set, err := runPinSet(raw, claims)
	if err != nil {
		t.Fatal(err)
	}
	_, controlCommit, err := claimCommits(claims)
	if err != nil {
		t.Fatal(err)
	}
	var key pinKey
	for k := range set.control {
		if controlCommit[k] != "" {
			key = k
			break
		}
	}
	if key.Path == "" {
		t.Fatal("no reviewed control file is named by a control claim")
	}
	// at the commit of the control claims, so that only the digest clashes
	rel := CRDRelease{Tag: key.Tag, Commit: controlCommit[key], Files: []string{key.Path}}
	extra := extraClaim(t, "conflict.v1", "conflict", rel, gadgetFrom)
	extra.Evidence = rawObject(map[string]any{"manifestPins": []map[string]string{{"tag": key.Tag, "path": key.Path, "sha256": digestOf([]byte("not the reviewed file"))}}})
	claims.Claims = append(claims.Claims, extra)
	data, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	claimsPath := filepath.Join(dir, "conflict.json")
	if err := os.WriteFile(claimsPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	var stderr strings.Builder
	code := run([]string{"crd", "--kubeconfig", filepath.Join(dir, "none"), "--line", "1.37", "--image", "img@sha256:" + strings.Repeat("a", 64), "--claims", claimsPath, "--out", filepath.Join(dir, "crd.json")}, &strings.Builder{}, &stderr)
	if code == 0 || !strings.Contains(stderr.String(), "two different digests") {
		t.Fatalf("crd: exit %d %q", code, stderr.String())
	}
	if code, res, stderr := evaluateRun(t, data, gadgetRun(t, pinnedGadgetBytes(t, true))); code != 1 || len(res.Claims) != 0 || !strings.Contains(stderr, "two different digests") {
		t.Fatalf("evaluate: exit %d, %d claims, %q", code, len(res.Claims), stderr)
	}
}
