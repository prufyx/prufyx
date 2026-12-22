// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"strings"
	"testing"
)

// pairRelease is a release with one file of its own name, so no two releases
// share a (repo, commit, path) key.
func pairRelease(tag string) CRDRelease { return pinRelease(tag, tag+".yaml") }

func pairClaim(id, from, to, pinTo string) Claim {
	pin := func(tag, sum string) string {
		return `{"tag":"` + tag + `","path":"` + tag + `.yaml","sha256":"` + sum + `"}`
	}
	body := manifestSum(gadget(true, false))
	if pinTo == "" {
		pinTo = body
	}
	return Claim{
		ID: id, Kind: KindCRDPair,
		Subject:  Subject{Project: "fixture", Repo: pinRepo, From: rawObject(pairRelease(from)), To: rawObject(pairRelease(to))},
		Evidence: []byte(`{"manifestPins":[` + pin(from, body) + "," + pin(to, pinTo) + `]}`),
	}
}

// twoPairs is v1->v2 and v3->v4; lastPin is the pin of v4.yaml ("" for the
// right one).
func twoPairs(lastPin string) Claims {
	return Claims{Schema: ClaimsSchema, Claims: []Claim{pairClaim("one", "v1", "v2", ""), pairClaim("two", "v3", "v4", lastPin)}}
}

type runCounts struct{ kube, fetch int }

func countingRun(c *runCounts) (kube, fetcher) {
	k := kube{kubeconfig: "none", run: func(context.Context, string, []string, []byte) ([]byte, []byte, int) {
		c.kube++
		return nil, nil, 0
	}}
	f := func(context.Context, string, string, string) ([]byte, error) {
		c.fetch++
		return gadget(true, false), nil
	}
	return k, f
}

func TestCRDRunRefusesAMismatchInTheLastPairBeforeAnyKubeCall(t *testing.T) {
	var c runCounts
	k, f := countingRun(&c)
	var cr CRDRun
	err := runCRDClaims(context.Background(), k, f, twoPairs("sha256:"+zeros), "", &cr)
	if err == nil {
		t.Fatal("a file that differs from its pin did not refuse the run")
	}
	if c.kube != 0 || len(cr.Pairs) != 0 {
		t.Fatalf("%d kube calls and %d pairs before the refusal", c.kube, len(cr.Pairs))
	}
}

func TestCRDRunFetchesEachFileOnceAndHonoursPair(t *testing.T) {
	var c runCounts
	k, f := countingRun(&c)
	var cr CRDRun
	if err := runCRDClaims(context.Background(), k, f, twoPairs(""), "", &cr); err != nil {
		t.Fatalf("pinned run refused: %v", err)
	}
	if c.fetch != 4 || len(cr.Pairs) != 2 {
		t.Fatalf("%d fetches (want 4), %d pairs (want 2)", c.fetch, len(cr.Pairs))
	}
	// Only the chosen pair is fetched and checked.
	c = runCounts{}
	cr = CRDRun{}
	if err := runCRDClaims(context.Background(), k, f, twoPairs("sha256:"+zeros), "fixture.v1-to-v2", &cr); err != nil {
		t.Fatalf("pair left out was checked: %v", err)
	}
	if c.fetch != 2 || len(cr.Pairs) != 1 {
		t.Fatalf("%d fetches (want 2), %d pairs (want 1)", c.fetch, len(cr.Pairs))
	}
}

func TestCRDRunRefusesUnpinnedClaimsBeforeAnyFetch(t *testing.T) {
	var c runCounts
	k, f := countingRun(&c)
	claims := twoPairs("")
	claims.Claims[1].Evidence = []byte(`{"source":"x"}`)
	var cr CRDRun
	if err := runCRDClaims(context.Background(), k, f, claims, "", &cr); err == nil {
		t.Fatal("a claim without pins ran")
	}
	if c.kube != 0 || c.fetch != 0 {
		t.Fatalf("%d kube calls, %d fetches", c.kube, c.fetch)
	}
}

func TestCitedReleasesOfEveryCustomResourceKind(t *testing.T) {
	from, to := pairRelease("v1"), pairRelease("v2")
	for name, c := range map[string]struct {
		claim Claim
		tags  string
	}{
		"version": {Claim{Kind: KindCRDVersion, Subject: Subject{Release: &from}}, "v1"},
		"removal": {Claim{Kind: KindCRDRemoval, Subject: Subject{From: rawObject(from), To: rawObject(to)}}, "v1 v2"},
		"pair":    {Claim{Kind: KindCRDPair, Subject: Subject{From: rawObject(from), To: rawObject(to)}}, "v1 v2"},
		"field":   {Claim{Kind: KindCRDField, Subject: Subject{From: rawObject(from), To: rawObject(to)}}, "v1 v2"},
	} {
		rels, err := citedReleases(c.claim)
		var tags []string
		for _, r := range rels {
			tags = append(tags, r.Tag)
		}
		if err != nil || strings.Join(tags, " ") != c.tags {
			t.Errorf("%s: %v, %v", name, tags, err)
		}
	}
	if rels, err := citedReleases(Claim{Kind: KindServedAPI}); rels != nil || err != nil {
		t.Errorf("served-api cites %v, %v", rels, err)
	}
}

func TestNonCustomResourceClaimsNeedNoPins(t *testing.T) {
	claims := Claims{Schema: ClaimsSchema, Claims: []Claim{{ID: "s", Kind: KindServedAPI, Evidence: []byte(`{"source":"x"}`)}}}
	if pins, err := claims.ManifestPins(); err != nil || len(pins) != 0 {
		t.Fatalf("%v, %v", pins, err)
	}
}

func TestPinOfAnotherCommitDoesNotCoverTheFile(t *testing.T) {
	body := gadget(true, false)
	pins := manifestPins{{pinRepo, strings.Repeat("c", 40), "a.yaml"}: manifestSum(body)}
	fetch := pinnedFetcher(func(context.Context, string, string, string) ([]byte, error) { return body, nil }, pins)
	if _, err := fetch(context.Background(), pinRepo, strings.Repeat("b", 40), "a.yaml"); err == nil {
		t.Fatal("a pin of another commit covered the file")
	}
}
