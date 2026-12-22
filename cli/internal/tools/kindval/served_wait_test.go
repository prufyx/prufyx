// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

// lateCluster answers a dry-run create of Gadget with "no matches for kind"
// until its resource list shows the version, the way a server whose discovery
// is behind an Established definition does. listAfter is how many list reads
// answer "not found" before the list shows the version (-1: never).
type lateCluster struct {
	mu        sync.Mutex
	listAfter int
	lists     int
	creates   int
}

func (c *lateCluster) runner(ctx context.Context, name string, args []string, stdin []byte) ([]byte, []byte, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rest := args[2:]
	switch {
	case rest[0] == "get" && len(rest) == 3 && rest[1] == "--raw":
		c.lists++
		if rest[2] != "/apis/fixture.example/v1" {
			return nil, []byte("Error from server (NotFound): the server could not find the requested resource"), 1
		}
		if c.listAfter < 0 || c.lists <= c.listAfter {
			return nil, []byte("Error from server (NotFound): the server could not find the requested resource"), 1
		}
		return []byte(`{"kind":"APIResourceList","groupVersion":"fixture.example/v1","resources":[{"name":"gadgets","kind":"Gadget"}]}`), nil, 0
	case rest[0] == "create":
		c.creates++
		if c.listAfter >= 0 && c.lists > c.listAfter {
			return nil, nil, 0
		}
		return nil, []byte(`error: resource mapping not found for name: "kindval-probe" from "STDIN": no matches for kind "Gadget" in version "fixture.example/v1"`), 1
	}
	return nil, []byte("unexpected kubectl " + strings.Join(rest, " ")), 1
}

func gadgetDef(served bool) []CRDDef {
	return []CRDDef{{Name: "gadgets.fixture.example", Group: "fixture.example", Kind: "Gadget", Scope: "Cluster", Versions: []CRDVersion{{Name: "v1", Served: served, Storage: true}}}}
}

// noSleep makes the poll instant and counts it.
func noSleep(t *testing.T) *int {
	t.Helper()
	n := 0
	old := servedSleep
	servedSleep = func(ctx context.Context, d time.Duration) { n++ }
	t.Cleanup(func() { servedSleep = old })
	return &n
}

// A version the file declares served that the server lists late is served:
// the first answer "not served" is not the verdict.
func TestProbeWaitsForTheServersOwnListOfADeclaredVersion(t *testing.T) {
	sleeps := noSleep(t)
	c := &lateCluster{listAfter: 3}
	out := probeObjects(context.Background(), kube{run: c.runner, kubeconfig: "kc"}, gadgetDef(true))
	if len(out) != 1 || out[0].Outcome != ServerAccepted {
		t.Fatalf("a version listed late must be accepted, got %+v", out)
	}
	if !strings.HasPrefix(out[0].Listed, "yes") {
		t.Fatalf("the list result belongs in the record, got %q", out[0].Listed)
	}
	if *sleeps == 0 || c.lists < 4 {
		t.Fatalf("the list must be polled until it shows the version: sleeps=%d lists=%d", *sleeps, c.lists)
	}
}

// A version that is still missing from the server's list at the deadline stays
// refuted, with the reason in the record: the wait never turns a wrong claim
// into a confirmed one.
func TestProbeKeepsNotServedWhenTheListNeverShowsTheVersion(t *testing.T) {
	noSleep(t)
	c := &lateCluster{listAfter: -1}
	out := probeObjects(context.Background(), kube{run: c.runner, kubeconfig: "kc"}, gadgetDef(true))
	if len(out) != 1 || out[0].Outcome != ServerNotServed {
		t.Fatalf("an unlisted version stays not_served, got %+v", out)
	}
	if !strings.HasPrefix(out[0].Listed, "no") {
		t.Fatalf("the missing list entry belongs in the record, got %q", out[0].Listed)
	}
	if c.creates != 1 {
		t.Fatalf("an unlisted version is probed once, got %d creates", c.creates)
	}
}

// A version the file does not declare served is the removed-version case:
// its not_served answer is the evidence, and nothing waits for it.
func TestProbeDoesNotWaitForAVersionTheFileDoesNotServe(t *testing.T) {
	sleeps := noSleep(t)
	c := &lateCluster{listAfter: 2}
	out := probeObjects(context.Background(), kube{run: c.runner, kubeconfig: "kc"}, gadgetDef(false))
	if len(out) != 1 || out[0].Outcome != ServerNotServed || out[0].Listed != "" {
		t.Fatalf("an undeclared version is answered at once, got %+v", out)
	}
	if *sleeps != 0 || c.lists != 0 {
		t.Fatalf("no wait for an unserved version: sleeps=%d lists=%d", *sleeps, c.lists)
	}
}

// A version that is listed at once but still answered "not served" is probed
// once more, and the second answer stands.
func TestProbeAsksOnceMoreWhenTheListShowsTheVersion(t *testing.T) {
	noSleep(t)
	c := &lateCluster{listAfter: 0}
	out := probeObjects(context.Background(), kube{run: c.runner, kubeconfig: "kc"}, gadgetDef(true))
	if len(out) != 1 || out[0].Outcome != ServerAccepted {
		t.Fatalf("got %+v", out)
	}
	if c.creates != 2 {
		t.Fatalf("one probe, then one more after the list shows the version: %d creates", c.creates)
	}
}
