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

// A version or definition that only the probe list (the From release) knows is
// not declared by the installed release: its not_served answer is the evidence
// of the removal, and nothing waits for it.
func TestInstallDoesNotWaitForWhatOnlyTheProbeListDeclares(t *testing.T) {
	sleeps := noSleep(t)
	manifest := []byte(`apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: gadgets.fixture.example
spec:
  group: fixture.example
  scope: Cluster
  names:
    kind: Gadget
    plural: gadgets
  versions:
  - name: v1
    served: true
    storage: true
    schema: {openAPIV3Schema: {type: object}}
`)
	probe := gadgetDef(true)
	probe[0].Versions = append(probe[0].Versions, CRDVersion{Name: "v1beta1", Served: true})
	probe = append(probe, CRDDef{Name: "widgets.fixture.example", Group: "fixture.example", Kind: "Widget", Scope: "Cluster", Versions: []CRDVersion{{Name: "v1", Served: true, Storage: true}}})
	cluster := &fakeCluster{crds: map[string]CRDDef{}}
	lists := 0
	run := func(ctx context.Context, name string, args []string, stdin []byte) ([]byte, []byte, int) {
		if args[2] == "get" && args[3] == "--raw" {
			lists++
			return nil, []byte("Error from server (NotFound): the server could not find the requested resource"), 1
		}
		return cluster.runner(ctx, name, args, stdin)
	}
	state := installRelease(context.Background(), kube{run: run, kubeconfig: "kc"}, manifest, gadgetDef(true), nil, probe)
	if state.Error != "" || len(state.Objects) != 3 {
		t.Fatalf("got %+v", state)
	}
	for _, o := range state.Objects {
		want := ServerNotServed
		if o.Member == "fixture.example/v1/Gadget" {
			want = ServerAccepted
		}
		if o.Outcome != want || o.Listed != "" {
			t.Errorf("%s: outcome %q listed %q, want %q answered at once", o.Member, o.Outcome, o.Listed, want)
		}
	}
	if *sleeps != 0 || lists != 0 {
		t.Fatalf("no wait for what the installed release does not declare: sleeps=%d lists=%d", *sleeps, lists)
	}
}

// listCluster answers every create with "no matches for kind" and every list
// read with what list returns.
func listCluster(list runner) kube {
	return kube{kubeconfig: "kc", run: func(ctx context.Context, name string, args []string, stdin []byte) ([]byte, []byte, int) {
		if args[2] == "get" {
			return list(ctx, name, args, stdin)
		}
		return nil, []byte(`error: resource mapping not found: no matches for kind "Gadget" in version "fixture.example/v1"`), 1
	}}
}

// Only NotFound says "not listed yet". A list read that got no usable answer
// is evidence of nothing, so it must not leave the version not_served.
func TestProbeReportsAFailedListReadAsAnError(t *testing.T) {
	for _, c := range []struct {
		name, stdout, stderr string
		exit                 int
	}{
		{"connection refused", "", "The connection to the server 127.0.0.1:6443 was refused", 1},
		{"unauthorized", "", "error: You must be logged in to the server (Unauthorized)", 1},
		{"unavailable", "", "Error from server (ServiceUnavailable): the server is currently unable to handle the request", 1},
		{"not run", "", `exec: "kubectl": executable file not found in $PATH`, -1},
		{"not JSON", "<html>", "", 0},
		{"not a resource list", "{}", "", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			noSleep(t)
			k := listCluster(func(context.Context, string, []string, []byte) ([]byte, []byte, int) {
				return []byte(c.stdout), []byte(c.stderr), c.exit
			})
			out := probeObjects(context.Background(), k, gadgetDef(true))
			if len(out) != 1 || out[0].Outcome != ServerError || out[0].Message == "" || !strings.Contains(out[0].Message, c.stderr) {
				t.Fatalf("a failed list read is an error with its message, got %+v", out)
			}
		})
	}
}

// A run canceled during the wait has no answer about the version.
func TestProbeReportsACanceledWaitAsAnError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	noSleep(t)
	servedSleep = func(context.Context, time.Duration) { cancel() }
	k := listCluster(func(context.Context, string, []string, []byte) ([]byte, []byte, int) {
		return nil, []byte("Error from server (NotFound): the server could not find the requested resource"), 1
	})
	out := probeObjects(ctx, k, gadgetDef(true))
	if len(out) != 1 || out[0].Outcome != ServerError || out[0].Message == "" {
		t.Fatalf("a canceled wait is an error, got %+v", out)
	}
}

// shortWait shortens the deadline of the wait.
func shortWait(t *testing.T, d time.Duration) {
	t.Helper()
	old := servedWait
	servedWait = d
	t.Cleanup(func() { servedWait = old })
}

// Each list read has its own limit: a read that hangs is ended by it and
// reported as an error.
func TestProbeEndsAHungListReadAtItsLimit(t *testing.T) {
	noSleep(t)
	old := servedRead
	servedRead = 50 * time.Millisecond
	t.Cleanup(func() { servedRead = old })
	k := listCluster(func(ctx context.Context, _ string, _ []string, _ []byte) ([]byte, []byte, int) {
		select {
		case <-ctx.Done():
			return nil, []byte("signal: killed"), -1
		case <-time.After(2 * time.Second):
			return nil, []byte("Error from server (NotFound): the server could not find the requested resource"), 1
		}
	})
	out := probeObjects(context.Background(), k, gadgetDef(true))
	if len(out) != 1 || out[0].Outcome != ServerError || out[0].Message == "" {
		t.Fatalf("a read cut off by its limit is an error, got %+v", out)
	}
}

// A slow read answered after the deadline of the wait is still an answer: the
// deadline only stops further reads, so timing does not turn not_served into an
// error.
func TestProbeKeepsASlowAnswerThatStraddlesTheDeadline(t *testing.T) {
	noSleep(t)
	shortWait(t, 50*time.Millisecond)
	servedSleep = func(ctx context.Context, _ time.Duration) { <-ctx.Done() }
	reads := 0
	k := listCluster(func(ctx context.Context, _ string, _ []string, _ []byte) ([]byte, []byte, int) {
		reads++
		select {
		case <-ctx.Done():
			return nil, []byte("signal: killed"), -1
		case <-time.After(80 * time.Millisecond):
			return nil, []byte("Error from server (NotFound): the server could not find the requested resource"), 1
		}
	})
	out := probeObjects(context.Background(), k, gadgetDef(true))
	if len(out) != 1 || out[0].Outcome != ServerNotServed || !strings.HasPrefix(out[0].Listed, "no") || reads != 1 {
		t.Fatalf("reads=%d, got %+v", reads, out)
	}
}

// A deadline that passes between two answered reads is the ordinary "still not
// listed", not an error.
func TestProbeKeepsNotServedWhenTheDeadlinePassesBetweenReads(t *testing.T) {
	noSleep(t)
	shortWait(t, 50*time.Millisecond)
	servedSleep = func(context.Context, time.Duration) { time.Sleep(80 * time.Millisecond) }
	reads := 0
	k := listCluster(func(context.Context, string, []string, []byte) ([]byte, []byte, int) {
		reads++
		return nil, []byte("Error from server (NotFound): the server could not find the requested resource"), 1
	})
	out := probeObjects(context.Background(), k, gadgetDef(true))
	if len(out) != 1 || out[0].Outcome != ServerNotServed || reads != 1 {
		t.Fatalf("reads=%d, got %+v", reads, out)
	}
}

// A subresource of the Kind does not list the version.
func TestProbeDoesNotCountASubresourceAsListed(t *testing.T) {
	noSleep(t)
	k := listCluster(func(context.Context, string, []string, []byte) ([]byte, []byte, int) {
		return []byte(`{"kind":"APIResourceList","resources":[{"name":"gadgets/status","kind":"Gadget"}]}`), nil, 0
	})
	out := probeObjects(context.Background(), k, gadgetDef(true))
	if len(out) != 1 || out[0].Outcome != ServerNotServed || !strings.HasPrefix(out[0].Listed, "no") {
		t.Fatalf("got %+v", out)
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
