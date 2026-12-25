// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/extractcli"
)

// A record that names an extractor identity this binary does not ship can
// only fail, so the gate refuses it before it reads anything upstream.

// upstreamCounter counts every upstream call of the source it wraps.
type upstreamCounter struct {
	in    Source
	calls atomic.Int64
}

func (s *upstreamCounter) Tags(r extract.RepoRef) ([]extract.Tag, error) {
	s.calls.Add(1)
	return s.in.Tags(r)
}

func (s *upstreamCounter) Read(r extract.RepoRef, commit, path string) ([]byte, error) {
	s.calls.Add(1)
	return s.in.Read(r, commit, path)
}

func (s *upstreamCounter) List(r extract.RepoRef, commit, dir string) ([]extract.TreeEntry, error) {
	s.calls.Add(1)
	return s.in.List(r, commit, dir)
}

var zeroDigest = "sha256:" + strings.Repeat("0", 64)

func restamp(entries []map[string]any, key, value string) {
	for _, e := range entries {
		evidenceOf(e)["extractor"].(map[string]any)[key] = value
	}
}

// onlyChanges keeps, of a classification's head packs, the named rules, so a
// pass over the pack reads nothing else.
func onlyChanges(t *testing.T, base, head Tree, entries []map[string]any) *Classification {
	t.Helper()
	cls, err := Classify(DefaultLayout(), base, head)
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]bool{}
	for _, e := range entries {
		named[ruleID(e)] = true
	}
	for _, h := range cls.head {
		var order []string
		for _, id := range h.Order {
			if named[id] {
				order = append(order, id)
			}
		}
		h.Order, h.RecordOrder = order, nil
	}
	return cls
}

func TestStaleIdentityIsRefusedBeforeAnyRead(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string][2]string{"code digest": {"codeDigest", zeroDigest}, "version": {"version", "99.0.0"}} {
		base, head, entries := mechanicalTrees(t, func(entries []map[string]any) { restamp(entries, edit[0], edit[1]) })
		src := &upstreamCounter{in: extract.FixtureReader{Root: servedFixture}}
		cls := onlyChanges(t, base, head, entries)
		var changes []*Change
		for _, c := range cls.Changes {
			if c.Class == ClassLoosening && c.head != nil {
				changes = append(changes, c)
			}
		}
		if len(changes) != len(entries) {
			t.Fatalf("%s: %d changes, want %d", name, len(changes), len(entries))
		}
		rederive(context.Background(), src, extractcli.Catalog(), 1, DefaultLayout(), changes)
		for _, c := range changes {
			if c.OK || !strings.HasPrefix(c.Detail, "re-derivation failed: the rule names extractor ") || !strings.Contains(c.Detail, "this gate runs ") {
				t.Fatalf("%s %s: ok %v: %s", name, c.RuleID, c.OK, c.Detail)
			}
		}
		if n := src.calls.Load(); n != 0 {
			t.Fatalf("%s: %d upstream calls for a stale record, want none", name, n)
		}
		// The same change through the whole gate still fails.
		if r := runGate(t, Options{Base: base, Head: head, Source: src, Author: DefaultBotLogin}); r.Passed() {
			t.Fatalf("%s: a stale record passed a change run", name)
		}
	}
}

func TestCurrentIdentityStillDerives(t *testing.T) {
	t.Parallel()
	base, head, _ := mechanicalTrees(t, nil)
	src := &upstreamCounter{in: extract.FixtureReader{Root: servedFixture}}
	requirePass(t, runGate(t, Options{Base: base, Head: head, Source: src, Author: DefaultBotLogin}))
	if src.calls.Load() == 0 {
		t.Fatal("a current record passed without reading upstream")
	}

	// A current identity does not excuse the content.
	base, head, entries := mechanicalTrees(t, func(entries []map[string]any) { ruleOf(entries[0])["nextAction"] = "Changed." })
	r := runGate(t, Options{Base: base, Head: head, Source: src, Author: DefaultBotLogin})
	if c := change(t, r, ruleID(entries[0])); r.Passed() || c.OK || !strings.Contains(c.Detail, "differs from what extractor") {
		t.Fatalf("tampered current rule: %+v", c)
	}
}

func TestUnknownExtractorIsRefusedBeforeAnyRead(t *testing.T) {
	t.Parallel()
	base, head, entries := mechanicalTrees(t, func(entries []map[string]any) { restamp(entries, "id", "no.such-extractor") })
	src := &upstreamCounter{in: extract.FixtureReader{Root: servedFixture}}
	cls := onlyChanges(t, base, head, entries)
	var changes []*Change
	for _, c := range cls.Changes {
		if c.Class == ClassLoosening && c.head != nil {
			changes = append(changes, c)
		}
	}
	rederive(context.Background(), src, extractcli.Catalog(), 1, DefaultLayout(), changes)
	for _, c := range changes {
		if c.OK || !strings.Contains(c.Detail, "unknown extractor") {
			t.Fatalf("%s: ok %v: %s", c.RuleID, c.OK, c.Detail)
		}
	}
	if len(changes) == 0 || src.calls.Load() != 0 {
		t.Fatalf("%d changes, %d upstream calls", len(changes), src.calls.Load())
	}
}

// Served-API lists name a deriver: a stale one reads not even the tags, and
// next to a current one only the current one is derived.
func TestStaleServedListIsRefusedBeforeAnyRead(t *testing.T) {
	t.Parallel()
	src := newServedFake(t)
	old, current := servedRecordFor(t, src, "1.30"), servedRecordFor(t, src, "1.31")
	x := *old.Evidence.Extractor
	x.CodeDigest = zeroDigest
	old.Evidence.Extractor = &x

	changes := servedChanges(t, old)
	src.tagReads, src.reads = 0, 0
	decideServed(context.Background(), src, changes)
	if c := changes[0]; c.OK || !strings.HasPrefix(c.Detail, "re-derivation failed: the list names deriver ") || !strings.Contains(c.Detail, "this gate runs ") {
		t.Fatalf("stale list: ok %v: %s", c.OK, c.Detail)
	}
	if src.tagReads != 0 || src.reads != 0 {
		t.Fatalf("%d tag reads and %d file reads for a stale list", src.tagReads, src.reads)
	}

	changes = servedChanges(t, old, current)
	decideServed(context.Background(), src, changes)
	if changes[0].OK || !changes[1].OK || changes[1].Proof != ProofRederived {
		t.Fatalf("stale %v %s; current %v %s", changes[0].OK, changes[0].Detail, changes[1].OK, changes[1].Detail)
	}
	if src.tagReads != 1 || src.reads != 1 {
		t.Fatalf("%d tag reads and %d file reads, want one of each", src.tagReads, src.reads)
	}
}

// Stale records that no change touches still fail the scheduled shard that
// holds their extractor, with a REST budget of one request and none spent.
func TestStaleRecordFailsItsShardWithoutRequests(t *testing.T) {
	t.Parallel()
	_, head, entries := mechanicalTrees(t, func(entries []map[string]any) { restamp(entries, "codeDigest", zeroDigest) })
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	src := &GitHubSource{APIBase: srv.URL, RawBase: srv.URL, MaxRESTRequests: 1,
		LsRemote: func(context.Context, string) ([]byte, error) {
			requests.Add(1)
			return nil, nil
		}}
	t.Cleanup(func() { _ = src.Close() })
	failed := 0
	for i := 0; i < 7; i++ {
		cls := onlyChanges(t, head, head, entries)
		r := &Report{}
		r.rederiveAll(context.Background(), cls, nil, Options{Layout: DefaultLayout(), Source: src, Catalog: extractcli.Catalog(), Shard: Shard{Index: i, Count: 7}})
		if len(r.Checks) != 1 {
			t.Fatalf("shard %d: %+v", i, r.Checks)
		}
		if !r.Checks[0].OK {
			failed++
			if !strings.Contains(r.Checks[0].Detail, "this gate runs ") {
				t.Fatalf("shard %d: the failures do not name the identity: %s", i, r.Checks[0].Detail)
			}
		}
	}
	if failed != 1 {
		t.Fatalf("%d shards failed, want the one holding the extractor", failed)
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("%d upstream requests for stale records, want none", n)
	}
}
