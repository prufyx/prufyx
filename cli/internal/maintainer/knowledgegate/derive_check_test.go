// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

// Prints the derivation of two listed custom-resource projects from their
// pinned public sources, beside what the table and the onboarding record hold.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

type deriveReader struct {
	Source
	mu    sync.Mutex
	reads map[string]string
}

func (r *deriveReader) Read(repo extract.RepoRef, commit, p string) ([]byte, error) {
	b, err := r.Source.Read(repo, commit, p)
	r.mu.Lock()
	defer r.mu.Unlock()
	k := commit[:12] + " " + p
	if err != nil {
		r.reads[k] = "ERR " + err.Error()
	} else {
		r.reads[k] = fmt.Sprintf("sha256:%x", sha256.Sum256(b))
	}
	return b, err
}

func (r *deriveReader) Stats() GitHubStats { return r.Source.(statsSource).Stats() }

type derivePair struct {
	*crdversions.Extractor
	from, to string
}

func (n *derivePair) Pairs(i extract.ReleaseIndex) []extract.VersionPair {
	var out []extract.VersionPair
	all := n.Extractor.Pairs(i)
	for _, p := range all {
		if strings.TrimPrefix(p.From, "v") == n.from && strings.TrimPrefix(p.To, "v") == n.to {
			out = append(out, p)
		}
	}
	fmt.Printf("target names %d pairs; recorded pair present: %d\n", len(all), len(out))
	return out
}

func TestDeriveCheck(t *testing.T) {
	for _, slug := range []string{"educates-training-platform", "kubevirt"} {
		t.Run(slug, func(t *testing.T) { deriveCheck(t, slug) })
	}
}

func deriveCheck(t *testing.T, slug string) {
	fmt.Printf("=== project %s\n", slug)
	raw, err := os.ReadFile("../../../knowledge/onboarding/ob-20261215-2.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Record struct {
			Projects []OnboardingProject `json:"projects"`
		} `json:"record"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var p OnboardingProject
	for _, q := range doc.Record.Projects {
		if q.Slug == slug {
			p = q
		}
	}
	var target crdversions.Target
	for _, x := range crdversions.Targets {
		if x.Project == slug {
			target = x
		}
	}
	var row customresources.Project
	for _, x := range customresources.Projects() {
		if x.Slug == slug {
			row = x
		}
	}
	if p.Slug == "" || target.Project == "" || row.Slug == "" {
		t.Fatal("missing record, target or row")
	}
	for _, a := range p.Artifacts {
		b, err := os.ReadFile("../../../../" + a.Path)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("artifact %s recorded=%s here=sha256:%x\n", a.Path, a.Digest, sha256.Sum256(b))
	}
	gh := &GitHubSource{}
	defer gh.Close()
	gh.git().MarkListed(strings.Split(target.Repo, "/")[1]) // read over anonymous git
	rec := &deriveReader{Source: gh, reads: map[string]string{}}
	index := customresources.NewIndex(customresources.Projects())
	repo, err := extract.ParseRepo(target.Repo)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second)

	used, gerr := onboardingDryRun(ctx, rec, 4, target, index, row, p, at)
	fmt.Printf("newest pair derivation: err=%v restRequests=%d\n", gerr, used)

	want := p.Proof.Pair
	ex := &derivePair{Extractor: crdversions.NewConcurrent(target, 4).WithIndex(index), from: strings.TrimPrefix(want.FromTag, "v"), to: strings.TrimPrefix(want.ToTag, "v")}
	out, err := extract.Run(ctx, ex, crdversions.ReleaseTags(ex, rec), rec, extract.Options{Repo: repo, DerivedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	for _, pr := range out.Manifest.Pairs {
		fmt.Printf("pair %s %s -> %s %s status=%s reason=%q\n", pr.FromTag, pr.FromCommit, pr.ToTag, pr.ToCommit, pr.Status, pr.Reason)
		fmt.Printf("recorded pair equal: %v\n", pr.FromTag == want.FromTag && pr.FromCommit == want.FromCommit && pr.ToTag == want.ToTag && pr.ToCommit == want.ToCommit)
		var proof crdversions.PairProof
		b, _ := json.Marshal(pr.Proof)
		if err := json.Unmarshal(b, &proof); err != nil {
			t.Fatal(err)
		}
		derived := map[string]bool{}
		if proof.Lines != nil {
			for _, line := range []crdversions.LineRecord{proof.Lines.From, proof.Lines.To} {
				for _, tag := range line.Tags {
					for _, f := range tag.ScanFindings {
						derived[f.Class+" "+f.Path+" "+f.SHA256] = true
					}
				}
			}
		}
		listed := map[string]bool{}
		for _, f := range p.Proof.Scan {
			listed[f.Class+" "+f.Path+" "+f.SHA256] = true
		}
		both, onlyD, onlyL := 0, []string{}, []string{}
		for k := range derived {
			if listed[k] {
				both++
			} else {
				onlyD = append(onlyD, k)
			}
		}
		for k := range listed {
			if !derived[k] {
				onlyL = append(onlyL, k)
			}
		}
		sort.Strings(onlyD)
		sort.Strings(onlyL)
		fmt.Printf("scan findings: lines recorded=%v listed=%d derived=%d equal=%d onlyDerived=%v onlyListed=%v\n", proof.Lines != nil, len(listed), len(derived), both, onlyD, onlyL)
		if proof.To != nil {
			got := map[string]bool{}
			for _, c := range proof.To.CRDs {
				got[c.Group] = true
			}
			var g, r []string
			for k := range got {
				g = append(g, k)
			}
			for _, x := range row.Groups {
				r = append(r, x.Name)
			}
			sort.Strings(g)
			sort.Strings(r)
			fmt.Printf("groups derived at later release: %v\ngroups in table row: %v\nrecorded facts: %v\n", g, r, p.Facts)
			fmt.Printf("row kinds: %v\n", checkRowKinds(proof.To, row))
		} else {
			fmt.Println("no inventory of the later release")
		}
	}
	fmt.Printf("group citations: %v\n", checkGroupSources(rec, target, row, want.ToCommit))
	for _, g := range row.Groups {
		fmt.Printf("cite %s %s\n", g.Name, g.Source)
	}
	tot := out.Manifest.Totals
	fmt.Printf("totals pairs=%d derived=%d withheld=%d rules=%d vectors=%d codeDigest=%s\n", tot.Pairs, tot.Derived, tot.Withheld, tot.Rules, tot.Vectors, out.Manifest.Extractor.CodeDigest)
	var keys []string
	for k := range rec.reads {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("read %s %s\n", k, rec.reads[k])
	}
}
