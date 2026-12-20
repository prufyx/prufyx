// SPDX-License-Identifier: AGPL-3.0-only

package attestlist

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// The forecast read's own budget per target. It reads every pair of the
// target, not only the newest, so it is larger than the gate dry run's
// (250 requests, 3000 reads, 10000 listings). Over any of the three the
// target is reported as budget-stop and no figure is guessed.
const (
	ProbeRESTBudget = 1000
	ProbeReadBudget = 12000
	ProbeListBudget = 40000
)

type statsSource interface {
	Stats() knowledgegate.GitHubStats
}

// probeSource passes reads to src until the target's own budget is used.
type probeSource struct {
	src   knowledgegate.Source
	stats statsSource
	start int64
	mu    sync.Mutex
	reads int
	lists int
	over  bool
}

func (b *probeSource) spend(n *int, limit int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.over || *n >= limit || b.stats.Stats().APIRequests-b.start >= ProbeRESTBudget {
		b.over = true
		return ErrProbeBudget
	}
	*n++
	return nil
}

func (b *probeSource) Read(repo extract.RepoRef, commit, p string) ([]byte, error) {
	if err := b.spend(&b.reads, ProbeReadBudget); err != nil {
		return nil, err
	}
	return b.src.Read(repo, commit, p)
}

func (b *probeSource) List(repo extract.RepoRef, commit, dir string) ([]extract.TreeEntry, error) {
	if err := b.spend(&b.lists, ProbeListBudget); err != nil {
		return nil, err
	}
	return b.src.List(repo, commit, dir)
}

func (b *probeSource) Tags(repo extract.RepoRef) ([]extract.Tag, error) {
	if err := b.spend(&b.reads, ProbeReadBudget); err != nil {
		return nil, err
	}
	return b.src.Tags(repo)
}

// ExtractorProbe runs the extractor compiled into the tool, in process, on a
// flipped target over src under the probe's own budget. It names the newest
// pair and its scan findings (the proof a draft needs, which the gate's dry
// run does not return) and counts the pairs that attest. A run that touched
// the budget is an ErrProbeBudget even when it finished: nothing is read as
// a partial result.
func ExtractorProbe(concurrency int, derivedAt time.Time) ProbeFunc {
	return func(ctx context.Context, target crdversions.Target, index customresources.Index, src knowledgegate.Source) (Probe, error) {
		stats, ok := src.(statsSource)
		if !ok {
			return Probe{}, errors.New("a source that counts its requests is needed")
		}
		b := &probeSource{src: src, stats: stats, start: stats.Stats().APIRequests}
		repo, err := extract.ParseRepo(target.Repo)
		if err != nil {
			return Probe{}, err
		}
		ex := crdversions.NewConcurrent(target, max(concurrency, 1)).WithIndex(index)
		out, err := extract.Run(ctx, ex, crdversions.ReleaseTags(ex, b), b, extract.Options{Repo: repo, DerivedAt: derivedAt.UTC().Truncate(time.Second)})
		if b.over || errors.Is(err, ErrProbeBudget) {
			return Probe{}, ErrProbeBudget
		}
		if err != nil {
			return Probe{}, errors.New("the extractor run failed")
		}
		pairs := out.Manifest.Pairs
		if len(pairs) == 0 {
			return Probe{}, errors.New("the target names no release pair")
		}
		newest, attested := 0, 0
		for i, p := range pairs {
			if c := compareVersions(p.To, pairs[newest].To); c > 0 || (c == 0 && compareVersions(p.From, pairs[newest].From) > 0) {
				newest = i
			}
			if p.Attestation != nil && p.Attestation.Status == extract.PairAttested {
				attested++
			}
		}
		pr := pairs[newest]
		var proof crdversions.PairProof
		raw, err := json.Marshal(pr.Proof)
		if err != nil || json.Unmarshal(raw, &proof) != nil || proof.Lines == nil {
			return Probe{}, errors.New("the extractor recorded no line scan for the newest pair")
		}
		seen := map[string]bool{}
		var scan []knowledgegate.OnboardingFinding
		for _, line := range []crdversions.LineRecord{proof.Lines.From, proof.Lines.To} {
			for _, tag := range line.Tags {
				for _, f := range tag.ScanFindings {
					of := knowledgegate.OnboardingFinding{Class: f.Class, Path: f.Path, SHA256: f.SHA256}
					if k := findingKey(of); !seen[k] {
						seen[k] = true
						scan = append(scan, of)
					}
				}
			}
		}
		return Probe{
			Pair:        knowledgegate.OnboardingPair{FromTag: pr.FromTag, FromCommit: pr.FromCommit, ToTag: pr.ToTag, ToCommit: pr.ToCommit},
			Scan:        scan,
			WouldAttest: attested,
		}, nil
	}
}

// compareVersions orders dotted numeric versions; a part that is not a
// number compares as text after every number. It is the order the gate's dry
// run uses to name the newest pair; a mismatch of the two would show as
// refused:pair-mismatch.
func compareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		if i >= len(pa) {
			return -1
		}
		if i >= len(pb) {
			return 1
		}
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		switch {
		case ea == nil && eb == nil && na != nb:
			if na < nb {
				return -1
			}
			return 1
		case ea == nil && eb != nil:
			return -1
		case ea != nil && eb == nil:
			return 1
		case ea != nil && eb != nil && pa[i] != pb[i]:
			return strings.Compare(pa[i], pb[i])
		}
	}
	return 0
}
