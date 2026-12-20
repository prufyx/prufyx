// SPDX-License-Identifier: AGPL-3.0-only

package attestlist

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

type countingSource struct {
	knowledgegate.Source
	rest int64
}

func (c *countingSource) Stats() knowledgegate.GitHubStats {
	return knowledgegate.GitHubStats{APIRequests: c.rest}
}
func (c *countingSource) Read(extract.RepoRef, string, string) ([]byte, error) { return nil, nil }

func TestProbeSourceStopsAtEachBudget(t *testing.T) {
	src := &countingSource{}
	b := &probeSource{src: src, stats: src}
	for i := 0; i < ProbeReadBudget; i++ {
		if _, err := b.Read(extract.RepoRef{}, "", ""); err != nil {
			t.Fatalf("read %d refused early: %v", i, err)
		}
	}
	if _, err := b.Read(extract.RepoRef{}, "", ""); !errors.Is(err, ErrProbeBudget) || !b.over {
		t.Fatalf("the read over the budget must stop: %v", err)
	}
	// Once over, every later call stays refused, whatever it asks for.
	if _, err := b.List(extract.RepoRef{}, "", ""); !errors.Is(err, ErrProbeBudget) {
		t.Fatalf("a listing after the stop: %v", err)
	}
	rest := &countingSource{}
	br := &probeSource{src: rest, stats: rest}
	rest.rest = ProbeRESTBudget
	if _, err := br.Read(extract.RepoRef{}, "", ""); !errors.Is(err, ErrProbeBudget) {
		t.Fatalf("the REST budget must stop a read: %v", err)
	}
}

func TestExtractorProbeNeedsCounters(t *testing.T) {
	probe := ExtractorProbe(1, time.Unix(0, 0))
	_, err := probe(context.Background(), crdversions.Target{}, customresources.Index{}, noStats{})
	if err == nil {
		t.Fatal("a source without counters must be refused")
	}
}

func TestCompareVersionsIsTheGatesOrder(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{{"1.2.0", "1.10.0", -1}, {"2.0", "1.9.9", 1}, {"1.0.0", "1.0.0", 0}, {"1.0", "1.0.0", -1}, {"1.0.rc", "1.0.1", 1}}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestFlipAttestRefusesWhatItDoesNotRecognise(t *testing.T) {
	for name, raw := range map[string]string{
		"crlf":             "{\r\n  \"target\": {\r\n    \"project\": \"a\",\r\n    \"paths\": []\r\n  }\r\n}\r\n",
		"two paths lines":  "{\n  \"target\": {\n    \"paths\": [],\n    \"paths\": []\n  }\n}\n",
		"inline attest":    "{\n  \"target\": {\"attest\": false,\n    \"paths\": []\n  }\n}\n",
		"already on":       "{\n  \"target\": {\n    \"attest\": true,\n    \"paths\": []\n  }\n}\n",
		"two attest lines": "{\n  \"target\": {\n    \"attest\": false,\n    \"attest\": false,\n    \"paths\": []\n  }\n}\n",
		"not json":         "    \"paths\": \n",
	} {
		if out, err := flipAttest([]byte(raw)); err == nil {
			t.Errorf("%s: edited to %q", name, out)
		}
	}
	out, err := flipAttest([]byte("{\n  \"target\": {\n    \"project\": \"a\",\n    \"attest\": false,\n    \"paths\": []\n  }\n}\n"))
	if err != nil || string(out) != "{\n  \"target\": {\n    \"project\": \"a\",\n    \"attest\": true,\n    \"paths\": []\n  }\n}\n" {
		t.Fatalf("false to true: %q %v", out, err)
	}
}
