// SPDX-License-Identifier: AGPL-3.0-only

//go:build realtags

// The generator of data/chart-crds.json. Run with network access:
//
//	go test -tags realtags -run RealTags -timeout 40m ./internal/extract/chartcrds
//
// derives the table again from the inputs it names and fails unless the result
// is the file, byte for byte. With -update it takes the releases from the two
// chart indexes and writes the file.

package chartcrds

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

var update = flag.Bool("update", false, "write data/chart-crds.json from the chart indexes")

const gwapiRepo = "https://github.com/kubernetes-sigs/gateway-api/releases/download/"

// recorded is what the table is built from. A release below floor is not
// recorded, and scan says a step from it was not compared.
var recorded = []struct {
	chart, repo  string
	floor        [3]int
	requirements []TableRequirement
}{
	{chart: "kube-prometheus-stack", repo: "https://prometheus-community.github.io/helm-charts", floor: [3]int{70, 0, 0}},
	{chart: "traefik", repo: "https://traefik.github.io/charts", floor: [3]int{30, 0, 0}, requirements: []TableRequirement{{
		Name:    "gateway-api",
		Cite:    "https://github.com/traefik/traefik/blob/v3.8.3/docs/content/migrate/v3.md",
		AppFrom: "3.8.0",
		Before:  TableInput{URL: gwapiRepo + "v1.5.1/standard-install.yaml", SHA256: "sha256:751002b3b91a87f7ae3bd2517c79a47a8d7ed6702901808a1cf9bd97d284f9b8"},
		After:   TableInput{URL: gwapiRepo + "v1.7.0/standard-install.yaml", SHA256: "sha256:4e2602c4cbe1afbc394d86f4ac6522e1a5263b01133bba1e40a6d1a549e753a1"},
	}}},
}

func download(t *testing.T, from string) []byte {
	t.Helper()
	client := &http.Client{Timeout: 2 * time.Minute}
	var last string
	for attempt := range 4 {
		time.Sleep(time.Duration(attempt) * 5 * time.Second)
		res, err := client.Get(from)
		if err != nil {
			last = err.Error()
			continue
		}
		data, err := io.ReadAll(io.LimitReader(res.Body, MaxArchiveBytes+1))
		res.Body.Close()
		if err != nil || res.StatusCode != http.StatusOK {
			last = res.Status
			continue
		}
		return data
	}
	t.Fatalf("%s: %s", from, last)
	return nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type builder struct {
	t     *testing.T
	table *Table
}

func (b builder) store(s *set) string {
	b.t.Helper()
	names := make([]string, 0, len(s.defs))
	for name := range s.defs {
		names = append(names, name)
	}
	sort.Strings(names)
	members := []string{}
	for _, name := range names {
		key, err := contentKey(s.defs[name])
		if err != nil {
			b.t.Fatal(err)
		}
		b.table.Definitions[key] = s.defs[name]
		members = append(members, key)
	}
	key, err := contentKey(members)
	if err != nil {
		b.t.Fatal(err)
	}
	b.table.Sets[key] = members
	return key
}

// releases lists the stable releases of a chart from floor on, as its index
// names them.
func releases(t *testing.T, repo, chart string, floor [3]int) []TableInput {
	t.Helper()
	var index struct {
		Entries map[string][]struct {
			Version string   `yaml:"version"`
			Digest  string   `yaml:"digest"`
			URLs    []string `yaml:"urls"`
		} `yaml:"entries"`
	}
	if err := yaml.Unmarshal(download(t, repo+"/index.yaml"), &index); err != nil {
		t.Fatal(err)
	}
	base, err := url.Parse(repo + "/")
	if err != nil {
		t.Fatal(err)
	}
	var out []TableInput
	for _, e := range index.Entries[chart] {
		at, ok := release(e.Version)
		if !ok || strings.ContainsAny(e.Version, "-+v") || less(at, floor) {
			continue
		}
		if len(e.URLs) == 0 || e.Digest == "" {
			t.Fatalf("%s %s: the index names no archive or no digest", chart, e.Version)
		}
		to, err := base.Parse(e.URLs[0])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, TableInput{URL: to.String(), SHA256: "sha256:" + strings.TrimPrefix(e.Digest, "sha256:")})
	}
	if len(out) == 0 {
		t.Fatalf("%s: no release", chart)
	}
	return out
}

func TestRealTags(t *testing.T) {
	var current *Table
	if !*update {
		var err error
		if current, err = parseTable(tableData); err != nil {
			t.Fatal(err)
		}
	}
	b := builder{t: t, table: &Table{Schema: TableSchema, Definitions: map[string]Definition{}, Sets: map[string][]string{}}}
	manifest := func(in TableInput) TableInput {
		data := download(t, in.URL)
		sum, s, err := readManifest(Source{Data: data, SHA256: in.SHA256})
		if err != nil {
			t.Fatalf("%s: %v", in.URL, err)
		}
		return TableInput{URL: in.URL, SHA256: sum, Set: b.store(s), Gaps: s.gaps}
	}
	for _, r := range recorded {
		var inputs []TableInput
		if *update {
			inputs = releases(t, r.repo, r.chart, r.floor)
		} else {
			c, ok := current.Chart(r.chart)
			if !ok || c.Repo != r.repo {
				t.Fatalf("%s is not in the table", r.chart)
			}
			for _, v := range c.Versions {
				inputs = append(inputs, v.TableInput)
			}
		}
		chart := TableChart{Chart: r.chart, Repo: r.repo}
		for _, in := range inputs {
			side, name, s, err := readChart(Source{Data: download(t, in.URL), SHA256: in.SHA256})
			if err != nil {
				t.Fatalf("%s: %v", in.URL, err)
			}
			if name != r.chart {
				t.Fatalf("%s holds chart %q", in.URL, name)
			}
			chart.Versions = append(chart.Versions, TableVersion{Version: side.Version, AppVersion: side.AppVersion,
				TableInput: TableInput{URL: in.URL, SHA256: side.SHA256, Set: b.store(s), Gaps: s.gaps}})
		}
		slices.SortFunc(chart.Versions, func(x, y TableVersion) int {
			a, _ := release(x.Version)
			c, _ := release(y.Version)
			return slices.Compare(a[:], c[:])
		})
		for _, q := range r.requirements {
			q.Before, q.After = manifest(q.Before), manifest(q.After)
			chart.Requirements = append(chart.Requirements, q)
		}
		t.Logf("%s: %d releases", r.chart, len(chart.Versions))
		b.table.Charts = append(b.table.Charts, chart)
	}
	raw, err := encodeTable(b.table)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseTable(raw); err != nil {
		t.Fatal(err)
	}
	t.Logf("table: %d bytes, %d definitions, %d sets", len(raw), len(b.table.Definitions), len(b.table.Sets))
	if *update {
		if err := os.WriteFile("data/chart-crds.json", raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !bytes.Equal(raw, tableData) {
		t.Fatal("data/chart-crds.json is not what its inputs give")
	}
}
