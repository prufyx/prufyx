// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// hwToolPins is the tooling file: what no claims file holds yet. It carries
// the dependency set digest, the node image digest, and the tool and harness
// pins (kind, helm, kubectl, cluster configuration, harness).
type hwToolPins struct {
	DependencySetSHA256 string    `json:"dependencySetSha256"`
	NodeImageDigest     string    `json:"nodeImageDigest"`
	Tooling             hwTooling `json:"tooling"`
}

// hwPinsFromClaims derives the pins a claims file can give for one addon-hop
// claim: its digests, the pair, the chart pins, and the probe list. A claim
// carries no probe ids and no definition digests, so they are derived and
// stated as such: the id of probe n (in claim order, then the after-seeds in
// seed order, as the runner reports them) is pNN-<kind>-<when>; its definition
// digest is the digest of the probe as the claim holds it, of the seed object
// for an after-seed. A claim that does not pin both chart versions and both
// chart digests gives no pins.
func hwPinsFromClaims(path, id string) (hwPins, error) {
	var p hwPins
	claims, err := loadClaims(path)
	if err != nil {
		return p, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return p, err
	}
	var c Claim
	n := 0
	for _, x := range claims.Claims {
		if x.ID == id && x.Kind == KindAddonHop {
			c, n = x, n+1
		}
	}
	if n != 1 {
		return p, fmt.Errorf("the claims file holds %d addon-hop claims with that id, not one", n)
	}
	s := c.Subject
	fe, err1 := hopEnd(s.From)
	te, err2 := hopEnd(s.To)
	if err1 != nil || err2 != nil || fe.Chart.Version == "" || te.Chart.Version == "" || !isDigest(fe.Chart.SHA256) || !isDigest(te.Chart.SHA256) {
		return p, errors.New("the claim pins both chart versions and both chart digests, and it does not")
	}
	bare := func(d string) string { return strings.TrimPrefix(d, "sha256:") }
	p.Pair = hwPair{Project: s.Project, ChartFrom: fe.Chart.Version, ChartTo: te.Chart.Version, AppFrom: fe.AppVersion, AppTo: te.AppVersion,
		Profile: s.Profile, Release: s.ReleaseName, Namespace: s.Namespace}
	p.ClaimsSHA256, p.ClaimDigest, p.ClaimID = hwHexOf(data), bare(claimDigest(c)), c.ID
	p.ChartSHA256From, p.ChartSHA256To = bare(fe.Chart.SHA256), bare(te.Chart.SHA256)
	p.ValuesSHA256, p.SeedSHA256, p.ProbeListSHA256 = bare(valuesDigest(s)), bare(seedDigest(s)), bare(probesDigest(s))
	add := func(kind, when, ref, def string) {
		p.Probes = append(p.Probes, hwProbe{ID: fmt.Sprintf("p%02d-%s-%s", len(p.Probes)+1, kind, when), Kind: kind, When: when, ObjectRef: ref, DefinitionSHA256: bare(def)})
	}
	for _, q := range s.Probes {
		raw, _ := json.Marshal(q)
		add(q.Probe, q.when(), q.target(s.Namespace), mustDigest(raw))
	}
	heads, err := seedHeads(s.Seed)
	for i, hd := range heads {
		if hd.After {
			add(ProbeCreateAfter, WhenAfter, probeTarget(hd.APIVersion, hd.Kind, hd.Metadata.Name), mustDigest(s.Seed[i]))
		}
	}
	return p, err
}

// cmdRecord writes the hop record of two runs, or says in one line why not. A
// hold exits 0 and writes nothing; bad input and I/O errors exit non-zero. It
// reads files only: no network, no cluster.
func cmdRecord(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	runA := fs.String("run-a", "", "first hop run file")
	runB := fs.String("run-b", "", "second hop run file; without it nothing is written")
	claimsPath := fs.String("claims", "", "v4 claims file that pins both charts of the hop")
	id := fs.String("id", "", "id of the addon-hop claim")
	tooling := fs.String("tooling", "", "tooling file: dependencySetSha256, nodeImageDigest and the tooling pins")
	nameA := fs.String("runner-a", "", "identity of the runner of the first run")
	nameB := fs.String("runner-b", "", "identity of the runner of the second run")
	writer := fs.String("writer", "", "identity of the writer, not a runner")
	out := fs.String("out", "", "record file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *runA == "" || *claimsPath == "" || *id == "" || *tooling == "" || *nameA == "" || *writer == "" || *out == "" {
		return errors.New("--run-a, --claims, --id, --tooling, --runner-a, --writer and --out are required")
	}
	pins, err := hwPinsFromClaims(*claimsPath, *id)
	if err != nil {
		return err
	}
	var tp hwToolPins
	if err := readJSON(*tooling, &tp); err != nil {
		return err
	}
	pins.DependencySetSHA256, pins.NodeImageDigest, pins.Tooling, pins.Writer = tp.DependencySetSHA256, tp.NodeImageDigest, tp.Tooling, *writer
	ins := [2]hwIn{{Name: *nameA}, {Name: *nameB}}
	for i, path := range []string{*runA, *runB} {
		if path != "" {
			if ins[i].Data, err = os.ReadFile(path); err != nil {
				return err
			}
		}
	}
	rec, hold, err := buildHopRecord(pins, ins[0], ins[1])
	if err == nil && hold != "" {
		_, err = fmt.Fprintf(stdout, "HOLD %s\n", hold)
	} else if err == nil {
		err = os.WriteFile(*out, rec, 0o600)
	}
	return err
}
