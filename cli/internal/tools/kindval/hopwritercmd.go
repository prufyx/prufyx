// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	data, err := os.ReadFile(path)
	if err != nil {
		return hwPins{}, err
	}
	return hwPinsFromClaimsBytes(path, data, id)
}

// hwPinsFromClaimsBytes is hwPinsFromClaims over bytes already read; the path
// is only named in errors.
func hwPinsFromClaimsBytes(path string, data []byte, id string) (hwPins, error) {
	var p hwPins
	claims, err := parseClaims(path, data)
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
		raw, err := json.Marshal(q)
		if err != nil {
			return p, err
		}
		add(q.Probe, q.when(), q.target(s.Namespace), mustDigest(raw))
	}
	heads, err := seedHeads(s.Seed)
	for i, hd := range heads {
		if hd.After {
			add(ProbeCreateAfter, WhenAfter, probeTarget(hd.APIVersion, hd.Kind, hd.Metadata.Name), mustDigest(s.Seed[i]))
		}
	}
	if err == nil && len(p.Probes) == 0 {
		err = errors.New("the claim lists no probe: a record says which probes were met")
	}
	return p, err
}

// valid reports whether every digest of the tooling file is 64 lower-case hex
// (the node image digest sha256:<64 hex>) and every tool version is set.
func (t hwToolPins) valid() bool {
	k := t.Tooling
	for _, h := range []string{t.DependencySetSHA256, k.KindSHA256, k.HelmSHA256, k.KubectlSHA256, k.ClusterConfigSHA256, k.HarnessSHA256} {
		if !isDigest("sha256:" + h) {
			return false
		}
	}
	return isDigest(t.NodeImageDigest) && k.KindVersion != "" && k.HelmVersion != "" && k.KubectlVersion != ""
}

// hwWriteFile creates path whole and never replaces anything: a temporary file
// in the same directory (created exclusively, mode 0600) is synced and then
// linked to path, which fails if path exists in any form, a dangling link
// included. The temporary file is always removed.
func hwWriteFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".record-*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Link(f.Name(), path)
	}
	os.Remove(f.Name())
	return err
}

// hwRefusal names, in the record checker's own closed reason, the holds of the
// writer that the checker refuses: they are not holds. It returns "" for a hold
// the checker holds too.
func hwRefusal(hold string, p hwPins, ins ...hwIn) string {
	switch hold {
	case "runners-not-distinct", "runs-identical", "same-cluster":
		return "runs-not-independent"
	case "image-ids-not-digests":
		return "bad-run"
	case "run-differs-from-claims":
		// The first run that differs, and the first thing it differs in, as the
		// checker reads them: the pins, then the probe list.
		for _, in := range ins {
			r, err := hwParseRun(in, p.ClaimID)
			switch {
			case err != nil:
			case !r.matches(p):
				return "run-differs-from-pins"
			case !r.probesMatch(p.Probes):
				return "probe-list-differs"
			}
		}
		return "run-differs-from-pins"
	}
	return ""
}

// cmdRecord writes the hop record of two runs, or says in one line why not. A
// hold exits 0 and writes nothing; bad input and I/O errors exit non-zero. It
// reads files only: no network, no cluster.
func cmdRecord(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	// Flags: run-a, run-b (without it nothing is written), claims, id, tooling,
	// runner-a, runner-b, writer (not a runner), out.
	f := map[string]*string{}
	for _, n := range []string{"run-a", "run-b", "claims", "id", "tooling", "runner-a", "runner-b", "writer", "out"} {
		f[n] = fs.String(n, "", "")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	v := func(n string) string { return *f[n] }
	if v("run-a") == "" || v("claims") == "" || v("id") == "" || v("tooling") == "" || v("runner-a") == "" || v("writer") == "" || v("out") == "" || fs.NArg() != 0 {
		return errors.New("--run-a, --claims, --id, --tooling, --runner-a, --writer and --out are required, and nothing else is read")
	}
	// --out is created by a successful emit only: it must not exist in any form
	// (a file, a link, or another name of an input) before anything is read.
	if _, err := os.Lstat(v("out")); err == nil {
		return errors.New("--out exists; the command never replaces a file, give a path that does not exist")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pins, err := hwPinsFromClaims(v("claims"), v("id"))
	if err != nil {
		return err
	}
	rd := func(path string) (b []byte) {
		if err == nil && path != "" {
			b, err = os.ReadFile(path)
		}
		return b
	}
	raw, ra, rb := rd(v("tooling")), rd(v("run-a")), rd(v("run-b"))
	var tp hwToolPins
	if err != nil {
		return err
	}
	if hwStrictRead(raw, &tp) != nil || !tp.valid() {
		return errors.New("the tooling file is not one strict object with 64 lower-case hex digests and tool versions")
	}
	pins.DependencySetSHA256, pins.NodeImageDigest, pins.Tooling, pins.Writer = tp.DependencySetSHA256, tp.NodeImageDigest, tp.Tooling, v("writer")
	rec, hold, err := buildHopRecord(pins, hwIn{v("runner-a"), ra}, hwIn{v("runner-b"), rb})
	if why := hwRefusal(hold, pins, hwIn{v("runner-a"), ra}, hwIn{v("runner-b"), rb}); err == nil && why != "" {
		if _, err = fmt.Fprintf(stdout, "REFUSE %s\n", why); err == nil {
			err = errQuiet
		}
	} else if err == nil && hold != "" {
		_, err = fmt.Fprintf(stdout, "HOLD %s\n", hold)
	} else if err == nil {
		err = hwWriteFile(v("out"), rec)
	}
	return err
}
