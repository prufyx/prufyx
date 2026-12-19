// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/hoprecord"
)

// `kindval verify` asks the record checker whether a written hop record holds.
// It reads local files only: no network, no process, no clock, no environment,
// and it writes nothing. It prints exactly one line:
//
//	ADMIT <record digest> ledger=<sha256 of the registry bytes>   exit 0
//	HOLD <reason>                                                 exit 3
//	REFUSE <reason>                                               exit 4
//	ERROR <code>                                                  exit 1
//
// The pins are derived here from the claims file and the tooling file, never
// from the record. The runner name of each run comes from the registry, looked
// up by the sha256 of the exact run bytes; there is no flag for it. Reasons of
// the checker are printed as the checker names them. The binding is registry
// attestation: two run files registered to two box instances by the operator of
// the boxes; it is not a proof of two machines. Status: reference-only.
//
// Reasons of this command: registry-invalid, run-not-registered,
// run-registered-twice, instance-shared, alias-has-two-instances,
// alias-equals-text, writer-is-alias, taken-outside-window, path-not-regular,
// input-too-large; errors: usage, file-unreadable, input-invalid, internal.

const (
	vfExitHold   = 3
	vfExitRefuse = 4
	vfExitError  = 1

	vfMaxRun      = 16 << 20
	vfMaxRecord   = 1 << 20
	vfMaxRegistry = 4 << 20
	vfMaxClaims   = 16 << 20
	vfMaxTooling  = 1 << 20
)

// errQuiet is a result already printed on stdout that is not a success: the
// caller exits with the refusal code and prints nothing more.
var errQuiet = errors.New("refused")

// vfOnce is a flag that may be given once.
type vfOnce struct {
	v   string
	set bool
}

func (o *vfOnce) String() string { return o.v }
func (o *vfOnce) Set(s string) error {
	if o.set {
		return errors.New("a flag was given twice")
	}
	o.v, o.set = s, true
	return nil
}

type vfOut struct {
	rc        int
	line, msg string
}

func vfRefuse(code string) vfOut { return vfOut{vfExitRefuse, "REFUSE " + code, ""} }
func vfFail(code, msg string) vfOut {
	return vfOut{vfExitError, "ERROR " + code, msg}
}

// vfVerify is the one call into the checker; a test replaces it to make it fail.
var vfVerify = hoprecord.Verify

// cmdVerify never lets a panic out: whatever fails under it is one ERROR line
// and exit 1, with nothing else written.
func cmdVerify(args []string, stdout, stderr io.Writer) (rc int) {
	defer func() {
		if recover() != nil {
			fmt.Fprintln(stdout, "ERROR internal")
			rc = vfExitError
		}
	}()
	o := verifyRun(args)
	if o.msg != "" {
		fmt.Fprintf(stderr, "kindval verify: %s\n", o.msg)
	}
	fmt.Fprintln(stdout, o.line)
	return o.rc
}

// vfRead reads one regular file under a size bound. It returns a refusal code
// for a link, a directory, a device or a file over the bound, and an error for
// a file that cannot be read.
func vfRead(path string, max int64) ([]byte, string, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, "", err
	}
	if !fi.Mode().IsRegular() {
		return nil, "path-not-regular", nil
	}
	if fi.Size() > max {
		return nil, "input-too-large", nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() || !os.SameFile(fi, st) {
		return nil, "path-not-regular", nil
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(b)) > max {
		return nil, "input-too-large", nil
	}
	return b, "", err
}

func vfHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// vfPins converts the pins of the claims file and the tooling file to the
// checker's, one field at a time.
func vfPins(p hwPins) hoprecord.Pins {
	probes := make([]hoprecord.Probe, len(p.Probes))
	for i, q := range p.Probes {
		probes[i] = hoprecord.Probe{ID: q.ID, Kind: q.Kind, When: q.When, ObjectRef: q.ObjectRef, DefinitionSHA256: q.DefinitionSHA256}
	}
	t, pr := p.Tooling, p.Pair
	return hoprecord.Pins{
		Pair:         hoprecord.Pair{Project: pr.Project, ChartFrom: pr.ChartFrom, ChartTo: pr.ChartTo, AppFrom: pr.AppFrom, AppTo: pr.AppTo, Profile: pr.Profile, Release: pr.Release, Namespace: pr.Namespace},
		ClaimsSHA256: p.ClaimsSHA256, ClaimDigest: p.ClaimDigest, ClaimID: p.ClaimID, ChartSHA256From: p.ChartSHA256From, ChartSHA256To: p.ChartSHA256To,
		DependencySetSHA256: p.DependencySetSHA256, NodeImageDigest: p.NodeImageDigest, ValuesSHA256: p.ValuesSHA256, SeedSHA256: p.SeedSHA256,
		ProbeListSHA256: p.ProbeListSHA256, Probes: probes, Writer: p.Writer,
		Tooling: hoprecord.Tooling{KindVersion: t.KindVersion, KindSHA256: t.KindSHA256, HelmVersion: t.HelmVersion, HelmSHA256: t.HelmSHA256,
			KubectlVersion: t.KubectlVersion, KubectlSHA256: t.KubectlSHA256, ClusterConfigSHA256: t.ClusterConfigSHA256, HarnessSHA256: t.HarnessSHA256},
	}
}

// vfTakenAt reads the time a run says it was taken; the checker reads the run
// strictly afterwards.
func vfTakenAt(run []byte) (time.Time, bool) {
	var r struct {
		TakenAt string `json:"takenAt"`
	}
	if json.Unmarshal(run, &r) != nil {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339, r.TakenAt)
	return at, err == nil
}

func verifyRun(args []string) vfOut {
	usage := vfFail("usage", "--claims, --id, --tooling, --run-a and --registry are required; --run-b and --record are optional; nothing else is read")
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	f := map[string]*vfOnce{}
	for _, n := range []string{"claims", "id", "tooling", "run-a", "run-b", "record", "registry"} {
		f[n] = &vfOnce{}
		fs.Var(f[n], n, "")
	}
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return usage
	}
	for _, n := range []string{"claims", "id", "tooling", "run-a", "registry"} {
		if f[n].v == "" {
			return usage
		}
	}
	data := map[string][]byte{}
	for _, in := range []struct {
		name string
		max  int64
	}{{"claims", vfMaxClaims}, {"tooling", vfMaxTooling}, {"run-a", vfMaxRun}, {"run-b", vfMaxRun}, {"record", vfMaxRecord}, {"registry", vfMaxRegistry}} {
		if f[in.name].v == "" {
			continue
		}
		b, code, err := vfRead(f[in.name].v, in.max)
		if err != nil {
			return vfFail("file-unreadable", "a file named on the command line cannot be read")
		}
		if code != "" {
			return vfRefuse(code)
		}
		data[in.name] = b
	}
	pins, err := hwPinsFromClaimsBytes(f["claims"].v, data["claims"], f["id"].v)
	var tp hwToolPins
	if err != nil || hwStrictRead(data["tooling"], &tp) != nil || !tp.valid() {
		return vfFail("input-invalid", "the claims file or the tooling file does not give the pins of one hop")
	}
	reg, code := hrParse(data["registry"])
	if code != "" {
		return vfRefuse(code)
	}
	pins.DependencySetSHA256, pins.NodeImageDigest, pins.Tooling, pins.Writer = tp.DependencySetSHA256, tp.NodeImageDigest, tp.Tooling, reg.Writer
	var runs []hoprecord.Run
	var entries []hrEntry
	for _, n := range []string{"run-a", "run-b"} {
		if f[n].v == "" {
			continue
		}
		e, ok := reg.find(vfHex(data[n]))
		if !ok {
			return vfRefuse("run-not-registered")
		}
		at, ok := vfTakenAt(data[n])
		if !ok {
			return vfRefuse("bad-run")
		}
		if !e.holds(at) {
			return vfRefuse("taken-outside-window")
		}
		runs, entries = append(runs, hoprecord.Run{Runner: e.Alias, Bytes: data[n]}), append(entries, e)
	}
	runs = append(runs, hoprecord.Run{})
	if len(entries) == 2 && entries[0].Instance == entries[1].Instance {
		return vfRefuse("runs-not-independent")
	}
	if f["record"].v != "" && len(data["record"]) == 0 {
		return vfRefuse(string(hoprecord.ReasonInvalidRecord))
	}
	v := vfVerify(data["record"], runs[0], runs[1], vfPins(pins))
	reason := string(v.Reason)
	if reason == "" {
		reason = string(hoprecord.ReasonInvalidRecord)
	}
	switch rec, ok := v.Record(); {
	case ok && v.Admitted():
		return vfOut{0, "ADMIT " + rec.RecordDigest + " ledger=" + vfHex(data["registry"]), ""}
	case v.Outcome == hoprecord.Hold:
		return vfOut{vfExitHold, "HOLD " + reason, ""}
	}
	return vfRefuse(reason)
}
