// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// The hop record writer builds prufyx.io/hop-record/v1: a display-only side
// document saying that one add-on chart pair reached readiness on kind in two
// runs made by two distinct runners other than the writer. It never decides
// anything: it emits a record only when two ready runs agree, and otherwise
// names one closed reason. The checker of the format lives in another package
// and is not imported here; the golden vector keeps the two in step. Residual:
// the probes are author-chosen, a record shows what the listed probes saw.

// Closed reasons the writer gives for emitting nothing: second-run-missing,
// runners-not-distinct, runs-identical, same-cluster, run-differs-from-claims,
// upgrade-skipped, from-state-probe-unmet, readiness-not-reached,
// image-ids-not-digests, run-disagreement.
const hwMaxRun = 16 << 20

var (
	hwID      = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	hwImageID = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._:/+-]{0,199}@)?sha256:[0-9a-f]{64}$`)
	hwReady   = HopStages{Install: StageInstalled, Ready: StageReady, Seed: StageAccepted, Upgrade: StageUpgraded, After: StageReady}
)

type hwPair struct {
	Project   string `json:"project"`
	ChartFrom string `json:"chartFrom"`
	ChartTo   string `json:"chartTo"`
	AppFrom   string `json:"appFrom"`
	AppTo     string `json:"appTo"`
	Profile   string `json:"profile"`
	Release   string `json:"release"`
	Namespace string `json:"namespace"`
}

type hwProbe struct {
	ID               string `json:"id"`
	Kind             string `json:"kind"`
	When             string `json:"when"`
	ObjectRef        string `json:"objectRef"`
	DefinitionSHA256 string `json:"definitionSha256"`
}

type hwTooling struct {
	KindVersion         string `json:"kindVersion"`
	KindSHA256          string `json:"kindSha256"`
	HelmVersion         string `json:"helmVersion"`
	HelmSHA256          string `json:"helmSha256"`
	KubectlVersion      string `json:"kubectlVersion"`
	KubectlSHA256       string `json:"kubectlSha256"`
	ClusterConfigSHA256 string `json:"clusterConfigSha256"`
	HarnessSHA256       string `json:"harnessSha256"`
}

type hwSubjects struct {
	ChartSHA256From     string   `json:"chartSha256From"`
	ChartSHA256To       string   `json:"chartSha256To"`
	DependencySetSHA256 string   `json:"dependencySetSha256"`
	NodeImageDigest     string   `json:"nodeImageDigest"`
	ImageIDsFrom        []string `json:"imageIdsFrom"`
	ImageIDsTo          []string `json:"imageIdsTo"`
}

// hwRecord is the closed schema: it has no field for a decision of any kind.
type hwRecord struct {
	Schema          string              `json:"schema"`
	Family          string              `json:"family"`
	Backend         string              `json:"backend"`
	State           string              `json:"state"`
	Pair            hwPair              `json:"pair"`
	ClaimsSHA256    string              `json:"claimsSha256"`
	ClaimID         string              `json:"claimId"`
	Subjects        hwSubjects          `json:"subjects"`
	ValuesSHA256    string              `json:"valuesSha256"`
	SeedSHA256      string              `json:"seedSha256"`
	Probes          []hwProbe           `json:"probes"`
	ProbeListSHA256 string              `json:"probeListSha256"`
	Tooling         hwTooling           `json:"tooling"`
	Lines           []map[string]string `json:"lines"`
	Runners         []string            `json:"runners"`
	Writer          string              `json:"writer"`
	ResultsSHA256   []string            `json:"resultsSha256"`
	Stages          HopStages           `json:"stages"`
	Fidelity        map[string][]string `json:"fidelityBudget"`
	Scope           string              `json:"scope"`
	Attempts        int                 `json:"attempts"`
	TakenAt         []string            `json:"takenAt"`
	RecordDigest    string              `json:"recordDigest"`
}

// hwPins is everything both runs were given and the record must equal: a
// caller parameter of the writer. The claims file can give most of it (the
// digests, the pair, the chart pins, the probe list in claim order then the
// after-seeds); a claim carries no probe ids and no definition digests, so a
// caller derives them (id pNN-kind-when from claim order, definition digest
// from the claim probe bytes). The node image digest, the dependency set and
// the tool and harness pins come from a tooling file. The writer takes them as
// given and refuses a run that differs.
type hwPins struct {
	Pair                                                                                                     hwPair
	ClaimsSHA256, ClaimDigest, ClaimID, ChartSHA256From, ChartSHA256To, DependencySetSHA256, NodeImageDigest string
	ValuesSHA256, SeedSHA256, ProbeListSHA256, Writer                                                        string
	Probes                                                                                                   []hwProbe
	Tooling                                                                                                  hwTooling
}

// hwIn is one run file and the identity of the runner that made it.
type hwIn struct {
	Name string
	Data []byte
}

type hwRun struct {
	sum string
	run HopRun
	hop HopResult
	at  time.Time
}

func hwHexOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hwBudget() map[string][]string {
	return map[string][]string{
		"reproduced":   {"chart-install", "seed", "in-place-upgrade", "rollout-and-readiness", "listed-probes"},
		"approximated": {"kind-node-kubernetes-version"},
		"stubbed":      {},
		"omitted": {"production-storage", "production-network", "production-identity", "production-load",
			"multi-replica-failover", "version-skew-during-rollout", "data-under-real-volumes", "behaviour-no-probe-covered"},
	}
}

// hwImageIDsOK: at least one image, every id a sha256 digest id.
func hwImageIDsOK(ids []string) bool {
	return len(ids) > 0 && !slices.ContainsFunc(ids, func(id string) bool { return !hwImageID.MatchString(id) })
}

// hwSeal sets the record digest (the sha256 of the canonical bytes with the
// digest empty) and returns the record bytes: canonical JSON and one newline.
// Two passes: the first digests the record with an empty digest, the second
// writes it with the digest set.
func hwSeal(r hwRecord) ([]byte, error) {
	var c []byte
	r.RecordDigest = ""
	for pass := 0; pass < 2; pass++ {
		raw, err := json.Marshal(r)
		if err != nil {
			return nil, err
		}
		if c, err = canonicalJSON(raw); err != nil {
			return nil, err
		}
		r.RecordDigest = hwHexOf(c)
	}
	return append(c, '\n'), nil
}

// hwKeysExact reports whether every member of want (the typed reading of a
// run, written back) is present under that exact spelling in got, and whether
// no object of got holds two names that differ only in case or a non-ASCII name.
func hwKeysExact(want, got any) bool {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return false
		}
		seen := map[string]bool{}
		for k := range g {
			if strings.IndexFunc(k, func(r rune) bool { return r > 0x7f }) >= 0 || seen[strings.ToLower(k)] {
				return false
			}
			seen[strings.ToLower(k)] = true
		}
		for k, e := range w {
			if ge, ok := g[k]; !ok || !hwKeysExact(e, ge) {
				return false
			}
		}
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return false
		}
		for i := range w {
			if !hwKeysExact(w[i], g[i]) {
				return false
			}
		}
	}
	return true
}

// hwStrictRead reads one JSON object into v: valid UTF-8, no repeated, case
// variant or unknown member, no data after it.
func hwStrictRead(data []byte, v any) error {
	var got, want any
	_, err := runFileDigest(data)
	if err == nil && utf8.Valid(data) && decodeJSON(data, v) == nil {
		back, err := json.Marshal(v)
		if err == nil && json.Unmarshal(data, &got) == nil && json.Unmarshal(back, &want) == nil && hwKeysExact(want, got) {
			return nil
		}
	}
	return errors.New("not one strict JSON object of the expected members")
}

func hwParseRun(in hwIn, id string) (hwRun, error) {
	bad := errors.New("a run file is not a hop run of the contract")
	var r HopRun
	if len(in.Data) == 0 || len(in.Data) > hwMaxRun || hwStrictRead(in.Data, &r) != nil || r.Schema != HopRunSchema || r.validate() != nil {
		return hwRun{}, bad
	}
	at, err := time.Parse(time.RFC3339, r.TakenAt)
	if err != nil {
		return hwRun{}, bad
	}
	// validate refuses a repeated hop id, so one match is the only match.
	i := slices.IndexFunc(r.Hops, func(h HopResult) bool { return h.ID == id })
	if i < 0 {
		return hwRun{}, bad
	}
	return hwRun{sum: hwHexOf(in.Data), run: r, hop: r.Hops[i], at: at}, nil
}

// matches reports whether the run was made of exactly the pinned inputs.
func (r hwRun) matches(p hwPins) bool {
	h, pr := r.hop, p.Pair
	return strings.HasPrefix(r.run.Image, "kindest/node:") && strings.HasSuffix(r.run.Image, "@"+p.NodeImageDigest) &&
		r.run.HelmVersion == p.Tooling.HelmVersion && r.run.ClusterConfigDigest == "sha256:"+p.Tooling.ClusterConfigSHA256 &&
		h.Project == pr.Project && h.Profile == pr.Profile && h.Release == pr.Release && h.Namespace == pr.Namespace &&
		h.ClaimDigest == "sha256:"+p.ClaimDigest && h.ValuesDigest == "sha256:"+p.ValuesSHA256 && h.SeedDigest == "sha256:"+p.SeedSHA256 &&
		h.ProbesDigest == "sha256:"+p.ProbeListSHA256 &&
		h.FromChart.Version == pr.ChartFrom && h.FromChart.AppVersion == pr.AppFrom && h.FromChart.SHA256 == "sha256:"+p.ChartSHA256From &&
		h.ToChart.Version == pr.ChartTo && h.ToChart.AppVersion == pr.AppTo && h.ToChart.SHA256 == "sha256:"+p.ChartSHA256To
}

// probesMatch: none missing, none extra, same order as the pinned list.
func (r hwRun) probesMatch(pins []hwProbe) bool {
	if len(r.hop.Probes) != len(pins) {
		return false
	}
	for i, q := range r.hop.Probes {
		if q.Kind != pins[i].Kind || q.When != pins[i].When || q.Target != pins[i].ObjectRef {
			return false
		}
	}
	return true
}

// hold derives readiness from the stages and the probe results; no outcome
// word of the run is read.
func (r hwRun) hold() string {
	h := r.hop
	if h.Stages.Upgrade == StageSkipped {
		return "upgrade-skipped"
	}
	notOK := false
	for _, q := range h.Probes {
		if q.When == WhenFrom && q.Outcome == ProbeUnmet {
			return "from-state-probe-unmet"
		}
		notOK = notOK || q.Outcome != ProbeOK
	}
	if notOK || h.Stages != hwReady || h.Failure != "" || !oneOf(h.CleanBefore, CleanFresh, CleanVerified) || h.RepositoryCheck != RepositoryPublic {
		return "readiness-not-reached"
	}
	return ""
}

func hwImages(in []HopImage) []string {
	out := []string{}
	for _, i := range in {
		out = append(out, i.ImageID)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// projection is what two runs must agree on: time and run digest are out.
func (r hwRun) projection(pins []hwProbe) [][]string {
	h := r.hop
	outcomes := []string{}
	for i, q := range h.Probes {
		outcomes = append(outcomes, pins[i].ID+" "+q.Outcome)
	}
	return [][]string{{r.run.Line, r.run.ServerVersion, r.run.Image, r.run.HelmVersion, r.run.ClusterConfigDigest, h.ClaimDigest, h.ValuesDigest,
		h.SeedDigest, h.ProbesDigest, h.FromChart.SHA256, h.ToChart.SHA256, fmt.Sprint(h.Stages)}, outcomes, hwImages(h.Images.From), hwImages(h.Images.To)}
}

// buildHopRecord returns the record bytes, or a closed hold reason and no
// record, or an error for input that is no run, no pin or no name. A second
// run that is absent (empty name and bytes) is a hold.
func buildHopRecord(p hwPins, a, b hwIn) ([]byte, string, error) {
	ins := []hwIn{a}
	if b.Name != "" || len(b.Data) > 0 {
		ins = append(ins, b)
	}
	runs := make([]hwRun, len(ins))
	for i, in := range ins {
		if !hwID.MatchString(in.Name) || !hwID.MatchString(p.Writer) {
			return nil, "", errors.New("a runner name is a letter first, then at most 63 lower-case letters, digits and '-'")
		}
		if in.Name == p.Writer {
			return nil, "runners-not-distinct", nil
		}
		r, err := hwParseRun(in, p.ClaimID)
		if err != nil {
			return nil, "", err
		}
		if !r.matches(p) || !r.probesMatch(p.Probes) {
			return nil, "run-differs-from-claims", nil
		}
		runs[i] = r
	}
	if len(runs) == 2 {
		switch {
		case a.Name == b.Name:
			return nil, "runners-not-distinct", nil
		case runs[0].sum == runs[1].sum:
			return nil, "runs-identical", nil
		case runs[0].run.ClusterUID == runs[1].run.ClusterUID:
			return nil, "same-cluster", nil
		}
	}
	for _, r := range runs {
		if reason := r.hold(); reason != "" {
			return nil, reason, nil
		}
		if !hwImageIDsOK(hwImages(r.hop.Images.From)) || !hwImageIDsOK(hwImages(r.hop.Images.To)) {
			return nil, "image-ids-not-digests", nil
		}
	}
	if len(runs) < 2 {
		return nil, "second-run-missing", nil
	}
	if !reflect.DeepEqual(runs[0].projection(p.Probes), runs[1].projection(p.Probes)) {
		return nil, "run-disagreement", nil
	}
	names := []string{a.Name, b.Name}
	sums := []string{runs[0].sum, runs[1].sum}
	at := []time.Time{runs[0].at, runs[1].at}
	sort.Strings(names)
	sort.Strings(sums)
	sort.Slice(at, func(i, j int) bool { return at[i].Before(at[j]) })
	h := runs[0].hop
	rec := hwRecord{Schema: "prufyx.io/hop-record/v1", Family: "tested-in-kind-hop", Backend: "kind", State: "ready", Pair: p.Pair, ClaimsSHA256: p.ClaimsSHA256, ClaimID: p.ClaimID,
		Subjects:     hwSubjects{p.ChartSHA256From, p.ChartSHA256To, p.DependencySetSHA256, p.NodeImageDigest, hwImages(h.Images.From), hwImages(h.Images.To)},
		ValuesSHA256: p.ValuesSHA256, SeedSHA256: p.SeedSHA256, Probes: append([]hwProbe{}, p.Probes...), ProbeListSHA256: p.ProbeListSHA256,
		Tooling: p.Tooling, Lines: []map[string]string{{"line": runs[0].run.Line, "serverVersion": runs[0].run.ServerVersion}},
		Runners: names, Writer: p.Writer, ResultsSHA256: sums, Stages: hwReady, Fidelity: hwBudget(), Scope: "hop-on-kind", Attempts: 2,
		TakenAt: []string{at[0].Format(time.RFC3339), at[1].Format(time.RFC3339)}}
	out, err := hwSeal(rec)
	return out, "", err
}
