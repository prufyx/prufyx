// SPDX-License-Identifier: AGPL-3.0-only

package recordcheck

import (
	"encoding/json"
	"os"
	"testing"
)

const goldenPath = "testdata/golden-v3.json"

// golden is the public vector of the v3 format: synthetic inputs, two result
// files and the record every producer must reproduce byte for byte.
type golden struct {
	Pins         goldenPins        `json:"pins"`
	HarnessFiles map[string]string `json:"harnessFiles"`
	ControlsFile string            `json:"controlsFile"`
	ClaimListSHA string            `json:"claimListSha256"`
	First        string            `json:"firstResults"`
	Second       string            `json:"secondResults"`
	Record       string            `json:"record"`
}

type goldenPins struct {
	Project             string            `json:"project"`
	From                string            `json:"from"`
	To                  string            `json:"to"`
	Repo                string            `json:"repo"`
	FromCommit          string            `json:"fromCommit"`
	ToCommit            string            `json:"toCommit"`
	ManifestSHA256      string            `json:"manifestSha256"`
	NodeImages          map[string]string `json:"nodeImages"`
	PrufyxSHA256        string            `json:"prufyxSha256"`
	KindVersion         string            `json:"kindVersion"`
	KindSHA256          string            `json:"kindSha256"`
	ClusterConfigSHA256 string            `json:"clusterConfigSha256"`
	HarnessSHA256       string            `json:"harnessSha256"`
	Attempts            int               `json:"attempts"`
	Claims              []goldenClaim     `json:"claims"`
}

type goldenClaim struct {
	ID      string          `json:"id"`
	Kind    string          `json:"kind"`
	Expect  string          `json:"expect"`
	Subject json.RawMessage `json:"subject"`
}

func (g golden) toPins() Pins {
	p := Pins{Project: g.Pins.Project, From: g.Pins.From, To: g.Pins.To, Repo: g.Pins.Repo, FromCommit: g.Pins.FromCommit,
		ToCommit: g.Pins.ToCommit, ManifestSHA256: g.Pins.ManifestSHA256, NodeImages: g.Pins.NodeImages,
		PrufyxSHA256: g.Pins.PrufyxSHA256, KindVersion: g.Pins.KindVersion, KindSHA256: g.Pins.KindSHA256,
		ClusterConfigSHA256: g.Pins.ClusterConfigSHA256, HarnessSHA256: g.Pins.HarnessSHA256, Attempts: g.Pins.Attempts,
		ControlsJSON: []byte(g.ControlsFile)}
	for _, c := range g.Pins.Claims {
		p.Claims = append(p.Claims, ClaimEntry{ID: c.ID, Kind: c.Kind, Expect: c.Expect, Subject: c.Subject})
	}
	return p
}

func TestGoldenVectorV3(t *testing.T) {
	b, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	pins := g.toPins()
	files := map[string][]byte{}
	for k, v := range g.HarnessFiles {
		files[k] = []byte(v)
	}
	if HarnessSHA(files) != g.Pins.HarnessSHA256 {
		t.Fatal("harness digest of the vector differs")
	}
	if string(files["controls.json"]) != g.ControlsFile {
		t.Fatal("controls file is not part of the harness files")
	}
	if got, err := ClaimListSHA(pins.Claims); err != nil || got != g.ClaimListSHA {
		t.Fatalf("claim list digest %q %v", got, err)
	}
	rec, err := DecodeRecord([]byte(g.Record))
	if err != nil || rec.ClaimListSHA256 != g.ClaimListSHA {
		t.Fatalf("record does not decode: %v", err)
	}
	a, b2 := Run{Runner: "box-a", Results: []byte(g.First)}, Run{Runner: "box-b", Results: []byte(g.Second)}
	if v := Verify([]byte(g.Record), a, b2, pins); !v.Admitted() {
		t.Fatalf("vector not admitted: %v %q", v.Outcome, v.Reason)
	}
	alt := []byte(g.Record)
	alt[len(alt)/2] ^= 1
	if Verify(alt, a, b2, pins).Admitted() {
		t.Fatal("altered vector admitted")
	}
}

// TestWriteGoldenVector regenerates the vector from the synthetic fixture. It
// runs only when RECORDCHECK_WRITE_GOLDEN is set.
func TestWriteGoldenVector(t *testing.T) {
	if os.Getenv("RECORDCHECK_WRITE_GOLDEN") == "" {
		t.Skip("set RECORDCHECK_WRITE_GOLDEN to regenerate")
	}
	f := newFixture(t)
	f.pins.HarnessSHA256 = HarnessSHA(map[string][]byte{"controls.json": f.pins.ControlsJSON})
	f.rebuild(t)
	g := golden{
		Pins: goldenPins{Project: f.pins.Project, From: f.pins.From, To: f.pins.To, Repo: f.pins.Repo,
			FromCommit: f.pins.FromCommit, ToCommit: f.pins.ToCommit, ManifestSHA256: f.pins.ManifestSHA256,
			NodeImages: f.pins.NodeImages, PrufyxSHA256: f.pins.PrufyxSHA256, KindVersion: f.pins.KindVersion,
			KindSHA256: f.pins.KindSHA256, ClusterConfigSHA256: f.pins.ClusterConfigSHA256,
			HarnessSHA256: f.pins.HarnessSHA256, Attempts: f.pins.Attempts},
		HarnessFiles: map[string]string{"controls.json": string(f.pins.ControlsJSON)},
		ControlsFile: string(f.pins.ControlsJSON),
		ClaimListSHA: f.rec.ClaimListSHA256,
		First:        string(f.runs[0].Results), Second: string(f.runs[1].Results), Record: string(f.bytes),
	}
	for _, c := range f.pins.Claims {
		g.Pins.Claims = append(g.Pins.Claims, goldenClaim{ID: c.ID, Kind: c.Kind, Expect: c.Expect, Subject: c.Subject})
	}
	out, err := json.MarshalIndent(g, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll("testdata", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(goldenPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
