// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

var allCRDKinds = map[string]bool{KindCRDVersion: true, KindCRDRemoval: true, KindCRDPair: true, KindCRDField: true}

// generatedCRDControls is what `kindval claims --schema v2|v4` appends for the
// custom-resource kinds.
func generatedCRDControls(t *testing.T, schema string) []Claim {
	t.Helper()
	controls := reviewedControls(mustControls(), []string{"1.31", "1.32"}, allCRDKinds)
	if len(controls) == 0 {
		t.Fatalf("%s: no custom-resource control", schema)
	}
	for _, c := range controls {
		if c.Control == "" || !allCRDKinds[c.Kind] {
			t.Fatalf("%s: %s is not a custom-resource control", schema, c.ID)
		}
	}
	return controls
}

func TestReviewedControlsKeepWorkingUnderPins(t *testing.T) {
	for _, schema := range []string{ClaimsSchemaV2, ClaimsSchemaV4} {
		controls := generatedCRDControls(t, schema)
		claims := Claims{Schema: schema, Lines: []string{"1.31", "1.32"}, Claims: controls}
		pins, err := claims.ManifestPins()
		if err != nil {
			t.Fatalf("%s: reviewed controls refused: %v", schema, err)
		}
		fetch := pinnedFetcher(func(context.Context, string, string, string) ([]byte, error) {
			return []byte("not the pinned bytes"), nil
		}, pins)
		for _, c := range controls {
			rels, err := citedReleases(c)
			if err != nil {
				t.Fatalf("%s: %v", c.ID, err)
			}
			for _, rel := range rels {
				for _, file := range rel.Files {
					if _, ok := pins[manifestKey{c.Subject.Repo, rel.Commit, file}]; !ok {
						t.Errorf("%s: file %s of %s has no pin", c.ID, file, rel.Tag)
					}
					// A pinned file is refused for its digest, never for lack of a pin.
					_, err := fetch(context.Background(), c.Subject.Repo, rel.Commit, file)
					if err == nil || strings.Contains(err.Error(), "no pin") {
						t.Errorf("%s: %s: err %v", c.ID, file, err)
					}
				}
			}
		}
	}
}

func TestControlWithAFileOutsideTheControlsIsRefused(t *testing.T) {
	controls := generatedCRDControls(t, ClaimsSchemaV2)
	for i, c := range controls {
		if c.Kind != KindCRDPair {
			continue
		}
		to, err := releaseSubject(c.Subject.To)
		if err != nil {
			t.Fatal(err)
		}
		to.Files = append(append([]string(nil), to.Files...), "evil.yaml")
		controls[i].Subject.To = rawObject(to)
		if _, err := (Claims{Schema: ClaimsSchemaV2, Claims: controls}).ManifestPins(); err == nil {
			t.Fatal("a control citing a file the controls file does not pin was accepted")
		}
		return
	}
	t.Skip("no crd-pair control")
}

// A claim of the file may not pin a file a control cites to another digest,
// whichever comes first.
func TestClaimAndControlPinningOneFileToTwoDigestsIsRefused(t *testing.T) {
	controls := generatedCRDControls(t, ClaimsSchemaV2)
	rels, err := citedReleases(controls[0])
	if err != nil || len(rels) == 0 {
		t.Fatalf("%v, %v", rels, err)
	}
	rel := rels[0]
	var pins []string
	for _, file := range rel.Files {
		pins = append(pins, `{"tag":"`+rel.Tag+`","path":"`+file+`","sha256":"sha256:`+strings.Repeat("1", 64)+`"}`)
	}
	user := Claim{
		ID: "user", Kind: KindCRDVersion,
		Subject:  Subject{Project: "user", Repo: controls[0].Subject.Repo, Release: &rel},
		Evidence: []byte(`{"manifestPins":[` + strings.Join(pins, ",") + `]}`),
	}
	for name, order := range map[string][]Claim{
		"claim first":   append([]Claim{user}, controls...),
		"control first": append(append([]Claim(nil), controls...), user),
	} {
		_, err := (Claims{Schema: ClaimsSchemaV2, Claims: order}).ManifestPins()
		if err == nil || !strings.Contains(err.Error(), "two digests") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestControlPinsRefuseWhatIsNotExact(t *testing.T) {
	var base controlsFile
	if err := json.Unmarshal(controlsJSON, &base); err != nil {
		t.Fatal(err)
	}
	if _, err := controlPins(base); err != nil {
		t.Fatalf("embedded controls refused: %v", err)
	}
	with := func(edit func(p []controlPin) []controlPin) controlsFile {
		f := base
		f.ManifestPins = edit(append([]controlPin(nil), base.ManifestPins...))
		return f
	}
	for name, f := range map[string]controlsFile{
		"duplicate":   with(func(p []controlPin) []controlPin { return append(p, p[0]) }),
		"short":       with(func(p []controlPin) []controlPin { p[0].SHA256 = "sha256:00"; return p }),
		"upper case":  with(func(p []controlPin) []controlPin { p[0].SHA256 = "sha256:" + strings.Repeat("A", 64); return p }),
		"empty tag":   with(func(p []controlPin) []controlPin { p[0].Tag = ""; return p }),
		"empty path":  with(func(p []controlPin) []controlPin { p[0].Path = ""; return p }),
		"uncited pin": with(func(p []controlPin) []controlPin { return append(p, controlPin{"v9.9.9", "x.yaml", p[0].SHA256}) }),
		"cited file without a pin": with(func(p []controlPin) []controlPin { return p[1:] }),
	} {
		if _, err := controlPins(f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadControlsRunsTheControlPinChecks(t *testing.T) {
	saved := controlsJSON
	defer func() { controlsJSON = saved }()
	controlsJSON = bytes.Replace(saved, []byte("sha256:750709567d9c767248daa5a5e550d7c09d9f2fcd05b75f83b256a0781fc130c3"), []byte("sha256:00"), 1)
	if bytes.Equal(controlsJSON, saved) {
		t.Fatal("digest to break not found")
	}
	if _, err := loadControls(); err == nil {
		t.Fatal("controls with a malformed pin loaded")
	}
}
