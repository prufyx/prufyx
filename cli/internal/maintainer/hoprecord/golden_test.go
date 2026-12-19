// SPDX-License-Identifier: AGPL-3.0-only

package hoprecord

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden vector")

const goldenDir = "testdata/golden-hop-v1"

// TestGolden pins the synthetic hop: its pins, its two run files, the record
// bytes and the digest. The record is built by hand in the fixture, so the
// vector also proves the checker derives what a writer would write. Another
// program that writes records must produce these bytes.
func TestGolden(t *testing.T) {
	f := newFx()
	rec := f.record()
	r, err := DecodeRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"pins.json": enc(f.pins), "run-a.json": f.a.Bytes, "run-b.json": f.b.Bytes,
		"record.json": rec, "record-digest.txt": []byte(r.RecordDigest + "\n"),
	}
	for name, want := range files {
		p := filepath.Join(goldenDir, name)
		if *update {
			if err := os.MkdirAll(goldenDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, want, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		got, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from the fixture; run with -update to rewrite it and review the diff", name)
		}
	}
}

// TestGoldenAdmitted checks the stored files, not the fixture.
func TestGoldenAdmitted(t *testing.T) {
	read := func(n string) []byte {
		b, err := os.ReadFile(filepath.Join(goldenDir, n))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	var pins Pins
	dec := json.NewDecoder(bytes.NewReader(read("pins.json")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&pins); err != nil {
		t.Fatal(err)
	}
	v := Verify(read("record.json"), Run{Runner: runnerOne, Bytes: read("run-a.json")}, Run{Runner: runnerTwo, Bytes: read("run-b.json")}, pins)
	if !v.Admitted() {
		t.Fatalf("golden hop not admitted: %s %s", v.Outcome, v.Reason)
	}
	r, _ := v.Record()
	if r.RecordDigest+"\n" != string(read("record-digest.txt")) {
		t.Fatal("digest file differs from the record")
	}
}
