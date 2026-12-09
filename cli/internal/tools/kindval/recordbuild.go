// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// newTestRecord is the record of a decided addon-hop claim, verdict
// confirmed-by-execution or refuted, from the run that decided it. The
// outcome follows the expect and observed pair: a claimed blocker that did
// not reproduce is HOP_UNKNOWN, never a pass.
func newTestRecord(c Claim, cr ClaimResult, prov Provenance, now time.Time) (TestRecord, error) {
	s := c.Subject
	observed, outcome := cr.Observed, ""
	if cr.Outcome == OutcomeConfirmed || cr.Outcome == OutcomeRefuted {
		outcome = recordOutcome(c.Expect, observed)
	}
	if outcome == "" || len(cr.deciding) == 0 {
		return TestRecord{}, fmt.Errorf("%s: %s (%s, observed %q) writes no record", c.ID, cr.Verdict, cr.Reason, observed)
	}
	h, run := cr.deciding[0].result, cr.deciding[0].run
	taken, err := time.Parse(time.RFC3339, run.TakenAt)
	if err != nil {
		return TestRecord{}, fmt.Errorf("%s: run takenAt %q: %v", c.ID, run.TakenAt, err)
	}
	rec := TestRecord{}
	rec.Schema, rec.DecisionRules, rec.ClaimsSchema = TestRecordSchema, DecisionRules, ClaimsSchemaV4
	rec.ID, rec.Project, rec.Component, rec.Profile = c.ID, s.Project, s.Component, s.Profile
	rec.Expect, rec.Observed, rec.Outcome, rec.RuleID = c.Expect, observed, outcome, c.RuleID
	if s.SourceCommit != nil {
		rec.Declared = &RecordDeclared{SourceCommit: *s.SourceCommit, Unverified: true}
	}
	rec.From = RecordChart{Repository: h.FromChart.Repository, Chart: h.FromChart.Name, Version: h.FromChart.Version, AppVersion: h.FromChart.AppVersion, SHA256: h.FromChart.SHA256}
	rec.To = RecordChart{Repository: h.ToChart.Repository, Chart: h.ToChart.Name, Version: h.ToChart.Version, AppVersion: h.ToChart.AppVersion, SHA256: h.ToChart.SHA256}
	rec.Deployment = RecordDeployment{Mode: "helm", Release: s.ReleaseName, Namespace: s.Namespace, ValuesDigest: h.ValuesDigest, SeedDigest: h.SeedDigest, ProbesDigest: h.ProbesDigest}
	rec.Predicates = append([]HopPredicate{}, s.Predicates...)
	rec.Probes = []HopProbeResult{}
	for _, p := range h.Probes {
		rec.Probes = append(rec.Probes, HopProbeResult{Kind: p.Kind, When: p.When, Target: p.Target, Outcome: p.Outcome})
	}
	rec.Detail = boundDetail(redactFreeText(cr.Detail))
	rec.Images = HopImages{From: append([]HopImage{}, h.Images.From...), To: append([]HopImage{}, h.Images.To...)}
	rec.Scope = RecordScope{Backend: "kind", Reproduced: recordReproduced, Approximated: []string{}, Omitted: recordOmitted}
	rec.Runner = RecordRunner{Line: run.Line, ServerVersion: run.ServerVersion, NodeImage: run.Image, ObservedImageDigests: append([]string{}, run.ObservedImageDigests...), HelmVersion: run.HelmVersion, Architecture: run.Architecture, ContainerRuntimeVersion: run.ContainerRuntimeVersion, ClusterConfigDigest: run.ClusterConfigDigest, Nodes: append([]HopNode{}, run.Nodes...)}
	rec.Run = RecordRun{RunDigest: run.RunDigest, RunTakenAt: run.TakenAt}
	rec.ClaimDigest, rec.ObservationDigest = h.ClaimDigest, observationDigest(h)
	rec.Tool = RecordTool{Commit: prov.Prufyx.Commit, SHA256: prov.Prufyx.SHA256, ClaimsDigest: prov.ClaimsDigest, LogDigest: prov.LogDigest}
	rec.GeneratedAt = now.UTC().Format(time.RFC3339)
	// Freshness is one rule: a record is valid until exactly 90 days after
	// the run was taken.
	rec.ValidUntil = taken.Add(RecordLife).UTC().Format(time.RFC3339)
	if err := rec.validate(); err != nil {
		return TestRecord{}, fmt.Errorf("%s: %v", c.ID, err)
	}
	return rec, nil
}

// decodeTestRecord reads a record strictly: a schema the tool does not know,
// a member named twice, an unknown member, trailing data or a broken contract
// is an error.
func decodeTestRecord(data []byte) (TestRecord, error) {
	// A member named twice is refused on the bytes, before the decoder keeps
	// the last of the two, as the claims and the run readers do.
	if repeatedMember(data) {
		return TestRecord{}, errors.New("an object names a member twice")
	}
	var head struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(data, &head); err != nil {
		return TestRecord{}, err
	}
	if head.Schema != TestRecordSchema {
		return TestRecord{}, fmt.Errorf("schema %q is not %s", head.Schema, TestRecordSchema)
	}
	var r TestRecord
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return r, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return r, errors.New("trailing data after the record")
	}
	return r, r.validate()
}

// detailCut marks in the detail of a record what boundDetail left out.
const detailCut = " [cut]"

// boundDetail keeps the detail of a record under MaxDetail bytes, on a rune
// boundary, marking what was cut. The detail is the evaluation detail plus
// the diagnosis of every deciding result, and may be longer than the reader
// admits; the reader keeps its strict check.
//
// The cut falls at a word boundary when the cap holds one, and the text is
// redacted again after the cut: a token cut short can read as an address, a
// host or a digest to the reader, as 1.2.3.4000 cut to 1.2.3.4 is an address.
// Redaction may make the text longer, so the cut moves back until the result
// is under the cap.
func boundDetail(detail string) string {
	if len(detail) < MaxDetail {
		return detail
	}
	for limit := MaxDetail - 1 - len(detailCut); limit > 0; limit-- {
		cut := limit
		if i := strings.LastIndexAny(detail[:limit], " \t\r\n"); i > 0 {
			cut = i
		}
		for cut > 0 && !utf8.RuneStart(detail[cut]) {
			cut--
		}
		if bound := redactFreeText(detail[:cut]) + detailCut; len(bound) < MaxDetail {
			return bound
		}
	}
	return detailCut
}

// checkRecordsDir requires a records directory that is empty or absent: the
// records of two evaluations never share a directory.
func checkRecordsDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(entries) > 0 {
		return fmt.Errorf("%s: the records directory is not empty", dir)
	}
	return nil
}

// writeRecords writes the record of every addon-hop claim of the results
// whose verdict is confirmed-by-execution or refuted to dir: one file
// <id>.json per claim, mode 0600, no subdirectory. The control claims are
// never among the results, and a void group turns its claims into errors, so
// it writes nothing. Every record is checked before any is written; a file
// is created only when none of its name exists, and a write that fails
// midway removes the files this call wrote.
func writeRecords(dir string, claims Claims, res Results, prov Provenance, now time.Time) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkRecordsDir(dir); err != nil {
		return err
	}
	byID := map[string]Claim{}
	for _, c := range claims.Claims {
		byID[c.ID] = c
	}
	files := map[string][]byte{}
	var ids []string
	for _, cr := range res.Claims {
		if cr.Kind != KindAddonHop || (cr.Verdict != VerdictConfirmed && cr.Verdict != VerdictRefuted) {
			continue
		}
		if !isFileID(cr.ID) {
			return fmt.Errorf("record %s: the id is not a file name of at most %d characters", cr.ID, MaxID)
		}
		c, ok := byID[cr.ID]
		if !ok {
			return fmt.Errorf("record %s: the claim is missing", cr.ID)
		}
		rec, err := newTestRecord(c, cr, prov, now)
		if err != nil {
			return err
		}
		// Encoded into a buffer of its own: the record is written later,
		// after every record was checked.
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rec); err != nil {
			return err
		}
		data := buf.Bytes()
		if _, err := decodeTestRecord(data); err != nil {
			return fmt.Errorf("record %s: %v", cr.ID, err)
		}
		ids = append(ids, cr.ID)
		files[cr.ID+".json"] = data
	}
	sort.Strings(ids)
	var written []string
	for _, id := range ids {
		path := filepath.Join(dir, id+".json")
		created, err := createRecordFile(path, files[id+".json"])
		if created {
			written = append(written, path)
		}
		if err == nil {
			continue
		}
		// A record set is whole or absent: remove what this call created,
		// the file it could not finish among them, and nothing else.
		for _, w := range written {
			_ = os.Remove(w)
		}
		return fmt.Errorf("record %s: %w", id, err)
	}
	return nil
}

// createRecordFile creates one record file; a test replaces it to fail a
// write midway.
var createRecordFile = writeNewFile

// writeNewFile writes data to a file that must not exist yet, mode 0600. It
// reports whether it created the file, also when the write then failed.
func writeNewFile(path string, data []byte) (bool, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return true, err
	}
	return true, f.Close()
}
