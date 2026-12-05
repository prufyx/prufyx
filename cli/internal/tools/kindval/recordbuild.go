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
	"time"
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
	rec.Detail = redactFreeText(cr.Detail)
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
// an unknown member, trailing data or a broken contract is an error.
func decodeTestRecord(data []byte) (TestRecord, error) {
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

// writeRecords writes the record of every addon-hop claim whose verdict is
// confirmed-by-execution or refuted (the controls included, so a void group
// writes nothing) to dir: one file <id>.json per claim, mode 0600, no
// subdirectory. Every record is checked before any is written.
func writeRecords(dir string, claims Claims, res Results, runs Runs, prov Provenance, now time.Time) error {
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
		if !fileNameRef.MatchString(cr.ID) {
			return fmt.Errorf("record %s: the id is not a file name", cr.ID)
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
	for _, id := range ids {
		if err := os.WriteFile(filepath.Join(dir, id+".json"), files[id+".json"], 0o600); err != nil {
			return err
		}
	}
	return nil
}
