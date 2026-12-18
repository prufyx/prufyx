// SPDX-License-Identifier: AGPL-3.0-only

package hoprecord

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

const (
	runnerOne = "runner-one"
	runnerTwo = "runner-two"
	writerOne = "writer-one"
	uidOne    = "3b7e91a4-2c58-4d0f-8a16-e4f5d27b9c03"
	imgFrom   = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	imgTo     = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

func hex64(c string) string { return strings.Repeat(c, 64) }

func enc(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err)
	}
	return append(b, '\n')
}

// fx is one synthetic hop: pins, two run files and the record they admit.
type fx struct {
	pins Pins
	a, b Run
}

func newFx() *fx {
	p := Pins{
		Pair: Pair{Project: "demo-app", ChartFrom: "1.0.0", ChartTo: "1.1.0", AppFrom: "2.0.0", AppTo: "2.1.0",
			Profile: "chart-defaults", Release: "demo", Namespace: "hop"},
		ClaimsSHA256: hex64("a"), ClaimDigest: hex64("c"), ClaimID: "demo.hop.1.0.0-to-1.1.0.chart-defaults",
		ChartSHA256From: hex64("b"), ChartSHA256To: hex64("c"), DependencySetSHA256: hex64("d"),
		NodeImageDigest: "sha256:" + hex64("e"), ValuesSHA256: hex64("f"), SeedSHA256: hex64("1"), ProbeListSHA256: hex64("2"),
		Probes: []Probe{
			{ID: "deploy-available-from", Kind: "condition", When: "from", ObjectRef: "apps/v1 Deployment demo", DefinitionSHA256: hex64("3")},
			{ID: "deploy-available-to", Kind: "condition", When: "after", ObjectRef: "apps/v1 Deployment demo", DefinitionSHA256: hex64("4")},
			{ID: "service-readable", Kind: "readable", When: "after", ObjectRef: "v1 Service demo", DefinitionSHA256: hex64("5")},
			{ID: "seed-writable", Kind: "writable", When: "from", ObjectRef: "v1 ConfigMap hop-seed", DefinitionSHA256: hex64("6")},
			{ID: "seed-after-readable", Kind: "readable", When: "after", ObjectRef: "v1 ConfigMap hop-seed-after", DefinitionSHA256: hex64("7")},
			{ID: "seed-after-created", Kind: "create-after", When: "after", ObjectRef: "v1 ConfigMap hop-seed-after", DefinitionSHA256: hex64("8")},
		},
		Tooling: Tooling{KindVersion: "v0.30.0", KindSHA256: hex64("8"), HelmVersion: "v3.18.0", HelmSHA256: hex64("9"),
			KubectlVersion: "v1.32.0", KubectlSHA256: hex64("0"), ClusterConfigSHA256: hex64("a"), HarnessSHA256: hex64("b")},
		Writer: writerOne,
	}
	f := &fx{pins: p}
	f.a = Run{Runner: runnerOne, Bytes: enc(runMap(p, uidOne, "2026-12-18T10:00:00Z"))}
	f.b = Run{Runner: runnerTwo, Bytes: enc(runMap(p, "9c1f0e52-7d4b-4a86-b3e1-5a2d8f60c417", "2026-12-18T10:05:00Z"))}
	return f
}

// runMap is a hop run as a runner writes it, with members the checker ignores.
func runMap(p Pins, uid, takenAt string) map[string]any {
	probes := []any{}
	for _, pr := range p.Probes {
		probes = append(probes, map[string]any{"kind": pr.Kind, "when": pr.When, "target": pr.ObjectRef, "outcome": "ok", "detail": "ok"})
	}
	chart := func(ver, app, sum string) map[string]any {
		return map[string]any{"repository": "https://charts.example.test", "name": "demo", "version": ver, "appVersion": app, "sha256": "sha256:" + sum}
	}
	return map[string]any{
		"schema": RunSchema, "line": "1.32", "image": "kindest/node:v1.32.11@" + p.NodeImageDigest, "serverVersion": "v1.32.11",
		"helmVersion": p.Tooling.HelmVersion, "takenAt": takenAt, "clusterConfigDigest": "sha256:" + p.Tooling.ClusterConfigSHA256,
		"clusterUID": uid, "runDigest": "sha256:" + hex64("e"),
		"observedImageDigests": []any{"kindest/node@" + p.NodeImageDigest}, "architecture": "arm64", "containerRuntimeVersion": "containerd://2.3.4",
		"nodes": []any{map[string]any{"name": "control-plane-0", "roles": []any{"control-plane"}}},
		"hops": []any{map[string]any{
			"id": p.ClaimID, "claimDigest": "sha256:" + p.ClaimDigest, "project": p.Pair.Project, "profile": p.Pair.Profile,
			"release": p.Pair.Release, "namespace": p.Pair.Namespace, "valuesDigest": "sha256:" + p.ValuesSHA256,
			"seedDigest": "sha256:" + p.SeedSHA256, "probesDigest": "sha256:" + p.ProbeListSHA256,
			"cleanBefore": "fresh", "repositoryCheck": "public",
			"fromChart": chart(p.Pair.ChartFrom, p.Pair.AppFrom, p.ChartSHA256From),
			"toChart":   chart(p.Pair.ChartTo, p.Pair.AppTo, p.ChartSHA256To),
			"stages":    map[string]any{"install": "installed", "ready": "ready", "seed": "accepted", "upgrade": "upgraded", "after": "ready"},
			"probes":    probes,
			"images": map[string]any{
				"from": []any{map[string]any{"image": "registry.example.test/demo:2.0.0", "imageID": imgFrom}},
				"to":   []any{map[string]any{"image": "registry.example.test/demo:2.1.0", "imageID": imgTo}},
			},
			"observationDigest": "sha256:" + hex64("9"), "timeoutSeconds": 600,
			"seedObjects": []any{map[string]any{"api": "v1 ConfigMap", "name": "hop-seed", "outcome": "created"}},
			"rejections":  []any{}, "unready": []any{}, "crds": map[string]any{"from": []any{}, "to": []any{}, "removed": []any{}, "leftover": []any{}},
		}},
	}
}

// mut rewrites a run file: top is the run, hop is its one hop.
func mut(r *Run, fn func(top, hop map[string]any)) {
	var top map[string]any
	if err := json.Unmarshal(r.Bytes, &top); err != nil {
		panic(err)
	}
	fn(top, top["hops"].([]any)[0].(map[string]any))
	r.Bytes = enc(top)
}

func fileSHA(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// record is the record a writer would make for the fixture, built by hand
// from the fixture and not by the checker.
func (f *fx) record() []byte {
	p := f.pins
	res := []string{fileSHA(f.a.Bytes), fileSHA(f.b.Bytes)}
	sort.Strings(res)
	r := Record{Schema: SchemaID, Family: Family, Backend: Backend, State: StateReady, Pair: p.Pair,
		ClaimsSHA256: p.ClaimsSHA256, ClaimID: p.ClaimID,
		Subjects: Subjects{ChartSHA256From: p.ChartSHA256From, ChartSHA256To: p.ChartSHA256To, DependencySetSHA256: p.DependencySetSHA256,
			NodeImageDigest: p.NodeImageDigest, ImageIDsFrom: []string{imgFrom}, ImageIDsTo: []string{imgTo}},
		ValuesSHA256: p.ValuesSHA256, SeedSHA256: p.SeedSHA256, Probes: append([]Probe{}, p.Probes...), ProbeListSHA256: p.ProbeListSHA256,
		Tooling: p.Tooling, Lines: []RecordLine{{Line: "1.32", ServerVersion: "v1.32.11"}},
		Runners: []string{runnerOne, runnerTwo}, Writer: p.Writer, ResultsSHA256: res,
		Stages:   Stages{Install: "installed", Ready: "ready", Seed: "accepted", Upgrade: "upgraded", After: "ready"},
		Fidelity: FixedBudget(), Scope: ScopeHop, Attempts: Attempts,
		TakenAt: []string{"2026-12-18T10:00:00Z", "2026-12-18T10:05:00Z"}}
	return seal(r)
}

func seal(r Record) []byte {
	d, err := ComputeDigest(r)
	if err != nil {
		panic(err)
	}
	r.RecordDigest = d
	b, err := CanonicalBytes(r)
	if err != nil {
		panic(err)
	}
	return b
}

// resign decodes record bytes, changes the record and seals it again.
func resign(t *testing.T, b []byte, fn func(*Record)) []byte {
	t.Helper()
	r, err := DecodeRecord(b)
	if err != nil {
		t.Fatalf("fixture record does not decode: %v", err)
	}
	fn(&r)
	return seal(r)
}
