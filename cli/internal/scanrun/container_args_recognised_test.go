// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

func argsGapText(report scanreport.Report) string {
	var out []string
	for _, gap := range report.Gaps {
		out = append(out, gap.Detail+" | "+gap.Action)
	}
	return strings.Join(out, "\n")
}

func argsWant(t *testing.T, report scanreport.Report, parts ...string) {
	t.Helper()
	text := argsGapText(report)
	for _, part := range parts {
		if !strings.Contains(text, part) {
			t.Fatalf("no gap says %q:\n%s", part, text)
		}
	}
}

// Every answer names the workloads it is about.
func TestContainerArgsAnswerNamesTheRecognised(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"store", "--data-dir=/a"}, {"store", argsThanosFlag}, {"query", "--log.level=info"}} {
		result := argsThanos(t, argsWorkload("StatefulSet", "store", argsContainer("thanos", argsThanosImage, args...)))
		argsWant(t, result.Report, "for the workloads recognised as thanos: monitoring/store")
		if text := argsGapText(result.Report); strings.Contains(text, "not recognised:") {
			t.Fatalf("nothing is left unrecognised:\n%s", text)
		}
	}
}

// Containers of no known project are counted and the first ones named.
func TestContainerArgsCountsTheUnrecognised(t *testing.T) {
	t.Parallel()
	docs := []argsObject{argsCleanStore()}
	for _, name := range []string{"a", "b", "c", "d", "e"} {
		docs = append(docs, argsWorkload("Deployment", name, argsContainer("main", "example.com/web:1", "--token=hunter2-value")))
	}
	// An image the table names as another project is known.
	docs = append(docs, argsWorkload("Deployment", "keda", argsContainer("main", "ghcr.io/kedacore/keda:2.17.0", "--x=1")))
	result := argsThanos(t, docs...)
	argsWant(t, result.Report, "5 container(s) not recognised: monitoring/a (main), monitoring/b (main), monitoring/c (main)", "--project-image thanos=REPOSITORY")
	if len(result.Report.Passes) != 1 {
		t.Fatalf("passes %+v", result.Report.Passes)
	}
	raw, err := json.Marshal(result.Report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "hunter2") {
		t.Fatal("an args value is printed")
	}
	redacted := argsScan(t, "thanos", "0.41.0", "0.42.4", docs, "--redact")
	if text := argsGapText(redacted.Report); strings.Contains(text, "monitoring") || !strings.Contains(text, "5 container(s) not recognised: sha256:") {
		t.Fatalf("names under --redact:\n%s", text)
	}
}

func TestContainerArgsNothingRecognisedNamesTheOption(t *testing.T) {
	t.Parallel()
	result := argsThanos(t, argsOther(argsContainer("main", argsMirror, "store", "--data-dir=/a")))
	wantUndecided(t, result, argsThanosRule, "no supplied workload is recognised as thanos")
	argsWant(t, result.Report, "for the workloads recognised as thanos: none", "--project-image thanos=REPOSITORY", "1 container(s) not recognised: monitoring/other (main)")
}

// A tied image is read as the project's, at its own tag.
func TestContainerArgsProjectImage(t *testing.T) {
	t.Parallel()
	option := []string{"--project-image", "thanos=registry.example.com/obs/metrics"}
	scan := func(container argsObject) Result {
		return argsScan(t, "thanos", "0.41.0", "0.42.4", []argsObject{argsOther(container)}, option...)
	}
	// Read on the declaration alone, a clean image passes nothing.
	clean := scan(argsContainer("main", argsMirror, "store", "--data-dir=/a"))
	wantUndecided(t, clean, argsThanosRule, "no rule passes on a declaration alone")
	argsWant(t, clean.Report, "for the workloads recognised as thanos: monitoring/other")
	wantBlocked(t, scan(argsContainer("main", argsMirror, "store", argsThanosFlag)), argsThanosRule)
	wantUndecided(t, scan(argsContainer("main", "registry.example.com/obs/metrics:v0.41.0", "store", argsThanosFlag)), argsThanosRule, "target version")
	digest := "registry.example.com/obs/metrics@sha256:0000000000000000000000000000000000000000000000000000000000000000"
	wantUndecided(t, scan(argsContainer("main", digest, "store")), argsThanosRule, "target version")
	// Tied to another component: known, and still not the project's.
	other := argsScan(t, "thanos", "0.41.0", "0.42.4", []argsObject{argsCleanStore(), argsOther(argsContainer("main", argsMirror, "serve"))},
		"--project-image", "prometheus=registry.example.com/obs/metrics")
	wantPass(t, other, argsThanosRule)
	if text := argsGapText(other.Report); strings.Contains(text, "not recognised:") {
		t.Fatalf("a tied image is counted:\n%s", text)
	}
}
