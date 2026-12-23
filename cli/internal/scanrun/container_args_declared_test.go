// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import "testing"

// A result that rests on a workload the user declared says so.
func TestContainerArgsDeclaredWorkloadIsMarked(t *testing.T) {
	t.Parallel()
	option := []string{"--project-image", "thanos=registry.example.com/obs/metrics"}
	mirror := func(args ...string) argsObject { return argsOther(argsContainer("main", argsMirror, args...)) }
	run := func(docs ...argsObject) Result {
		return argsScan(t, "thanos", "0.41.0", "0.42.4", docs, option...)
	}
	passed := run(argsCleanStore(), mirror("store", "--data-dir=/a"))
	argsWant(t, passed.Report, "monitoring/other (declared)")
	if len(passed.Report.Passes) != 1 || passed.Report.Passes[0].DeclaredEvidence == "" {
		t.Fatalf("passes %+v", passed.Report.Passes)
	}
	blocked := run(mirror("store", argsThanosFlag))
	if len(blocked.Report.Findings) != 1 || blocked.Report.Findings[0].DeclaredEvidence == "" {
		t.Fatalf("findings %+v", blocked.Report.Findings)
	}
	// A blocker read in a recognised image does not rest on the declaration.
	own := run(argsWorkload("StatefulSet", "store", argsContainer("thanos", argsThanosImage, "store", argsThanosFlag)), mirror("store"))
	if len(own.Report.Findings) != 1 || own.Report.Findings[0].DeclaredEvidence != "" {
		t.Fatalf("findings %+v", own.Report.Findings)
	}
	plain := argsThanos(t, argsCleanStore())
	if len(plain.Report.Passes) != 1 || plain.Report.Passes[0].DeclaredEvidence != "" {
		t.Fatalf("passes %+v", plain.Report.Passes)
	}
}

// The answer says which recognised workloads were read.
func TestContainerArgsSaysWhatWasRead(t *testing.T) {
	t.Parallel()
	const names = ", for the workloads recognised as thanos: "
	argsWant(t, argsThanos(t, argsCleanStore()).Report, "read in all"+names+"monitoring/store")
	query := argsWorkload("Deployment", "query", argsContainer("thanos", argsThanosImage, "query", "--log.level=info"))
	argsWant(t, argsThanos(t, argsCleanStore(), query).Report, "read in 1 of 2"+names+"monitoring/query (not read), monitoring/store")
	argsWant(t, argsThanos(t, query).Report, "read in none"+names+"monitoring/query (not read)")
	// A workload with an init container of the project was not read in full.
	store := argsCleanStore()
	argsPodSpec(store)["initContainers"] = []any{argsContainer("init", argsThanosImage, "tools")}
	argsWant(t, argsThanos(t, store).Report, "read in none"+names+"monitoring/store (not read)")
}
