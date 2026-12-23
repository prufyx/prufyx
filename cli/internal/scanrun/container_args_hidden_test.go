// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

func argsPodSpec(doc argsObject) argsObject {
	return doc["spec"].(argsObject)["template"].(argsObject)["spec"].(argsObject)
}

// A project container in an init container list, native sidecars included, is
// not read, so the rule does not pass.
func TestContainerArgsInitContainerRefusesPass(t *testing.T) {
	t.Parallel()
	clean := func() argsObject {
		return argsWorkload("StatefulSet", "store", argsContainer("thanos", argsThanosImage, "store", "--data-dir=/a"))
	}
	hidden := argsContainer("side", argsThanosImage, "store", argsThanosFlag)
	sidecar := with(argsContainer("side", argsThanosImage, "store", argsThanosFlag), "restartPolicy", "Always")
	for _, kind := range []string{"Deployment", "StatefulSet", "DaemonSet"} {
		for _, init := range []argsObject{hidden, sidecar} {
			doc := argsWorkload(kind, "web", argsContainer("web", "example.com/web:1.0.0", "serve"))
			argsPodSpec(doc)["initContainers"] = []any{init}
			wantUndecided(t, argsThanos(t, clean(), doc), argsThanosRule, "init container")
		}
	}
	pod := argsObject{"apiVersion": "v1", "kind": "Pod", "metadata": argsObject{"name": "p", "namespace": "monitoring"},
		"spec": argsObject{"initContainers": []any{sidecar}, "containers": []any{}}}
	wantUndecided(t, argsThanos(t, clean(), pod), argsThanosRule, "init container")
	cron := argsObject{"apiVersion": "batch/v1", "kind": "CronJob", "metadata": argsObject{"name": "c", "namespace": "monitoring"},
		"spec": argsObject{"jobTemplate": argsObject{"spec": argsObject{"template": argsObject{"spec": argsObject{"initContainers": []any{hidden}}}}}}}
	wantUndecided(t, argsThanos(t, clean(), cron), argsThanosRule, "init container")
}

// A container that neither its image nor its name ties to the project, but
// whose program or args do, stops the pass and blocks nothing.
func TestContainerArgsUnmatchedSignRefusesPass(t *testing.T) {
	t.Parallel()
	store := argsWorkload("StatefulSet", "store", argsContainer("thanos", argsThanosImage, "store", "--data-dir=/a"))
	const mirror = "registry.example.com/obs/metrics:v0.42.4"
	byProgram := argsWorkload("StatefulSet", "other", with(argsContainer("main", mirror, "store"), "command", []any{"/usr/local/bin/thanos"}))
	wantUndecided(t, argsThanos(t, store, byProgram), argsThanosRule, "looks like")
	byArgs := argsWorkload("StatefulSet", "other", argsContainer("main", mirror, "store", argsThanosFlag))
	wantUndecided(t, argsThanos(t, store, byArgs), argsThanosRule, "looks like")
	// Alone, it is still no blocker.
	wantUndecided(t, argsThanos(t, byArgs), argsThanosRule, "looks like")
	beside := argsWorkload("StatefulSet", "other",
		argsContainer("thanos", argsThanosImage, "store", "--data-dir=/a"),
		argsContainer("main", mirror, "store", argsThanosFlag))
	wantUndecided(t, argsThanos(t, beside), argsThanosRule, "looks like")

	clean := argsWorkload("Deployment", "querier", argsContainer("cortex", argsCortexImage, "-target=querier"))
	renamed := argsWorkload("Deployment", "other", argsContainer("main", "registry.example.com/obs/metrics:v1.21.1", argsCortexFlag))
	wantUndecided(t, argsCortex(t, clean, renamed), argsCortexRule, "looks like")
	// An unrelated container changes nothing.
	web := argsWorkload("Deployment", "web", argsContainer("web", "example.com/web:1.0.0", "--port=80"))
	wantPass(t, argsCortex(t, clean, web), argsCortexRule)
}

// Nothing read and nothing decided is NO_DATA, not PARTIAL.
func TestContainerArgsNothingReadIsNoData(t *testing.T) {
	t.Parallel()
	web := argsWorkload("Deployment", "web", argsContainer("web", "example.com/web:1.0.0", "serve"))
	for _, result := range []Result{
		argsCortex(t, web),
		argsCortex(t, argsWorkload("Deployment", "querier", argsContainer("cortex", "quay.io/cortexproject/cortex:v1.17.2", "-a=b"))),
	} {
		for _, path := range result.Report.Paths {
			for _, hop := range path.Hops {
				if hop.Status != scanreport.HopNoData {
					t.Fatalf("hops %+v", path.Hops)
				}
			}
		}
	}
	doc := argsWorkload("StatefulSet", "store", argsContainer("thanos", "quay.io/thanos/thanos:v0.42.0", "store"))
	report := argsScan(t, "thanos", "0.41.0", "0.42.0", []argsObject{doc}).Report
	if len(report.Paths) != 1 || report.Paths[0].Hops[0].Status != scanreport.HopNoData {
		t.Fatalf("paths %+v", report.Paths)
	}
}

type argsExtraRule struct {
	Knowledge
	rule cncfcheck.ScanRule
}

func (k argsExtraRule) Rules(project string) []cncfcheck.ScanRule {
	rules := k.Knowledge.Rules(project)
	if project == k.rule.Project {
		rules = append(rules, k.rule)
	}
	return rules
}

// A rule for a --from the reader has not reviewed says so: literal args would
// not help.
func TestContainerArgsUnreviewedFromSaysSo(t *testing.T) {
	t.Parallel()
	const id = "cortex.test.unreviewed-from"
	rule, err := cncfcheck.NewScanRule("cortex", "Synthetic test-only rule. Never published.", json.RawMessage(
		`{"id":"`+id+`","operator":"forbid_predicate_value","subject":{"component":"pkg:github/cortexproject/cortex","from":"1.15.0","to":"1.21.1"},`+
			`"condition":{"side":"proposed","component":"pkg:github/cortexproject/cortex","factId":"component.cortex.removed_at_modifier_flag_present","boolValue":true},`+
			`"evidence":{"state":"active","reviewedAt":"2026-11-18T08:59:00Z","validUntil":"2027-02-04T08:59:00Z"}}`))
	if err != nil {
		t.Fatal(err)
	}
	doc := argsWorkload("Deployment", "querier", argsContainer("cortex", argsCortexImage, "-target=querier"))
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	_, paths := files(t, map[string]string{"w.json": string(raw)})
	result := mustScan(t, argsExtraRule{newKnowledge(t, knowledgeOptions{}), rule},
		append(paths, "--now", testNow, "--from", "cortex=1.15.0", "--to", "cortex=1.21.1")...)
	wantUndecided(t, result, id, "--from")
}
