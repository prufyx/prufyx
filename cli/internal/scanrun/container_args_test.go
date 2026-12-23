// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const (
	argsCortexImage = "quay.io/cortexproject/cortex:v1.21.1"
	argsThanosImage = "quay.io/thanos/thanos:v0.42.4"
	argsCortexRule  = "cortex.querier-at-modifier-flag-removed.1-21"
	argsThanosRule  = "thanos.receive-store-flags-target-argv.0-41-0-to-0-42-4"
	argsCortexFlag  = "-querier.at-modifier-enabled=true"
	argsThanosFlag  = "--debug.advertise-compatibility-label=true"
)

type argsObject = map[string]any

func argsContainer(name, image string, args ...string) argsObject {
	list := []any{}
	for _, a := range args {
		list = append(list, a)
	}
	return argsObject{"name": name, "image": image, "args": list}
}

func with(container argsObject, key string, value any) argsObject {
	container[key] = value
	return container
}

func argsWorkload(kind, name string, containers ...argsObject) argsObject {
	list := []any{}
	for _, c := range containers {
		list = append(list, c)
	}
	return argsObject{
		"apiVersion": "apps/v1", "kind": kind,
		"metadata": argsObject{"name": name, "namespace": "monitoring"},
		"spec":     argsObject{"template": argsObject{"spec": argsObject{"containers": list}}},
	}
}

func argsScan(t *testing.T, component, from, to string, docs []argsObject, extra ...string) Result {
	t.Helper()
	contents := map[string]string{}
	for i, doc := range docs {
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		contents[fmt.Sprintf("w%d.json", i)] = string(raw)
	}
	_, paths := files(t, contents)
	line := append(append([]string{}, paths...), "--now", testNow, "--from", component+"="+from, "--to", component+"="+to)
	return mustScan(t, newKnowledge(t, knowledgeOptions{}), append(line, extra...)...)
}

func argsCortex(t *testing.T, docs ...argsObject) Result {
	t.Helper()
	return argsScan(t, "cortex", "1.17.2", "1.21.1", docs)
}

func argsThanos(t *testing.T, docs ...argsObject) Result {
	t.Helper()
	return argsScan(t, "thanos", "0.41.0", "0.42.4", docs)
}

func wantBlocked(t *testing.T, result Result, rule string) {
	t.Helper()
	report := result.Report
	if result.Exit != scanreport.ExitBlocked || len(report.Findings) != 1 || report.Findings[0].RuleID != rule || len(report.Passes) != 0 {
		t.Fatalf("exit %d findings %+v passes %+v gaps %+v", result.Exit, report.Findings, report.Passes, report.Gaps)
	}
	if len(report.Findings[0].Locations) == 0 {
		t.Fatalf("finding without a location: %+v", report.Findings[0])
	}
}

func wantPass(t *testing.T, result Result, rule string) {
	t.Helper()
	report := result.Report
	// The rule passes; the upgrade as a whole never does.
	if result.Exit != scanreport.ExitUnknown || len(report.Findings) != 0 || len(report.Passes) != 1 || report.Passes[0].RuleID != rule {
		t.Fatalf("exit %d findings %+v passes %+v gaps %+v", result.Exit, report.Findings, report.Passes, report.Gaps)
	}
	// A jump through several minor lines keeps its hops, none of them covered,
	// and the result belongs to the whole upgrade; one hop is partial.
	if len(report.Paths) != 1 || len(report.Paths[0].Hops) == 0 {
		t.Fatalf("paths %+v", report.Paths)
	}
	hops := report.Paths[0].Hops
	for _, hop := range hops {
		if hop.Status == scanreport.HopCovered || hop.Status == scanreport.HopBlocked {
			t.Fatalf("hops %+v", hops)
		}
	}
	whole := report.Passes[0].Hop.WholeUpgrade
	if whole != (len(hops) > 1) || !whole && hops[0].Status != scanreport.HopPartial {
		t.Fatalf("pass %+v on hops %+v", report.Passes[0], hops)
	}
	found := false
	for _, gap := range report.Gaps {
		found = found || gap.Reason == scanreport.ReasonComponentNotCovered && strings.Contains(gap.Detail, "only")
	}
	if !found {
		t.Fatalf("no gap says what is left unchecked: %+v", report.Gaps)
	}
}

func wantUndecided(t *testing.T, result Result, rule, why string) {
	t.Helper()
	report := result.Report
	if result.Exit != scanreport.ExitUnknown || len(report.Findings) != 0 || len(report.Passes) != 0 {
		t.Fatalf("exit %d findings %+v passes %+v", result.Exit, report.Findings, report.Passes)
	}
	for _, gap := range report.Gaps {
		if gap.Reason == scanreport.ReasonRuleNotDecided && strings.Contains(gap.Detail, rule) && strings.Contains(gap.Detail, why) {
			return
		}
	}
	t.Fatalf("no gap for %s saying %q: %+v", rule, why, report.Gaps)
}

func TestContainerArgsFlagPresentBlocks(t *testing.T) {
	t.Parallel()
	wantBlocked(t, argsCortex(t, argsWorkload("Deployment", "querier", argsContainer("cortex", argsCortexImage, "-target=querier", argsCortexFlag))), argsCortexRule)
	wantBlocked(t, argsThanos(t, argsWorkload("StatefulSet", "store", argsContainer("thanos", argsThanosImage, "store", argsThanosFlag))), argsThanosRule)
}

func TestContainerArgsFlagAbsentPassesTheRuleOnly(t *testing.T) {
	t.Parallel()
	wantPass(t, argsCortex(t, argsWorkload("Deployment", "querier", argsContainer("cortex", argsCortexImage, "-target=querier"))), argsCortexRule)
	wantPass(t, argsThanos(t, argsWorkload("StatefulSet", "store", argsContainer("thanos", argsThanosImage, "store", "--data-dir=/var/thanos"))), argsThanosRule)
}

// The container is found by its image, whatever its name.
func TestContainerArgsFoundByImage(t *testing.T) {
	t.Parallel()
	docs := argsWorkload("StatefulSet", "store",
		argsContainer("thanos-store", argsThanosImage, "store", argsThanosFlag),
		argsContainer("proxy", "example.com/other/proxy:1.0.0", "serve"))
	wantBlocked(t, argsThanos(t, docs), argsThanosRule)
}

func TestContainerArgsImageDoesNotAgree(t *testing.T) {
	t.Parallel()
	for _, image := range []string{"quay.io/cortexproject/cortex:v1.17.2", "quay.io/cortexproject/cortex:latest"} {
		doc := argsWorkload("Deployment", "querier", argsContainer("cortex", image, argsCortexFlag))
		wantUndecided(t, argsCortex(t, doc), argsCortexRule, "target version")
	}
	// A mirror of the right tag is not an image prepare admits.
	doc := argsWorkload("Deployment", "querier", argsContainer("cortex", "registry.example.com/mirror/cortex:v1.21.1", argsCortexFlag))
	wantUndecided(t, argsCortex(t, doc), argsCortexRule, "prepare reads")
	// Another product under the container name is not read.
	doc = argsWorkload("Deployment", "querier", argsContainer("cortex", "example.com/other/app:1.21.1", "-x=y"))
	wantUndecided(t, argsCortex(t, doc), argsCortexRule, "prepare reads")
}

func TestContainerArgsTwoMatchingContainers(t *testing.T) {
	t.Parallel()
	doc := argsWorkload("StatefulSet", "store",
		argsContainer("thanos", argsThanosImage, "store", "--data-dir=/a"),
		argsContainer("thanos-second", argsThanosImage, "store", argsThanosFlag))
	wantUndecided(t, argsThanos(t, doc), argsThanosRule, "two containers")
}

func TestContainerArgsNotLiteral(t *testing.T) {
	t.Parallel()
	variable := argsWorkload("Deployment", "querier", with(argsContainer("cortex", argsCortexImage, "-target=$(TARGET)"), "env", []any{argsObject{"name": "TARGET", "value": "querier"}}))
	wantUndecided(t, argsCortex(t, variable), argsCortexRule, "variable")
	shell := argsWorkload("Deployment", "querier", with(argsContainer("cortex", argsCortexImage, "-c", "/bin/cortex -target=querier"), "command", []any{"/bin/sh"}))
	wantUndecided(t, argsCortex(t, shell), argsCortexRule, "shell")
	secretKey := argsWorkload("Deployment", "querier", with(argsContainer("cortex", argsCortexImage, "-s3.secret=$(KEY)"), "env",
		[]any{argsObject{"name": "KEY", "valueFrom": argsObject{"secretKeyRef": argsObject{"name": "s3", "key": "key"}}}}))
	wantUndecided(t, argsCortex(t, secretKey), argsCortexRule, "Secret")
	envFrom := argsWorkload("Deployment", "querier", with(argsContainer("cortex", argsCortexImage, "$(EXTRA_ARGS)"), "envFrom",
		[]any{argsObject{"secretRef": argsObject{"name": "s3"}}}))
	wantUndecided(t, argsCortex(t, envFrom), argsCortexRule, "Secret")
}

// A Secret environment that no argument refers to does not change the argv.
func TestContainerArgsLiteralBesideSecretEnvironment(t *testing.T) {
	t.Parallel()
	doc := argsWorkload("Deployment", "querier", with(argsContainer("cortex", argsCortexImage, "-target=querier"), "envFrom",
		[]any{argsObject{"secretRef": argsObject{"name": "s3"}}}))
	wantPass(t, argsCortex(t, doc), argsCortexRule)
}

func TestContainerArgsCommandOmitted(t *testing.T) {
	t.Parallel()
	// Omitted command: read for cortex and the 0.42.4 routes, as prepare does.
	wantPass(t, argsCortex(t, argsWorkload("Deployment", "querier", argsContainer("cortex", argsCortexImage, "-target=querier"))), argsCortexRule)
	// The 0.42.0 route requires command ["thanos"].
	rule := "thanos.receive-store-flags-removed.0-42"
	omitted := argsWorkload("StatefulSet", "store", argsContainer("thanos", "quay.io/thanos/thanos:v0.42.0", "store", argsThanosFlag))
	wantUndecided(t, argsScan(t, "thanos", "0.41.0", "0.42.0", []argsObject{omitted}), rule, "prepare reads")
	explicit := argsWorkload("StatefulSet", "store", with(argsContainer("thanos", "quay.io/thanos/thanos:v0.42.0", "store", argsThanosFlag), "command", []any{"thanos"}))
	wantBlocked(t, argsScan(t, "thanos", "0.41.0", "0.42.0", []argsObject{explicit}), rule)
	// No args at all is not an empty argv.
	bare := argsWorkload("Deployment", "querier", argsObject{"name": "cortex", "image": argsCortexImage})
	wantUndecided(t, argsCortex(t, bare), argsCortexRule, "prepare reads")
}

func TestContainerArgsNeedNamespace(t *testing.T) {
	t.Parallel()
	doc := argsWorkload("Deployment", "querier", argsContainer("cortex", argsCortexImage, "-target=querier"))
	delete(doc["metadata"].(argsObject), "namespace")
	wantUndecided(t, argsCortex(t, doc), argsCortexRule, "namespace")
}

func TestContainerArgsNoContainer(t *testing.T) {
	t.Parallel()
	doc := argsWorkload("Deployment", "web", argsContainer("web", "example.com/web:1.0.0", "serve"))
	wantUndecided(t, argsCortex(t, doc), argsCortexRule, "no supplied workload")
}

// Every workload of the project must be read before the rule passes.
func TestContainerArgsSeveralWorkloads(t *testing.T) {
	t.Parallel()
	store := argsWorkload("StatefulSet", "store", argsContainer("thanos", argsThanosImage, "store", "--data-dir=/a"))
	receive := argsWorkload("StatefulSet", "receive", argsContainer("thanos", argsThanosImage, "receive", "--tsdb.path=/a"))
	wantPass(t, argsThanos(t, store, receive), argsThanosRule)

	query := argsWorkload("Deployment", "query", argsContainer("thanos", argsThanosImage, "query", "--log.level=info"))
	wantUndecided(t, argsThanos(t, store, query), argsThanosRule, "prepare reads")

	job := argsObject{"apiVersion": "batch/v1", "kind": "Job", "metadata": argsObject{"name": "once", "namespace": "monitoring"},
		"spec": argsObject{"template": argsObject{"spec": argsObject{"containers": []any{argsContainer("thanos", argsThanosImage, "store")}}}}}
	wantUndecided(t, argsThanos(t, store, job), argsThanosRule, "workload kind")
	custom := argsObject{"apiVersion": "example.com/v1", "kind": "Ruler", "metadata": argsObject{"name": "r", "namespace": "monitoring"},
		"spec": argsObject{"image": argsThanosImage}}
	wantUndecided(t, argsThanos(t, store, custom), argsThanosRule, "workload kind")

	bad := argsWorkload("StatefulSet", "receive", argsContainer("thanos", argsThanosImage, "receive", "--shipper.ignore-unequal-block-size"))
	wantBlocked(t, argsThanos(t, query, store, bad), argsThanosRule)
}

// A document scan cannot read may hold the flag: no pass, but a read blocker
// still blocks.
func TestContainerArgsUnreadDocument(t *testing.T) {
	t.Parallel()
	clean := argsWorkload("Deployment", "querier", argsContainer("cortex", argsCortexImage, "-target=querier"))
	other := argsObject{"not": "a Kubernetes object"}
	wantUndecided(t, argsCortex(t, clean, other), argsCortexRule, "could not be read")
	page := argsObject{"apiVersion": "v1", "kind": "List", "metadata": argsObject{"continue": "abc"}, "items": []any{clean}}
	wantUndecided(t, argsCortex(t, page), argsCortexRule, "could not be read")
	blocked := argsWorkload("Deployment", "querier", argsContainer("cortex", argsCortexImage, argsCortexFlag))
	wantBlocked(t, argsCortex(t, blocked, other), argsCortexRule)
}

// The rules that read the current argv have no current-side render in scan.
func TestContainerArgsCurrentSideRulesStayUnknown(t *testing.T) {
	t.Parallel()
	doc := argsWorkload("Deployment", "querier", argsContainer("cortex", "quay.io/cortexproject/cortex:v1.8.1", "-store.max-look-back-period=1h"))
	result := argsScan(t, "cortex", "1.8.1", "1.9.0", []argsObject{doc})
	wantUndecided(t, result, "cortex.relnotes.flag-removed.store-max-look-back-period.1-9", "current-side")
	wantUndecided(t, result, "cortex.relnotes.flag-removed.querier-compress-http-responses.1-9", "current-side")
	store := argsWorkload("StatefulSet", "store", argsContainer("thanos", "quay.io/thanos/thanos:v0.32.5", "store", "--log.request.decision=x"))
	wantUndecided(t, argsScan(t, "thanos", "0.32.5", "0.33.0", []argsObject{store}), "thanos.relnotes.flag-removed.log-request-decision.0-33", "current-side")
}

func TestContainerArgsTrustPolicy(t *testing.T) {
	t.Parallel()
	doc := argsWorkload("Deployment", "querier", argsContainer("cortex", argsCortexImage, argsCortexFlag))
	result := argsScan(t, "cortex", "1.17.2", "1.21.1", []argsObject{doc}, "--require-basis", "mechanical")
	wantUndecided(t, result, argsCortexRule, "--require-basis")
}

// A pair no rule names is answered as before.
func TestContainerArgsUnreviewedPairUnchanged(t *testing.T) {
	t.Parallel()
	doc := argsWorkload("Deployment", "querier", argsContainer("cortex", argsCortexImage, argsCortexFlag))
	report := argsScan(t, "cortex", "1.21.0", "1.21.1", []argsObject{doc}).Report
	if len(report.Findings) != 0 || len(report.Passes) != 0 {
		t.Fatalf("findings %+v passes %+v", report.Findings, report.Passes)
	}
	for _, gap := range report.Gaps {
		if strings.Contains(gap.Detail, "cortex.querier") {
			t.Fatalf("a rule of another pair is named: %+v", gap)
		}
	}
}
