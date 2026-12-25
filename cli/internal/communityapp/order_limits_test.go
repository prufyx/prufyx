// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/projectcheck"
)

const orderNow = "2026-12-24T12:00:00Z"

// orderBatch writes a one-item batch plan for the pair, with every fact the
// rules of exactly that pair read, each with the value that does not block.
func orderBatch(t *testing.T, project, from, to string) (plan, root string) {
	t.Helper()
	raw, err := projectcheck.EmbeddedRulePack()
	if err != nil {
		t.Fatal(err)
	}
	var pack struct {
		Entries []struct {
			Project string
			Rule    struct {
				Subject   struct{ From, To string }
				Condition *struct {
					Side, FactID string
					BoolValue    bool
				}
				AppliesWhen []struct {
					Side, FactID string
					BoolValue    bool
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &pack); err != nil {
		t.Fatal(err)
	}
	values := map[string]map[string]bool{"current": {}, "proposed": {}}
	for _, e := range pack.Entries {
		if e.Project != project || e.Rule.Subject.From != from || e.Rule.Subject.To != to {
			continue
		}
		if c := e.Rule.Condition; c != nil {
			values[c.Side][c.FactID] = !c.BoolValue
		}
		for _, guard := range e.Rule.AppliesWhen {
			values[guard.Side][guard.FactID] = guard.BoolValue
		}
	}
	component, err := projectcheck.Component(project)
	if err != nil {
		t.Fatal(err)
	}
	side := func(name, version string) string {
		var facts []string
		for id, value := range values[name] {
			facts = append(facts, fmt.Sprintf(`{"id":%q,"state":"declared","boolValue":%t}`, id, value))
		}
		sort.Strings(facts)
		return fmt.Sprintf(`{"components":[{"component":%q,"version":%q,"facts":[%s]}]}`, component, version, strings.Join(facts, ","))
	}
	root, err = filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	input := fmt.Sprintf(`{"schema":"prufyx.io/operator-declared-constraint-input/v1alpha1","authority":"OPERATOR_DECLARED_MINIMIZED","current":%s,"proposed":%s}`, side("current", from), side("proposed", to))
	document := fmt.Sprintf(`{"schema":"prufyx.io/batch-check-plan/v1alpha1","authority":"OPERATOR_DECLARED_LOCAL_CANONICAL_INPUTS","knowledge":{"mode":"embedded_only"},"items":[{"id":"step","kind":"community_project","project":%q,"from":%q,"to":%q,"inputPath":"input.json"}]}`, project, from, to)
	plan = filepath.Join(root, "plan.json")
	for path, content := range map[string]string{filepath.Join(root, "input.json"): input, plan: document} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return plan, root
}

func orderRun(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	exit := Run(t.Context(), floorNowArgs(args), &stdout, &stderr, "test")
	return exit, stdout.String()
}

// The default human output of check batch names the limit and its source.
func TestOrderLimitBatchHumanOutput(t *testing.T) {
	for _, c := range []struct{ project, from, to, sentence, source string }{
		{"ceph", "15.2.17", "20.2.4", "upstream's steps to 20.2 start at 18.2.0 or later", "tentacle.rst#L1815"},
		{"ceph", "17.2.7", "18.2.0", "18.2.0 was published before 17.2.7", "tentacle.rst#L15"},
		{"mariadb-operator", "25.8.4", "25.10.4", "no skipping below 26.0.0", "UPGRADE_25.10.0.md#L6"},
		// No rule matches this pair: the sentence still shows.
		{"ceph", "15.2.17", "20.2.3", "start at 18.2.0 or later", "tentacle.rst#L1815"},
	} {
		plan, root := orderBatch(t, c.project, c.from, c.to)
		exit, out := orderRun(t, "check", "batch", "--plan", plan, "--root", root, "--now", orderNow)
		if exit != ExitUnknown || !strings.Contains(out, "upgrade order limit: ") || !strings.Contains(out, c.sentence) || !strings.Contains(out, c.source) {
			t.Errorf("%s %s -> %s: exit %d\n%s", c.project, c.from, c.to, exit, out)
		}
	}
}

// The default human output of check project names the limit and its source,
// and never lists the pair as one that is merely reviewed or not.
func TestOrderLimitProjectHumanOutput(t *testing.T) {
	for _, c := range []struct{ from, sentence string }{
		{"17.2.7", "18.2.0 was published before 17.2.7"},
		{"17.2.8", "upstream supports the latest 18.2 release only"},
	} {
		path := writePrivateProjectFixture(t, `{"id":7,"osd_objectstore":"bluestore"}`)
		exit, out := orderRun(t, "check", "project", "--project", "ceph", "--selected-osd-metadata", path, "--selected-osd-id", "7", "--from", c.from, "--to", "18.2.0", "--selected-osd-metadata-complete", "--now", "2026-09-11T21:00:00Z")
		if exit != ExitUnknown || !strings.Contains(out, "upgrade order limit: ") || !strings.Contains(out, c.sentence) || !strings.Contains(out, "tentacle.rst#L15") {
			t.Errorf("%s: exit %d\n%s", c.from, exit, out)
		}
	}
}

// Ceph 19.2 and 18.2 through check project: a step from below the named
// release is UNKNOWN and names the limit, an allowed step is UNKNOWN without it.
func TestOrderLimitCephLineFloorsThroughTheProgram(t *testing.T) {
	path := writePrivateProjectFixture(t, `{"id":7,"osd_objectstore":"bluestore"}`)
	for _, c := range []struct {
		from, to, sentence, source string
	}{
		{"16.2.15", "19.2.3", "upstream's steps to 19.2 start at 17.2.0 or later", "squid.rst#L2219"},
		{"17.2.7", "19.2.3", "", ""},
		{"15.2.17", "18.2.0", "upstream's steps to 18.2 start at 17.2.0 or later", "reef.rst#L25"},
		{"16.2.15", "18.2.8", "upstream's steps to 18.2 start at 17.2.0 or later", "reef.rst#L25"},
		{"17.2.9", "18.2.8", "", ""},
	} {
		exit, out := orderRun(t, "check", "project", "--project", "ceph", "--selected-osd-metadata", path, "--selected-osd-id", "7", "--from", c.from, "--to", c.to, "--selected-osd-metadata-complete", "--now", "2026-09-11T21:00:00Z")
		limited := strings.Contains(out, "upgrade order limit: ")
		if exit != ExitUnknown || limited != (c.sentence != "") || !strings.Contains(out, c.sentence) || !strings.Contains(out, c.source) {
			t.Errorf("%s -> %s: exit %d\n%s", c.from, c.to, exit, out)
		}
	}
}

// Contour 1.24 through scan: the same two answers.
func TestOrderLimitContourLineFloorThroughTheProgram(t *testing.T) {
	file := filepath.Join(t.TempDir(), "settings.yaml")
	if err := os.WriteFile(file, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		from    string
		limited bool
	}{{"1.23.1", true}, {"1.23.2", false}} {
		exit, out := orderRun(t, "scan", file, "--from", "contour="+c.from, "--to", "contour=1.24.0", "--resource-scope-complete", "--now", orderNow)
		limited := strings.Contains(out, "upgrade order limit: ")
		if exit != ExitUnknown || limited != c.limited || (c.limited && !strings.Contains(out, "upgrading.md#L121")) {
			t.Errorf("%s: exit %d\n%s", c.from, exit, out)
		}
	}
}

func TestOrderLimitChainHopText(t *testing.T) {
	var out strings.Builder
	hop := cncfcheck.ChainHop{From: "1.0.0", To: "2.0.0", Verdict: cncfcheck.ChainUnknown, Decided: 1}
	hop.Report.Check.Claims = []constraintengine.Claim{{RuleID: "a.b", Status: "UNKNOWN", ReasonCode: "RULE_TRANSITION_NOT_REVIEWED", NextAction: "upgrade order limit: example; source: https://example.invalid/x#L1"}}
	writeChainHop(&out, "end-to-end", hop, false)
	if !strings.Contains(out.String(), "upgrade order limit: example; source: https://example.invalid/x#L1") {
		t.Fatal(out.String())
	}
}

// The oracle's static check names 13 rules and 3 line reviews that can PASS a
// step upstream does not allow. Each gets its own run of the program here, and
// none may end in a PASS. Run with -v to see every command.
func TestOrderLimitStaticRowsThroughTheProgram(t *testing.T) {
	const ceph, mariadb = "ceph.selected-osd-filestore.", "mariadb-operator.removed-field-"
	for _, c := range []struct{ rule, project, from, to string }{
		{ceph + "15-2-17-to-20-2-4", "ceph", "15.2.17", "20.2.4"},
		{ceph + "16-2-15-to-20-2-4", "ceph", "16.2.15", "20.2.4"},
		{ceph + "17-2-9-to-20-2-4", "ceph", "17.2.9", "20.2.4"},
		{ceph + "17-2-to-18-2", "ceph", "17.2.7", "18.2.0"},
		{mariadb + "embedded-max-scale.25-8-4-to-25-10-4", "mariadb-operator", "25.8.4", "25.10.4"},
		{mariadb + "galera-primary-automatic-failover.25-8-4-to-25-10-4", "mariadb-operator", "25.8.4", "25.10.4"},
		{mariadb + "replication-primary-automatic-failover-delay.25-8-4-to-25-10-4", "mariadb-operator", "25.8.4", "25.10.4"},
		{mariadb + "replication-primary-automatic-failover.25-8-4-to-25-10-4", "mariadb-operator", "25.8.4", "25.10.4"},
		{mariadb + "replication-probes-enabled.25-8-4-to-25-10-4", "mariadb-operator", "25.8.4", "25.10.4"},
		{mariadb + "replication-replica-connection-retries.25-8-4-to-25-10-4", "mariadb-operator", "25.8.4", "25.10.4"},
		{mariadb + "replication-replica-connection-timeout.25-8-4-to-25-10-4", "mariadb-operator", "25.8.4", "25.10.4"},
		{mariadb + "replication-replica-wait-point.25-8-4-to-25-10-4", "mariadb-operator", "25.8.4", "25.10.4"},
		{"mariadb-operator.sync-binlog-retyped-integer.0-38-1-to-25-0-0", "mariadb-operator", "0.38.1", "25.0.0"},
	} {
		plan, root := orderBatch(t, c.project, c.from, c.to)
		exit, out := orderRun(t, "check", "batch", "--plan", plan, "--root", root, "--now", orderNow, "--format", "json")
		var report struct {
			Items []struct {
				Report struct {
					Check struct {
						Claims []constraintengine.Claim
					}
				}
			}
		}
		if err := json.Unmarshal([]byte(out), &report); err != nil || len(report.Items) != 1 {
			t.Fatalf("%s: %v %s", c.rule, err, out)
		}
		status := ""
		for _, claim := range report.Items[0].Report.Check.Claims {
			if claim.RuleID == c.rule {
				status = claim.Status
			}
		}
		t.Logf("ROW %s: check batch %s %s -> %s: exit %d, claim %s", c.rule, c.project, c.from, c.to, exit, status)
		if exit != ExitUnknown || status != "UNKNOWN" {
			t.Errorf("%s: exit %d claim %q", c.rule, exit, status)
		}
	}
	// The line reviews are read by scan only.
	dir := t.TempDir()
	file := filepath.Join(dir, "settings.yaml")
	if err := os.WriteFile(file, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: settings\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ line, from, to string }{{"0.35", "0.34.0", "0.35.1"}, {"0.36", "0.35.0", "0.36.0"}, {"0.38", "0.37.0", "0.38.0"}} {
		exit, out := orderRun(t, "scan", file, "--from", "mariadb-operator="+c.from, "--to", "mariadb-operator="+c.to, "--resource-scope-complete", "--now", orderNow)
		t.Logf("ROW line review %s: scan --from mariadb-operator=%s --to mariadb-operator=%s: exit %d", c.line, c.from, c.to, exit)
		if exit != ExitUnknown || !strings.Contains(out, "upgrade order limit: ") || strings.Contains(out, "PASS within") {
			t.Errorf("line %s: exit %d\n%s", c.line, exit, out)
		}
	}
	// Control: an allowed step of the same line shows that PASS, so its
	// absence above is the limit's doing.
	exit, out := orderRun(t, "scan", file, "--from", "mariadb-operator=0.34.0", "--to", "mariadb-operator=0.35.0", "--resource-scope-complete", "--now", orderNow)
	if exit != ExitUnknown || !strings.Contains(out, "PASS within") || strings.Contains(out, "upgrade order limit: ") {
		t.Errorf("allowed line step: exit %d\n%s", exit, out)
	}
}
