// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// Every container of an upstream component image is held against the refusals
// seen on two machines, whatever changes in the step.

const schedulerRule = "rule " + removedSchedulerRule

// initScheduler is a Deployment whose init container runs kube-scheduler with
// the option, beside a program no rule knows at tag.
func initScheduler(tag, release string, options ...string) string {
	return deployment("registry.example.com/app:"+tag) + `      initContainers:
      - name: prepare
        image: ` + upstreamImage("kube-scheduler", release) + `
        ` + command(append([]string{"kube-scheduler"}, options...)...) + "\n"
}

func TestCompareEveryContainerAgainstSeenRefusals(t *testing.T) {
	switchCompare(t)
	set := removedSchedulerOption + "=x"
	literal := "env: [{name: EXTRA, value: '" + set + "'}]"
	gates := "env: [{name: GATES, value: 'BalanceAttachedNodeVolumes=true'}]"
	for name, test := range map[string]struct{ old, next, want string }{
		"option added, image unchanged":     {scheduler("1.22.0"), scheduler("1.22.0", set), schedulerRule},
		"option added in an image bump":     {scheduler("1.21.14"), scheduler("1.22.0", set), schedulerRule},
		"release already past the removal":  {scheduler("1.22.0", set), scheduler("1.23.0", set), schedulerRule},
		"init container":                    {initScheduler("1", "1.21.14", set), initScheduler("2", "1.22.0", set), schedulerRule},
		"new container":                     {deployment("registry.example.com/app:1"), initScheduler("1", "1.22.0", set), schedulerRule},
		"old image of another registry":     {strings.Replace(scheduler("1.21.14", set), "registry.k8s.io", "registry.example.com", 1), scheduler("1.22.0", set), schedulerRule},
		"option in a literal env variable":  {deployment(upstreamImage("kube-scheduler", "1.21.14"), command("kube-scheduler", "$(EXTRA)"), literal), deployment(upstreamImage("kube-scheduler", "1.22.0"), command("kube-scheduler", "$(EXTRA)"), literal), schedulerRule},
		"gates in a literal env variable":   {deployment(upstreamImage("kube-scheduler", "1.21.14"), command("kube-scheduler", "--feature-gates=$(GATES)"), gates), deployment(upstreamImage("kube-scheduler", "1.22.0"), command("kube-scheduler", "--feature-gates=$(GATES)"), gates), "kubernetes.removed-feature-gate.kube-scheduler.BalanceAttachedNodeVolumes"},
		"only the variable changes the set": {deployment(upstreamImage("kube-scheduler", "1.22.0"), command("kube-scheduler", "$(EXTRA)"), "env: [{name: EXTRA, value: --v=2}]"), deployment(upstreamImage("kube-scheduler", "1.22.0"), command("kube-scheduler", "$(EXTRA)"), literal), schedulerRule},
	} {
		code, _, _, stdout := ownRun(t, test.old, test.next)
		if code != ExitBlocked {
			t.Errorf("%s: %d\n%s", name, code, stdout)
			continue
		}
		wantText(t, name, stdout, test.want, `"blocked": true`)
		wantNoText(t, name, stdout, "nothing to ask", "none was asked")
	}
}

// A variable whose name speaks of a secret is not used, a variable from
// elsewhere and an escaped one are not options.
func TestCompareSeenRefusalsDoNotReadWithheldVariables(t *testing.T) {
	switchCompare(t)
	for name, test := range map[string]struct{ word, env string }{
		"secret name":      {"$(API_TOKEN)", "env: [{name: API_TOKEN, value: '" + removedSchedulerOption + "=x'}]"},
		"from a ConfigMap": {"$(EXTRA)", "env: [{name: EXTRA, value: '" + removedSchedulerOption + "', valueFrom: {configMapKeyRef: {name: a, key: b}}}]"},
		"escaped":          {"$$(EXTRA)", "env: [{name: EXTRA, value: '" + removedSchedulerOption + "'}]"},
	} {
		side := func(release string) string {
			return deployment(upstreamImage("kube-scheduler", release), command("kube-scheduler", test.word), test.env)
		}
		code, _, marks, stdout := ownRun(t, side("1.21.14"), side("1.22.0"))
		if code != ExitUnknown || len(marks) != 0 {
			t.Errorf("%s: %d\n%s", name, code, stdout)
		}
		wantNoText(t, name, stdout, "removed-flag")
	}
}

// An option the list holds as removed and not seen on two machines is named
// and never blocks.
func TestCompareNamesRemovalNotSeenTwice(t *testing.T) {
	switchCompare(t)
	side := func(release string) string {
		return deployment(upstreamImage("kubectl", release), command("kubectl", "apply", "--prune-whitelist=core/v1/Pod"))
	}
	code, text, marks, stdout := ownRun(t, side("1.29.0"), side("1.30.0"))
	if code != ExitUnknown || len(marks) != 0 {
		t.Fatalf("%d\n%s", code, stdout)
	}
	wantText(t, "listed", text, "the option --prune-whitelist is listed as removed in Kubernetes 1.30, and kubectl was not seen on two machines to refuse it, so it does not block",
		"next: check it against https://github.com/kubernetes/kubernetes/blob/master/CHANGELOG/CHANGELOG-1.30.md before the upgrade")
}

// The shape of charts of one's own whose programs have no list seen on two
// machines: nothing is said of the option, and nothing blocks. The values are
// invented.
func TestCompareProgramsWithoutAList(t *testing.T) {
	switchCompare(t)
	for name, test := range map[string]struct {
		old, next, option, want string
	}{
		"cortex flag": {"quay.io/cortexproject/cortex:v1.21.1", "quay.io/cortexproject/cortex:v1.22.0", "args: [-target=all, -querier.batch-iterators=true]",
			"no rule about its arguments or configuration file applies to cortex 1.21.1 to 1.22.0"},
		"etcd flag": {"gcr.io/etcd-development/etcd:v3.4.45", "gcr.io/etcd-development/etcd:v3.5.37", "command: [etcd, --log-package-levels=etcdserver=INFO]", "no rule knows this image"},
		"external-dns flag": {"registry.k8s.io/external-dns/external-dns:v0.20.0", "registry.k8s.io/external-dns/external-dns:v0.21.0",
			"args: [--provider=rfc2136, --rfc2136-create-ptr]", "no rule knows this image"},
		"cilium flag": {"quay.io/cilium/cilium:v1.17.18", "quay.io/cilium/cilium:v1.18.18", "command: [cilium-agent, --kvstore-periodic-sync=5m]", "no rule knows this image"},
	} {
		for _, option := range []string{test.option, "args: []"} {
			code, text, marks, stdout := ownRun(t, deployment(test.old, option), deployment(test.next, option))
			if code != ExitUnknown || len(marks) != 0 {
				t.Errorf("%s: %d\n%s", name, code, stdout)
			}
			wantText(t, name, text, test.want)
			wantNoText(t, name, stdout, `"blocked": true`)
		}
	}
}
