// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// Shapes that must not turn into a block: a longer option, another program or
// subcommand, a text that only mentions an option, an image whose release is
// not sure, a downgrade. The programs here have no list seen on two machines.
// The values are invented.

func TestCompareOptionTraps(t *testing.T) {
	switchCompare(t)
	const (
		etcd   = "gcr.io/etcd-development/etcd:v"
		dns    = "registry.k8s.io/external-dns/external-dns:v"
		cilium = "quay.io/cilium/cilium:v"
		thanos = "quay.io/thanos/thanos:v"
		cortex = "quay.io/cortexproject/cortex:v"
		digest = "@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	)
	levels, ptr, sync := "--log-package-levels=a=INFO", "--rfc2136-create-ptr", "--kvstore-periodic-sync=5m"
	store := "--store=store.demo:10901"
	type side struct{ image, line string }
	args := func(words ...string) string {
		return `args: ["` + strings.Join(words, `", "`) + `"]`
	}
	run := func(words ...string) string {
		return `command: ["` + strings.Join(words, `", "`) + `"]`
	}
	both := func(from, to, line string) [2]side { return [2]side{{from, line}, {to, line}} }
	for name, test := range map[string][2]side{
		"one dash":                        both(etcd+"3.4.45", etcd+"3.5.37", run("etcd", "-log-package-levels=a=INFO")),
		"one dash of a two-dash program":  both(cilium+"1.17.18", cilium+"1.18.18", run("cilium-agent", "-kvstore-periodic-sync=5m")),
		"value as its own word":           both(etcd+"3.4.45", etcd+"3.5.37", run("etcd", "--log-package-levels", "a=INFO")),
		"negated form":                    both(dns+"0.20.0", dns+"0.21.0", args("--no-rfc2136-create-ptr")),
		"set to false":                    both(dns+"0.20.0", dns+"0.21.0", args(ptr+"=false")),
		"longer option":                   both(thanos+"0.37.2", thanos+"0.38.0", args("query", "--store.limits.request-samples=1")),
		"longer file option":              both(etcd+"3.5.37", etcd+"3.6.18", run("etcd", "--trusted-ca-file=/a", "--peer-trusted-ca-file=/b")),
		"other subcommand":                both(thanos+"0.37.2", thanos+"0.38.0", args("sidecar", store)),
		"other program":                   both("registry.example.net/tools/shipper:1.3.0", "registry.example.net/tools/shipper:1.4.0", args("--debug")),
		"shell echo":                      both(cilium+"1.17.18", cilium+"1.18.18", run("sh", "-c", "echo "+sync+"; exec cilium-agent")),
		"shell exec":                      both(cilium+"1.17.18", cilium+"1.18.18", run("sh", "-c", "exec cilium-agent "+sync)),
		"value of another option":         both(dns+"0.20.0", dns+"0.21.0", args("--txt-owner-id="+ptr)),
		"yaml comment":                    both(dns+"0.20.0", dns+"0.21.0", "args: [--provider=rfc2136] # "+ptr),
		"env of the same name":            both(etcd+"3.4.45", etcd+"3.5.37", "env: [{name: ETCD_LOG_PACKAGE_LEVELS, value: a=INFO}]"),
		"env a program ignores":           both("docker.io/hashicorp/vault:1.21.0", "docker.io/hashicorp/vault:2.0.4", "env: [{name: SKIP_CHOWN, value: 'true'}]"),
		"old side only":                   {{dns + "0.20.0", args(ptr)}, {dns + "0.21.0", args("--provider=rfc2136")}},
		"replaced on the new side":        {{thanos + "0.37.2", args("query", store)}, {thanos + "0.38.0", args("query", "--endpoint=store.demo:10901")}},
		"refused on the old side already": both(thanos+"0.38.0", thanos+"0.39.2", args("query", store)),
		"downgrade":                       both(etcd+"3.5.37", etcd+"3.4.45", run("etcd", levels)),
		"digest only":                     both(cilium+"1.17.18"+digest, "quay.io/cilium/cilium"+digest, run("cilium-agent", sync)),
		"tag and digest":                  both(cilium+"1.17.18", cilium+"1.18.18"+digest, run("cilium-agent", sync)),
		"own registry":                    both("registry.example.net/platform/etcd:v3.4.45", "registry.example.net/platform/etcd:v3.5.37", run("etcd", levels)),
		"architecture suffix":             both(etcd+"3.4.45-amd64", etcd+"3.5.37-amd64", run("etcd", levels)),
		"build suffix":                    both("docker.io/bitnami/etcd:3.4.45-debian-12-r3", "docker.io/bitnami/etcd:3.5.37-debian-12-r3", run("etcd", levels)),
		"latest":                          both(etcd+"3.4.45", "gcr.io/etcd-development/etcd:latest", run("etcd", levels)),
		"refused on one machine":          both(cilium+"1.17.18", cilium+"1.18.18", run("cilium-agent", "--bgp-config-path=/a")),
		"machines disagree":               both(dns+"0.20.0", dns+"0.21.0", args("--transip-account=a", "--transip-keyfile=/b")),
		"notes say removed, it starts":    both(cortex+"1.17.2", cortex+"1.18.1", args("-target=querier", "-querier.query-store-for-labels-enabled=true")),
		"notes say no-op":                 both(thanos+"0.40.0", thanos+"0.41.0", args("receive", "--label=a=\\\"b\\\"")),
		"deprecated value":                both("quay.io/prometheus/prometheus:v3.16.0", "quay.io/prometheus/prometheus:v3.17.0", args("--enable-feature=auto-gomaxprocs")),
		"deprecated flag":                 both(cortex+"1.21.1", cortex+"1.22.0", args("-target=all", "-ingester.max-exemplars=10")),
		"plain etcd":                      both(etcd+"3.4.45", etcd+"3.5.37", run("etcd", levels)),
		"plain external-dns":              both(dns+"0.20.0", dns+"0.21.0", args(ptr)),
		"plain cilium":                    both(cilium+"1.17.18", cilium+"1.18.18", run("cilium-agent", sync)),
		"plain thanos query":              both(thanos+"0.37.2", thanos+"0.38.0", args("query", store)),
		"plain loki":                      both("docker.io/grafana/loki:3.3.0", "docker.io/grafana/loki:3.4.6", args("-bloom-gateway-client.cache.compression=snappy")),
		"plain cortex":                    both(cortex+"1.17.2", cortex+"1.18.1", args("-target=querier", "-querier.at-modifier-enabled")),
		"new option with the bump":        {{etcd + "3.4.45", run("etcd")}, {etcd + "3.5.37", run("etcd", "--debug")}},
	} {
		code, text, _, stdout := ownRun(t, deployment(test[0].image, test[0].line), deployment(test[1].image, test[1].line))
		verdict, _, _ := strings.Cut(stdout, "\n")
		t.Logf("trap %s: %d %s | %s", name, code, verdict, strings.Join(strings.Fields(text), " "))
		if code != ExitUnknown && !(name == "plain cortex" && code == ExitBlocked) {
			t.Errorf("%s: %d\n%s", name, code, stdout)
		}
	}
}
