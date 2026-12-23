// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import "testing"

const argsMirror = "registry.example.com/obs/metrics:v0.42.4"

func argsCleanStore() argsObject {
	return argsWorkload("StatefulSet", "store", argsContainer("thanos", argsThanosImage, "store", "--data-dir=/a"))
}

func argsOther(container argsObject) argsObject {
	return argsWorkload("Deployment", "other", container)
}

func argsDoc(apiVersion, kind string, spec argsObject) argsObject {
	return argsObject{"apiVersion": apiVersion, "kind": kind, "metadata": argsObject{"name": "x", "namespace": "monitoring"}, "spec": spec}
}

// A renamed mirror whose args the preparer cannot read, and which write the
// removed flag, leaves the rule undecided.
func TestContainerArgsUnreadableMirrorRefusesPass(t *testing.T) {
	t.Parallel()
	mirror := argsOther(argsContainer("main", argsMirror, "receive", "--shipper.ignore-unequal-block-size", "--label", `x="y"`))
	wantUndecided(t, argsThanos(t, argsCleanStore(), mirror), argsThanosRule, "looks like")
}

// A command or args that cannot be followed may hold the flag.
func TestContainerArgsUnfollowedLineRefusesPass(t *testing.T) {
	t.Parallel()
	line := func(command []any, args ...string) argsObject {
		container := argsContainer("main", argsMirror, args...)
		if command != nil {
			container["command"] = command
		}
		return container
	}
	mounted := with(line([]any{"/scripts/run"}), "volumeMounts", []any{argsObject{"name": "s", "mountPath": "/scripts"}})
	for name, container := range map[string]argsObject{
		"shell":              line([]any{"sh", "-c", "chown -R 1001 /data"}),
		"shell behind tini":  line([]any{"/sbin/tini", "--", "/bin/bash"}),
		"dash c":             line(nil, "-c", "exec /run"),
		"script":             line([]any{"/opt/start.sh"}),
		"mounted program":    mounted,
		"variable word":      line(nil, "$(ARGS)"),
		"variable value":     line(nil, "--node", "$(NODE_NAME)"),
		"variable flag name": line(nil, "--$(NAME)=1"),
		"variable program":   line([]any{"/bin/$(PROGRAM)"}),
		"argument file":      line(nil, "@/etc/flags"),
		"args not a list":    with(line(nil), "args", "receive"),
		"args not words":     with(line(nil), "args", []any{1}),
	} {
		t.Run(name, func(t *testing.T) {
			wantUndecided(t, argsThanos(t, argsCleanStore(), argsOther(container)), argsThanosRule, "cannot be followed")
		})
	}
}

// Containers wherever a document holds them.
func TestContainerArgsContainersAnywhere(t *testing.T) {
	t.Parallel()
	project := argsContainer("main", argsThanosImage, "store")
	template := argsObject{"apiVersion": "v1", "kind": "PodTemplate", "metadata": argsObject{"name": "t", "namespace": "monitoring"},
		"template": argsObject{"spec": argsObject{"containers": []any{project}}}}
	wantUndecided(t, argsThanos(t, argsCleanStore(), template), argsThanosRule, "workload kind")
	workflow := argsDoc("argoproj.io/v1alpha1", "Workflow", argsObject{"templates": []any{argsObject{"container": project}}})
	wantUndecided(t, argsThanos(t, argsCleanStore(), workflow), argsThanosRule, "workload kind")
	ephemeral := argsDoc("v1", "Pod", argsObject{"containers": []any{}, "ephemeralContainers": []any{project}})
	wantUndecided(t, argsThanos(t, argsCleanStore(), ephemeral), argsThanosRule, "init container")
	broken := argsDoc("apps/v1", "Deployment", argsObject{"template": argsObject{"spec": argsObject{"containers": argsObject{"main": project}}}})
	wantUndecided(t, argsThanos(t, argsCleanStore(), broken), argsThanosRule, "cannot be followed")
	items := argsDoc("apps/v1", "Deployment", argsObject{"template": argsObject{"spec": argsObject{"containers": []any{"thanos"}}}})
	wantUndecided(t, argsThanos(t, argsCleanStore(), items), argsThanosRule, "cannot be followed")
}

// The removed flag written anywhere else in the manifests stops the pass.
func TestContainerArgsFlagWrittenElsewhereRefusesPass(t *testing.T) {
	t.Parallel()
	const flag = "shipper.ignore-unequal-block-size"
	config := argsObject{"apiVersion": "v1", "kind": "ConfigMap", "metadata": argsObject{"name": "s", "namespace": "monitoring"},
		"data": argsObject{"run": "thanos receive --" + flag}}
	wantUndecided(t, argsThanos(t, argsCleanStore(), config), argsThanosRule, "written elsewhere")
	prometheus := argsDoc("monitoring.coreos.com/v1", "Prometheus", argsObject{"thanos": argsObject{"additionalArgs": []any{argsObject{"name": flag}}}})
	wantUndecided(t, argsThanos(t, argsCleanStore(), prometheus), argsThanosRule, "written elsewhere")
	env := argsOther(with(argsContainer("main", "example.com/web:1", "--port=1"), "env", []any{argsObject{"name": "A", "value": "--" + flag}}))
	wantUndecided(t, argsThanos(t, argsCleanStore(), env), argsThanosRule, "written elsewhere")
}

// A custom resource that may generate the project's workloads.
func TestContainerArgsGeneratorRefusesPass(t *testing.T) {
	t.Parallel()
	for _, doc := range []argsObject{
		argsDoc("monitoring.thanos.io/v1alpha1", "ThanosReceive", argsObject{"replicas": 3}),
		argsDoc("monitoring.coreos.com/v1", "ThanosRuler", argsObject{"replicas": 1}),
		argsDoc("helm.toolkit.fluxcd.io/v2", "HelmRelease", argsObject{"chart": argsObject{"spec": argsObject{"chart": "thanos"}}}),
		argsDoc("argoproj.io/v1alpha1", "Application", argsObject{"source": argsObject{"chart": "thanos"}}),
		// Nothing shows what an unknown custom resource creates.
		argsDoc("example.com/v1", "MetricsStore", argsObject{"replicas": 1}),
		argsDoc("helm.toolkit.fluxcd.io/v2", "HelmRelease", argsObject{"chart": "web"}),
		argsDoc("apps.openshift.io/v1", "DeploymentConfig", argsObject{}),
	} {
		wantUndecided(t, argsThanos(t, argsCleanStore(), doc), argsThanosRule, "custom resource")
	}
}

// What provably cannot hold the flag leaves the pass in place.
func TestContainerArgsHarmlessNeighboursStillPass(t *testing.T) {
	t.Parallel()
	probe := argsObject{"exec": argsObject{"command": []any{"sh", "-c", "true"}}}
	for name, doc := range map[string]argsObject{
		"sidecar without args":     argsOther(argsObject{"name": "web", "image": "nginx:1.27"}),
		"literal args":             argsOther(argsContainer("main", argsMirror, "receive", "--label", `x="y"`)),
		"variable in a value":      argsOther(argsContainer("main", "example.com/web:1", "--listen=$(POD_IP):80", "x$(Y)")),
		"probe with a shell":       argsOther(with(argsContainer("main", "example.com/web:1", "--port=1"), "livenessProbe", probe)),
		"service monitor":          argsDoc("monitoring.coreos.com/v1", "ServiceMonitor", argsObject{"selector": argsObject{"matchLabels": argsObject{"app": "thanos"}}}),
		"prometheus rule":          argsDoc("monitoring.coreos.com/v1", "PrometheusRule", argsObject{}),
		"certificate":              argsDoc("cert-manager.io/v1", "Certificate", argsObject{}),
		"budget":                   argsDoc("policy/v1", "PodDisruptionBudget", argsObject{}),
		"definition with a schema": argsDoc("apiextensions.k8s.io/v1", "CustomResourceDefinition", argsObject{"containers": argsObject{"description": "--shipper.ignore-unequal-block-size"}}),
	} {
		t.Run(name, func(t *testing.T) {
			wantPass(t, argsThanos(t, argsCleanStore(), doc), argsThanosRule)
		})
	}
}
