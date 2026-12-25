// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"encoding/json"
	"strings"
	"testing"
)

// Each way onto the closed list, and what stands beside it and stays off.
func TestAllowedIsTheClosedList(t *testing.T) {
	c := &comparison{held: []string{"6379", "Recreate"}}
	deployment := apiKind{"apps/v1", "Deployment"}
	service := apiKind{"v1", "Service"}
	autoscaler := apiKind{"autoscaling/v2", "HorizontalPodAutoscaler"}
	definition := apiKind{"apiextensions.k8s.io/v1", "CustomResourceDefinition"}
	const pod = "spec.template.spec."
	number := func(text string) any { return json.Number(text) }
	type one struct {
		object apiKind
		at     string
		value  any
	}
	allowed := []one{
		{deployment, "spec.replicas", number("3")},
		{deployment, "spec.paused", true},
		{deployment, "spec.strategy.type", "RollingUpdate"},
		{deployment, "spec.strategy.rollingUpdate.maxSurge", "25%"},
		{deployment, pod + "containers.resources.limits.cpu", "500m"},
		{deployment, pod + "volumes.emptyDir.sizeLimit", "10Gi"},
		{deployment, pod + "containers.securityContext.capabilities.add", "NET_ADMIN"},
		{service, "spec.type", "ClusterIP"},
		{autoscaler, "spec.scaleTargetRef.kind", "Deployment"},
		{autoscaler, "spec.scaleTargetRef.apiVersion", "apps/v1"},
		{definition, "spec.versions.name", "v1beta1"},
	}
	refused := []one{
		{deployment, "spec.replicas", "zqxw"},
		{deployment, "spec.replicas", "3"},
		{deployment, "spec.paused", "true"},
		{deployment, "spec.strategy.type", "zqxw"},
		{deployment, "spec.strategy.rollingUpdate.maxSurge", "zqxw%"},
		{deployment, pod + "containers.resources.limits.cpu", "zqxw"},
		{deployment, pod + "containers.securityContext.capabilities.add", "zqxw"},
		{deployment, pod + "containers.env.value", number("3")},
		{deployment, pod + "containers.env.value", true},
		{deployment, pod + "containers.args", "3"},
		{deployment, pod + "containers.command", "3"},
		{deployment, "metadata.annotations.replicas", number("3")},
		{deployment, "metadata.labels.replicas", number("3")},
		{deployment, "spec.loginWord", number("3")},
		// A key with the separator of the table is not two fields.
		{deployment, "spec" + separator + "replicas", number("3")},
		{service, "spec.type", "zqxw"},
		{service, "spec.clusterIP", "10.0.0.1"},
		{service, "spec.ports.targetPort", "http"},
		{autoscaler, "spec.scaleTargetRef.kind", "zq xw"},
		{autoscaler, "spec.scaleTargetRef.apiVersion", "zqxw"},
		{definition, "spec.versions.name", "zqxw"},
		{apiKind{"example.com/v1", "Deployment"}, "spec.replicas", number("3")},
		{apiKind{"v1", "Secret"}, "type", "Opaque"},
		{apiKind{"v1", "ConfigMap"}, "immutable", true},
		{apiKind{"storage.k8s.io/v1", "StorageClass"}, "parameters.iops", number("3")},
		{apiKind{"admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration"}, "webhooks.clientConfig.service.port", number("443")},
		// A value that a Secret of the renders holds.
		{service, "spec.ports.port", number("6379")},
		{deployment, "spec.strategy.type", "Recreate"},
	}
	for _, tc := range allowed {
		if !c.allowed(tc.object, strings.Split(tc.at, "."), tc.value) {
			t.Errorf("%v %s %v: not printed", tc.object, tc.at, tc.value)
		}
	}
	for _, tc := range refused {
		at := strings.Split(tc.at, ".")
		if c.allowed(tc.object, at, tc.value) {
			t.Errorf("%v %q %v: printed", tc.object, tc.at, tc.value)
		}
	}
	// The name of a resource is one step, dots and all.
	at := append(strings.Split(pod+"containers.resources.requests", "."), "nvidia.com/gpu")
	if !c.allowed(deployment, at, number("1")) {
		t.Error("the quantity of a resource with a domain name is not printed")
	}
}
