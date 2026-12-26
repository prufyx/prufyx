// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// The report prints a value of the files only when it is on a closed list: an
// image reference (see shownImage), an apiVersion or a kind, or, in a field the
// Kubernetes API itself defines, a number, true or false, a quantity or one of
// the words the API allows there. allowed is that list. Every other value is
// only said to have changed, with the path of its field. No shape of a value and
// no name of a field adds to the list.

// apiKind is the apiVersion and kind of the object a value stands in.
type apiKind struct{ apiVersion, kind string }

// valueRule is what a field of the list may hold.
type valueRule struct {
	number, boolean, quantity, percent bool
	words                              []string
	form                               *regexp.Regexp
}

const (
	maxNumber = 20
	// separator stands between the fields of a path in the tables: no key of a
	// file can hold it and so take the place of two fields.
	separator = "\x00"
)

var (
	quantityForm = regexp.MustCompile(`^[+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+|[numkMGTPE]|[KMGTPE]i)?$`)
	percentForm  = regexp.MustCompile(`^[0-9]{1,9}%$`)
	kindForm     = regexp.MustCompile(`^[A-Z][A-Za-z0-9]{0,62}$`)
	apiForm      = regexp.MustCompile(`^([a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?/)?v[0-9]{1,4}((alpha|beta)[0-9]{1,4})?$`)
	versionForm  = regexp.MustCompile(`^v[0-9]{1,4}((alpha|beta)[0-9]{1,4})?$`)
)

func words(list ...string) valueRule { return valueRule{words: list} }

var (
	numberRule   = valueRule{number: true}
	boolRule     = valueRule{boolean: true}
	quantityRule = valueRule{quantity: true, number: true}
	portionRule  = valueRule{number: true, percent: true}
	kindRule     = valueRule{form: kindForm}
	apiRule      = valueRule{form: apiForm}
	versionRule  = valueRule{form: versionForm}
)

// capabilityWords are the Linux capabilities a container may add or drop.
var capabilityWords = strings.Fields("ALL AUDIT_CONTROL AUDIT_READ AUDIT_WRITE BLOCK_SUSPEND BPF CHECKPOINT_RESTORE CHOWN DAC_OVERRIDE " +
	"DAC_READ_SEARCH FOWNER FSETID IPC_LOCK IPC_OWNER KILL LEASE LINUX_IMMUTABLE MAC_ADMIN MAC_OVERRIDE MKNOD NET_ADMIN " +
	"NET_BIND_SERVICE NET_BROADCAST NET_RAW PERFMON SETFCAP SETGID SETPCAP SETUID SYSLOG SYS_ADMIN SYS_BOOT SYS_CHROOT " +
	"SYS_MODULE SYS_NICE SYS_PACCT SYS_PTRACE SYS_RAWIO SYS_RESOURCE SYS_TIME SYS_TTY_CONFIG WAKE_ALARM")

// fieldTable is the list of one kind of object, by the path of a field. The
// entries of a list have no step of their own, and "*" stands for the name of a
// resource.
type fieldTable map[string]valueRule

func (t fieldTable) add(prefix string, fields map[string]valueRule) {
	for path, rule := range fields {
		t[strings.ReplaceAll(prefix+path, ".", separator)] = rule
	}
}

var (
	resourceFields = map[string]valueRule{"limits.*": quantityRule, "requests.*": quantityRule}
	accessModes    = words("ReadWriteOnce", "ReadOnlyMany", "ReadWriteMany", "ReadWriteOncePod")
	volumeMode     = words("Filesystem", "Block")
	protocols      = words("TCP", "UDP", "SCTP")
	seccompTypes   = words("RuntimeDefault", "Unconfined", "Localhost")
	rollingUpdate  = words("RollingUpdate", "OnDelete")

	claimFields = map[string]valueRule{"accessModes": accessModes, "volumeMode": volumeMode,
		"resources.limits.*": quantityRule, "resources.requests.*": quantityRule}

	jobFields = map[string]valueRule{"parallelism": numberRule, "completions": numberRule, "backoffLimit": numberRule,
		"backoffLimitPerIndex": numberRule, "maxFailedIndexes": numberRule, "activeDeadlineSeconds": numberRule,
		"ttlSecondsAfterFinished": numberRule, "suspend": boolRule, "manualSelector": boolRule,
		"completionMode": words("NonIndexed", "Indexed"), "podReplacementPolicy": words("TerminatingOrFailed", "Failed")}

	podFields = map[string]valueRule{
		"hostNetwork": boolRule, "hostPID": boolRule, "hostIPC": boolRule, "hostUsers": boolRule, "shareProcessNamespace": boolRule,
		"automountServiceAccountToken": boolRule, "enableServiceLinks": boolRule, "setHostnameAsFQDN": boolRule,
		"terminationGracePeriodSeconds": numberRule, "activeDeadlineSeconds": numberRule, "priority": numberRule,
		"restartPolicy":    words("Always", "OnFailure", "Never"),
		"dnsPolicy":        words("ClusterFirst", "ClusterFirstWithHostNet", "Default", "None"),
		"preemptionPolicy": words("PreemptLowerPriority", "Never"),
		"os.name":          words("linux", "windows"),

		"securityContext.runAsUser": numberRule, "securityContext.runAsGroup": numberRule, "securityContext.fsGroup": numberRule,
		"securityContext.supplementalGroups": numberRule, "securityContext.runAsNonRoot": boolRule,
		"securityContext.fsGroupChangePolicy":      words("OnRootMismatch", "Always"),
		"securityContext.supplementalGroupsPolicy": words("Merge", "Strict"),
		"securityContext.seccompProfile.type":      seccompTypes,

		"overhead.*": quantityRule, "resources.limits.*": quantityRule, "resources.requests.*": quantityRule,

		"volumes.emptyDir.medium": words("Memory", "HugePages"), "volumes.emptyDir.sizeLimit": quantityRule,
		"volumes.configMap.defaultMode": numberRule, "volumes.configMap.optional": boolRule, "volumes.configMap.items.mode": numberRule,
		"volumes.secret.defaultMode": numberRule, "volumes.secret.optional": boolRule, "volumes.secret.items.mode": numberRule,
		"volumes.projected.defaultMode": numberRule, "volumes.persistentVolumeClaim.readOnly": boolRule,

		"tolerations.operator": words("Exists", "Equal"), "tolerations.tolerationSeconds": numberRule,
		"tolerations.effect":                words("NoSchedule", "PreferNoSchedule", "NoExecute"),
		"topologySpreadConstraints.maxSkew": numberRule, "topologySpreadConstraints.minDomains": numberRule,
		"topologySpreadConstraints.whenUnsatisfiable": words("DoNotSchedule", "ScheduleAnyway"),
	}
)

func containerFieldRules() map[string]valueRule {
	out := map[string]valueRule{
		"imagePullPolicy":          words("Always", "IfNotPresent", "Never"),
		"terminationMessagePolicy": words("File", "FallbackToLogsOnError"),
		"restartPolicy":            words("Always"),
		"tty":                      boolRule, "stdin": boolRule, "stdinOnce": boolRule,
		"ports.containerPort": numberRule, "ports.hostPort": numberRule, "ports.protocol": protocols,
		"securityContext.privileged": boolRule, "securityContext.allowPrivilegeEscalation": boolRule,
		"securityContext.readOnlyRootFilesystem": boolRule, "securityContext.runAsNonRoot": boolRule,
		"securityContext.runAsUser": numberRule, "securityContext.runAsGroup": numberRule,
		"securityContext.procMount":           words("Default", "Unmasked"),
		"securityContext.capabilities.add":    words(capabilityWords...),
		"securityContext.capabilities.drop":   words(capabilityWords...),
		"securityContext.seccompProfile.type": seccompTypes,
		"volumeMounts.readOnly":               boolRule,
		"volumeMounts.mountPropagation":       words("None", "HostToContainer", "Bidirectional"),
	}
	for path, rule := range resourceFields {
		out["resources."+path] = rule
	}
	for _, probe := range []string{"livenessProbe.", "readinessProbe.", "startupProbe."} {
		for _, field := range []string{"initialDelaySeconds", "periodSeconds", "timeoutSeconds", "successThreshold", "failureThreshold",
			"terminationGracePeriodSeconds", "httpGet.port", "tcpSocket.port", "grpc.port"} {
			out[probe+field] = numberRule
		}
		out[probe+"httpGet.scheme"] = words("HTTP", "HTTPS")
	}
	for _, hook := range []string{"lifecycle.preStop.", "lifecycle.postStart."} {
		out[hook+"sleep.seconds"], out[hook+"httpGet.port"], out[hook+"tcpSocket.port"] = numberRule, numberRule, numberRule
		out[hook+"httpGet.scheme"] = words("HTTP", "HTTPS")
	}
	return out
}

// apiTables are the lists by API group and kind. A kind that is not here has no
// field on the list: a custom resource, a Secret and a ConfigMap among them.
var apiTables = func() map[string]fieldTable {
	tables := map[string]fieldTable{}
	of := func(kind string) fieldTable {
		if tables[kind] == nil {
			tables[kind] = fieldTable{}
		}
		return tables[kind]
	}
	container := containerFieldRules()
	for kind, path := range podPaths {
		prefix := strings.Join(path, ".") + "."
		of(kind).add(prefix, podFields)
		for _, list := range []string{"containers.", "initContainers.", "ephemeralContainers."} {
			of(kind).add(prefix+list, container)
		}
	}
	deployment := map[string]valueRule{"replicas": numberRule, "revisionHistoryLimit": numberRule, "minReadySeconds": numberRule,
		"progressDeadlineSeconds": numberRule, "paused": boolRule, "strategy.type": words("RollingUpdate", "Recreate"),
		"strategy.rollingUpdate.maxSurge": portionRule, "strategy.rollingUpdate.maxUnavailable": portionRule}
	daemon := map[string]valueRule{"revisionHistoryLimit": numberRule, "minReadySeconds": numberRule, "updateStrategy.type": rollingUpdate,
		"updateStrategy.rollingUpdate.maxSurge": portionRule, "updateStrategy.rollingUpdate.maxUnavailable": portionRule}
	replicated := map[string]valueRule{"replicas": numberRule, "minReadySeconds": numberRule}
	for _, group := range []string{"apps", "extensions"} {
		of(group+"/Deployment").add("spec.", deployment)
		of(group+"/DaemonSet").add("spec.", daemon)
		of(group+"/ReplicaSet").add("spec.", replicated)
	}
	of("/ReplicationController").add("spec.", replicated)
	of("apps/StatefulSet").add("spec.", map[string]valueRule{"replicas": numberRule, "revisionHistoryLimit": numberRule,
		"minReadySeconds": numberRule, "podManagementPolicy": words("OrderedReady", "Parallel"), "updateStrategy.type": rollingUpdate,
		"updateStrategy.rollingUpdate.partition": numberRule, "updateStrategy.rollingUpdate.maxUnavailable": portionRule,
		"persistentVolumeClaimRetentionPolicy.whenDeleted": words("Retain", "Delete"),
		"persistentVolumeClaimRetentionPolicy.whenScaled":  words("Retain", "Delete"), "ordinals.start": numberRule,
		"volumeClaimTemplates.apiVersion": apiRule, "volumeClaimTemplates.kind": kindRule})
	of("apps/StatefulSet").add("spec.volumeClaimTemplates.spec.", claimFields)
	of("batch/Job").add("spec.", jobFields)
	of("batch/CronJob").add("spec.jobTemplate.spec.", jobFields)
	of("batch/CronJob").add("spec.", map[string]valueRule{"concurrencyPolicy": words("Allow", "Forbid", "Replace"), "suspend": boolRule,
		"successfulJobsHistoryLimit": numberRule, "failedJobsHistoryLimit": numberRule, "startingDeadlineSeconds": numberRule})
	of("/Service").add("spec.", map[string]valueRule{"type": words("ClusterIP", "NodePort", "LoadBalancer", "ExternalName"),
		"ports.port": numberRule, "ports.targetPort": numberRule, "ports.nodePort": numberRule, "ports.protocol": protocols,
		"sessionAffinity": words("None", "ClientIP"), "sessionAffinityConfig.clientIP.timeoutSeconds": numberRule,
		"ipFamilyPolicy": words("SingleStack", "PreferDualStack", "RequireDualStack"), "ipFamilies": words("IPv4", "IPv6"),
		"externalTrafficPolicy": words("Cluster", "Local"), "internalTrafficPolicy": words("Cluster", "Local"),
		"publishNotReadyAddresses": boolRule, "allocateLoadBalancerNodePorts": boolRule, "healthCheckNodePort": numberRule,
		"clusterIP": words("None"), "clusterIPs": words("None")})
	of("/PersistentVolumeClaim").add("spec.", claimFields)
	of("/PersistentVolume").add("spec.", map[string]valueRule{"capacity.*": quantityRule, "accessModes": accessModes, "volumeMode": volumeMode,
		"persistentVolumeReclaimPolicy": words("Retain", "Delete", "Recycle")})
	of("/ResourceQuota").add("spec.", map[string]valueRule{"hard.*": quantityRule})
	of("/ServiceAccount").add("", map[string]valueRule{"automountServiceAccountToken": boolRule})
	of("storage.k8s.io/StorageClass").add("", map[string]valueRule{"reclaimPolicy": words("Retain", "Delete"),
		"volumeBindingMode": words("Immediate", "WaitForFirstConsumer"), "allowVolumeExpansion": boolRule})
	of("scheduling.k8s.io/PriorityClass").add("", map[string]valueRule{"value": numberRule, "globalDefault": boolRule,
		"preemptionPolicy": words("PreemptLowerPriority", "Never")})
	autoscaler := map[string]valueRule{"minReplicas": numberRule, "maxReplicas": numberRule, "targetCPUUtilizationPercentage": numberRule,
		"scaleTargetRef.apiVersion": apiRule, "scaleTargetRef.kind": kindRule,
		"metrics.type": words("Resource", "Pods", "Object", "External", "ContainerResource")}
	for _, source := range []string{"resource", "pods", "object", "external", "containerResource"} {
		target := "metrics." + source + ".target."
		autoscaler[target+"type"] = words("Utilization", "Value", "AverageValue")
		autoscaler[target+"averageUtilization"] = numberRule
		autoscaler[target+"averageValue"], autoscaler[target+"value"] = quantityRule, quantityRule
	}
	for _, direction := range []string{"behavior.scaleUp.", "behavior.scaleDown."} {
		autoscaler[direction+"stabilizationWindowSeconds"] = numberRule
		autoscaler[direction+"selectPolicy"] = words("Max", "Min", "Disabled")
		autoscaler[direction+"policies.type"] = words("Pods", "Percent")
		autoscaler[direction+"policies.value"], autoscaler[direction+"policies.periodSeconds"] = numberRule, numberRule
	}
	of("autoscaling/HorizontalPodAutoscaler").add("spec.", autoscaler)
	of("policy/PodDisruptionBudget").add("spec.", map[string]valueRule{"minAvailable": portionRule, "maxUnavailable": portionRule,
		"unhealthyPodEvictionPolicy": words("IfHealthyBudget", "AlwaysAllow")})
	network := map[string]valueRule{"policyTypes": words("Ingress", "Egress")}
	for _, direction := range []string{"ingress.", "egress."} {
		network[direction+"ports.port"], network[direction+"ports.endPort"] = numberRule, numberRule
		network[direction+"ports.protocol"] = protocols
	}
	of("networking.k8s.io/NetworkPolicy").add("spec.", network)
	of("networking.k8s.io/Ingress").add("spec.", map[string]valueRule{
		"rules.http.paths.pathType":                    words("Exact", "Prefix", "ImplementationSpecific"),
		"rules.http.paths.backend.service.port.number": numberRule, "defaultBackend.service.port.number": numberRule})
	webhooks := map[string]valueRule{"failurePolicy": words("Fail", "Ignore"), "matchPolicy": words("Exact", "Equivalent"),
		"sideEffects": words("None", "NoneOnDryRun", "Some", "Unknown"), "timeoutSeconds": numberRule,
		"reinvocationPolicy": words("Never", "IfNeeded"), "rules.scope": words("Cluster", "Namespaced", "*"),
		"rules.operations": words("CREATE", "UPDATE", "DELETE", "CONNECT", "*")}
	of("admissionregistration.k8s.io/ValidatingWebhookConfiguration").add("webhooks.", webhooks)
	of("admissionregistration.k8s.io/MutatingWebhookConfiguration").add("webhooks.", webhooks)
	of("apiextensions.k8s.io/CustomResourceDefinition").add("spec.", map[string]valueRule{"scope": words("Namespaced", "Cluster"),
		"preserveUnknownFields": boolRule, "names.kind": kindRule, "versions.name": versionRule, "versions.served": boolRule,
		"versions.storage": boolRule, "versions.deprecated": boolRule, "conversion.strategy": words("None", "Webhook")})
	// Nothing of a role is on the list; what differs in it is named by path.
	of("rbac.authorization.k8s.io/Role")
	of("rbac.authorization.k8s.io/ClusterRole")
	for _, binding := range []string{"RoleBinding", "ClusterRoleBinding"} {
		of("rbac.authorization.k8s.io/"+binding).add("", map[string]valueRule{"roleRef.kind": kindRule, "subjects.kind": kindRule})
	}
	return tables
}()

// namedLists are the lists whose entries the report names by their name, by API
// group and kind and by the place of the list in the object. The entries of
// every other list, one of the same word in another place included, are not
// named: their name is a value of the files. A claim template is named in its
// metadata, so it has no entry here.
var namedLists = func() map[string]map[string]bool {
	lists := map[string]map[string]bool{}
	add := func(kind string, paths ...string) {
		if lists[kind] == nil {
			lists[kind] = map[string]bool{}
		}
		for _, path := range paths {
			lists[kind][strings.ReplaceAll(path, ".", separator)] = true
		}
	}
	for kind, path := range podPaths {
		prefix := strings.Join(path, ".") + "."
		add(kind, prefix+"volumes")
		for _, list := range []string{"containers", "initContainers", "ephemeralContainers"} {
			add(kind, prefix+list, prefix+list+".env", prefix+list+".ports", prefix+list+".volumeMounts", prefix+list+".volumeDevices")
		}
	}
	add("/Service", "spec.ports")
	add("admissionregistration.k8s.io/ValidatingWebhookConfiguration", "webhooks")
	add("admissionregistration.k8s.io/MutatingWebhookConfiguration", "webhooks")
	return lists
}()

// namesEntries reports that the entries of the list at may be named; at is the
// fields to it, without the entries of lists above it. groupKind is "group/Kind".
func namesEntries(groupKind string, at []string) bool {
	for _, step := range at {
		if strings.Contains(step, separator) {
			return false
		}
	}
	return namedLists[groupKind][strings.Join(at, separator)]
}

// ruleOf is the entry of the list for a field, if there is one.
func ruleOf(object apiKind, at []string) (valueRule, bool) {
	table := apiTables[groupOf(object.apiVersion)+"/"+object.kind]
	if table == nil || len(at) == 0 {
		return valueRule{}, false
	}
	for _, step := range at {
		if strings.Contains(step, separator) {
			return valueRule{}, false
		}
	}
	if rule, found := table[strings.Join(at, separator)]; found {
		return rule, true
	}
	// The name of a resource.
	rule, found := table[strings.Join(append(append([]string{}, at[:len(at)-1]...), "*"), separator)]
	return rule, found
}

// allowed reports a value that may be written into the report: the field at of
// an object of this apiVersion and kind is on the list, the value is one the
// list gives that field, and no Secret of the renders holds it.
func (c *comparison) allowed(object apiKind, at []string, value any) bool {
	rule, found := ruleOf(object, at)
	if !found {
		return false
	}
	switch typed := value.(type) {
	case bool:
		return rule.boolean && !c.holdsSecret(strconv.FormatBool(typed))
	case json.Number:
		text := typed.String()
		return rule.number && len(text) <= maxNumber && quantityForm.MatchString(text) && !c.holdsSecret(text)
	case string:
		if c.holdsSecret(typed) || len(typed) > maxShown {
			return false
		}
		for _, word := range rule.words {
			if typed == word {
				return true
			}
		}
		return rule.quantity && len(typed) <= maxNumber && quantityForm.MatchString(typed) ||
			rule.percent && percentForm.MatchString(typed) || rule.form != nil && rule.form.MatchString(typed)
	}
	return false
}
