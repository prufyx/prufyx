// SPDX-License-Identifier: AGPL-3.0-only

package fixedfields

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

// pair is one object written by both renders.
type pair struct {
	minor                int
	object               Object
	old, next            intake.Document
	oldStream, newStream stream
	repeated             bool
	// mayBeGone is set when the object in the cluster may no longer exist, so
	// that no difference is proof.
	mayBeGone bool
	result    *Result
}

// place is a field: its mapping keys and sequence indexes.
type place []any

func at(elements ...any) place { return place(elements) }

func (p place) String() string {
	var out strings.Builder
	for _, element := range p {
		switch step := element.(type) {
		case string:
			switch {
			case strings.ContainsAny(step, "./"):
				out.WriteString(`["` + step + `"]`)
			case out.Len() > 0:
				out.WriteString("." + step)
			default:
				out.WriteString(step)
			}
		case int:
			out.WriteString("[" + strconv.Itoa(step) + "]")
		}
	}
	return out.String()
}

// keys returns the mapping keys of the place.
func (p place) keys() []string {
	var keys []string
	for _, element := range p {
		if name, ok := element.(string); ok {
			keys = append(keys, name)
		}
	}
	return keys
}

// get returns the value at path, or nil when it is null or not written.
func get(document intake.Document, path place) any {
	var value any = document.Value
	for _, element := range path {
		switch step := element.(type) {
		case string:
			object, ok := value.(map[string]any)
			if !ok {
				return nil
			}
			value = object[step]
		case int:
			items, ok := value.([]any)
			if !ok || step >= len(items) {
				return nil
			}
			value = items[step]
		}
	}
	return value
}

func (p *pair) values(path place) (any, any) { return get(p.old, path), get(p.next, path) }

func (p *pair) strings(path place) (string, string) {
	a, b := p.values(path)
	left, _ := a.(string)
	right, _ := b.(string)
	return left, right
}

func (p *pair) differs(path place) difference {
	a, b := p.values(path)
	return plainReading.compare(path.keys(), a, b)
}

func (p *pair) gap(path place, rule string, reason Reason) {
	p.result.NotChecked = append(p.result.NotChecked, Gap{Object: p.object, Path: path.String(), Rule: rule, Reason: reason})
}

// gapIfDiffers names a field that is never reported.
func (p *pair) gapIfDiffers(path place, rule string, reason Reason) {
	if p.differs(path) != same {
		p.gap(path, rule, reason)
	}
}

// report records a finding. Without a source line, or when the object may be
// gone, it records a gap instead.
func (p *pair) report(path place, rule string, source table) {
	if p.mayBeGone {
		p.gap(path, rule, LivingState)
		return
	}
	evidence, ok := source.at(p.minor)
	if !ok {
		p.gap(path, rule, FieldNotInTables)
		return
	}
	p.result.Findings = append(p.result.Findings, Finding{
		Object: p.object, Path: path.String(), Rule: rule,
		Old: p.oldStream.position(p.old.Source, path), New: p.newStream.position(p.next.Source, path),
		Evidence: evidence, Repeated: p.repeated,
	})
}

// decide reports a change, and names an unsure difference.
func (p *pair) decide(d difference, path place, rule string, source table) {
	switch d {
	case changed:
		p.report(path, rule, source)
	case unsure:
		p.gap(path, rule, DefaultNotCited)
	}
}

// fixed is a field that may never change.
func (p *pair) fixed(path place, rule string, source table) {
	p.decide(p.differs(path), path, rule, source)
}

// fixedWithDefault is fixed for a field whose server default is cited.
func (p *pair) fixedWithDefault(path place, rule string, source table, fallback any) {
	a, b := p.values(path)
	if a == nil {
		a = fallback
	}
	if b == nil {
		b = fallback
	}
	p.decide(plainReading.compare(path.keys(), a, b), path, rule, source)
}

// onceSet is a field the rule refuses to remove or change once it is written.
func (p *pair) onceSet(path place, rule string, source table) {
	a, b := p.values(path)
	switch {
	case a != nil && b == nil:
		p.report(path, rule, source)
	case a != nil:
		p.fixed(path, rule, source)
	}
}

// since names the field before minor first, when it is not in the tables.
func (p *pair) since(first int, path place, rule string, source table) {
	if p.minor < first {
		p.gapIfDiffers(path, rule, FieldNotInTables)
		return
	}
	p.fixed(path, rule, source)
}

type checker struct {
	apiVersion string
	check      func(*pair)
	// first is the first minor whose source shows this apiVersion served by
	// default, or zero when every covered minor does.
	first int
}

func nothingFixed(*pair) {}

// noFixedField records that the update check of a kind compares no field of
// the old object.
func noFixedField(source table) func(*pair) {
	return func(p *pair) {
		if evidence, ok := source.at(p.minor); ok {
			p.result.NoFixedField = append(p.result.NoFixedField, Unfixed{Object: p.object, Evidence: evidence})
		}
	}
}

// kinds lists the group and kind of every kind the tables cover.
var kinds = map[string]checker{
	"apps/Deployment":  {"apps/v1", (*pair).deployment, 0},
	"apps/DaemonSet":   {"apps/v1", (*pair).daemonSet, 0},
	"apps/ReplicaSet":  {"apps/v1", (*pair).replicaSet, 0},
	"apps/StatefulSet": {"apps/v1", (*pair).statefulSet, 0},
	"batch/Job":        {"batch/v1", (*pair).job, 0},
	"batch/CronJob":    {"batch/v1", nothingFixed, 0},

	"/Service":               {"v1", (*pair).service, 0},
	"/PersistentVolume":      {"v1", (*pair).volume, 0},
	"/PersistentVolumeClaim": {"v1", (*pair).claim, 0},
	"/Pod":                   {"v1", (*pair).pod, 0},
	"/Secret":                {"v1", (*pair).secret, 0},
	"/ConfigMap":             {"v1", (*pair).configMap, 0},
	"/ServiceAccount":        {"v1", nothingFixed, 0},

	"storage.k8s.io/StorageClass":                   {"storage.k8s.io/v1", (*pair).storageClass, 0},
	"storage.k8s.io/CSIDriver":                      {"storage.k8s.io/v1", (*pair).driver, 0},
	"networking.k8s.io/IngressClass":                {"networking.k8s.io/v1", (*pair).ingressClass, 0},
	"networking.k8s.io/Ingress":                     {"networking.k8s.io/v1", nothingFixed, 0},
	"policy/PodDisruptionBudget":                    {"policy/v1", nothingFixed, 0},
	"rbac.authorization.k8s.io/RoleBinding":         {"rbac.authorization.k8s.io/v1", (*pair).roleBinding, 0},
	"rbac.authorization.k8s.io/ClusterRoleBinding":  {"rbac.authorization.k8s.io/v1", (*pair).clusterRoleBinding, 0},
	"scheduling.k8s.io/PriorityClass":               {"scheduling.k8s.io/v1", (*pair).priorityClass, 0},
	"apiextensions.k8s.io/CustomResourceDefinition": {"apiextensions.k8s.io/v1", (*pair).definition, 0},

	"rbac.authorization.k8s.io/Role":                                {"rbac.authorization.k8s.io/v1", noFixedField(roleUpdate), 0},
	"rbac.authorization.k8s.io/ClusterRole":                         {"rbac.authorization.k8s.io/v1", noFixedField(clusterRoleUpdate), 0},
	"admissionregistration.k8s.io/MutatingWebhookConfiguration":     {"admissionregistration.k8s.io/v1", noFixedField(mutatingWebhookUpdate), 0},
	"admissionregistration.k8s.io/ValidatingWebhookConfiguration":   {"admissionregistration.k8s.io/v1", noFixedField(validatingWebhookUpdate), 0},
	"admissionregistration.k8s.io/ValidatingAdmissionPolicy":        {"admissionregistration.k8s.io/v1", noFixedField(admissionPolicyUpdate), 30},
	"admissionregistration.k8s.io/ValidatingAdmissionPolicyBinding": {"admissionregistration.k8s.io/v1", noFixedField(admissionBindingUpdate), 30},
	"resource.k8s.io/DeviceClass":                                   {"resource.k8s.io/v1", noFixedField(deviceClassUpdate), 34},
}

func (p *pair) check() {
	found, ok := kinds[pairingGroup(p.next.APIVersion, p.next.Kind)+"/"+p.next.Kind]
	switch {
	case !ok:
		p.gap(nil, "", KindNotInTables)
	case p.old.APIVersion != found.apiVersion || p.next.APIVersion != found.apiVersion || p.minor < found.first:
		p.gap(nil, "", APIVersionNotInTables)
	default:
		p.result.Checked = append(p.result.Checked, p.object)
		// A uid the render writes is compared with the stored one.
		p.gapIfDiffers(at("metadata", "uid"), "metadata.uid", LivingState)
		found.check(p)
	}
}

func (p *pair) deployment() {
	p.fixed(at("spec", "selector"), "deployment.selector", selectorTable("deployment", deploymentSelectorLines, p.minor))
}

func (p *pair) daemonSet() {
	p.fixed(at("spec", "selector"), "daemonset.selector", selectorTable("daemonset", daemonSetSelectorLines, p.minor))
}

func (p *pair) replicaSet() {
	p.fixed(at("spec", "selector"), "replicaset.selector", selectorTable("replicaset", replicaSetSelectorLines, p.minor))
}

// specKeys returns the sorted member names of spec in either render.
func (p *pair) specKeys() []string {
	seen := map[string]bool{}
	for _, document := range []intake.Document{p.old, p.next} {
		spec, _ := get(document, at("spec")).(map[string]any)
		for name := range spec {
			seen[name] = true
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func (p *pair) statefulSet() {
	p.fixed(at("spec", "selector"), "statefulset.selector", statefulSetTable("261", p.minor))
	p.fixed(at("spec", "serviceName"), "statefulset.serviceName", statefulSetTable("263", p.minor))
	claims := at("spec", "volumeClaimTemplates")
	a, b := p.values(claims)
	d := claimReading.compare(claims.keys(), a, b)
	if (a == nil) != (b == nil) && d != same {
		// The rule names adding and removing claim templates.
		d = changed
	}
	p.decide(d, claims, "statefulset.volumeClaimTemplates", statefulSetTable("262", p.minor))
	p.fixedWithDefault(at("spec", "podManagementPolicy"), "statefulset.podManagementPolicy", statefulSetTable("264", p.minor), "OrderedReady")
	if p.minor <= 32 {
		p.fixedWithDefault(at("spec", "revisionHistoryLimit"), "statefulset.revisionHistoryLimit", statefulSetTable("", p.minor), json.Number("10"))
	}

	for _, name := range p.specKeys() {
		path := at("spec", name)
		switch name {
		case "selector", "serviceName", "volumeClaimTemplates", "podManagementPolicy", "revisionHistoryLimit",
			"replicas", "template", "updateStrategy":
			continue
		case "minReadySeconds":
			switch {
			case p.minor >= 23:
				continue
			case p.minor == 22:
				p.gapIfDiffers(path, "statefulset.minReadySeconds", FeatureGate)
				continue
			}
		case "persistentVolumeClaimRetentionPolicy":
			if p.minor >= 23 {
				continue
			}
		case "ordinals":
			if p.minor >= 26 {
				continue
			}
		}
		p.gapIfDiffers(path, "statefulset.spec", FieldNotInTables)
	}
}

func (p *pair) job() {
	// A finished job with a time to live is removed by the cluster, and its
	// successor is created, not updated.
	p.mayBeGone = get(p.old, at("spec", "ttlSecondsAfterFinished")) != nil
	p.fixed(at("spec", "selector"), "job.selector", jobSelector)
	p.completions()
	p.since(21, at("spec", "completionMode"), "job.completionMode", jobCompletionMode)
	p.since(25, at("spec", "podFailurePolicy"), "job.podFailurePolicy", jobFailurePolicy)
	p.since(28, at("spec", "backoffLimitPerIndex"), "job.backoffLimitPerIndex", jobPerIndexLimit)
	p.since(30, at("spec", "managedBy"), "job.managedBy", jobManagedBy)
	p.since(30, at("spec", "successPolicy"), "job.successPolicy", jobSuccessPolicy)
	// Whether a template may change depends on whether the job is suspended.
	p.gapIfDiffers(at("spec", "template"), "job.template", LivingState)
	p.gapIfDiffers(at("spec", "scheduling"), "job.scheduling", FeatureGate)
}

// jobCounts returns completions and parallelism as the server fills them in
// (SetDefaults_Job, pkg/apis/batch/v1/defaults.go): both are one when both are
// left out; parallelism alone is one when left out; completions stays unset
// when only parallelism is written, which makes the job a work queue.
func jobCounts(document intake.Document) (completions, parallelism any) {
	completions = get(document, at("spec", "completions"))
	parallelism = get(document, at("spec", "parallelism"))
	if completions == nil && parallelism == nil {
		completions = json.Number("1")
	}
	if parallelism == nil {
		parallelism = json.Number("1")
	}
	return completions, parallelism
}

func (p *pair) completions() {
	path := at("spec", "completions")
	const rule = "job.completions"
	a, _ := jobCounts(p.old)
	b, parallelism := jobCounts(p.next)
	d := changed
	switch {
	case a == nil && b == nil:
		d = same
	case a != nil && b != nil:
		d = scalar(false, a, b)
	}
	if d != changed {
		p.decide(d, path, rule, jobCompletions)
		return
	}
	// Indexed jobs may change completions together with parallelism.
	oldMode, newMode := p.strings(at("spec", "completionMode"))
	// An indexed job always has completions, so a work queue on either side
	// is not one.
	tandem := a != nil && b != nil && scalar(false, b, parallelism) == same
	switch {
	case !tandem || p.minor < 27:
		p.report(path, rule, jobCompletions)
	case oldMode == "Indexed" || newMode == "Indexed":
		if p.minor <= 30 {
			p.gap(path, rule, FeatureGate)
		}
	case oldMode == "" && newMode == "":
		p.gap(path, rule, DefaultNotCited)
	default:
		p.report(path, rule, jobCompletions)
	}
}

// primaryIP is the first cluster address a render writes; ok is false when
// the two spellings of it disagree.
func primaryIP(document intake.Document) (string, bool) {
	single, _ := get(document, at("spec", "clusterIP")).(string)
	first, _ := get(document, at("spec", "clusterIPs", 0)).(string)
	switch {
	case single == "":
		return first, true
	case first == "" || first == single:
		return single, true
	}
	return "", false
}

func (p *pair) service() {
	oldType, newType := p.strings(at("spec", "type"))
	// Changes from or to an external name release the addresses.
	if oldType == "ExternalName" || newType == "ExternalName" {
		return
	}
	oldIP, oldOK := primaryIP(p.old)
	newIP, newOK := primaryIP(p.next)
	ipPath := at("spec", "clusterIP")
	if get(p.next, ipPath) == nil {
		ipPath = at("spec", "clusterIPs")
	}
	table := core(serviceClusterIPLines, 0)
	switch {
	case !oldOK || !newOK:
		p.gap(ipPath, "service.clusterIP", DefaultNotCited)
	case newIP == "":
		// An address that is left out is copied from the live object.
	case oldIP == "":
		p.gap(ipPath, "service.clusterIP", LivingState)
	case oldIP != newIP:
		p.report(ipPath, "service.clusterIP", table)
	}
	oldSecond, newSecond := p.strings(at("spec", "clusterIPs", 1))
	_, newList := p.values(at("spec", "clusterIPs"))
	switch {
	case oldSecond != "" && newSecond != "" && oldSecond != newSecond:
		p.report(at("spec", "clusterIPs"), "service.clusterIP", table)
	case oldSecond != "" && newSecond == "" && newList != nil:
		p.gap(at("spec", "clusterIPs"), "service.clusterIP", LivingState)
	}
	p.families(oldIP == "None" || newIP == "None")

	if oldType == "LoadBalancer" && newType == "LoadBalancer" {
		class := at("spec", "loadBalancerClass")
		a, b := p.values(class)
		switch {
		case p.minor < 21:
			p.gapIfDiffers(class, "service.loadBalancerClass", FieldNotInTables)
		case (a == nil) != (b == nil):
			p.report(class, "service.loadBalancerClass", core(serviceClassLines, 0))
		default:
			p.fixed(class, "service.loadBalancerClass", core(serviceClassLines, 0))
		}
		oldPolicy, newPolicy := p.strings(at("spec", "externalTrafficPolicy"))
		if oldPolicy == "Local" && newPolicy == "Local" {
			port := at("spec", "healthCheckNodePort")
			before, after := p.values(port)
			switch {
			case after == nil:
				// Copied from the live object.
			case before == nil:
				p.gap(port, "service.healthCheckNodePort", LivingState)
			default:
				p.fixed(port, "service.healthCheckNodePort", healthPortTable(p.minor))
			}
		}
	}
}

func (p *pair) families(headless bool) {
	path := at("spec", "ipFamilies")
	const rule = "service.ipFamilies"
	a, b := p.values(path)
	old, _ := a.([]any)
	next, _ := b.([]any)
	switch {
	case headless:
		return
	case len(next) == 0:
		p.gapIfDiffers(path, rule, DefaultNotCited)
		return
	case len(old) == 0:
		p.gap(path, rule, LivingState)
		return
	}
	d := same
	for index := range min(len(old), len(next)) {
		d = max(d, scalar(false, old[index], next[index]))
	}
	policy, _ := get(p.next, at("spec", "ipFamilyPolicy")).(string)
	switch {
	case d != same && p.minor == 20:
		p.gap(path, rule, FeatureGate)
	case d != same:
		p.decide(d, path, rule, core(serviceFamilyLines, 0))
	case len(next) < len(old) && policy != "SingleStack":
		p.gap(path, rule, LivingState)
	}
}

// volumeSources are the volume sources the tables name.
var volumeSources = []string{"csi", "nfs", "hostPath"}

// volumeMutable are the other spec members of a volume that have rules of
// their own or none.
var volumeMutable = []string{"capacity", "accessModes", "claimRef", "persistentVolumeReclaimPolicy", "storageClassName", "mountOptions"}

func (p *pair) volume() {
	source := core(volumeSourceLines, 0)
	written := func(document intake.Document) []string {
		var names []string
		for _, name := range volumeSources {
			if get(document, at("spec", name)) != nil {
				names = append(names, name)
			}
		}
		return names
	}
	old, next := written(p.old), written(p.next)
	switch {
	case len(old) == 1 && len(next) == 1 && old[0] != next[0]:
		p.report(at("spec", old[0]), "pv.source", source)
	case len(old) == 1 && len(next) == 1:
		a, b := p.values(at("spec", old[0]))
		// Adding the controller expand secret is allowed.
		if from, ok := a.(map[string]any); ok && old[0] == "csi" && from["controllerExpandSecretRef"] == nil {
			if to, ok := b.(map[string]any); ok {
				trimmed := map[string]any{}
				for name, value := range to {
					if name != "controllerExpandSecretRef" {
						trimmed[name] = value
					}
				}
				b = trimmed
			}
		}
		p.decide(plainReading.compare([]string{"spec", old[0]}, a, b), at("spec", old[0]), "pv.source", source)
	default:
		for _, name := range volumeSources {
			p.gapIfDiffers(at("spec", name), "pv.source", FieldNotInTables)
		}
	}

	p.fixed(at("spec", "volumeMode"), "pv.volumeMode", core(volumeModeLines, 0))
	p.nodeAffinity()

	class := at("spec", "volumeAttributesClassName")
	a, b := p.values(class)
	switch {
	case p.differs(class) == same:
	case p.minor < 29:
		p.gap(class, "pv.volumeAttributesClassName", FieldNotInTables)
	case p.minor >= 34 && a != nil && b == nil:
		p.report(class, "pv.volumeAttributesClassName", core(volumeClassLines, 1))
	default:
		p.gap(class, "pv.volumeAttributesClassName", FeatureGate)
	}

	for _, name := range p.specKeys() {
		if slices.Contains(volumeSources, name) || slices.Contains(volumeMutable, name) ||
			name == "volumeMode" || name == "nodeAffinity" || name == "volumeAttributesClassName" {
			continue
		}
		p.gapIfDiffers(at("spec", name), "pv.spec", FieldNotInTables)
	}
}

// mentions reports whether any key or string in value contains part.
func mentions(value any, part string) bool {
	switch typed := value.(type) {
	case string:
		return strings.Contains(typed, part)
	case map[string]any:
		for key, child := range typed {
			if strings.Contains(key, part) || mentions(child, part) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if mentions(child, part) {
				return true
			}
		}
	}
	return false
}

func (p *pair) nodeAffinity() {
	path := at("spec", "nodeAffinity")
	const rule = "pv.nodeAffinity"
	old, next := p.values(path)
	// The rule holds only once the field is set.
	if old == nil || p.differs(path) == same && next != nil {
		return
	}
	switch {
	case p.minor >= 35:
		p.gap(path, rule, FeatureGate)
	case p.minor >= 27 && mentions(old, "beta.kubernetes.io"):
		// The rewrite of beta node labels is allowed.
		p.gap(path, rule, DefaultNotCited)
	case next == nil:
		p.report(path, rule, core(volumeAffinityLines, 0))
	default:
		p.fixed(path, rule, core(volumeAffinityLines, 0))
	}
}

const storageClassAnnotation = "volume.beta.kubernetes.io/storage-class"

// claimKnown are the claim spec members with rules below.
var claimKnown = []string{"accessModes", "selector", "dataSource", "dataSourceRef", "volumeName", "storageClassName", "volumeMode", "volumeAttributesClassName", "resources"}

func (p *pair) claim() {
	spec := core(claimSpecLines, 0)
	for _, name := range []string{"accessModes", "selector", "dataSource", "dataSourceRef"} {
		p.fixed(at("spec", name), "pvc.spec", spec)
	}
	p.fixed(at("spec", "resources", "limits"), "pvc.spec", spec)
	p.gapIfDiffers(at("spec", "resources", "requests", "storage"), "pvc.size", LivingState)

	// The volume name may be set once from empty. Whether the claim in the
	// cluster already has one is not in a render that leaves it empty.
	volume := at("spec", "volumeName")
	oldName, newName := p.values(volume)
	unset := func(name any) bool { return name == nil || name == "" }
	switch {
	case unset(oldName) && unset(newName):
	case !unset(oldName) && !unset(newName):
		p.fixed(volume, "pvc.spec", spec)
	default:
		p.gap(volume, "pvc.spec", LivingState)
	}

	class := at("spec", "storageClassName")
	p.onceSet(class, "pvc.storageClassName", spec)
	if a, b := p.values(class); a == nil && b != nil {
		p.gap(class, "pvc.storageClassName", LivingState)
	}

	p.classAnnotation()
	p.fixed(at("spec", "volumeMode"), "pvc.volumeMode", core(claimModeLines, 0))
	p.gapIfDiffers(at("spec", "volumeAttributesClassName"), "pvc.volumeAttributesClassName", LivingState)

	for _, name := range p.specKeys() {
		if !slices.Contains(claimKnown, name) {
			p.gapIfDiffers(at("spec", name), "pvc.spec", FieldNotInTables)
		}
	}
}

// classAnnotation compares the old storage class annotation. Writing or leaving
// it out is not reported: moving from it to the field is allowed.
func (p *pair) classAnnotation() {
	const rule = "pvc.storageClassAnnotation"
	path := at("metadata", "annotations", storageClassAnnotation)
	written := func(document intake.Document) (any, bool) {
		annotations, _ := get(document, at("metadata", "annotations")).(map[string]any)
		value, found := annotations[storageClassAnnotation]
		if value == nil {
			value = ""
		}
		return value, found
	}
	a, inOld := written(p.old)
	b, inNew := written(p.next)
	switch {
	case inOld && inNew:
		p.decide(scalar(false, a, b), path, rule, core(claimAnnotationLines, 0))
	case inOld || inNew:
		p.gap(path, rule, DefaultNotCited)
	}
}

// list returns the items at path.
func list(document intake.Document, path place) []any {
	items, _ := get(document, path).([]any)
	return items
}

func (p *pair) pod() {
	spec := core(podSpecLines, 0)
	for _, name := range p.specKeys() {
		path := at("spec", name)
		switch name {
		case "containers", "initContainers":
			p.containers(name)
		case "activeDeadlineSeconds":
			p.deadline()
		case "tolerations":
			p.tolerations()
		case "schedulingGates":
			p.schedulingGates()
		case "terminationGracePeriodSeconds":
			a, b := p.values(path)
			before, beforeOK := a.(json.Number)
			// A negative period may become one second.
			if p.minor >= 22 && beforeOK && strings.HasPrefix(before.String(), "-") && b == json.Number("1") {
				continue
			}
			p.fixed(path, "pod.spec", spec)
		case "nodeSelector", "affinity":
			p.gapIfDiffers(path, "pod.spec", LivingState)
		default:
			p.fixed(path, "pod.spec", spec)
		}
	}
	p.gapIfDiffers(at("metadata", "annotations"), "pod.annotations", FieldNotInTables)
}

func (p *pair) containers(name string) {
	path := at("spec", name)
	old, next := list(p.old, path), list(p.next, path)
	if len(old) != len(next) {
		p.report(path, "pod.containerCount", core(podCountLines, 0))
		return
	}
	spec := core(podSpecLines, 0)
	for index := range old {
		a, aok := old[index].(map[string]any)
		b, bok := next[index].(map[string]any)
		if !aok || !bok {
			p.gapIfDiffers(path, "pod.spec", DefaultNotCited)
			return
		}
		seen := map[string]bool{}
		for member := range a {
			seen[member] = true
		}
		for member := range b {
			seen[member] = true
		}
		members := make([]string, 0, len(seen))
		for member := range seen {
			members = append(members, member)
		}
		slices.Sort(members)
		for _, member := range members {
			field := at("spec", name, index, member)
			switch {
			case member == "image":
			case member == "resources" && p.minor >= 27 && p.minor <= 31:
				p.gapIfDiffers(field, "pod.spec", FeatureGate)
			default:
				p.fixed(field, "pod.spec", spec)
			}
		}
	}
}

func (p *pair) deadline() {
	path := at("spec", "activeDeadlineSeconds")
	const rule = "pod.activeDeadlineSeconds"
	a, b := p.values(path)
	before, beforeOK := a.(json.Number)
	after, afterOK := b.(json.Number)
	switch {
	case a == nil:
	case b == nil:
		p.report(path, rule, core(podDeadlineLines, 1))
	case !beforeOK || !afterOK || !decimalRE.MatchString(before.String()) || !decimalRE.MatchString(after.String()):
		p.gapIfDiffers(path, rule, DefaultNotCited)
	default:
		x, errX := before.Int64()
		y, errY := after.Int64()
		if errX != nil || errY != nil {
			p.gapIfDiffers(path, rule, DefaultNotCited)
		} else if y > x {
			p.report(path, rule, core(podDeadlineLines, 0))
		}
	}
}

// tolerationMatch compares an existing toleration with a proposed one. The
// seconds may change.
func tolerationMatch(a, b any) difference {
	left, lok := a.(map[string]any)
	right, rok := b.(map[string]any)
	if !lok || !rok {
		return unsure
	}
	result := same
	for _, name := range []string{"key", "operator", "value", "effect"} {
		switch {
		case left[name] == nil && right[name] == nil:
		case left[name] == nil || right[name] == nil:
			result = max(result, unsure)
		default:
			result = max(result, scalar(false, left[name], right[name]))
		}
	}
	return result
}

func (p *pair) tolerations() {
	path := at("spec", "tolerations")
	next := list(p.next, path)
	worst := same
	for _, old := range list(p.old, path) {
		best := changed
		for _, candidate := range next {
			best = min(best, tolerationMatch(old, candidate))
		}
		worst = max(worst, best)
	}
	p.decide(worst, path, "pod.tolerations", core(podTolerationLines, 0))
}

func (p *pair) schedulingGates() {
	path := at("spec", "schedulingGates")
	names := map[any]bool{}
	for _, gate := range list(p.old, path) {
		if object, ok := gate.(map[string]any); ok {
			if name, ok := object["name"].(string); ok {
				names[name] = true
			}
		}
	}
	added := false
	for _, gate := range list(p.next, path) {
		object, _ := gate.(map[string]any)
		name, ok := object["name"].(string)
		added = added || ok && !names[name]
	}
	switch {
	case !added:
	case p.minor < 26:
		p.gap(path, "pod.schedulingGates", FieldNotInTables)
	case p.minor == 26:
		p.gap(path, "pod.schedulingGates", FeatureGate)
	default:
		p.report(path, "pod.schedulingGates", core(podSchedulingGates, 0))
	}
}

// immutableFlag reports removing the flag and says whether the old object
// carries it.
func (p *pair) immutableFlag(rule string, source table) bool {
	old, next := p.values(at("immutable"))
	if old != true {
		return false
	}
	if next != true {
		p.report(at("immutable"), rule, source)
	}
	return true
}

func (p *pair) secret() {
	p.fixed(at("type"), "secret.type", core(secretTypeLines, 0))
	if p.immutableFlag("secret.immutable", core(secretFlagLines, 0)) {
		// The payload is removed when the render is read, so it cannot be
		// compared.
		p.gap(at("data"), "secret.data", PayloadNotRead)
	}
}

func (p *pair) configMap() {
	if p.immutableFlag("configmap.immutable", core(configMapLines, 0)) {
		p.fixed(at("data"), "configmap.data", core(configMapLines, 1))
		p.fixed(at("binaryData"), "configmap.binaryData", core(configMapLines, 2))
	}
}

func storage(lines string, part int) table {
	return table{file: storageValid, lines: lines, part: part}
}

func (p *pair) storageClass() {
	p.fixed(at("parameters"), "storageclass.parameters", storage(storageClassLines, 0))
	p.fixed(at("provisioner"), "storageclass.provisioner", storage(storageClassLines, 1))
	p.fixed(at("reclaimPolicy"), "storageclass.reclaimPolicy", storage(storageClassLines, 2))
	p.fixed(at("volumeBindingMode"), "storageclass.volumeBindingMode", storage(storageClassLines, 3))
}

func (p *pair) driver() {
	if p.minor == 20 {
		p.fixed(at("spec"), "csidriver.spec", storage(driverWholeLines, 0))
		return
	}
	p.fixed(at("spec", "attachRequired"), "csidriver.attachRequired", storage(driverFieldLines, 0))
	p.fixed(at("spec", "volumeLifecycleModes"), "csidriver.volumeLifecycleModes", storage(driverFieldLines, 1))
	if p.minor <= 29 {
		p.fixed(at("spec", "fsGroupPolicy"), "csidriver.fsGroupPolicy", storage(driverPolicyLines, 0))
		p.fixed(at("spec", "podInfoOnMount"), "csidriver.podInfoOnMount", storage(driverPolicyLines, 1))
	}
	if p.minor <= 22 {
		p.fixed(at("spec", "storageCapacity"), "csidriver.storageCapacity", storage(driverCapacityLines, 0))
	}
}

func (p *pair) ingressClass() {
	p.fixed(at("spec", "controller"), "ingressclass.controller", table{file: networkingValid, lines: ingressClassLines})
}

func (p *pair) roleBinding() {
	p.fixed(at("roleRef"), "rolebinding.roleRef", table{file: rbacValid, lines: roleBindingLines})
}

func (p *pair) clusterRoleBinding() {
	p.fixed(at("roleRef"), "clusterrolebinding.roleRef", table{file: rbacValid, lines: clusterBindingLines})
}

func (p *pair) priorityClass() {
	p.fixed(at("value"), "priorityclass.value", table{file: schedulingValid, lines: priorityClassLines, part: 0})
	p.fixed(at("preemptionPolicy"), "priorityclass.preemptionPolicy", table{file: schedulingValid, lines: priorityClassLines, part: 1})
}

// versionNames returns the names under spec.versions.
func versionNames(document intake.Document) map[string]bool {
	names := map[string]bool{}
	for _, version := range list(document, at("spec", "versions")) {
		object, _ := version.(map[string]any)
		if name, ok := object["name"].(string); ok {
			names[name] = true
		}
	}
	return names
}

func (p *pair) definition() {
	p.fixed(at("spec", "group"), "crd.group", table{file: definitionValid, lines: definitionNameLines, part: 2})
	p.fixed(at("spec", "names", "plural"), "crd.plural", table{file: definitionValid, lines: definitionNameLines, part: 3})
	// Both hold only once the definition is established in the cluster.
	p.gapIfDiffers(at("spec", "scope"), "crd.scope", LivingState)
	p.gapIfDiffers(at("spec", "names", "kind"), "crd.kind", LivingState)
	// Whether a version may go depends on the stored versions.
	next := versionNames(p.next)
	for name := range versionNames(p.old) {
		if !next[name] {
			p.gap(at("spec", "versions"), "crd.storedVersions", LivingState)
			return
		}
	}
}
