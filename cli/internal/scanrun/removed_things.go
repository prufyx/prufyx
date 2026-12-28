// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	_ "embed"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// This file names the things in the manifests, other than API versions, that a
// Kubernetes release removed. Each one is a gap, so the answer can never pass
// over it, except an option a component was seen to refuse (removed_seen.go),
// which blocks. No rule and no knowledge revision takes part. What was
// removed, when and where it can stand is data (data/kubernetes-removed.json),
// with an upstream source for every row.
//
// A thing is read only from its carrier: a volume or provisioner field, the
// command or args of a Kubernetes component, a component configuration of its
// kind, or an annotation key of Kubernetes. A bare word elsewhere is not read.

//go:embed data/kubernetes-removed.json
var removedData []byte

// removedRow is one row of the table.
type removedRow struct {
	// Release is the first release without the thing, "1.N".
	Release string `json:"release"`
	// Carrier is where the thing stands: volume, provisioner, host-socket,
	// flag, flag-value, feature-gate, admission-plugin, config-api,
	// config-field, scheduler-plugin or annotation.
	Carrier string `json:"carrier"`
	// Source is the upstream page or changelog that says so.
	Source string `json:"source"`
	// Names are field, provisioner, option, plugin or annotation names.
	Names      []string `json:"names,omitempty"`
	Components []string `json:"components,omitempty"`
	Kinds      []string `json:"kinds,omitempty"`
	APIVersion string   `json:"apiVersion,omitempty"`
	Path       string   `json:"path,omitempty"`
	Values     []string `json:"values,omitempty"`
	Except     []string `json:"except,omitempty"`
	// Verb replaces "removed in".
	Verb string `json:"verb,omitempty"`
	// Redirected marks an in-tree driver whose operations a CSI driver takes.
	Redirected bool `json:"redirected,omitempty"`
	// Seen are the refusals observed for options of a flag row, or for the
	// gates of a feature-gate row.
	Seen []seenRefusal `json:"seen,omitempty"`
	// KubeadmRemoves links the upstream code by which kubeadm takes the option
	// out of the kubelet's options during an upgrade. Such an option never
	// blocks from kubeadm extraArgs.
	KubeadmRemoves string `json:"kubeadmRemoves,omitempty"`
	// ConfigSeen are the gates of a feature-gate row refused from a component
	// configuration file; DistributionSeen the refusals seen on a distribution
	// from its own configuration file.
	ConfigSeen       []configSighting       `json:"configSeen,omitempty"`
	DistributionSeen []distributionSighting `json:"distributionSeen,omitempty"`

	minor uint64
}

var removedTable = sync.OnceValues(func() ([]removedRow, error) {
	var table struct {
		Rows []removedRow `json:"rows"`
	}
	if err := json.Unmarshal(removedData, &table); err != nil {
		return nil, err
	}
	for i := range table.Rows {
		row := &table.Rows[i]
		major, minor, ok := majorMinor(row.Release)
		if !ok || major != 1 || row.Carrier == "" || row.Source == "" {
			return nil, ErrIntegrity
		}
		row.minor = minor
	}
	if len(table.Rows) == 0 {
		return nil, ErrIntegrity
	}
	return table.Rows, nil
})

// removedUse is one use of something in one document.
type removedUse struct {
	what, field string
	key         scanreport.GapKey
	verb        string
	source      string
	minor       uint64
	// component is the program an unread kubeadm field configures.
	component string
	// crossingOnly: a cluster already at or past the release runs with the
	// replacement (a CSI driver, another Docker provider), so only the upgrade
	// that crosses the release asks about it. Otherwise any target at or past
	// the release does.
	crossingOnly bool
	// seen is set when the manifests give the option to the component that was
	// seen to refuse it; imageMinor is then the minor version of its image.
	seen       *seenRefusal
	imageMinor uint64
	// isGate marks a use of one feature gate. blockOnly marks one that only
	// ever blocks: where it does not, the gap for feature gates stands for it.
	isGate, blockOnly bool
	// route is how the setting reaches the component; distribution is the
	// declared one a routeNode sighting is of.
	route        removedRoute
	distribution string
	// kubeadmRemoves is that of the row, for the kubelet. held says why a use
	// that was seen does not block, and goes into its gap.
	kubeadmRemoves, held string
}

// featureGatesSource is the upstream list of removed feature gates.
const featureGatesSource = "https://kubernetes.io/docs/reference/command-line-tools-reference/feature-gates-removed/"

// removedThingGaps adds one gap for each removed thing the manifests use and
// the target release no longer has. It names the first object that uses it and
// counts the others. A use that blocks (blocksSeen) is a finding on the path
// instead. A table that cannot be read is an integrity failure, never an empty
// one.
func (r *kubernetesRun) removedThingGaps(path *scanreport.Path, from, to string, redact bool) error {
	rows, err := removedTable()
	if err != nil {
		return ErrIntegrity
	}
	toMajor, toMinor, ok := majorMinor(to)
	if !ok {
		return nil // no target line: the path already has a gap of its own
	}
	fromMajor, fromMinor, fromOK := majorMinor(from)
	applies := func(use removedUse) bool {
		if use.key == scanreport.GapKubeadmSettingUnread {
			return true // no rule reads it for any step, a patch step included
		}
		if use.key == scanreport.GapFeatureGates || use.key == scanreport.GapConfigUnread ||
			use.key == scanreport.GapConfigCarried || use.key == scanreport.GapArgumentVariable {
			// Any step to another release line.
			return !fromOK || toMajor != fromMajor || toMinor > fromMinor
		}
		if toMajor == 1 && toMinor < use.minor || toMajor < 1 {
			return false
		}
		return !use.crossingOnly || !fromOK || fromMajor < 1 || fromMajor == 1 && fromMinor < use.minor
	}
	type found struct {
		use    removedUse
		source intake.Source
		kind   string
		count  int
	}
	seen := map[string]*found{}
	var order []string
	add := func(use removedUse, source intake.Source, kind string) {
		id := string(use.key) + "\x00" + use.what + "\x00" + use.held
		if existing := seen[id]; existing != nil {
			existing.count++
			return
		}
		seen[id] = &found{use: use, source: source, kind: kind, count: 1}
		order = append(order, id)
	}
	// blocking are the uses that block, by component and option; held keeps
	// each of them for the gap it becomes if no hop reaches its release.
	blocking := map[string]*seenBlock{}
	held := map[string][]func(){}
	// What the cluster configurations say about the images holds for every
	// document, so all are read before any use is judged.
	type read struct {
		source intake.Source
		kind   string
		uses   []removedUse
		// hold says why nothing of this input blocks, or "".
		hold  string
		nulls map[string]bool
	}
	var reads []read
	var images kubeadmImages
	carried := removedUse{field: "text", key: scanreport.GapConfigCarried}
	carriedNodes := slices.Clone(r.workspace.UnreadNodes)
	for _, document := range r.workspace.Documents {
		uses, said := removedUses(rows, document.Value)
		images.add(said)
		uses = append(uses, patchUses(rows, document.Value)...)
		unreadText, node := carriedIn(document.Kind, document.Value, &images)
		if unreadText {
			uses = append(uses, carried)
		}
		if node {
			carriedNodes = append(carriedNodes, document.Source)
		}
		hold := ""
		if document.CommentAction {
			hold = "a mark of a template in its text may change or remove it"
		}
		reads = append(reads, read{source: document.Source, kind: document.Kind, uses: uses, hold: hold, nulls: document.ExplicitNulls})
	}
	// named are the files a gap for unread text already stands for.
	named := map[string]bool{}
	for _, document := range reads {
		if slices.ContainsFunc(document.uses, func(use removedUse) bool { return use.key == scanreport.GapConfigCarried }) {
			named[document.source.Display] = true
		}
	}
	// A document of a file that is not read as a manifest (a kustomization
	// without a kind) is kept as auxiliary. The patches it holds as text are
	// read as those of a document are, unless the document is one too.
	for _, document := range r.workspace.Auxiliary {
		var uses []removedUse
		asDocument := slices.ContainsFunc(r.workspace.Documents, func(d intake.Document) bool {
			return d.Source.Display == document.Source.Display && d.Source.Document == document.Source.Document
		})
		if !asDocument {
			uses = patchUses(rows, document.Value)
		}
		unreadText, node := carriedIn(document.Kind, document.Value, &images)
		if unreadText {
			uses = append(uses, carried)
			named[document.Source.Display] = true
		}
		if len(uses) > 0 {
			reads = append(reads, read{source: document.Source, kind: document.Kind, uses: uses})
		}
		if node {
			carriedNodes = append(carriedNodes, document.Source)
		}
	}
	for _, source := range r.workspace.CarriedConfigs {
		if named[source.Display] {
			continue
		}
		named[source.Display] = true
		reads = append(reads, read{source: source, uses: []removedUse{{field: "file", key: scanreport.GapConfigCarried}}})
	}
	var nodes []map[string]any
	for _, document := range r.workspace.NodeConfigs {
		nodes = append(nodes, document.Value)
		distribution := ""
		if r.declarations.distributionSet {
			distribution = r.declarations.distribution
		}
		reads = append(reads, read{source: document.Source, kind: "k3s/RKE2 config", uses: nodeUses(rows, document.Value, distribution)})
	}
	upstream := fromOK && fromMajor == 1 && images.upstream(fromMinor)
	unread := unreadNodeHeld(carriedNodes, redact)
	unreadCluster := ""
	if len(r.workspace.UnreadClusters) > 0 {
		unreadCluster = "it is not known what registry " + quotedFile(r.workspace.UnreadClusters[0].Display, redact) + " names"
	}
	for _, document := range reads {
		counted := map[string]bool{}
		for _, use := range document.uses {
			if !applies(use) {
				continue
			}
			blocks := r.blocksSeen(use, from, to, upstream)
			if blocks {
				switch {
				case use.route == routeKubeadm && use.kubeadmRemoves != "":
					blocks, use.held, use.source = false, "kubeadm removes it on upgrade", use.kubeadmRemoves
				case use.route == routeNode:
					use.held = nodeHeld(nodes, use)
					if use.held == "" {
						use.held = unread
					}
					blocks = use.held == "" && !nodeReplaced(nodes, use)
				}
			}
			if blocks {
				switch {
				case document.hold != "":
					blocks, use.held = false, document.hold
				case use.route == routeKubeadm && document.nulls[use.seen.Name]:
					blocks, use.held = false, "a null written for it may remove it from a base file"
				case (use.route == routeKubeadm || use.route == routeConfig) && unreadCluster != "":
					blocks, use.held = false, unreadCluster
				}
			}
			// A gate that only ever blocks, and is held, is still named as held:
			// nothing that was seen refused leaves the report without a word.
			if use.blockOnly && !blocks && use.held == "" {
				continue
			}
			if blocks {
				id := use.seen.Component + "\x00" + use.seen.Name
				if use.isGate {
					id = "gate\x00" + id
				}
				block := blocking[id]
				if block == nil {
					block = &seenBlock{use: use}
					blocking[id] = block
				}
				block.indirect = block.indirect || use.route != routeCommand
				block.kubeadmKubelet = block.kubeadmKubelet || use.route == routeKubeadm && use.seen.Component == "kubelet"
				if !slices.Contains(block.sources, document.source) {
					block.sources = append(block.sources, document.source)
					source, kind := document.source, document.kind
					if !use.blockOnly {
						held[id] = append(held[id], func() { add(use, source, kind) })
					}
				}
				continue
			}
			id := string(use.key) + "\x00" + use.what + "\x00" + use.held
			if counted[id] {
				continue
			}
			counted[id] = true
			add(use, document.source, document.kind)
		}
	}
	ids := make([]string, 0, len(blocking))
	for id := range blocking {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		if !r.addSeenFinding(path, *blocking[id]) {
			for _, gap := range held[id] {
				gap()
			}
		}
	}
	slices.Sort(order)
	for _, id := range order {
		f := seen[id]
		more := ""
		if f.count > 1 {
			more = " (+" + strconv.Itoa(f.count-1) + " more)"
		}
		r.report.Gaps = append(r.report.Gaps, removedGap(kubernetesSlug, f.use, f.kind, f.source, more, redact))
	}
	return nil
}

// etcdSlug is the project whose settings a kubeadm configuration carries.
const etcdSlug = "etcd"

// unreadEtcdGaps names the etcd settings of the kubeadm configurations for an
// etcd upgrade that has no Kubernetes run to name them.
func unreadEtcdGaps(documents []intake.Document, redact bool) []scanreport.Gap {
	applies := func(use removedUse) bool {
		return use.key == scanreport.GapKubeadmSettingUnread && use.component == etcdSlug
	}
	return useGaps(etcdSlug, nil, documents, applies, redact)
}

// useGaps is one gap of component slug for each use that applies, naming the
// first object that has it and counting the others. It never blocks:
// removedThingGaps does that for a Kubernetes run.
func useGaps(slug string, rows []removedRow, documents []intake.Document, applies func(removedUse) bool, redact bool) []scanreport.Gap {
	type found struct {
		use    removedUse
		source intake.Source
		kind   string
		count  int
	}
	seen := map[string]*found{}
	var order []string
	for _, document := range documents {
		counted := map[string]bool{}
		uses, _ := removedUses(rows, document.Value)
		for _, use := range uses {
			id := string(use.key) + "\x00" + use.what
			if !applies(use) || counted[id] {
				continue
			}
			counted[id] = true
			if existing := seen[id]; existing != nil {
				existing.count++
				continue
			}
			seen[id] = &found{use: use, source: document.Source, kind: document.Kind, count: 1}
			order = append(order, id)
		}
	}
	slices.Sort(order)
	var gaps []scanreport.Gap
	for _, id := range order {
		f := seen[id]
		more := ""
		if f.count > 1 {
			more = " (+" + strconv.Itoa(f.count-1) + " more)"
		}
		gaps = append(gaps, removedGap(slug, f.use, f.kind, f.source, more, redact))
	}
	return gaps
}

// quotedFile is a file name as a gap writes it: redacted on request, and cut
// from the left when long, so the file name survives.
func quotedFile(file string, redact bool) string {
	if redact {
		file = scanreport.RedactShort(file)
	}
	if runes := []rune(file); len(runes) > 48 {
		file = "..." + string(runes[len(runes)-45:])
	}
	return strconv.Quote(file)
}

// unreadNodeHeld says why a k3s or RKE2 setting does not block when some input
// may be such a configuration file and was not read, or "". It names the first.
func unreadNodeHeld(unread []intake.Source, redact bool) string {
	if len(unread) == 0 {
		return ""
	}
	return "it is not known what " + quotedFile(unread[0].Display, redact) + " sets"
}

// removedGap words one gap. A kind or a path too long for the text is cut, the
// path from the left, so the file name survives.
func removedGap(slug string, use removedUse, kind string, source intake.Source, more string, redact bool) scanreport.Gap {
	if len(kind) > 40 {
		kind = kind[:40]
	}
	place := quotedFile(source.Display, redact)
	if source.Line > 0 {
		place += " line " + strconv.Itoa(source.Line)
	}
	// A file that is not a manifest has no kind: no space is left before the
	// field.
	found := strings.TrimSpace(kind + " " + use.field + " in " + place + more)
	switch use.key {
	case scanreport.GapFeatureGates:
		return scanreport.NewGap(slug, nil, use.key, found, use.source)
	case scanreport.GapConfigUnread, scanreport.GapArgumentVariable:
		return scanreport.NewGap(slug, nil, use.key, found)
	case scanreport.GapConfigCarried:
		return scanreport.NewGap(slug, nil, use.key, found)
	case scanreport.GapKubeadmSettingUnread:
		return scanreport.NewGap(slug, nil, use.key, found, use.component)
	}
	release := "Kubernetes 1." + strconv.FormatUint(use.minor, 10)
	fact := use.what + ", " + use.verb + " " + release
	switch use.key {
	case scanreport.GapRemovedDockerSocket:
		fact = use.what + "; dockershim was " + use.verb + " " + release
	case scanreport.GapRedirectedDriver:
		fact = use.what + ", in-tree driver " + use.verb + " " + release
	}
	if use.held != "" && use.key == scanreport.GapRemovedThing {
		return scanreport.NewGap(slug, nil, scanreport.GapRemovedThingHeld, fact, found, use.held, use.source)
	}
	return scanreport.NewGap(slug, nil, use.key, fact, found, use.source)
}

// maxWalkDepth is far above the depth intake accepts.
const maxWalkDepth = 256

// componentNames are the Kubernetes programs whose options are read.
var componentNames = []string{"kube-apiserver", "kube-controller-manager", "kube-scheduler", "kubelet", "kube-proxy", "kubectl"}

// componentConfigKinds are the configuration kinds of the components, each
// with the suffix of its API group.
var componentConfigKinds = map[string]string{
	"KubeletConfiguration":               "kubelet.config.k8s.io",
	"KubeProxyConfiguration":             "kubeproxy.config.k8s.io",
	"KubeSchedulerConfiguration":         "kubescheduler.config.k8s.io",
	"KubeControllerManagerConfiguration": "kubecontrollermanager.config.k8s.io",
	"ClusterConfiguration":               "kubeadm.k8s.io",
	"InitConfiguration":                  "kubeadm.k8s.io",
	"JoinConfiguration":                  "kubeadm.k8s.io",
}

// namedConfig finds a component configuration or kubeconfig named in a text,
// in YAML (the kind quoted or not) or in JSON.
var namedConfig = regexp.MustCompile(`\bkind["']?[ \t]*:\s*["']?(Config|KubeletConfiguration|KubeProxyConfiguration|KubeSchedulerConfiguration|KubeControllerManagerConfiguration|ClusterConfiguration|InitConfiguration|JoinConfiguration)\b`)

// clusterAPIKinds are the Cluster API kinds that embed kubeadm configuration,
// as maps without apiVersion and kind of their own.
var clusterAPIKinds = []string{"KubeadmControlPlane", "KubeadmControlPlaneTemplate", "KubeadmConfig", "KubeadmConfigTemplate"}

// removedUses finds every use in one document, at any depth, so that every pod
// template, List item and embedded specification is read, whatever kind holds
// it. Configuration held as text in a ConfigMap is decoded and read too. It
// also returns what the document says about the kubeadm images.
func removedUses(rows []removedRow, document map[string]any) ([]removedUse, kubeadmImages) {
	c := &collector{rows: rows}
	c.object(document)
	if kind, _ := document["kind"].(string); kind == "ConfigMap" {
		data, _ := document["data"].(map[string]any)
		for _, value := range data {
			c.configText(value)
		}
	}
	sortUses(c.uses)
	return c.uses, c.images
}

// sortUses keeps map order out of the report.
func sortUses(uses []removedUse) {
	slices.SortFunc(uses, func(a, b removedUse) int {
		if n := strings.Compare(a.what, b.what); n != 0 {
			return n
		}
		if n := strings.Compare(a.field, b.field); n != 0 {
			return n
		}
		if n := int(a.minor) - int(b.minor); n != 0 {
			return n
		}
		// One gate with two values: the message differs.
		if a.seen != nil && b.seen != nil {
			return strings.Compare(a.seen.Message, b.seen.Message)
		}
		return 0
	})
}

type collector struct {
	rows []removedRow
	uses []removedUse
	// direct is the command of the container being read, when it runs a
	// component by name from its own image.
	direct *directCommand
	// route is that of the options being read.
	route        removedRoute
	distribution string
	images       kubeadmImages
}

func (c *collector) add(row removedRow, what, field string) {
	use := removedUse{what: what, field: field, minor: row.minor, source: row.Source, verb: row.Verb, key: scanreport.GapRemovedThing}
	if use.verb == "" {
		use.verb = "removed in"
	}
	if row.Redirected {
		use.key, use.crossingOnly = scanreport.GapRedirectedDriver, true
	}
	if row.Carrier == "host-socket" {
		use.key, use.crossingOnly = scanreport.GapRemovedDockerSocket, true
	}
	c.uses = append(c.uses, use)
}

func (c *collector) featureGates(field string) {
	c.uses = append(c.uses, removedUse{what: "feature gates", field: field, key: scanreport.GapFeatureGates, source: featureGatesSource})
}

// configText reads one ConfigMap value that holds a component configuration or
// a kubeconfig. Text that names one and cannot be read is said so.
func (c *collector) configText(value any) {
	text, _ := value.(string)
	if !namedConfig.MatchString(text) {
		return
	}
	documents, err := intake.DecodeDocuments([]byte(text))
	if err != nil {
		// It may name another image registry.
		c.images.other = c.images.other || strings.Contains(text, "ClusterConfiguration")
		c.uses = append(c.uses, removedUse{what: "unread configuration", field: "data", key: scanreport.GapConfigUnread})
		return
	}
	for _, document := range documents {
		if object, ok := document.(map[string]any); ok {
			c.object(object)
		}
	}
}

// object reads one document, or one configuration embedded in a document.
func (c *collector) object(document map[string]any) {
	kind, _ := document["kind"].(string)
	apiVersion, _ := document["apiVersion"].(string)
	group, _, _ := strings.Cut(apiVersion, "/")
	isConfig := componentConfigKinds[kind] != "" && group == componentConfigKinds[kind]
	for _, row := range c.rows {
		switch row.Carrier {
		case "volume":
			if kind != "PersistentVolume" {
				continue
			}
			spec, _ := document["spec"].(map[string]any)
			for _, name := range row.Names {
				if value, ok := spec[name]; ok && value != nil {
					c.add(row, name, "spec."+name)
				}
			}
		case "provisioner":
			if name, _ := document["provisioner"].(string); kind == "StorageClass" && slices.Contains(row.Names, name) {
				c.add(row, "provisioner "+name, "provisioner")
			}
		case "host-socket":
			if kind != "PersistentVolume" {
				continue
			}
			spec, _ := document["spec"].(map[string]any)
			c.socket(row, spec["hostPath"], "spec.hostPath.path")
			c.socket(row, spec["local"], "spec.local.path")
		case "config-field":
			// A kubeconfig is of kind Config and has no group.
			if !slices.Contains(row.Kinds, kind) || !(isConfig || kind == "Config") {
				continue
			}
			for _, value := range lookup(document, strings.Split(row.Path, ".")) {
				text, _ := value.(string)
				if len(row.Values) == 0 {
					c.add(row, row.Path, row.Path)
				} else if slices.Contains(row.Values, text) {
					c.add(row, row.Path+" "+text, row.Path)
				}
			}
		case "scheduler-plugin":
			if !isConfig || !slices.Contains(row.Kinds, kind) {
				continue
			}
			walkMaps(document["profiles"], 0, func(object map[string]any) {
				if name, _ := object["name"].(string); slices.Contains(row.Names, name) {
					c.add(row, "scheduler plugin "+name, "profiles")
				}
			})
		}
	}
	if isConfig {
		switch gates := document["featureGates"].(type) {
		case nil:
		case map[string]any:
			if len(gates) > 0 {
				c.featureGates("featureGates")
			}
		default:
			// Gates that cannot be read are still set.
			if gates != "" {
				c.featureGates("featureGates")
			}
		}
		c.configGates(kind, document["featureGates"])
		c.kubeadm(kind, apiVersion, document)
	}
	if strings.HasSuffix(group, ".cluster.x-k8s.io") && slices.Contains(clusterAPIKinds, kind) {
		c.clusterAPI(document)
	}
	walkMaps(document, 0, func(object map[string]any) {
		c.volumes(object)
		c.annotations(kind, object)
		c.configAPI(object)
		c.container(object)
		c.fragment(object)
	})
}

// volumes reads the lists named volumes (and the lists custom resources name
// after it: extraVolumes, additionalVolumes).
func (c *collector) volumes(object map[string]any) {
	for key, child := range object {
		items, ok := child.([]any)
		if !ok || !strings.HasSuffix(strings.ToLower(key), "volumes") {
			continue
		}
		for _, item := range items {
			entry, _ := item.(map[string]any)
			for _, row := range c.rows {
				switch row.Carrier {
				case "volume":
					for _, name := range row.Names {
						if value, ok := entry[name]; ok && value != nil {
							c.add(row, name, "volumes[]."+name)
						}
					}
				case "host-socket":
					c.socket(row, entry["hostPath"], "volumes[].hostPath.path")
				}
			}
		}
	}
}

// socket adds the row when hostPath names one of its sockets or Windows pipes.
func (c *collector) socket(row removedRow, hostPath any, field string) {
	object, _ := hostPath.(map[string]any)
	value, _ := object["path"].(string)
	if value == "" {
		return
	}
	clean := path.Clean(strings.ReplaceAll(value, `\`, "/"))
	base := path.Base(clean)
	if slices.Contains(row.Names, base) && (strings.HasSuffix(base, ".sock") || strings.Contains(clean, "/pipe/")) {
		c.add(row, "a Docker socket of the node", field)
	}
}

func (c *collector) annotations(kind string, object map[string]any) {
	metadata, _ := object["metadata"].(map[string]any)
	annotations, _ := metadata["annotations"].(map[string]any)
	for key := range annotations {
		for _, row := range c.rows {
			if row.Carrier != "annotation" || len(row.Kinds) > 0 && !slices.Contains(row.Kinds, kind) {
				continue
			}
			for _, name := range row.Names {
				// A name ending in "/" is a prefix.
				if key == name || strings.HasSuffix(name, "/") && strings.HasPrefix(key, name) {
					c.add(row, "annotation "+name, "metadata.annotations")
				}
			}
		}
	}
}

func (c *collector) configAPI(object map[string]any) {
	apiVersion, _ := object["apiVersion"].(string)
	kind, _ := object["kind"].(string)
	for _, row := range c.rows {
		if row.Carrier == "config-api" && row.APIVersion == apiVersion && slices.Contains(row.Kinds, kind) {
			c.add(row, apiVersion+" "+kind, "apiVersion")
		}
	}
}

// clusterAPI hands the kubeadm configurations of a Cluster API object to the
// kubeadm reader, and reads the JSON patches of its spec: the last segment of
// the path of one, or its value, may be a removed option it adds.
func (c *collector) clusterAPI(document map[string]any) {
	walkMaps(document["spec"], 0, func(object map[string]any) {
		for key, kind := range map[string]string{"clusterConfiguration": "ClusterConfiguration", "initConfiguration": "InitConfiguration", "joinConfiguration": "JoinConfiguration"} {
			section, ok := object[key].(map[string]any)
			if !ok {
				continue
			}
			if gates, _ := section["featureGates"].(map[string]any); len(gates) > 0 {
				c.featureGates(key + ".featureGates")
			}
			c.kubeadm(kind, "", section)
		}
		operations, _ := object["jsonPatches"].([]any)
		for _, item := range operations {
			operation, _ := item.(map[string]any)
			var tokens []string
			if where, _ := operation["path"].(string); where != "" {
				tokens = append(tokens, "--"+where[strings.LastIndexByte(where, '/')+1:])
			}
			c.unplaced(append(tokens, argumentTokens(operation["value"])...), "jsonPatches")
		}
	})
}

// kubeadm reads the component options a kubeadm configuration passes on.
func (c *collector) kubeadm(kind, apiVersion string, document map[string]any) {
	switch kind {
	case "ClusterConfiguration":
		c.images.add(clusterImages(document))
		for _, setting := range cncfprepare.KubeadmUnreadSettings(document) {
			c.uses = append(c.uses, removedUse{what: setting.Field, field: setting.Field, component: setting.Component, key: scanreport.GapKubeadmSettingUnread})
		}
		for key, component := range map[string]string{"apiServer": "kube-apiserver", "controllerManager": "kube-controller-manager", "scheduler": "kube-scheduler"} {
			section, _ := document[key].(map[string]any)
			c.kubeadmSection(component, apiVersion, section["extraArgs"], key+".extraArgs")
		}
	case "InitConfiguration", "JoinConfiguration":
		registration, _ := document["nodeRegistration"].(map[string]any)
		c.kubeadmSection("kubelet", apiVersion, registration["kubeletExtraArgs"], "nodeRegistration.kubeletExtraArgs")
	}
}

// container reads the options of a map that has command or args.
func (c *collector) container(object map[string]any) {
	command, args := argumentTokens(object["command"]), argumentTokens(object["args"])
	tokens := append(slices.Clone(command), args...)
	if len(tokens) == 0 {
		return
	}
	c.direct = directCommandOf(object)
	component := componentOf(object, command, args)
	c.variableArguments(component, tokens)
	c.arguments(component, tokens, "command/args")
	c.seenGates("command/args")
	c.direct = nil
}

// seenGates adds a use for each gate of the direct command that its component
// was seen to refuse.
func (c *collector) seenGates(field string) {
	d := c.direct
	if d == nil {
		return
	}
	for _, gate := range d.gates {
		for _, row := range c.rows {
			if seen := row.seenForGate(d.component, gate.name, gate.value); seen != nil {
				c.uses = append(c.uses, removedUse{what: "feature gate " + gate.name, field: field, key: scanreport.GapRemovedThing,
					source: row.Source, verb: "removed in", minor: row.minor, seen: seen, imageMinor: d.minor, isGate: true, blockOnly: true, route: c.route})
			}
		}
	}
}

// componentOf names the Kubernetes component a container runs, or "". The
// program of the command line, a shell line that names it, the image name or
// the container name say so.
func componentOf(object map[string]any, command, args []string) string {
	words := command
	if len(words) == 0 {
		words = args
	}
	program := ""
	// An option is never the program, though its value may end like one.
	if len(words) > 0 && !strings.HasPrefix(words[0], "-") {
		program = path.Base(words[0])
	}
	switch program {
	case "sh", "bash", "dash", "ash", "exec", "env", "tini", "dumb-init":
		for _, word := range append(slices.Clone(command), args...) {
			if !strings.HasPrefix(word, "-") && slices.Contains(componentNames, path.Base(word)) {
				return path.Base(word)
			}
		}
	case "hyperkube":
		for _, word := range append(slices.Clone(command), args...) {
			for _, name := range componentNames {
				if word == name || word == strings.TrimPrefix(name, "kube-") {
					return name
				}
			}
		}
	}
	if slices.Contains(componentNames, program) {
		return program
	}
	image, _ := object["image"].(string)
	image, _, _ = strings.Cut(image, "@")
	image = image[strings.LastIndexByte(image, '/')+1:]
	image, _, _ = strings.Cut(image, ":")
	container, _ := object["name"].(string)
	for _, name := range componentNames {
		arch, suffixed := strings.CutPrefix(image, name+"-")
		if container == name || image == name || suffixed && slices.Contains(imageArchitectures, arch) {
			return name
		}
	}
	return ""
}

// imageArchitectures are the suffixes a component image name may carry.
var imageArchitectures = []string{"amd64", "arm64", "arm", "ppc64le", "s390x"}

var admissionPluginFlags = []string{"enable-admission-plugins", "disable-admission-plugins", "admission-control"}

// arguments reads long options, "--name=value" or "--name value". An
// underscore in a name is read as a dash, as Kubernetes components read it.
// Admission plugin names belong to kube-apiserver alone and are read from any
// container; every other option only from its component.
func (c *collector) arguments(component string, tokens []string, field string) {
	for index, token := range tokens {
		if !strings.HasPrefix(token, "--") {
			continue
		}
		name, value, attached := strings.Cut(token[2:], "=")
		name = strings.ReplaceAll(name, "_", "-")
		if !attached && index+1 < len(tokens) && !strings.HasPrefix(tokens[index+1], "-") {
			value = tokens[index+1]
		}
		// --name="value" inside a shell line keeps its opening quote.
		value = strings.Trim(value, `"'`)
		if name == "feature-gates" && component != "" && component != "kubectl" {
			c.featureGates(field)
		}
		admission := slices.Contains(admissionPluginFlags, name)
		unread := strings.Contains(value, "$")
		for _, row := range c.rows {
			ofComponent := slices.Contains(row.Components, component)
			switch row.Carrier {
			case "flag":
				if ofComponent && slices.Contains(row.Names, name) {
					c.add(row, "--"+name, field)
					if d := c.direct; d != nil && d.component == component && d.options[name] {
						use := &c.uses[len(c.uses)-1]
						use.route, use.distribution, use.imageMinor = c.route, d.distribution, d.minor
						if component == "kubelet" {
							use.kubeadmRemoves = row.KubeadmRemoves
						}
						if c.route == routeNode {
							use.seen = row.seenForDistribution(d.distribution, component, name, "")
						} else {
							use.seen = row.seenFor(component, name)
						}
					}
				}
			case "flag-value":
				if !ofComponent || !slices.Contains(row.Names, name) {
					continue
				}
				switch {
				case unread:
					c.add(row, "--"+name+" from a variable", field)
				case len(row.Except) > 0 && !slices.Contains(row.Except, value):
					c.add(row, "--"+name+" with another value", field)
				case slices.Contains(row.Values, value):
					c.add(row, "--"+name+"="+value, field)
				}
			case "admission-plugin":
				if !admission {
					continue
				}
				// A variable: which plugins it names is unknown.
				if unread && component == "kube-apiserver" {
					c.add(row, "--"+name+" from a variable", field)
				}
				for _, entry := range strings.Split(value, ",") {
					if plugin := strings.Trim(entry, ` "'`); slices.Contains(row.Names, plugin) {
						c.add(row, "admission plugin "+plugin, field)
					}
				}
			}
		}
	}
}

// argumentTokens splits a command or args value into words. A word holding a
// whole shell command line is split too, so "sh -c '...'" is read.
func argumentTokens(value any) []string {
	var tokens []string
	add := func(text string) {
		for _, word := range strings.Fields(text) {
			tokens = append(tokens, strings.Trim(word, `"';`))
		}
	}
	switch typed := value.(type) {
	case string:
		add(typed)
	case []any:
		for _, item := range typed {
			if text, ok := item.(string); ok {
				add(text)
			}
		}
	}
	return tokens
}

// extraArgTokens writes kubeadm extraArgs, in the map form or the list form,
// as --name=value tokens.
func extraArgTokens(value any) []string {
	var tokens []string
	add := func(name string, raw any) {
		text, ok := raw.(string)
		if !ok {
			tokens = append(tokens, "--"+name)
			return
		}
		tokens = append(tokens, "--"+name+"="+strings.ReplaceAll(text, " ", ""))
	}
	switch typed := value.(type) {
	case map[string]any:
		for name, raw := range typed {
			add(name, raw)
		}
	case []any:
		for _, item := range typed {
			entry, _ := item.(map[string]any)
			if name, _ := entry["name"].(string); name != "" {
				add(name, entry["value"])
			}
		}
	}
	return tokens
}

// walkMaps calls visit on every map of value.
func walkMaps(value any, depth int, visit func(map[string]any)) {
	if depth > maxWalkDepth {
		return
	}
	switch typed := value.(type) {
	case map[string]any:
		visit(typed)
		for _, child := range typed {
			walkMaps(child, depth+1, visit)
		}
	case []any:
		for _, child := range typed {
			walkMaps(child, depth+1, visit)
		}
	}
}

// lookup returns the values at a dotted path; "*" is every item of a list.
func lookup(value any, segments []string) []any {
	if len(segments) == 0 {
		if value == nil {
			return nil
		}
		return []any{value}
	}
	if segments[0] == "*" {
		var out []any
		items, _ := value.([]any)
		for _, item := range items {
			out = append(out, lookup(item, segments[1:])...)
		}
		return out
	}
	object, _ := value.(map[string]any)
	return lookup(object[segments[0]], segments[1:])
}
