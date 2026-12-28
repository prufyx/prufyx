// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// This file reads the options and feature gates where they are written outside
// a workload: kubeadm extraArgs, the featureGates of a kubelet or kube-proxy
// configuration, and the *-arg keys of a k3s or RKE2 configuration file.

// removedRoute is how the manifests hand a setting to its component. A block
// needs what was seen for that route.
type removedRoute int

const (
	// routeCommand: the command line of a container of the component.
	routeCommand removedRoute = iota
	// routeKubeadm: kubeadm extraArgs, which kubeadm puts on that command line.
	routeKubeadm
	// routeConfig: the featureGates of a component configuration file.
	routeConfig
	// routeNode: a k3s or RKE2 configuration file.
	routeNode
)

// configRunsNeeded is how often the configuration file route must have been
// seen to refuse a gate before it blocks.
const configRunsNeeded = 2

// configSighting records that a component did not start with a gate of the row
// set in its configuration file, and on how many independent runs.
type configSighting struct {
	seenRefusal
	Runs int `json:"runs"`
}

// distributionSighting records a refusal seen on a distribution that takes the
// option from its own configuration file. A sighting of a feature gate is of
// the one gate it names, set to Value.
type distributionSighting struct {
	seenRefusal
	Distribution string `json:"distribution"`
	Value        string `json:"value,omitempty"`
}

// seenForConfigGate returns what was seen of the gate set in the component's
// configuration file, when it was seen often enough.
func (row removedRow) seenForConfigGate(component, gate, value string) *seenRefusal {
	if row.Carrier != "feature-gate" || !slices.Contains(row.Names, gate) {
		return nil
	}
	for i := range row.ConfigSeen {
		s := row.ConfigSeen[i]
		if s.Component == component && s.Name == "" && s.Runs >= configRunsNeeded && strings.Contains(s.Message, "NAME") && s.dated(row) {
			return s.wordedFor(gate, value)
		}
	}
	return nil
}

// seenForDistribution returns what was seen of the option, or of the gate set
// to that value, on the distribution. Unlike an entry of Seen, one gate seen
// there says nothing of the other gates of its row.
func (row removedRow) seenForDistribution(distribution, component, name, value string) *seenRefusal {
	if distribution == "" || distribution == "official_upstream" || !slices.Contains(row.Names, name) {
		return nil
	}
	for i := range row.DistributionSeen {
		s := row.DistributionSeen[i]
		if s.Distribution != distribution || s.Component != component || s.Name != name || !s.dated(row) {
			continue
		}
		flag := row.Carrier == "flag" && strings.Contains(s.Message, "--"+name)
		gate := row.Carrier == "feature-gate" && s.Value != "" && s.Value == value && strings.HasSuffix(s.Message, "unrecognized feature gate: "+name)
		if flag || gate {
			out := s.seenRefusal
			return &out
		}
	}
	return nil
}

// wordedFor words the entry of a feature gate row for one gate and value.
func (s seenRefusal) wordedFor(gate, value string) *seenRefusal {
	s.Name = gate
	s.Message = strings.NewReplacer("NAME", gate, "VALUE", value).Replace(s.Message)
	return &s
}

// kubeadmImages is what the kubeadm cluster configurations of the input say
// about the images the control plane runs.
type kubeadmImages struct {
	// other: a registry or a version that is not an upstream release, or a
	// cluster configuration that could not be read.
	other bool
	// oldest is the lowest minor version a configuration names; named says
	// whether any does.
	oldest uint64
	named  bool
}

func (k *kubeadmImages) add(other kubeadmImages) {
	k.other = k.other || other.other
	if other.named && (!k.named || other.oldest < k.oldest) {
		k.oldest, k.named = other.oldest, true
	}
}

// upstream reports whether nothing says the images are not the upstream ones of
// the cluster: no other registry or build, and no version behind the current
// line.
func (k kubeadmImages) upstream(fromMinor uint64) bool {
	return !k.other && (!k.named || k.oldest >= fromMinor)
}

// upstreamRegistries are the image repositories of the upstream releases.
var upstreamRegistries = []string{"", "registry.k8s.io", "k8s.gcr.io"}

var kubeadmVersionRE = regexp.MustCompile(`^(?:v?1\.(0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]*)|stable(?:-1(?:\.(0|[1-9][0-9]{0,8}))?)?)$`)

// clusterImages reads one kubeadm ClusterConfiguration.
func clusterImages(document map[string]any) kubeadmImages {
	var out kubeadmImages
	if raw := document["imageRepository"]; raw != nil {
		repository, ok := raw.(string)
		out.other = !ok || !slices.Contains(upstreamRegistries, repository)
	}
	if raw := document["kubernetesVersion"]; raw != nil && raw != "" {
		version, _ := raw.(string)
		found := kubeadmVersionRE.FindStringSubmatch(version)
		if found == nil {
			out.other = true
			return out
		}
		if text := found[1] + found[2]; text != "" {
			minor, err := strconv.ParseUint(text, 10, 64)
			out.oldest, out.named = minor, err == nil
			out.other = out.other || err != nil
		}
	}
	return out
}

// kubeadmArgument is one entry of extraArgs.
type kubeadmArgument struct{ name, value string }

// kubeadmArguments reads extraArgs as kubeadm of this apiVersion reads it: a map
// up to v1beta3, a list of name and value from v1beta4. Another apiVersion, the
// other form or an entry kubeadm cannot read gives nothing, and then nothing of
// the section blocks.
func kubeadmArguments(apiVersion string, value any) ([]kubeadmArgument, bool) {
	var out []kubeadmArgument
	add := func(name string, raw any) bool {
		switch typed := raw.(type) {
		case nil:
			out = append(out, kubeadmArgument{name: name})
		case string:
			out = append(out, kubeadmArgument{name, typed})
		case bool:
			out = append(out, kubeadmArgument{name, strconv.FormatBool(typed)})
		case json.Number:
			out = append(out, kubeadmArgument{name, typed.String()})
		default:
			return false
		}
		return name != ""
	}
	_, version, _ := strings.Cut(apiVersion, "/")
	switch version {
	case "v1beta1", "v1beta2", "v1beta3":
		entries, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		for name, raw := range entries {
			if !add(name, raw) {
				return nil, false
			}
		}
	case "v1beta4":
		entries, ok := value.([]any)
		if !ok {
			return nil, false
		}
		for _, item := range entries {
			entry, _ := item.(map[string]any)
			name, _ := entry["name"].(string)
			if name == "" || !add(name, entry["value"]) {
				return nil, false
			}
		}
	default:
		return nil, false
	}
	return out, true
}

// kubeadmSection reads the extraArgs of one component. apiVersion is that of
// the kubeadm document; it is empty for the configuration a Cluster API object
// embeds, which never blocks.
func (c *collector) kubeadmSection(component, apiVersion string, value any, field string) {
	if args, ok := kubeadmArguments(apiVersion, value); ok {
		direct := &directCommand{component: component, options: map[string]bool{}}
		for _, argument := range args {
			direct.options[argument.name] = true
			if argument.name == "feature-gates" {
				direct.gates = append(direct.gates, gateList(argument.value)...)
			}
		}
		c.direct, c.route = direct, routeKubeadm
	}
	c.arguments(component, extraArgTokens(value), field)
	c.seenGates(field)
	c.direct, c.route = nil, routeCommand
}

// namedGate adds a use for a removed gate that a configuration file sets, so
// the gap names it, with the sighting when there is one for that route.
func (c *collector) namedGate(row removedRow, component, gate, field string, seen *seenRefusal) {
	if row.Carrier != "feature-gate" || !slices.Contains(row.Components, component) || !slices.Contains(row.Names, gate) {
		return
	}
	c.uses = append(c.uses, removedUse{what: "feature gate " + gate, field: field, key: scanreport.GapRemovedThing,
		source: row.Source, verb: "removed in", minor: row.minor, seen: seen, route: c.route, isGate: true, distribution: c.distribution})
}

// configComponents are the components whose configuration files have their
// featureGates read gate by gate.
var configComponents = map[string]string{"KubeletConfiguration": "kubelet", "KubeProxyConfiguration": "kube-proxy"}

// configGates reads the featureGates of a component configuration.
func (c *collector) configGates(kind string, value any) {
	component := configComponents[kind]
	gates, _ := value.(map[string]any)
	if component == "" || len(gates) == 0 {
		return
	}
	c.route = routeConfig
	for gate, raw := range gates {
		for _, row := range c.rows {
			var seen *seenRefusal
			if set, ok := raw.(bool); ok {
				seen = row.seenForConfigGate(component, gate, strconv.FormatBool(set))
			}
			c.namedGate(row, component, gate, "featureGates", seen)
		}
	}
	c.route = routeCommand
}

// nodeArgKeys are the keys of a k3s or RKE2 configuration file that hand
// options to a component. A key ending in "+" adds to the list of an earlier
// file instead of replacing it.
var nodeArgKeys = map[string]string{
	"kube-apiserver-arg":          "kube-apiserver",
	"kube-controller-manager-arg": "kube-controller-manager",
	"kube-scheduler-arg":          "kube-scheduler",
	"kubelet-arg":                 "kubelet",
	"kube-proxy-arg":              "kube-proxy",
}

// nodeArguments reads one value of a *-arg key: "name=value" or a list of them.
// whole is false when an entry is not a string or the value could not be read.
func nodeArguments(value any) (args []string, whole bool) {
	if _, unread := value.(intake.UnreadableValue); unread {
		return nil, false
	}
	items, list := value.([]any)
	if !list {
		items = []any{value}
	}
	whole = true
	for _, item := range items {
		text, ok := item.(string)
		if !ok || text == "" {
			whole = whole && value == nil
			continue
		}
		args = append(args, strings.TrimPrefix(text, "--"))
	}
	return args, whole
}

// nodeSettings are the option names and the gate names that a list of one
// *-arg key sets.
func nodeSettings(args []string) (options, gates map[string]string) {
	options, gates = map[string]string{}, map[string]string{}
	for _, argument := range args {
		name, value, _ := strings.Cut(argument, "=")
		options[name] = value
		if name != "feature-gates" {
			continue
		}
		for _, entry := range strings.Split(value, ",") {
			gate, set, _ := strings.Cut(entry, "=")
			if gate = strings.TrimSpace(gate); gate != "" {
				gates[gate] = strings.TrimSpace(set)
			}
		}
	}
	return options, gates
}

// nodeUses finds the uses of one k3s or RKE2 configuration file. distribution
// is the declared one: only a sighting of that distribution can block.
func nodeUses(rows []removedRow, document map[string]any, distribution string) []removedUse {
	c := &collector{rows: rows, distribution: distribution}
	for key, component := range nodeArgKeys {
		for _, spelled := range []string{key, key + "+"} {
			value, found := document[spelled]
			if !found {
				continue
			}
			args, whole := nodeArguments(value)
			options, gates := nodeSettings(args)
			tokens := make([]string, len(args))
			for i, argument := range args {
				tokens[i] = "--" + argument
			}
			c.route = routeNode
			if whole {
				c.direct = &directCommand{component: component, options: map[string]bool{}, distribution: distribution}
				for name := range options {
					c.direct.options[name] = true
				}
			}
			c.arguments(component, tokens, spelled)
			c.direct = nil
			if !whole {
				// The list could not be read: what the node gets from it is not
				// known, and the gap names the key.
				c.uses = append(c.uses, removedUse{field: spelled, key: scanreport.GapConfigCarried})
			}
			readable := whole && oneReadableGateList(args)
			for gate, set := range gates {
				for _, row := range c.rows {
					var seen *seenRefusal
					if readable {
						seen = row.seenForDistribution(distribution, component, gate, set)
					}
					c.namedGate(row, component, gate, spelled, seen)
				}
			}
		}
	}
	sortUses(c.uses)
	return c.uses
}

// featureGateArguments are the values of the feature-gates entries of a list,
// in either spelling of the name.
func featureGateArguments(args []string) []string {
	var out []string
	for _, argument := range args {
		name, value, _ := strings.Cut(argument, "=")
		if strings.ReplaceAll(name, "_", "-") == "feature-gates" {
			out = append(out, value)
		}
	}
	return out
}

// oneReadableGateList reports whether the list has one feature-gates entry and
// every gate of it can be read. With two, which one the component gets is not
// known from the input; with an entry it cannot parse, it stops with another
// message than the one seen.
func oneReadableGateList(args []string) bool {
	values := featureGateArguments(args)
	return len(values) == 1 && len(gateList(values[0])) > 0
}

// nodeDisables are the keys of a k3s configuration file that stop it from
// running a component, whose list is then not used.
var nodeDisables = map[string][]string{
	"kube-apiserver":          {"disable-apiserver"},
	"kube-controller-manager": {"disable-controller-manager"},
	"kube-scheduler":          {"disable-scheduler"},
	"kube-proxy":              {"disable-kube-proxy", "disable-agent"},
	"kubelet":                 {"disable-agent"},
}

// nodeHeld says why the node files of the input keep this use from blocking,
// or "": one of them disables the component, or sets the component's list with
// a value that could not be read, which may replace or change the list read.
func nodeHeld(documents []map[string]any, use removedUse) string {
	component := use.seen.Component
	for _, document := range documents {
		for _, key := range nodeDisables[component] {
			if _, found := document[key]; found {
				return "a node file disables " + component
			}
		}
		for key, listed := range nodeArgKeys {
			for _, spelled := range []string{key, key + "+"} {
				if _, unread := document[spelled].(intake.UnreadableValue); unread && listed == component {
					return "a list of " + component + " in a node file could not be read"
				}
			}
		}
	}
	return ""
}

// nodeReplaced reports whether what a node starts with is not known: some
// configuration file of the input sets the component's list, replacing earlier
// ones, without this option or gate, or (for a gate) some list of the component
// gives other feature gates that do not set it to true.
func nodeReplaced(documents []map[string]any, use removedUse) bool {
	for _, document := range documents {
		for key, component := range nodeArgKeys {
			if component != use.seen.Component {
				continue
			}
			for _, spelled := range []string{key, key + "+"} {
				value, found := document[spelled]
				if !found {
					continue
				}
				args, _ := nodeArguments(value)
				options, gates := nodeSettings(args)
				set := options
				if use.isGate {
					set = gates
					if len(featureGateArguments(args)) > 0 && gates[use.seen.Name] != "true" {
						return true
					}
				}
				if _, ok := set[use.seen.Name]; !ok && spelled == key {
					return true
				}
			}
		}
	}
	return false
}
