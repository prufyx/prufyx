// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// This file finds settings that reach a component by a way that is not read:
// configuration held as text, the text of a patch, a fragment that does not say
// which program it is, an argument that is a variable and the values of a chart.
// Nothing found here blocks; it keeps the answer open or holds a block.

// carriedIn reports whether a document holds node or component configuration
// that is not read, and whether it is that of a node. A cluster configuration
// held as text also says what it says about the images, which can only hold a
// block. The data of a ConfigMap is decoded elsewhere (configText).
func carriedIn(kind string, document map[string]any, images *kubeadmImages) (found, node bool) {
	var walk func(value any, depth int, inData bool)
	walk = func(value any, depth int, inData bool) {
		if depth > maxWalkDepth {
			return
		}
		switch typed := value.(type) {
		case map[string]any:
			for key, child := range typed {
				if key == "description" || key == "annotations" {
					continue
				}
				// At the top such a key is noted by intake.
				if _, isList := nodeArgKeys[strings.TrimSuffix(key, "+")]; isList && depth > 0 {
					found, node = true, true
				}
				walk(child, depth+1, inData || depth == 0 && kind == "ConfigMap" && key == "data")
			}
		case []any:
			for _, child := range typed {
				walk(child, depth+1, inData)
			}
		case string:
			if intake.NamesNodeSettings(typed) {
				found, node = true, true
			}
			if !inData && heldConfigText(typed, images) {
				found = true
			}
		}
	}
	walk(document, 0, false)
	return found, node
}

// heldConfigText reports whether text is, or may be, a component configuration,
// also as the value of a "key=value" literal.
func heldConfigText(text string, images *kubeadmImages) bool {
	if !namedConfig.MatchString(text) {
		return false
	}
	body := text
	if name, rest, ok := strings.Cut(text, "="); ok && !strings.ContainsAny(name, " :\n") {
		body = rest
	}
	documents, err := intake.DecodeDocuments([]byte(body))
	if err != nil {
		if !intake.NamesComponentAPI(text) {
			return false
		}
		images.other = images.other || strings.Contains(text, "ClusterConfiguration")
		return true
	}
	found := false
	for _, document := range documents {
		object, _ := document.(map[string]any)
		kind, _ := object["kind"].(string)
		apiVersion, _ := object["apiVersion"].(string)
		group, _, _ := strings.Cut(apiVersion, "/")
		if componentConfigKinds[kind] == "" || group != componentConfigKinds[kind] {
			continue
		}
		found = true
		if kind == "ClusterConfiguration" {
			images.add(clusterImages(object))
		}
	}
	return found
}

// patchUses reads the patches a document holds as text. The object they change
// is not built here, so none of these uses can block.
func patchUses(rows []removedRow, document map[string]any) []removedUse {
	var texts []string
	walkMaps(document, 0, func(object map[string]any) {
		if text, ok := object["patch"].(string); ok {
			texts = append(texts, text)
		}
		items, _ := object["patchesStrategicMerge"].([]any)
		for _, item := range items {
			if text, ok := item.(string); ok {
				texts = append(texts, text)
			}
		}
	})
	c := &collector{rows: rows}
	for _, text := range texts {
		decoded, err := intake.DecodeDocuments([]byte(text))
		if err != nil {
			continue
		}
		for _, value := range decoded {
			walkMaps(value, 0, c.container)
			walkMaps(value, 0, c.fragment)
			walkMaps(value, 0, c.operation)
		}
	}
	for i := range c.uses {
		c.uses[i].seen = nil
		c.uses[i].field = "patch text " + c.uses[i].field
	}
	sortUses(c.uses)
	return c.uses
}

// fragment reads the containers of a map that have arguments and no image and no
// command, as a merge patch has them, and no known component name.
func (c *collector) fragment(object map[string]any) {
	for _, list := range []string{"containers", "initContainers", "ephemeralContainers"} {
		items, _ := object[list].([]any)
		for _, item := range items {
			container, _ := item.(map[string]any)
			if container["image"] != nil || container["command"] != nil {
				continue
			}
			args := argumentTokens(container["args"])
			if componentOf(container, nil, args) == "" {
				c.unplaced(args, list+"[].args")
			}
		}
	}
}

// operation reads the value of one JSON patch operation on a container.
func (c *collector) operation(object map[string]any) {
	where, _ := object["path"].(string)
	if object["op"] == nil || !strings.Contains(where, "ontainers") {
		return
	}
	c.unplaced(argumentTokens(object["value"]), "value")
}

// unplaced adds a use for each removed option among tokens whose program is not
// known.
func (c *collector) unplaced(tokens []string, field string) {
	for _, token := range tokens {
		option, ok := strings.CutPrefix(token, "--")
		if !ok {
			continue
		}
		name, _, _ := strings.Cut(option, "=")
		name = strings.ReplaceAll(name, "_", "-")
		for _, row := range c.rows {
			if row.Carrier == "flag" && slices.Contains(row.Names, name) {
				c.add(row, "--"+name, field)
				c.uses[len(c.uses)-1].held = "the input does not say which program it configures"
			}
		}
	}
}

// wholeVariableRE is an argument that is one variable and nothing else.
var wholeVariableRE = regexp.MustCompile(`^\$(?:\(([A-Za-z_][A-Za-z0-9_.-]*)\)|\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}|([A-Za-z_][A-Za-z0-9_]*|[@*]))$`)

// variableArguments adds a use for each argument of a component that is a
// variable: it may become any option. Only its name is written. A $(NAME) after
// an option that takes a value, written without "=", is that value: Kubernetes
// expands it into one argument. After any other option, which may be a boolean,
// it is kept, as is a shell variable, which may split into several.
func (c *collector) variableArguments(component string, tokens []string) {
	if component == "" || component == "kubectl" {
		return
	}
	for index, token := range tokens {
		match := wholeVariableRE.FindStringSubmatch(token)
		if match == nil {
			continue
		}
		if match[1] != "" && index > 0 && separateOption(tokens[index-1]) {
			continue
		}
		name := "$(" + match[1] + match[2] + match[3] + ")"
		c.uses = append(c.uses, removedUse{what: name, field: "command/args variable " + name, key: scanreport.GapArgumentVariable})
	}
}

// valueOptions are component options that always take a value. The list is
// closed: an option that is not on it may be a boolean.
var valueOptions = []string{"advertise-address", "bind-address", "cluster-cidr", "cluster-name", "config",
	"etcd-servers", "hostname-override", "kubeconfig", "node-ip", "node-name", "secure-port",
	"service-cluster-ip-range", "v"}

// separateOption reports an option whose value is the next argument.
func separateOption(token string) bool {
	name, found := strings.CutPrefix(token, "--")
	return found && slices.Contains(valueOptions, name)
}

// chartValues reports whether a file is the values of a chart in the input: its
// keys reach a node only through templates, which are not rendered.
func chartValues(source intake.Source, workspace intake.Workspace) bool {
	name := strings.ToLower(filepath.Base(source.Display))
	extension := filepath.Ext(name)
	if !strings.HasPrefix(name, "values") || extension != ".yaml" && extension != ".yml" {
		return false
	}
	directory := filepath.Dir(source.Display)
	chart := filepath.Join(directory, "Chart.yaml")
	templates := filepath.Join(directory, "templates") + string(filepath.Separator)
	beside := func(other intake.Source) bool {
		return other.Display == chart || strings.HasPrefix(other.Display, templates)
	}
	for _, document := range workspace.Auxiliary {
		if beside(document.Source) {
			return true
		}
	}
	for _, document := range workspace.Documents {
		if beside(document.Source) {
			return true
		}
	}
	for _, omission := range workspace.Omissions {
		if beside(omission.Source) {
			return true
		}
	}
	return false
}
