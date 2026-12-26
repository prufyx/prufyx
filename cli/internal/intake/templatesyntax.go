// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"regexp"
	"slices"
	"strings"
)

// Template and variable syntax ({{ and ${) in a document means it may not be
// rendered, so the document is not read. The exceptions are a closed list of
// positions whose text no check reads and that cannot decide what an object
// is:
//
//   - a string value directly under data of a v1 ConfigMap may hold ${...}
//     and a bare {{name}} placeholder (dashboard legends). Every other {{
//     keeps the document unread. The Kubernetes check decodes component
//     configurations and kubeconfigs held in such values, so a value that
//     names one of their kinds or API groups, has a kind or apiVersion key, or
//     has a line that starts with a variable or a template keeps the document
//     unread too (see mayRenderToConfiguration).
//   - the expr, annotations and labels strings of a PrometheusRule rule may
//     hold ${...}; annotations and labels may also hold the Prometheus alert
//     template actions of promActionsOnly.
//   - the schema descriptions of a CustomResourceDefinition.
//
// The Kubernetes check reads the keys of checkedKeys in any map, so data,
// annotations and labels strings under those keys are checked in full. So are
// keys, apiVersion, kind, metadata and every other field.
//
// One limit stays: a variable or placeholder later on a line is taken as plain
// text. A substitution that adds keys, lines or objects there is not seen, also
// when it stays on one line. The output after substitution is what to scan.

// checkedKeys are the keys whose string the Kubernetes check reads in any map:
// they give a command line, choose its component or name an API.
var checkedKeys = map[string]bool{"command": true, "args": true, "image": true, "name": true, "apiVersion": true, "kind": true}

// pathStep is one step from the object to a value: a map key, or a list item.
type pathStep struct {
	key  string
	item bool
}

// literalText reports whether the string at path may hold its syntax.
type literalText func(path []pathStep, text string) bool

// unresolvedSyntax reports whether the object holds template or variable syntax
// that keeps it unread, and where: the kind and the field path.
func unresolvedSyntax(object map[string]any, api, kind string) (string, bool) {
	name := safeName(kind, "object")
	if kind == "CustomResourceDefinition" && strings.HasPrefix(api, "apiextensions.k8s.io/") {
		return name, crdHasTemplateSyntax(object)
	}
	var literal literalText
	switch {
	case kind == "ConfigMap" && api == "v1":
		literal = configMapLiteral
	case kind == "PrometheusRule" && strings.HasPrefix(api, "monitoring.coreos.com/"):
		literal = prometheusRuleLiteral
	}
	path, inKey, found := findSyntax(object, nil, literal)
	if !found {
		return "", false
	}
	return name + " " + fieldText(path, inKey), true
}

// findSyntax returns the path of the first syntax, in sorted key order, that
// literal does not admit. inKey means a key of the map at path holds it.
func findSyntax(value any, path []pathStep, literal literalText) (at []pathStep, inKey, found bool) {
	switch typed := value.(type) {
	case string:
		if hasTemplateSyntax(typed) && (literal == nil || !literal(path, typed)) {
			return slices.Clone(path), false, true
		}
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		for _, key := range keys {
			if hasTemplateSyntax(key) {
				return slices.Clone(path), true, true
			}
			if at, inKey, found = findSyntax(typed[key], append(path, pathStep{key: key}), literal); found {
				return at, inKey, true
			}
		}
	case []any:
		for _, child := range typed {
			if at, inKey, found = findSyntax(child, append(path, pathStep{item: true}), literal); found {
				return at, inKey, true
			}
		}
	}
	return nil, false, false
}

// userKeyed names the maps whose keys the author of a manifest chooses; a path
// stops there, so no chosen key is repeated in a report.
var userKeyed = map[string]bool{"data": true, "stringData": true, "binaryData": true, "annotations": true, "labels": true, "matchLabels": true, "nodeSelector": true}

var fieldNameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,40}$`)

func safeName(name, otherwise string) string {
	if fieldNameRE.MatchString(name) {
		return name
	}
	return otherwise
}

const maxFieldText = 120

func fieldText(path []pathStep, inKey bool) string {
	var out strings.Builder
	for i, step := range path {
		if step.item {
			out.WriteString("[]")
			continue
		}
		if i > 0 {
			out.WriteString(".")
		}
		out.WriteString(safeName(step.key, "*"))
		if userKeyed[step.key] && i < len(path)-1 {
			out.WriteString(".*")
			inKey = false
			break
		}
	}
	text := out.String()
	if len(text) > maxFieldText {
		text = text[:maxFieldText] + "..."
	}
	if inKey {
		text = strings.TrimSpace(text + " (a key)")
	}
	return text
}

// placeholderRE is a bare {{name}} placeholder, as a dashboard legend has it.
// A Helm value is never a bare name: it starts with . or $, or is a call with
// arguments.
var placeholderRE = regexp.MustCompile(`\{\{ *([A-Za-z_][A-Za-z0-9_]*) *\}\}`)

// templateWords are bare names that are template actions, not placeholders.
var templateWords = map[string]bool{
	"if": true, "else": true, "end": true, "range": true, "with": true, "define": true,
	"block": true, "template": true, "include": true, "break": true, "continue": true,
}

var (
	// configNameRE finds what names a component configuration or a kubeconfig:
	// one of its kinds, one of its API groups, or the value Config.
	configNameRE = regexp.MustCompile(`(?m)\b(?:KubeletConfiguration|KubeProxyConfiguration|KubeSchedulerConfiguration|KubeControllerManagerConfiguration|ClusterConfiguration|InitConfiguration|JoinConfiguration)\b` +
		`|\b(?:kubelet|kubeproxy|kubescheduler|kubecontrollermanager)\.config\.k8s\.io\b|\bkubeadm\.k8s\.io\b` +
		`|\bkind["']?[ \t]*:\s*["']?Config\b|:[ \t]*["']?Config["']?[ \t]*(?:[,}#]|$)`)
	// kindKeyRE finds a kind or apiVersion key, whatever its value: the value
	// can be a variable, an alias or a block on the lines below.
	kindKeyRE = regexp.MustCompile(`\b(?:kind|apiVersion)["']?\s*:|\?[ \t]+["']?(?:kind|apiVersion)\b`)
	// variableStartRE finds a line that starts with a variable or a template,
	// which can render to any text, a kind key included. What YAML allows before
	// the text of a line is stepped over, and so is $ without braces.
	variableStartRE = regexp.MustCompile(`(?m)^[\s\x{FEFF}\-{\[,?"']*(?:[!&]\S*[ \t]+)*["']?(?:\$|\{\{)`)
)

// lineBreaks are the line breaks YAML reads besides the newline.
var lineBreaks = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n")

// mayRenderToConfiguration reports whether a data value with template or
// variable syntax is, or may render to, a component configuration or a
// kubeconfig, whose text the Kubernetes check reads.
func mayRenderToConfiguration(text string) bool {
	text = lineBreaks.Replace(text)
	return configNameRE.MatchString(text) || kindKeyRE.MatchString(text) || variableStartRE.MatchString(text)
}

func configMapLiteral(path []pathStep, text string) bool {
	if len(path) != 2 || path[0] != (pathStep{key: "data"}) || path[1].item || checkedKeys[path[1].key] || mayRenderToConfiguration(text) {
		return false
	}
	rest := placeholderRE.ReplaceAllStringFunc(text, func(match string) string {
		if templateWords[placeholderRE.FindStringSubmatch(match)[1]] {
			return match
		}
		return ""
	})
	return !strings.Contains(rest, "{{")
}

func prometheusRuleLiteral(path []pathStep, text string) bool {
	rule := []pathStep{{key: "spec"}, {key: "groups"}, {item: true}, {key: "rules"}, {item: true}}
	if len(path) <= len(rule) || !slices.Equal(path[:len(rule)], rule) {
		return false
	}
	switch rest := path[len(rule):]; {
	case len(rest) == 1 && rest[0] == (pathStep{key: "expr"}):
		return !strings.Contains(text, "{{")
	case len(rest) == 2 && (rest[0] == (pathStep{key: "annotations"}) || rest[0] == (pathStep{key: "labels"})) && !rest[1].item && !checkedKeys[rest[1].key]:
		return promActionsOnly(text)
	}
	return false
}

// promVariableRE is a rule variable and its fields.
var promVariableRE = regexp.MustCompile(`^\$(?:labels|value|externalLabels|externalURL)(?:\.\w+)*$`)

// promFunctions are the template functions valid in alert templates that are
// admitted after a pipe. Functions that exist only in Helm are absent, so they
// are still reported.
var promFunctions = map[string]bool{
	"humanize": true, "humanize1024": true, "humanizeDuration": true,
	"humanizePercentage": true, "humanizeTimestamp": true, "title": true,
	"toUpper": true, "toLower": true, "printf": true, "reReplaceAll": true,
	"query": true, "first": true, "value": true,
}

// promArgRE is one function argument: a number or a double-quoted string.
var promArgRE = regexp.MustCompile(`^(?:-?[0-9.]+|"[\w %:.,-]*")$`)

// promTokenRE is one token of an action: a double-quoted string, a raw string,
// a pipe, or a word.
var promTokenRE = regexp.MustCompile("^(?:\"(?:[^\"\\\\\n]|\\\\.)*\"|`[^`]*`|\\||[^ \t\"`|{}]+)")

// promActionsOnly reports whether every {{ in text starts a Prometheus alert
// template action: a pipeline from a rule variable, from printf with a format
// and rule variables, or from a literal into a function; or a balanced
// {{ with $labels.x }} ... {{ . }} ... {{ end }}.
func promActionsOnly(text string) bool {
	depth := 0
	for {
		open := strings.Index(text, "{{")
		if open < 0 {
			return depth == 0
		}
		tokens, rest, ok := promAction(text[open+2:])
		if !ok || len(tokens) == 0 {
			return false
		}
		text = rest
		switch {
		case len(tokens) == 1 && tokens[0] == "end":
			if depth == 0 {
				return false
			}
			depth--
		case len(tokens) == 1 && tokens[0] == ".":
			if depth == 0 {
				return false
			}
		case len(tokens) == 2 && tokens[0] == "with" && promVariableRE.MatchString(tokens[1]):
			depth++
		case !promPipelineOK(tokens):
			return false
		}
	}
}

// promAction splits the action that starts text into tokens, without its trim
// markers, and returns what follows its closing braces.
func promAction(text string) (tokens []string, rest string, ok bool) {
	if strings.HasPrefix(text, "- ") {
		text = text[2:]
	}
	for {
		text = strings.TrimLeft(text, " \t")
		switch {
		case strings.HasPrefix(text, "}}"):
			return tokens, text[2:], true
		case len(tokens) > 0 && strings.HasPrefix(text, "-}}"):
			return tokens, text[3:], true
		}
		token := promTokenRE.FindString(text)
		if token == "" {
			return nil, "", false
		}
		tokens = append(tokens, token)
		text = text[len(token):]
	}
}

func isString(token string) bool {
	return len(token) >= 2 && (token[0] == '"' || token[0] == '`') && token[len(token)-1] == token[0]
}

// promPipelineOK reports whether the tokens are an admitted pipeline.
func promPipelineOK(tokens []string) bool {
	var stages [][]string
	start := 0
	for i := 0; i <= len(tokens); i++ {
		if i == len(tokens) || tokens[i] == "|" {
			if i == start {
				return false
			}
			stages = append(stages, tokens[start:i])
			start = i + 1
		}
	}
	switch head := stages[0]; {
	case len(head) == 1 && promVariableRE.MatchString(head[0]):
	case len(head) == 1 && len(stages) > 1 && promArgRE.MatchString(head[0]):
	case len(head) >= 2 && head[0] == "printf" && isString(head[1]):
		for _, arg := range head[2:] {
			if !promVariableRE.MatchString(arg) && !promArgRE.MatchString(arg) {
				return false
			}
		}
	default:
		return false
	}
	for _, stage := range stages[1:] {
		if !promFunctions[stage[0]] {
			return false
		}
		for _, arg := range stage[1:] {
			if !promArgRE.MatchString(arg) {
				return false
			}
		}
	}
	return true
}
