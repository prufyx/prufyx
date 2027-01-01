// SPDX-License-Identifier: AGPL-3.0-only

// Package projectprepare derives minimized facts from native configuration
// files for the closed, maintainer-reviewed community-project registry.
package projectprepare

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const (
	InputSchema    = "prufyx.io/operator-declared-constraint-input/v1alpha1"
	InputAuthority = "OPERATOR_DECLARED_MINIMIZED"

	GrafanaProject   = "grafana"
	GrafanaComponent = "pkg:github/grafana/grafana"
	GrafanaFrom      = "10.4.0"
	GrafanaTo        = "11.0.0"
	GrafanaFact      = "component.grafana.legacy_alerting_explicitly_enabled"

	KibanaProject              = "kibana"
	KibanaComponent            = "pkg:github/elastic/kibana"
	KibanaFrom                 = "8.18.0"
	KibanaTo                   = "9.0.0"
	KibanaFact                 = "component.kibana.reporting_roles_allow_present"
	KibanaFullStatusIntentFact = "component.kibana.full_status_without_monitor_required"
	KibanaStatusAuthFact       = "component.kibana.status_page_authentication_required"
	KibanaStatusBypassFact     = "component.kibana.status_page_bypass_monitor_privilege"

	LokiProject                  = "loki"
	LokiComponent                = "pkg:github/grafana/loki"
	LokiFrom                     = "2.9.8"
	LokiTo                       = "3.0.0"
	LokiFact                     = "component.loki.compactor_legacy_shared_store_present"
	LokiStructuredMetadataFact   = "component.loki.structured_metadata_requires_tsdb_v13"
	LokiCompactorRuleID          = "loki.compactor-shared-store.2-9-to-3-0"
	LokiStructuredMetadataRuleID = "loki.structured-metadata-tsdb-v13.2-9-8-to-3-0-0"

	CephProject   = "ceph"
	CephComponent = "pkg:github/ceph/ceph"
	CephFrom      = "17.2.7"
	CephTo        = "18.2.0"
	CephFact      = "component.ceph.selected_current_osd_filestore"

	maxInputBytes = 1 << 20
)

// A file that is not in the layout of the project's own settings file is not
// read, and the answer names it with these.
const (
	ReasonOtherLayout   = "NATIVE_CONFIG_NOT_IN_PROJECT_SETTINGS_FILE_LAYOUT"
	OmissionOtherLayout = "INPUT_NOT_IN_PROJECT_SETTINGS_FILE_LAYOUT_NOT_READ"
)

var errOtherLayout = errors.New("not the layout of the project's settings file")

var (
	ErrInvalid = errors.New("invalid community project preparation input")
	versionRE  = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
)

type Prepared struct {
	CanonicalInputJSON []byte
	SourceDigest       string
	InputDigest        string
	State              string
	Reason             string
	Omissions          []string
}

type inputEnvelope struct {
	Schema, Authority string
	Current, Proposed inputSide
}
type inputSide struct {
	Components []inputComponent `json:"components"`
}
type inputComponent struct {
	Component string      `json:"component"`
	Version   string      `json:"version"`
	Facts     []inputFact `json:"facts"`
}
type inputFact struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	BoolValue *bool  `json:"boolValue,omitempty"`
}

func (d inputEnvelope) MarshalJSON() ([]byte, error) {
	type wire struct {
		Schema    string    `json:"schema"`
		Authority string    `json:"authority"`
		Current   inputSide `json:"current"`
		Proposed  inputSide `json:"proposed"`
	}
	return json.Marshal(wire{d.Schema, d.Authority, d.Current, d.Proposed})
}

// PrepareEffectiveConfig inspects one native config. complete means every
// effective setting is represented; precedenceResolved means environment and
// CLI overrides have already been applied by the caller. Neither is inferred.
func PrepareEffectiveConfig(project string, raw []byte, from, to string, complete, precedenceResolved bool) (Prepared, error) {
	if len(raw) == 0 || len(raw) > maxInputBytes || !utf8.Valid(raw) || !versionRE.MatchString(from) || !versionRE.MatchString(to) || from == to {
		return Prepared{}, ErrInvalid
	}
	component, factID := "", ""
	found, supported := false, false
	var err error
	switch project {
	case GrafanaProject:
		component, factID = GrafanaComponent, GrafanaFact
		found, supported, err = grafanaLegacyAlerting(raw)
		if to == "13.2.1" && !grafanaLatestOrigin(from) {
			supported = false
		}
	case KibanaProject:
		component = KibanaComponent
		if to == "9.5.3" && KibanaLatestOrigin(from) {
			factID = KibanaStatusBypassFact
			// The latest status route additionally requires an explicit intent
			// declaration. Use PrepareKibanaStatusPage so a generic legacy
			// preparation cannot accidentally turn target defaults into a PASS.
			supported = false
		} else {
			factID = KibanaFact
			found, supported, err = kibanaReportingRolesAllow(raw)
		}
	case LokiProject:
		component, factID = LokiComponent, LokiFact
		found, supported, err = lokiCompactorLegacySharedStore(raw)
	case MariaDBProject:
		// The generic entry point cannot bind the upstream-distribution guard.
		// Call PrepareMariaDBEffectiveConfig for this project so the guard is
		// represented in the canonical input rather than inferred.
		return PrepareMariaDBEffectiveConfig(raw, from, to, complete, precedenceResolved, false, false, false)
	case AirflowProject:
		return prepareAirflowConfig(raw, from, to, complete, precedenceResolved)
	case OpenSearchProject:
		return prepareOpenSearchConfig(raw, from, to, complete, precedenceResolved)
	default:
		return Prepared{}, ErrInvalid
	}
	otherLayout := errors.Is(err, errOtherLayout)
	if otherLayout {
		found, supported, err = false, false, nil
	}
	if err != nil {
		return Prepared{}, ErrInvalid
	}
	fact := inputFact{ID: factID, State: "unsupported"}
	state, reason := "UNKNOWN", "EFFECTIVE_CONFIG_INCOMPLETE_OR_PRECEDENCE_UNRESOLVED"
	if complete && precedenceResolved && supported {
		value := found
		fact = inputFact{ID: factID, State: "declared", BoolValue: &value}
		state, reason = "PREPARED", "NATIVE_EFFECTIVE_CONFIG_RELEVANT_KEY_INSPECTED"
	}
	canonical, err := marshalInput(component, from, to, []inputFact{fact})
	if err != nil {
		return Prepared{}, ErrInvalid
	}
	omissions := []string{
		"CALLER_SUPPLIED_CONFIG_NOT_LIVE_OBSERVATION",
		"ENVIRONMENT_AND_CLI_PRECEDENCE_DECLARED_NOT_OBSERVED",
		"WHOLE_UPGRADE_COMPATIBILITY_NOT_EVALUATED",
	}
	if project == LokiProject {
		omissions = append(omissions, "LOKI_STORAGE_INDEX_RETENTION_DATA_AND_STARTUP_NOT_EVALUATED")
	}
	if otherLayout {
		reason = ReasonOtherLayout
		omissions = append(omissions, OmissionOtherLayout)
	}
	return Prepared{
		CanonicalInputJSON: canonical,
		SourceDigest:       digest(raw),
		InputDigest:        digest(canonical),
		State:              state,
		Reason:             reason,
		Omissions:          omissions,
	}, nil
}

// PrepareKibanaStatusPage derives the three facts for the reviewed Kibana 9.5.3
// status-page scope. The intent is distinct from the setting: without an
// explicit request for full status by callers lacking monitor privilege, the
// source-derived default is not a compatibility decision. Authentication must
// also be required: anonymous status access bypasses the monitor decision.
func PrepareKibanaStatusPage(raw []byte, from, to string, complete, precedenceResolved, intentDeclared, requireFullStatusWithoutMonitor bool) (Prepared, error) {
	if len(raw) == 0 || len(raw) > maxInputBytes || !utf8.Valid(raw) || !versionRE.MatchString(from) || !versionRE.MatchString(to) || from == to {
		return Prepared{}, ErrInvalid
	}
	intent := inputFact{ID: KibanaFullStatusIntentFact, State: "unsupported"}
	authentication := inputFact{ID: KibanaStatusAuthFact, State: "unsupported"}
	setting := inputFact{ID: KibanaStatusBypassFact, State: "unsupported"}
	state, reason := "UNKNOWN", "KIBANA_STATUS_SCOPE_OR_EFFECTIVE_CONFIG_UNRESOLVED"
	if to == "9.5.3" && KibanaLatestOrigin(from) {
		if intentDeclared {
			value := requireFullStatusWithoutMonitor
			intent = inputFact{ID: KibanaFullStatusIntentFact, State: "declared", BoolValue: &value}
		}
		allowAnonymous, bypass, supported, err := kibanaStatusPageSettings(raw)
		if err != nil {
			return Prepared{}, ErrInvalid
		}
		if complete && precedenceResolved && supported {
			requireAuthentication := !allowAnonymous
			authentication = inputFact{ID: KibanaStatusAuthFact, State: "declared", BoolValue: &requireAuthentication}
			setting = inputFact{ID: KibanaStatusBypassFact, State: "declared", BoolValue: &bypass}
		}
		if intentDeclared && complete && precedenceResolved && supported {
			state, reason = "PREPARED", "KIBANA_STATUS_EFFECTIVE_CONFIG_AND_INTENT_DECLARED"
		}
	}
	canonical, err := marshalInput(KibanaComponent, from, to, []inputFact{intent, authentication, setting})
	if err != nil {
		return Prepared{}, ErrInvalid
	}
	return Prepared{
		CanonicalInputJSON: canonical,
		SourceDigest:       digest(raw),
		InputDigest:        digest(canonical),
		State:              state,
		Reason:             reason,
		Omissions: []string{
			"CALLER_SUPPLIED_CONFIG_NOT_LIVE_OBSERVATION",
			"ENVIRONMENT_AND_CLI_PRECEDENCE_DECLARED_NOT_OBSERVED",
			"KIBANA_STATUS_CLIENT_MONITOR_PRIVILEGE_NOT_OBSERVED",
			"KIBANA_STATUS_ROUTE_RUNTIME_NOT_EVALUATED",
			"WHOLE_UPGRADE_COMPATIBILITY_NOT_EVALUATED",
		},
	}, nil
}

func grafanaLatestOrigin(from string) bool {
	switch from {
	case "12.2.10", "12.3.11", "12.4.10", "13.0.8", "13.1.5":
		return true
	default:
		return false
	}
}

// KibanaLatestOrigin reports the only source endpoint releases reviewed for
// the 9.5.3 status-page constraint.
func KibanaLatestOrigin(from string) bool {
	switch from {
	case "9.0.8", "9.1.10", "9.2.8", "9.3.8", "9.4.6":
		return true
	default:
		return false
	}
}

// kibanaStatusPageSettings admits a single plain YAML mapping with only the
// two reviewed dotted setting keys. It deliberately rejects YAML forms which
// can change key identity or value precedence (documents, directives, quoted
// selected keys, aliases, merges, tags, sequences, duplicates, and nesting).
// Omitted settings are the reviewed 9.5.3 defaults only after the caller has
// separately declared completeness and precedence resolution.
func kibanaStatusPageSettings(raw []byte) (allowAnonymous, bypass, supported bool, err error) {
	if holdsOtherLineBreak(raw) {
		return false, false, false, nil
	}
	for _, line := range strings.Split(string(raw), "\n") {
		clean := strings.TrimSuffix(line, "\r")
		trimmed := strings.TrimSpace(clean)
		if trimmed == "" {
			continue
		}
		if trimmed == "---" || trimmed == "..." || strings.HasPrefix(trimmed, "%") {
			return false, false, false, nil
		}
		if strings.HasPrefix(trimmed, "#") {
			if clean != trimmed {
				return false, false, false, nil
			}
			continue
		}
		if clean != trimmed {
			return false, false, false, nil
		}
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return false, false, false, nil
	}
	var trailing yaml.Node
	if err := decoder.Decode(&trailing); err != io.EOF {
		return false, false, false, nil
	}
	if len(document.Content) != 1 || !kibanaStatusSafeYAML(&document) {
		return false, false, false, nil
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode || root.ShortTag() != "!!map" {
		return false, false, false, nil
	}
	for index := 0; index < len(root.Content); index += 2 {
		key, value := root.Content[index], root.Content[index+1]
		if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
			return false, false, false, nil
		}
		if key.Value == "status.statusPageBypassMonitorPrivilege" || key.Value == "status.allowAnonymous" {
			if key.Style != 0 || value.Kind != yaml.ScalarNode || value.ShortTag() != "!!bool" || (value.Value != "true" && value.Value != "false") {
				return false, false, false, nil
			}
			if key.Value == "status.statusPageBypassMonitorPrivilege" {
				bypass = value.Value == "true"
			} else {
				allowAnonymous = value.Value == "true"
			}
			continue
		}
		if key.Value == "status" || strings.HasPrefix(strings.ToLower(key.Value), "status.") {
			return false, false, false, nil
		}
	}
	return allowAnonymous, bypass, true, nil
}

func kibanaStatusSafeYAML(node *yaml.Node) bool {
	if node == nil || node.Kind == yaml.AliasNode || node.Alias != nil || node.Anchor != "" || node.Style&yaml.TaggedStyle != 0 {
		return false
	}
	switch node.Kind {
	case yaml.DocumentNode:
		return len(node.Content) == 1 && kibanaStatusSafeYAML(node.Content[0])
	case yaml.MappingNode:
		if len(node.Content)%2 != 0 {
			return false
		}
		seen := map[string]bool{}
		for index := 0; index < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" || key.Anchor != "" || key.Alias != nil || key.Style&yaml.TaggedStyle != 0 || key.Value == "<<" || seen[key.Value] || !kibanaStatusSafeYAML(value) {
				return false
			}
			seen[key.Value] = true
		}
		return true
	case yaml.SequenceNode:
		return false
	case yaml.ScalarNode:
		return node.Anchor == "" && node.Alias == nil && node.Style&yaml.TaggedStyle == 0
	default:
		return false
	}
}

func marshalInput(component, from, to string, facts []inputFact) ([]byte, error) {
	return marshalInputSides(component, from, to, nil, facts)
}

func marshalInputSides(component, from, to string, currentFacts, proposedFacts []inputFact) ([]byte, error) {
	if currentFacts == nil {
		currentFacts = []inputFact{}
	}
	if proposedFacts == nil {
		proposedFacts = []inputFact{}
	}
	sort.Slice(currentFacts, func(i, j int) bool { return currentFacts[i].ID < currentFacts[j].ID })
	sort.Slice(proposedFacts, func(i, j int) bool { return proposedFacts[i].ID < proposedFacts[j].ID })
	doc := inputEnvelope{
		Schema: InputSchema, Authority: InputAuthority,
		Current:  inputSide{Components: []inputComponent{{Component: component, Version: from, Facts: currentFacts}}},
		Proposed: inputSide{Components: []inputComponent{{Component: component, Version: to, Facts: proposedFacts}}},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// holdsOtherLineBreak reports a character at which the YAML library ends a line
// and the js-yaml that Kibana reads its file with does not.
func holdsOtherLineBreak(raw []byte) bool {
	return bytes.ContainsAny(raw, "\u0085\u2028\u2029")
}

// grafanaLegacyAlerting parses the native INI surface far enough to inspect
// [alerting] enabled. Duplicate relevant sections/keys and malformed relevant
// values are input errors; unrelated settings are not retained.
//
// Grafana reads the file with gopkg.in/ini.v1 and its default options. Where
// that reading differs from the line by line one here, or where that library
// refuses the file, the file is unsupported: a header with spaces inside names
// another section, a child section of alerting can set a key of [alerting], a
// line that ends in a backslash and a value that begins with """ or a backtick
// swallow the lines that follow, quotes and ":" change which key a line sets,
// and an empty section name, an empty key name or a line that sets no key stops
// the load.
//
// The absence of [alerting] says something only about a grafana.ini, and the
// library also loads lines of other texts. A file has that layout when it holds
// a section header and every line before the first one is "key = value"; a Helm
// values file, a JSON file or an environment file is not read.
func grafanaLegacyAlerting(raw []byte) (found, supported bool, err error) {
	// Lines are split at line feeds below. A NUL byte (UTF-16 without a mark)
	// or a carriage return that no line feed follows means the text is not
	// lines of that kind, so no key is called absent.
	if bytes.IndexByte(raw, 0) >= 0 || bytes.Count(raw, []byte("\r")) != bytes.Count(raw, []byte("\r\n")) {
		return false, false, nil
	}
	// The library skips one byte order mark at the start.
	scanner := bufio.NewScanner(bytes.NewReader(bytes.TrimPrefix(raw, []byte("\ufeff"))))
	scanner.Buffer(make([]byte, 4096), maxInputBytes)
	section := ""
	seenSection, seenKey, enabled := false, false, false
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimSuffix(scanner.Text(), "\r"))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		// Past the start a byte order mark is part of the line it begins, and a
		// backslash at the end joins the next line to this one.
		if strings.HasPrefix(line, "\ufeff") || strings.HasSuffix(line, `\`) || opensMultiline(line) {
			return false, false, nil
		}
		if strings.HasPrefix(line, "[") {
			if !strings.HasSuffix(line, "]") || strings.Contains(line[1:len(line)-1], "[") {
				return false, false, ErrInvalid
			}
			section = line[1 : len(line)-1]
			if section == "" || strings.TrimSpace(section) != section {
				return false, false, nil
			}
			// A JSON array on one line is bracketed as a header is.
			if strings.ContainsAny(section, `{}",`) {
				return false, false, errOtherLayout
			}
			if strings.EqualFold(section, "alerting") && section != "alerting" {
				return false, false, nil
			}
			// A key that a child section lacks is the key of its parent, so
			// what stands under [alerting.x] can change [alerting].
			if strings.HasPrefix(strings.ToLower(section), "alerting.") {
				return false, false, nil
			}
			if section == "alerting" {
				if seenSection {
					return false, false, ErrInvalid
				}
				seenSection = true
			}
			continue
		}
		if section == "" {
			if at := strings.IndexAny(line, "=:"); at <= 0 || line[at] != '=' || line[0] == '{' {
				return false, false, errOtherLayout
			}
		}
		// A quoted key loses its quotes.
		if strings.ContainsAny(line[:1], "\"'`") {
			return false, false, nil
		}
		// Outside [alerting] only a line the library refuses matters.
		if section != "alerting" {
			if strings.IndexAny(line, "=:") <= 0 {
				return false, false, nil
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		// ":" ends a key as "=" does.
		if strings.Contains(key, ":") {
			return false, false, nil
		}
		if !ok {
			return false, false, ErrInvalid
		}
		key = strings.TrimSpace(key)
		if key == "" {
			return false, false, nil
		}
		if strings.EqualFold(key, "enabled") && key != "enabled" {
			return false, false, nil
		}
		if key != "enabled" {
			continue
		}
		if seenKey {
			return false, false, ErrInvalid
		}
		seenKey = true
		value = stripInlineComment(strings.TrimSpace(value))
		switch strings.ToLower(value) {
		case "true":
			enabled = true
		case "false":
			enabled = false
		case "":
			return false, false, nil
		default:
			return false, false, ErrInvalid
		}
	}
	if scanner.Err() != nil {
		return false, false, ErrInvalid
	}
	if section == "" {
		return false, false, errOtherLayout
	}
	return seenKey && enabled, true, nil
}

// opensMultiline reports that the value of a line may continue over the lines
// that follow: what stands after a delimiter begins with """ or a backtick.
// Every "=" and ":" counts, since a quoted key may hold one.
func opensMultiline(line string) bool {
	for i := range len(line) {
		if line[i] != '=' && line[i] != ':' {
			continue
		}
		if value := strings.TrimSpace(line[i+1:]); strings.HasPrefix(value, `"""`) || strings.HasPrefix(value, "`") {
			return true
		}
	}
	return false
}

func stripInlineComment(value string) string {
	for i, r := range value {
		if (r == '#' || r == ';') && (i == 0 || value[i-1] == ' ' || value[i-1] == '\t') {
			return strings.TrimSpace(value[:i])
		}
	}
	return strings.TrimSpace(value)
}

// kibanaReportingRolesAllow accepts native kibana.yml in either documented
// dotted-key form or a plain nested mapping. It deliberately declines YAML
// features whose key identity cannot be established without a full YAML model.
//
// Kibana reads the file with js-yaml (safeLoad of 3.14 in 8.18, load of 4.1 in
// 9.0; src/platform/packages/shared/kbn-config/src/raw/read_config.ts). Its
// loader skips one byte order mark at the start, ends a line at a lone carriage
// return and reads a flow mapping behind comment lines.
func kibanaReportingRolesAllow(raw []byte) (found, supported bool, err error) {
	if holdsOtherLineBreak(raw) {
		return false, false, nil
	}
	text := bytes.TrimPrefix(raw, []byte("\ufeff"))
	trimmed := bytes.TrimSpace(text)
	body := trimmed
	for len(body) > 0 && body[0] == '#' {
		end := bytes.IndexAny(body, "\r\n")
		if end < 0 {
			end = len(body)
		}
		body = bytes.TrimSpace(body[end:])
	}
	if len(body) == 0 || body[0] != '{' {
		// Not trimmed: the indentation of the first line counts.
		found, supported, err = kibanaYAML(text)
		if err != nil || !supported || found {
			return found, supported, err
		}
		// The line reader can take a line of a quoted value for a key, so the
		// absence of the key also needs the YAML library to read the file.
		holds, read := kibanaDocumentHoldsKey(text)
		if !holds && read && kibanaDocumentWraps(text) {
			return false, false, errOtherLayout
		}
		return holds, read, nil
	}
	found, supported, err = kibanaJSON(body)
	flow := err != nil && !json.Valid(body)
	if flow {
		// A flow mapping that is not JSON: only the key being there is taken
		// from it.
		if holds, _ := kibanaDocumentHoldsKey(body); holds {
			return true, true, nil
		}
	}
	if !found && kibanaDocumentWraps(body) {
		return false, false, errOtherLayout
	}
	if flow && len(body) < len(trimmed) {
		return false, false, nil
	}
	return found, supported, err
}

// kibanaDocumentWraps reports that a document carries settings for Kibana
// instead of being its kibana.yml: the removed key stands under another parent
// or in a text, or a kibana.yml stands in it under some key. No list of the
// parent names a chart or a manifest uses is needed.
func kibanaDocumentWraps(raw []byte) bool {
	var document map[string]any
	return yaml.Unmarshal(raw, &document) == nil && kibanaValueWraps(document, "")
}

func kibanaValueWraps(value any, prefix string) bool {
	switch typed := value.(type) {
	case map[string]any:
		for key, item := range typed {
			path := prefix + key
			lower := "." + strings.ToLower(path)
			if strings.Contains(lower[1:]+".", ".xpack.reporting.roles.allow.") || strings.HasSuffix(lower, ".kibana.yml") {
				return true
			}
			if kibanaValueWraps(item, path+".") {
				return true
			}
		}
	case map[any]any:
		named := make(map[string]any, len(typed))
		for name, item := range typed {
			named[fmt.Sprint(name)] = item
		}
		return kibanaValueWraps(named, prefix)
	case []any:
		for _, item := range typed {
			if kibanaValueWraps(item, prefix) {
				return true
			}
		}
	case string:
		return strings.Contains(strings.ToLower(typed), "xpack.reporting.roles")
	}
	return false
}

// kibanaDocumentHoldsKey reads the file with the YAML library and reports
// whether the removed key stands in it, a dot in a key meaning nesting as
// Kibana splits it. read is false where the library does not read the file.
func kibanaDocumentHoldsKey(raw []byte) (holds, read bool) {
	var document map[string]any
	if yaml.Unmarshal(raw, &document) != nil {
		return false, false
	}
	return kibanaMappingHoldsKey(document, ""), true
}

func kibanaMappingHoldsKey(object map[string]any, prefix string) bool {
	const selected = "xpack.reporting.roles.allow"
	for key, value := range object {
		path := prefix + key
		if path == selected || strings.HasPrefix(path, selected+".") {
			return true
		}
		child, ok := value.(map[string]any)
		if mixed, other := value.(map[any]any); other {
			child, ok = map[string]any{}, true
			for name, item := range mixed {
				child[fmt.Sprint(name)] = item
			}
		}
		if ok && kibanaMappingHoldsKey(child, path+".") {
			return true
		}
	}
	return false
}

func kibanaJSON(raw []byte) (bool, bool, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := decodeJSONValue(decoder)
	if err != nil {
		return false, false, ErrInvalid
	}
	if token, e := decoder.Token(); e != io.EOF || token != nil {
		return false, false, ErrInvalid
	}
	root, ok := value.(map[string]any)
	if !ok {
		return false, false, ErrInvalid
	}
	if hasKibanaMixedJSONPrefix(root) {
		return false, false, nil
	}
	if hasCaseVariant(root, "xpack.reporting.roles.allow") {
		return false, false, nil
	}
	_, dotted := root["xpack.reporting.roles.allow"]
	value = any(root)
	nested := false
	for _, key := range []string{"xpack", "reporting", "roles"} {
		object, ok := value.(map[string]any)
		if !ok || hasCaseVariant(object, key) {
			return false, false, nil
		}
		next, exists := object[key]
		if !exists {
			break
		}
		if key == "roles" {
			roles, ok := next.(map[string]any)
			if !ok || hasCaseVariant(roles, "allow") {
				return false, false, nil
			}
			_, nested = roles["allow"]
			break
		}
		if _, ok := next.(map[string]any); !ok {
			return false, false, nil
		}
		value = next
	}
	if dotted && nested {
		return false, false, ErrInvalid
	}
	return dotted || nested, true, nil
}

// hasKibanaMixedJSONPrefix rejects hybrid encodings such as
// {"xpack.reporting":{"roles":{"allow":[]}}}. Supporting either the full
// dotted key or the full nested object does not make partial dotted parents
// unambiguous.
func hasKibanaMixedJSONPrefix(root map[string]any) bool {
	if hasKibanaDottedDescendant(root, "") {
		return true
	}
	for _, key := range []string{"xpack.reporting", "xpack.reporting.roles"} {
		if _, ok := root[key]; ok || hasCaseVariant(root, key) {
			return true
		}
	}
	xpack, ok := root["xpack"].(map[string]any)
	if !ok {
		return false
	}
	if hasKibanaDottedDescendant(xpack, "xpack") {
		return true
	}
	for _, key := range []string{"reporting.roles", "reporting.roles.allow"} {
		if _, ok := xpack[key]; ok || hasCaseVariant(xpack, key) {
			return true
		}
	}
	reporting, ok := xpack["reporting"].(map[string]any)
	if !ok {
		return false
	}
	if hasKibanaDottedDescendant(reporting, "xpack.reporting") {
		return true
	}
	if _, ok := reporting["roles.allow"]; ok || hasCaseVariant(reporting, "roles.allow") {
		return true
	}
	roles, ok := reporting["roles"].(map[string]any)
	return ok && hasKibanaDottedDescendant(roles, "xpack.reporting.roles")
}

func hasKibanaDottedDescendant(object map[string]any, prefix string) bool {
	const selected = "xpack.reporting.roles.allow"
	for key := range object {
		path := key
		if prefix != "" {
			path = prefix + "." + key
		}
		if strings.HasPrefix(strings.ToLower(path), selected+".") {
			return true
		}
	}
	return false
}

func hasCaseVariant(object map[string]any, expected string) bool {
	for key := range object {
		if key != expected && strings.EqualFold(key, expected) {
			return true
		}
	}
	return false
}

func decodeJSONValue(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return token, nil
	}
	switch delim {
	case '{':
		object := map[string]any{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, ErrInvalid
			}
			if _, duplicate := object[key]; duplicate {
				return nil, ErrInvalid
			}
			value, err := decodeJSONValue(decoder)
			if err != nil {
				return nil, err
			}
			object[key] = value
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return nil, ErrInvalid
		}
		return object, nil
	case '[':
		array := make([]any, 0)
		for decoder.More() {
			value, err := decodeJSONValue(decoder)
			if err != nil {
				return nil, err
			}
			array = append(array, value)
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return nil, ErrInvalid
		}
		return array, nil
	default:
		return nil, ErrInvalid
	}
}

func kibanaYAML(raw []byte) (bool, bool, error) {
	// A lone carriage return ends a line too.
	scanner := bufio.NewScanner(bytes.NewReader(bytes.ReplaceAll(raw, []byte("\r"), []byte("\n"))))
	scanner.Buffer(make([]byte, 4096), maxInputBytes)
	stack := map[int]string{}
	seen := map[string]bool{}
	found := false
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if trim == "---" || trim == "..." {
			return false, false, nil
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if strings.Contains(line[:indent], "\t") || indent%2 != 0 {
			return false, false, nil
		}
		content := strings.TrimSpace(line)
		if hasYAMLSpecialToken(content) {
			return false, false, nil
		}
		// A flow collection, an explicit key or content behind a document mark
		// is not read line by line.
		if strings.ContainsAny(content[:1], "{[?") || strings.HasPrefix(content, "---") {
			return false, false, nil
		}
		if strings.HasPrefix(content, "-") {
			parentPath, complete := yamlStackPath(stack, indent)
			if complete && parentPath == "xpack.reporting.roles.allow" {
				continue
			}
			if strings.HasPrefix(parentPath, "xpack") {
				return false, false, nil
			}
			continue
		}
		key, value, ok := strings.Cut(content, ":")
		key = strings.TrimSpace(key)
		// Past the start a byte order mark is part of the key it stands in.
		if !ok || key == "" || strings.ContainsAny(key, "'\"\ufeff") {
			return false, false, nil
		}
		for depth := range stack {
			if depth >= indent {
				delete(stack, depth)
			}
		}
		path := key
		if indent > 0 {
			parts := make([]string, 0)
			for depth := 0; depth < indent; depth += 2 {
				parent, ok := stack[depth]
				if !ok {
					return false, false, nil
				}
				parts = append(parts, parent)
			}
			parts = append(parts, key)
			path = strings.Join(parts, ".")
		}
		if ambiguousKibanaPath(path) {
			return false, false, nil
		}
		relevant := path == "xpack" || strings.HasPrefix(path, "xpack.") || strings.HasPrefix(key, "xpack.reporting.roles")
		plainValue := strings.TrimSpace(stripYAMLComment(value))
		if (path == "xpack" || path == "xpack.reporting" || path == "xpack.reporting.roles") && plainValue != "" {
			return false, false, nil
		}
		if relevant && path != "xpack.reporting.roles.allow" && strings.ContainsAny(trim, "{}") {
			return false, false, nil
		}
		if seen[path] {
			return false, false, ErrInvalid
		}
		seen[path] = true
		if path == "xpack.reporting.roles.allow" {
			found = true
		}
		if strings.TrimSpace(stripYAMLComment(value)) == "" {
			stack[indent] = key
		}
	}
	if scanner.Err() != nil {
		return false, false, ErrInvalid
	}
	return found, true, nil
}

// hasYAMLSpecialToken recognizes anchors, aliases, tags, and merge keys without
// treating those characters inside quoted or ordinary scalar text as syntax.
// These features are rejected document-wide because they can inject a selected
// setting from outside the visibly inspected mapping.
func hasYAMLSpecialToken(content string) bool {
	if key, _, ok := strings.Cut(content, ":"); ok && strings.TrimSpace(key) == "<<" {
		return true
	}
	quoted := rune(0)
	for i, current := range content {
		if quoted != 0 {
			if current == quoted && (i == 0 || content[i-1] != '\\') {
				quoted = 0
			}
			continue
		}
		if current == '\'' || current == '"' {
			quoted = current
			continue
		}
		if current == '#' && (i == 0 || content[i-1] == ' ' || content[i-1] == '\t') {
			break
		}
		if current != '&' && current != '*' && current != '!' {
			continue
		}
		boundary := i == 0 || strings.ContainsRune(" \t[{,:-", rune(content[i-1]))
		if boundary && i+1 < len(content) && content[i+1] != ' ' && content[i+1] != '\t' {
			return true
		}
	}
	return false
}

func ambiguousKibanaPath(path string) bool {
	if strings.HasPrefix(strings.ToLower(path), "xpack.reporting.roles.allow.") {
		return true
	}
	for _, expected := range []string{"xpack", "xpack.reporting", "xpack.reporting.roles", "xpack.reporting.roles.allow"} {
		if path != expected && strings.EqualFold(path, expected) {
			return true
		}
	}
	return false
}

func yamlStackPath(stack map[int]string, indent int) (string, bool) {
	parts := make([]string, 0, indent/2)
	for depth := 0; depth < indent; depth += 2 {
		part, ok := stack[depth]
		if !ok {
			return strings.Join(parts, "."), false
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, "."), true
}

func stripYAMLComment(value string) string {
	if index := strings.Index(value, " #"); index >= 0 {
		return value[:index]
	}
	return value
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}
