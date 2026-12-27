// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"path"
	"slices"
	"strings"
)

// Inputs that may change what another document says, without being read.

// templateExtensions are the extensions of files that a tool renders or
// evaluates into the configuration that is applied.
var templateExtensions = []string{
	".j2", ".jinja", ".jinja2", ".tpl", ".tmpl", ".template", ".gotmpl", ".gotemplate",
	".tf", ".tftpl", ".envsubst", ".erb", ".mustache", ".hbs", ".jsonnet", ".libsonnet", ".cue",
}

// TemplateName reports a file name of a template or of a source that generates
// manifests.
func TemplateName(display string) bool {
	return slices.Contains(templateExtensions, strings.ToLower(path.Ext(display)))
}

// ValuesName reports a YAML or JSON file named as the values of a chart:
// "values" is one of the words of its name.
func ValuesName(display string) bool {
	name := strings.ToLower(display[strings.LastIndexAny(display, "/\\")+1:])
	extension := path.Ext(name)
	if extension != ".yaml" && extension != ".yml" && extension != ".json" {
		return false
	}
	words := strings.FieldsFunc(strings.TrimSuffix(name, extension), func(r rune) bool { return r == '-' || r == '_' || r == '.' })
	return slices.Contains(words, "values")
}

// RemovesSetting reports a null or a patch directive in value: read as a patch,
// it removes a setting.
func RemovesSetting(value any) bool {
	switch typed := value.(type) {
	case nil:
		return true
	case map[string]any:
		for key, child := range typed {
			if key == "$patch" || RemovesSetting(child) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(typed, RemovesSetting)
	}
	return false
}

// removingPatch reports a document without apiVersion and kind whose data or
// spec removes a setting, as a merge patch does.
func removingPatch(object map[string]any) bool {
	for _, key := range []string{"data", "stringData", "spec"} {
		if child, set := object[key]; set && RemovesSetting(child) {
			return true
		}
	}
	return false
}
