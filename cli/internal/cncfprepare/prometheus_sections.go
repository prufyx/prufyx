// SPDX-License-Identifier: AGPL-3.0-only

package cncfprepare

import (
	"bytes"
	"io"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// PrometheusSections cuts one full prometheus.yml into the entries the
// selected-mapping readers of this package take. It reads no setting itself:
// every value is judged by those readers.
type PrometheusSections struct {
	// ScrapeJobs are the literal job names and ScrapeConfigs the entries of
	// scrape_configs, in order. Both are nil unless every entry is a mapping
	// with a unique literal job_name and no scrape_config_files adds jobs
	// that are not in this document.
	ScrapeJobs    []string
	ScrapeConfigs [][]byte
	// Alertmanagers are the entries of alerting.alertmanagers.
	Alertmanagers [][]byte
	// RemoteWriteNames are the literal names of the remote_write entries,
	// nil unless every entry has a unique literal name.
	RemoteWriteNames []string
}

// SplitPrometheusConfig accepts one YAML document whose root is a mapping with
// no alias, anchor, merge key, custom tag or repeated key.
func SplitPrometheusConfig(raw []byte) (PrometheusSections, bool) {
	var out PrometheusSections
	if len(raw) == 0 || len(raw) > maxInputBytes || !utf8.Valid(raw) {
		return out, false
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var document, trailing yaml.Node
	if decoder.Decode(&document) != nil || len(document.Content) != 1 || decoder.Decode(&trailing) != io.EOF {
		return out, false
	}
	root := document.Content[0]
	if root.Kind != yaml.MappingNode || !prometheusSafeYAMLNode(root) {
		return out, false
	}
	if prometheusMappingValue(root, "scrape_config_files") == nil {
		if entries, ok := prometheusEntries(prometheusMappingValue(root, "scrape_configs")); ok {
			if names, ok := prometheusEntryNames(prometheusMappingValue(root, "scrape_configs"), "job_name"); ok {
				out.ScrapeJobs, out.ScrapeConfigs = names, entries
			}
		}
	}
	// An entry is written out again, which turns a hidden character into an
	// escape its reader cannot tell from a written one, so the file is judged.
	if alerting := prometheusMappingValue(root, "alerting"); alerting != nil && alerting.Kind == yaml.MappingNode && !yamlHidesCharacters(raw) {
		out.Alertmanagers, _ = prometheusEntries(prometheusMappingValue(alerting, "alertmanagers"))
	}
	out.RemoteWriteNames, _ = prometheusEntryNames(prometheusMappingValue(root, "remote_write"), "name")
	return out, true
}

// ListMayBeIncomplete reports whether the metadata of the List a document came
// from says, or cannot show that it does not say, that more items exist.
func ListMayBeIncomplete(metadata any) bool {
	paginated, ok := kubernetesListPagination(map[string]any{"metadata": metadata})
	return paginated || !ok
}

func prometheusMappingValue(node *yaml.Node, key string) *yaml.Node {
	for index := 0; index+1 < len(node.Content); index += 2 {
		if node.Content[index].Value == key {
			return node.Content[index+1]
		}
	}
	return nil
}

// prometheusEntries re-encodes each mapping of a non-empty sequence.
func prometheusEntries(node *yaml.Node) ([][]byte, bool) {
	if node == nil || node.Kind != yaml.SequenceNode || len(node.Content) == 0 {
		return nil, false
	}
	var out [][]byte
	for _, entry := range node.Content {
		if entry.Kind != yaml.MappingNode {
			return nil, false
		}
		raw, err := yaml.Marshal(entry)
		if err != nil {
			return nil, false
		}
		out = append(out, raw)
	}
	return out, true
}

func prometheusEntryNames(node *yaml.Node, key string) ([]string, bool) {
	if node == nil || node.Kind != yaml.SequenceNode || len(node.Content) == 0 {
		return nil, false
	}
	var out []string
	seen := map[string]bool{}
	for _, entry := range node.Content {
		if entry.Kind != yaml.MappingNode {
			return nil, false
		}
		value := prometheusMappingValue(entry, key)
		if value == nil || value.Kind != yaml.ScalarNode || value.ShortTag() != yamlStrTag || !prometheusLiteralJob(value.Value) || seen[value.Value] {
			return nil, false
		}
		seen[value.Value] = true
		out = append(out, value.Value)
	}
	return out, true
}
