// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	envoyDeepFile = "envoy-changelog-predicates-1-36-0-to-1-40-0.json"
	envoyDeepPurl = "pkg:github/envoyproxy/envoy"

	envoyDeepRev137 = "6d9bb7d9a85d616b220d1f8fe67b61f82bbdb8d3"
	envoyDeepDig137 = "80114ed13b6f648714e84a669b116664e358a37792452a501f49bf031dca468f"
	envoyDeepRev138 = "f1dd21b16c244bda00edfb5ffce577e12d0d2ec2"
	envoyDeepDig138 = "9151f85c4e32ed524fd84f2d02d6ee49ec38af3e9c0f35de8d29a2245be119ce"
	envoyDeepRev139 = "8eea3285d6bdb89f8ea34632cfe7ce1608a8f374"
	envoyDeepDig139 = "f12090e464fd177bd0f783ea9897d9947a5d42af368d1d865cdad55dcb311210"
	envoyDeepRev140 = "9e5580933739775e8bce696a57a2e1bc99368f23"
	envoyDeepDig140 = "7d8686a7a33cb84c0bcb2815fa14ef7fad5da94e22206cd8133fa690a6b4c387"

	envoyDeepID1 = "envoy.runtime-guard-reject-early-connect-data-removed.1-36-0-to-1-37-0"
	envoyDeepID2 = "envoy.runtime-guard-http1-balsa-cr-or-lf-removed.1-36-0-to-1-37-0"
	envoyDeepID3 = "envoy.tcp-proxy-delayed-connect-needs-max-early-data-bytes.1-37-0-to-1-38-0"
	envoyDeepID4 = "envoy.runtime-guard-oauth2-encrypt-tokens-removed.1-37-0-to-1-38-0"
	envoyDeepID5 = "envoy.tls-enforce-rsa-key-usage-false-ignored.1-38-0-to-1-39-0"
	envoyDeepID6 = "envoy.runtime-guard-validate-upstream-headers-removed.1-39-0-to-1-40-0"
	envoyDeepID7 = "envoy.runtime-guard-oauth2-cleanup-cookies-removed.1-39-0-to-1-40-0"
	envoyDeepID8 = "envoy.runtime-guard-reject-empty-trusted-ca-file-removed.1-39-0-to-1-40-0"
	envoyDeepID9 = "envoy.runtime-guard-generic-proxy-codec-buffer-limit-removed.1-39-0-to-1-40-0"

	envoyDeepFact1 = "component.envoy.runtime_reject_early_connect_data_declared"
	envoyDeepFact2 = "component.envoy.runtime_http1_balsa_allow_cr_or_lf_at_request_start_declared"
	envoyDeepFact3 = "component.envoy.tcp_proxy_delayed_connect_lacks_max_early_data_bytes"
	envoyDeepFact4 = "component.envoy.runtime_oauth2_encrypt_tokens_declared"
	envoyDeepFact5 = "component.envoy.tls_enforce_rsa_key_usage_false_declared"
	envoyDeepFact6 = "component.envoy.runtime_validate_upstream_headers_declared"
	envoyDeepFact7 = "component.envoy.runtime_oauth2_cleanup_cookies_declared"
	envoyDeepFact8 = "component.envoy.runtime_reject_empty_trusted_ca_file_declared"
	envoyDeepFact9 = "component.envoy.runtime_generic_proxy_codec_buffer_limit_declared"
)

// envoyDeepRules is one table of candidate rules: each reads one caller-declared
// bool fact on the proposed side, with no guard, and blocks on true.
var envoyDeepRules = []depthSingleRule{
	{file: envoyDeepFile, purl: envoyDeepPurl, id: envoyDeepID1, fact: envoyDeepFact1, from: "1.36.0", to: "1.37.0", prevFrom: "1.35.0", prevTo: "1.36.0", nextFrom: "1.37.0", nextTo: "1.38.0", skipTo: "1.38.0"},
	{file: envoyDeepFile, purl: envoyDeepPurl, id: envoyDeepID2, fact: envoyDeepFact2, from: "1.36.0", to: "1.37.0", prevFrom: "1.35.0", prevTo: "1.36.0", nextFrom: "1.37.0", nextTo: "1.38.0", skipTo: "1.38.0"},
	{file: envoyDeepFile, purl: envoyDeepPurl, id: envoyDeepID3, fact: envoyDeepFact3, from: "1.37.0", to: "1.38.0", prevFrom: "1.36.0", prevTo: "1.37.0", nextFrom: "1.38.0", nextTo: "1.39.0", skipTo: "1.39.0"},
	{file: envoyDeepFile, purl: envoyDeepPurl, id: envoyDeepID4, fact: envoyDeepFact4, from: "1.37.0", to: "1.38.0", prevFrom: "1.36.0", prevTo: "1.37.0", nextFrom: "1.38.0", nextTo: "1.39.0", skipTo: "1.39.0"},
	{file: envoyDeepFile, purl: envoyDeepPurl, id: envoyDeepID5, fact: envoyDeepFact5, from: "1.38.0", to: "1.39.0", prevFrom: "1.37.0", prevTo: "1.38.0", nextFrom: "1.39.0", nextTo: "1.40.0", skipTo: "1.40.0"},
	{file: envoyDeepFile, purl: envoyDeepPurl, id: envoyDeepID6, fact: envoyDeepFact6, from: "1.39.0", to: "1.40.0", prevFrom: "1.38.0", prevTo: "1.39.0", nextFrom: "1.40.0", nextTo: "1.40.2", skipTo: "1.40.2"},
	{file: envoyDeepFile, purl: envoyDeepPurl, id: envoyDeepID7, fact: envoyDeepFact7, from: "1.39.0", to: "1.40.0", prevFrom: "1.38.0", prevTo: "1.39.0", nextFrom: "1.40.0", nextTo: "1.40.2", skipTo: "1.40.2"},
	{file: envoyDeepFile, purl: envoyDeepPurl, id: envoyDeepID8, fact: envoyDeepFact8, from: "1.39.0", to: "1.40.0", prevFrom: "1.38.0", prevTo: "1.39.0", nextFrom: "1.40.0", nextTo: "1.40.2", skipTo: "1.40.2"},
	{file: envoyDeepFile, purl: envoyDeepPurl, id: envoyDeepID9, fact: envoyDeepFact9, from: "1.39.0", to: "1.40.0", prevFrom: "1.38.0", prevTo: "1.39.0", nextFrom: "1.40.0", nextTo: "1.40.2", skipTo: "1.40.2"},
}

func TestEnvoyDeepCandidateValidates(t *testing.T) { depthValidates(t, envoyDeepFile) }

func TestEnvoyDeepRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, envoyDeepRules) }

func TestEnvoyDeepRulesNegativePass(t *testing.T) { depthSingleNegative(t, envoyDeepRules) }

// Near misses: none of these may be read as a block or as a pass.
func TestEnvoyDeepRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, envoyDeepRules)
}

// A declared fact of the wrong kind of state is never read as a value.
func TestEnvoyDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, envoyDeepRules)
}

func TestEnvoyDeepCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, envoyDeepFile,
		map[string][]string{
			envoyDeepID1: {envoyDeepRev137, envoyDeepDig137},
			envoyDeepID2: {envoyDeepRev137, envoyDeepDig137},
			envoyDeepID3: {envoyDeepRev138, envoyDeepDig138},
			envoyDeepID4: {envoyDeepRev138, envoyDeepDig138},
			envoyDeepID5: {envoyDeepRev139, envoyDeepDig139},
			envoyDeepID6: {envoyDeepRev140, envoyDeepDig140},
			envoyDeepID7: {envoyDeepRev140, envoyDeepDig140},
			envoyDeepID8: {envoyDeepRev140, envoyDeepDig140},
			envoyDeepID9: {envoyDeepRev140, envoyDeepDig140},
		},
		map[string]string{
			envoyDeepID1: "Removed runtime guard ``envoy.reloadable_features.reject_early_connect_data``.",
			envoyDeepID2: "Removed runtime guard ``envoy.reloadable_features.http1_balsa_allow_cr_or_lf_at_request_start`` and legacy code paths.",
			envoyDeepID3: "Configurations using these modes without ``max_early_data_bytes`` will now fail validation at startup.",
			envoyDeepID4: "Removed the runtime guard ``envoy.reloadable_features.oauth2_encrypt_tokens``.",
			envoyDeepID5: "Configurations setting this option to ``false`` will no longer have any effect and enforcement will be used.",
			envoyDeepID6: "Removed the runtime guard ``envoy.reloadable_features.validate_upstream_headers`` and the legacy code path it guarded.",
			envoyDeepID7: "Removed the runtime guard ``envoy.reloadable_features.oauth2_cleanup_cookies`` and the legacy code path it guarded.",
			envoyDeepID8: "Removed runtime flag ``envoy.reloadable_features.reject_empty_trusted_ca_file`` and legacy code paths.",
			envoyDeepID9: "Removed the runtime guard ``envoy.reloadable_features.generic_proxy_codec_buffer_limit`` and the legacy code path it guarded.",
		})
}

// The text says that BLOCKED is a reason to look and that the engine reads
// only the declared input.
func TestEnvoyDeepScopeStatements(t *testing.T) {
	for _, r := range envoyDeepRules {
		entry := depthEntry(t, envoyDeepFile, r.id)
		if !strings.Contains(entry.Description, "BLOCKED is a reason to look, not proof") {
			t.Fatalf("%s: description lost the scope statement", r.id)
		}
		if !strings.Contains(entry.Description, "the engine does not read the cluster") {
			t.Fatalf("%s: description lost the declared-input statement", r.id)
		}
	}
}

// Each rule names its hop exactly, reads one proposed-side bool fact of its own
// component, lists its sources in strictly ascending byte order of id, and
// cites pinned files of the upstream repository only.
func TestEnvoyDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, envoyDeepFile)
	if len(entries) != len(envoyDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(envoyDeepRules))
	}
	for _, r := range envoyDeepRules {
		entry := depthEntry(t, envoyDeepFile, r.id)
		var body struct {
			Subject struct {
				Component string `json:"component"`
				From      string `json:"from"`
				To        string `json:"to"`
			} `json:"subject"`
			Evidence struct {
				Sources []struct {
					ID       string `json:"id"`
					URL      string `json:"url"`
					Revision string `json:"revision"`
					Digest   string `json:"contentDigest"`
				} `json:"sources"`
			} `json:"evidence"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		hop := strings.ReplaceAll(r.from, ".", "-") + "-to-" + strings.ReplaceAll(r.to, ".", "-")
		if body.Subject.Component != envoyDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if len(entry.RequiredFacts) != 1 {
			t.Fatalf("%s: %d required facts, want 1", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != envoyDeepPurl || fact.ID != r.fact {
				t.Fatalf("%s: fact %s is not the proposed bool fact of the component", r.id, fact.ID)
			}
		}
		if n := len(body.Evidence.Sources); n < 1 || n > 8 {
			t.Fatalf("%s: %d sources", r.id, n)
		}
		for i, source := range body.Evidence.Sources {
			if i > 0 && bytes.Compare([]byte(body.Evidence.Sources[i-1].ID), []byte(source.ID)) >= 0 {
				t.Fatalf("%s: sources are not in strictly ascending id order at %s", r.id, source.ID)
			}
			if !strings.HasPrefix(source.URL, "https://github.com/envoyproxy/envoy/blob/"+source.Revision+"/") || len(source.Revision) != 40 {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
			if !strings.HasPrefix(source.Digest, "sha256:") || len(source.Digest) != len("sha256:")+64 {
				t.Fatalf("%s: source %s digest %q", r.id, source.ID, source.Digest)
			}
		}
	}
}

func TestEnvoyDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, envoyDeepFile)
}
