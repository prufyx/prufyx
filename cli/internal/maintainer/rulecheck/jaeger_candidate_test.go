// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import "testing"

const (
	jaegerCandidateFile = "jaeger-changelog-predicates-2-19-0-to-2-21-0.json"
	jaegerPurl          = "pkg:github/jaegertracing/jaeger"

	jaegerES6    = "component.jaeger.elasticsearch_v6_backend_present"
	jaegerMCPExt = "component.jaeger.jaeger_mcp_extension_present"
	jaegerEnable = "component.jaeger.ai_enable_mcp_key_present"

	jaegerES6ID    = "jaeger.elasticsearch-v6-support-removed.2-19-0-to-2-20-0"
	jaegerMCPExtID = "jaeger.jaeger-mcp-extension-merged-into-query.2-19-0-to-2-20-0"
	jaegerEnableID = "jaeger.ai-enable-mcp-replaced-by-ai-mcp-block.2-20-0-to-2-21-0"

	jaegerRev       = "988f4e495eeabe6f9644f1e27fbf05f58e24bf55"
	jaegerChangelog = "aaf6a41acd5f1e9f20a683ce9844ca50005524f549578bccbc57a56545d9f18c"
	jaegerConfig    = "d5317f4e1c42cceab0e32ea1b5248682fb3c469e7d483f6e9b41d85abb3f5a61"
)

var jaegerSingleRules = []depthSingleRule{
	{jaegerCandidateFile, jaegerPurl, jaegerES6ID, jaegerES6, "2.19.0", "2.20.0", "2.18.0", "2.19.0", "2.20.0", "2.21.0", "2.21.0"},
	{jaegerCandidateFile, jaegerPurl, jaegerMCPExtID, jaegerMCPExt, "2.19.0", "2.20.0", "2.18.0", "2.19.0", "2.20.0", "2.21.0", "2.21.0"},
	{jaegerCandidateFile, jaegerPurl, jaegerEnableID, jaegerEnable, "2.20.0", "2.21.0", "2.19.0", "2.20.0", "2.21.0", "2.22.0", "2.22.0"},
}

func TestJaegerCandidateValidates(t *testing.T) { depthValidates(t, jaegerCandidateFile) }

func TestJaegerRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, jaegerSingleRules) }

func TestJaegerRulesNegativePass(t *testing.T) { depthSingleNegative(t, jaegerSingleRules) }

func TestJaegerRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, jaegerSingleRules)
}

func TestJaegerRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, jaegerSingleRules)
}

func TestJaegerCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, jaegerCandidateFile,
		map[string][]string{
			jaegerES6ID:    {jaegerRev, jaegerChangelog},
			jaegerMCPExtID: {jaegerRev, jaegerChangelog, jaegerConfig},
			jaegerEnableID: {jaegerRev, jaegerChangelog, jaegerConfig},
		},
		map[string]string{
			jaegerES6ID:    "Feat(es): remove support for elasticsearch v6",
			jaegerMCPExtID: "replaces the retired standalone jaeger_mcp extension (which served :16687)",
			jaegerEnableID: "Replace ai.enable_mcp with an optional ai.mcp config block",
		})
}

func TestJaegerCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, jaegerCandidateFile)
}
