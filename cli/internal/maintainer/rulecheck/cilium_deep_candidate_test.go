// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"encoding/json"
	"strings"
	"testing"
)

const (
	ciliumDeepFile    = "cilium-upgrade-notes-predicates-1-16-0-to-1-20-0.json"
	ciliumDeepPurl    = "pkg:github/cilium/cilium"
	ciliumDeepLookup  = "reason to look, not proof"
	ciliumDeepURLBase = "https://github.com/cilium/cilium/blob/"
)

const (
	ciliumDeepProxyVisibilityID      = "cilium.proxy-visibility-annotation-removed.1-16-0-to-1-17-0"
	ciliumDeepProxyVisibilityFact    = "component.cilium.proxy_visibility_annotation_present"
	ciliumDeepMetallbBgpID           = "cilium.metallb-bgp-options-removed.1-16-0-to-1-17-0"
	ciliumDeepMetallbBgpFact         = "component.cilium.metallb_bgp_integration_options_set"
	ciliumDeepWireguardFallbackID    = "cilium.wireguard-userspace-fallback-removed.1-16-0-to-1-17-0"
	ciliumDeepWireguardFallbackFact  = "component.cilium.wireguard_userspace_fallback_set"
	ciliumDeepConsulStoreID          = "cilium.consul-kvstore-removed.1-16-0-to-1-17-0"
	ciliumDeepConsulStoreFact        = "component.cilium.kvstore_consul_configured"
	ciliumDeepEndpointSliceValueID   = "cilium.enable-cilium-endpoint-slice-value-removed.1-17-0-to-1-18-0"
	ciliumDeepEndpointSliceValueFact = "component.cilium.enable_cilium_endpoint_slice_value_true"
	ciliumDeepExternalWorkloadsID    = "cilium.external-workloads-removed.1-17-0-to-1-18-0"
	ciliumDeepExternalWorkloadsFact  = "component.cilium.external_workloads_in_use"
	ciliumDeepEniMasqueradeID        = "cilium.eni-ipv4-masquerade-default-false.1-17-0-to-1-18-0"
	ciliumDeepEniMasqueradeFact      = "component.cilium.ipv4_masquerade_explicitly_kept_enabled"
	ciliumDeepEniMasqueradeGuard     = "component.cilium.ipam_mode_eni"
	ciliumDeepBgpLocalPortID         = "cilium.bgp-peer-config-v2alpha1-local-port-ignored.1-17-0-to-1-18-0"
	ciliumDeepBgpLocalPortFact       = "component.cilium.bgp_peer_config_v2alpha1_local_port_set"
	ciliumDeepMeshFlagID             = "cilium.mutual-authentication-flag-default-off.1-18-0-to-1-19-0"
	ciliumDeepMeshFlagFact           = "component.cilium.mesh_auth_flag_explicitly_enabled"
	ciliumDeepMeshFlagGuard          = "component.cilium.network_policies_use_mutual_authentication"
	ciliumDeepBgpPeeringPolicyID     = "cilium.bgp-peering-policy-removed.1-18-0-to-1-19-0"
	ciliumDeepBgpPeeringPolicyFact   = "component.cilium.bgp_peering_policy_resources_present"
	ciliumDeepTproxyNetkitID         = "cilium.tproxy-with-netkit-start-failure.1-18-0-to-1-19-0"
	ciliumDeepTproxyNetkitFact       = "component.cilium.netkit_datapath_mode_enabled"
	ciliumDeepTproxyNetkitGuard      = "component.cilium.bpf_tproxy_enabled"
	ciliumDeepRemovedFlagsID         = "cilium.removed-agent-flags.1-18-0-to-1-19-0"
	ciliumDeepRemovedFlagsFact       = "component.cilium.removed_1_19_agent_flag_set"
	ciliumDeepKafkaRulesID           = "cilium.proxylib-kafka-policy-rules-removed.1-19-0-to-1-20-0"
	ciliumDeepKafkaRulesFact         = "component.cilium.policy_toports_rules_kafka_l7_present"
	ciliumDeepEmptyPolicyID          = "cilium.empty-network-policy-rejected.1-19-0-to-1-20-0"
	ciliumDeepEmptyPolicyFact        = "component.cilium.policy_without_spec_or_specs_present"
	ciliumDeepStrictModeValuesID     = "cilium.encryption-strict-mode-values-removed.1-19-0-to-1-20-0"
	ciliumDeepStrictModeValuesFact   = "component.cilium.removed_strict_mode_values_set"
	ciliumDeepTlsRouteID             = "cilium.tlsroute-standard-v1-6-crd-hides-objects.1-19-0-to-1-20-0"
	ciliumDeepTlsRouteFact           = "component.cilium.tlsroute_crd_from_standard_v1_6_selected"
	ciliumDeepTlsRouteGuard          = "component.cilium.tlsroute_resources_present"
	ciliumDeepClustermeshTlsID       = "cilium.clustermesh-tls-in-helm-values-removed.1-19-0-to-1-20-0"
	ciliumDeepClustermeshTlsFact     = "component.cilium.clustermesh_tls_material_in_helm_values_set"
)

const (
	ciliumDeepRev117 = "c2bbf787eab9b7f728fcc861904d9bcf17e4ba9b"
	ciliumDeepDig117 = "09600d9b905c2cc911848a009353704802ac076aa9015810b56812eb8b6ad0c3"
	ciliumDeepRev118 = "274205f001bb24b89d19f0fe7c3fb3aca20030c2"
	ciliumDeepDig118 = "2fbcd6d24b3357138300dcd333c3d4415a890a4c758d4c7c838a92723502d68a"
	ciliumDeepRev119 = "7c6667e1e707d7f39a4af3409c2a9ebea2917d32"
	ciliumDeepDig119 = "81df65eda398345ebb2e14b5a63587a991d87e4d1c9a2c459ce6370b9007b497"
	ciliumDeepRev120 = "450c53145dc0a872ae20dfb05598c94ef55a71e2"
	ciliumDeepDig120 = "cc1f5b034889f5cc0d0eeb89ea914de3f9ea073ba85a40ffc9041e92a2b03f54"
)

// ciliumDeepRule is one candidate rule: an optional guard fact read with the value
// true, and one condition fact whose blockValue blocks.
type ciliumDeepRule struct {
	id, guard, fact string
	blockValue      bool

	from, to, prevFrom, prevTo, nextFrom, nextTo, skipTo string
}

var ciliumDeepRules = []ciliumDeepRule{
	{ciliumDeepProxyVisibilityID, "", ciliumDeepProxyVisibilityFact, true, "1.16.0", "1.17.0", "1.15.0", "1.16.0", "1.17.0", "1.18.0", "1.18.0"},
	{ciliumDeepMetallbBgpID, "", ciliumDeepMetallbBgpFact, true, "1.16.0", "1.17.0", "1.15.0", "1.16.0", "1.17.0", "1.18.0", "1.18.0"},
	{ciliumDeepWireguardFallbackID, "", ciliumDeepWireguardFallbackFact, true, "1.16.0", "1.17.0", "1.15.0", "1.16.0", "1.17.0", "1.18.0", "1.18.0"},
	{ciliumDeepConsulStoreID, "", ciliumDeepConsulStoreFact, true, "1.16.0", "1.17.0", "1.15.0", "1.16.0", "1.17.0", "1.18.0", "1.18.0"},
	{ciliumDeepEndpointSliceValueID, "", ciliumDeepEndpointSliceValueFact, true, "1.17.0", "1.18.0", "1.16.0", "1.17.0", "1.18.0", "1.19.0", "1.19.0"},
	{ciliumDeepExternalWorkloadsID, "", ciliumDeepExternalWorkloadsFact, true, "1.17.0", "1.18.0", "1.16.0", "1.17.0", "1.18.0", "1.19.0", "1.19.0"},
	{ciliumDeepEniMasqueradeID, ciliumDeepEniMasqueradeGuard, ciliumDeepEniMasqueradeFact, false, "1.17.0", "1.18.0", "1.16.0", "1.17.0", "1.18.0", "1.19.0", "1.19.0"},
	{ciliumDeepBgpLocalPortID, "", ciliumDeepBgpLocalPortFact, true, "1.17.0", "1.18.0", "1.16.0", "1.17.0", "1.18.0", "1.19.0", "1.19.0"},
	{ciliumDeepMeshFlagID, ciliumDeepMeshFlagGuard, ciliumDeepMeshFlagFact, false, "1.18.0", "1.19.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0", "1.20.0"},
	{ciliumDeepBgpPeeringPolicyID, "", ciliumDeepBgpPeeringPolicyFact, true, "1.18.0", "1.19.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0", "1.20.0"},
	{ciliumDeepTproxyNetkitID, ciliumDeepTproxyNetkitGuard, ciliumDeepTproxyNetkitFact, true, "1.18.0", "1.19.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0", "1.20.0"},
	{ciliumDeepRemovedFlagsID, "", ciliumDeepRemovedFlagsFact, true, "1.18.0", "1.19.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0", "1.20.0"},
	{ciliumDeepKafkaRulesID, "", ciliumDeepKafkaRulesFact, true, "1.19.0", "1.20.0", "1.18.0", "1.19.0", "1.20.0", "1.21.0", "1.21.0"},
	{ciliumDeepEmptyPolicyID, "", ciliumDeepEmptyPolicyFact, true, "1.19.0", "1.20.0", "1.18.0", "1.19.0", "1.20.0", "1.21.0", "1.21.0"},
	{ciliumDeepStrictModeValuesID, "", ciliumDeepStrictModeValuesFact, true, "1.19.0", "1.20.0", "1.18.0", "1.19.0", "1.20.0", "1.21.0", "1.21.0"},
	{ciliumDeepTlsRouteID, ciliumDeepTlsRouteGuard, ciliumDeepTlsRouteFact, true, "1.19.0", "1.20.0", "1.18.0", "1.19.0", "1.20.0", "1.21.0", "1.21.0"},
	{ciliumDeepClustermeshTlsID, "", ciliumDeepClustermeshTlsFact, true, "1.19.0", "1.20.0", "1.18.0", "1.19.0", "1.20.0", "1.21.0", "1.21.0"},
}

// ciliumDeepPins maps each rule to the pinned revision and the whole-file digest
// of the document its sources cite.
var ciliumDeepPins = map[string][2]string{
	ciliumDeepProxyVisibilityID:    {ciliumDeepRev117, ciliumDeepDig117},
	ciliumDeepMetallbBgpID:         {ciliumDeepRev117, ciliumDeepDig117},
	ciliumDeepWireguardFallbackID:  {ciliumDeepRev117, ciliumDeepDig117},
	ciliumDeepConsulStoreID:        {ciliumDeepRev117, ciliumDeepDig117},
	ciliumDeepEndpointSliceValueID: {ciliumDeepRev118, ciliumDeepDig118},
	ciliumDeepExternalWorkloadsID:  {ciliumDeepRev118, ciliumDeepDig118},
	ciliumDeepEniMasqueradeID:      {ciliumDeepRev118, ciliumDeepDig118},
	ciliumDeepBgpLocalPortID:       {ciliumDeepRev118, ciliumDeepDig118},
	ciliumDeepMeshFlagID:           {ciliumDeepRev119, ciliumDeepDig119},
	ciliumDeepBgpPeeringPolicyID:   {ciliumDeepRev119, ciliumDeepDig119},
	ciliumDeepTproxyNetkitID:       {ciliumDeepRev119, ciliumDeepDig119},
	ciliumDeepRemovedFlagsID:       {ciliumDeepRev119, ciliumDeepDig119},
	ciliumDeepKafkaRulesID:         {ciliumDeepRev120, ciliumDeepDig120},
	ciliumDeepEmptyPolicyID:        {ciliumDeepRev120, ciliumDeepDig120},
	ciliumDeepStrictModeValuesID:   {ciliumDeepRev120, ciliumDeepDig120},
	ciliumDeepTlsRouteID:           {ciliumDeepRev120, ciliumDeepDig120},
	ciliumDeepClustermeshTlsID:     {ciliumDeepRev120, ciliumDeepDig120},
}

var ciliumDeepQuotes = map[string]string{
	ciliumDeepProxyVisibilityID:    "Support for L7 protocol visibility using Pod annotations (``policy.cilium.io/proxy-visibility``), deprecated since v1.15, has been removed.",
	ciliumDeepMetallbBgpID:         "The ``metallb-bgp`` integration Helm options ``bgp.enabled``, ``bgp.announce.podCIDR``, and ``bgp.announce.loadbalancerIP`` have been removed.",
	ciliumDeepWireguardFallbackID:  "The previously deprecated built-in WireGuard userspace-mode fallback (Helm ``wireguard.userspaceFallback``) has been removed.",
	ciliumDeepConsulStoreID:        "Support for Consul, deprecated since v1.12, has been removed.",
	ciliumDeepEndpointSliceValueID: "The deprecated Helm option ``enableCiliumEndpointSlice`` has been removed. Set ``ciliumEndpointSlice.enabled`` instead to enable CiliumEndpointSlices.",
	ciliumDeepExternalWorkloadsID:  "The previously deprecated External Workloads feature has been removed.",
	ciliumDeepEniMasqueradeID:      "The Helm value of ``enableIPv4Masquerade`` in ``eni`` mode changes from ``true`` to ``false`` by default from 1.18.",
	ciliumDeepBgpLocalPortID:       "The previously deprecated field ``spec.transport.localPort`` in ``CiliumBGPPeerConfig`` has been removed and will be ignored if it was configured in the ``v2alpha1`` version.",
	ciliumDeepMeshFlagID:           "If the flag is not explicitly configured and you are using the feature in your policies, then the feature will forward the traffic without authentication and the policy will be updated with a validation warning to inform you that the authentication rules are ineffective.",
	ciliumDeepBgpPeeringPolicyID:   "The previously deprecated ``CiliumBGPPeeringPolicy`` CRD and its control plane (BGPv1) has been removed.",
	ciliumDeepTproxyNetkitID:       "``bpf.tproxy=true`` is incompatible with netkit datapath mode. If netkit is also enabled, Cilium will fail to start.",
	ciliumDeepRemovedFlagsID:       "The previously deprecated ``--enable-node-port``, ``--enable-host-port``, and ``--enable-external-ips`` flags have been removed. To enable the corresponding features, users must set ``--kube-proxy-replacement=true``.",
	ciliumDeepKafkaRulesID:         "Envoy Go Extensions (proxylib) was removed after deprecation in Cilium 1.18. If you have ``CiliumNetworkPolicy`` or ``CiliumClusterwideNetworkPolicy`` network policies with the section ``.spec.ingress[].toPorts[].rules`` or ``.spec.egress[].toPorts[].rules``, with the sub-field ``kafka``, ``l7`` or ``l7proto``, remove the corresponding ``rules`` section from the policy before upgrading.",
	ciliumDeepEmptyPolicyID:        "CiliumNetworkPolicy and CiliumClusterwideNetworkPolicy resources that specify neither ``spec`` nor ``specs`` are now rejected at admission time by the Kubernetes API server via a CEL validation rule.",
	ciliumDeepStrictModeValuesID:   "The previously deprecated ``--enable-encryption-strict-mode`` agent flag (Helm ``encryption.strictMode.enabled``) has been removed in favor of ``--enable-encryption-strict-mode-egress`` (Helm ``encryption.strictMode.egress.enabled``).",
	ciliumDeepTlsRouteID:           "If you install the v1.6 Standard version of the ``TLSRoute`` resource, any existing ``TLSRoute`` objects *will not be able to be read by the apiserver from etcd*, and will effectively *disappear* from your cluster.",
	ciliumDeepClustermeshTlsID:     "The previously deprecated support for providing Cluster Mesh TLS certificates and keys as helm values has been removed.",
}

// ciliumDeepPaths maps a pinned revision to the path of the document it cites.
var ciliumDeepPaths = map[string]string{
	ciliumDeepRev117: "Documentation/operations/upgrade.rst",
	ciliumDeepRev118: "Documentation/operations/upgrade.rst",
	ciliumDeepRev119: "Documentation/operations/upgrade.rst",
	ciliumDeepRev120: "Documentation/operations/upgrade-current.inc",
}

// ciliumDeepNearMiss is one input that must stay unresolved. A nil pointer leaves
// that fact out of the declaration.
type ciliumDeepNearMiss struct {
	name, side, from, to string
	guard, value         *bool
}

// ciliumDeepStatus evaluates one rule. A guard is declared only when the rule has
// one.
func ciliumDeepStatus(t *testing.T, r ciliumDeepRule, side, from, to string, guard, value *bool) string {
	t.Helper()
	var parts []string
	if guard != nil && r.guard != "" {
		parts = append(parts, depthBool(r.guard, *guard))
	}
	if value != nil {
		parts = append(parts, depthBool(r.fact, *value))
	}
	facts := depthFacts(parts...)
	cur := depthSide(depthComponent{ciliumDeepPurl, from, ""})
	prop := depthSide(depthComponent{ciliumDeepPurl, to, facts})
	if side == "current" {
		cur = depthSide(depthComponent{ciliumDeepPurl, from, facts})
		prop = depthSide(depthComponent{ciliumDeepPurl, to, ""})
	}
	return depthEngine(t, depthEntry(t, ciliumDeepFile, r.id), cur, prop).Status
}

func TestCiliumDeepCandidateValidates(t *testing.T) { depthValidates(t, ciliumDeepFile) }

func TestCiliumDeepRuleCountAndUniqueIDs(t *testing.T) {
	_, entries := depthEntries(t, ciliumDeepFile)
	if len(entries) != 17 || len(ciliumDeepRules) != 17 {
		t.Fatalf("entries=%d rules=%d", len(entries), len(ciliumDeepRules))
	}
	seen := map[string]bool{}
	for _, r := range ciliumDeepRules {
		if seen[r.id] {
			t.Fatalf("%s listed twice", r.id)
		}
		seen[r.id] = true
	}
}

func TestCiliumDeepRulesPositiveBlocked(t *testing.T) {
	yes := true
	for _, r := range ciliumDeepRules {
		block := r.blockValue
		if got := ciliumDeepStatus(t, r, "proposed", r.from, r.to, &yes, &block); got != "BLOCKED" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

func TestCiliumDeepRulesNegativePass(t *testing.T) {
	yes := true
	for _, r := range ciliumDeepRules {
		ok := !r.blockValue
		// 1.19 starts from 1.18.14 or later (upgrade order limit), so a
		// reviewed 1.18.0 source never passes.
		want := "PASS"
		if strings.HasPrefix(r.from, "1.18.") && strings.HasPrefix(r.to, "1.19.") {
			want = "UNKNOWN"
		}
		if got := ciliumDeepStatus(t, r, "proposed", r.from, r.to, &yes, &ok); got != want {
			t.Fatalf("%s: status=%s want %s", r.id, got, want)
		}
	}
}

// Near misses: none of these may be read as a block or as a pass.
func TestCiliumDeepRulesNearMissesStayUnresolved(t *testing.T) {
	yes, no := true, false
	for _, r := range ciliumDeepRules {
		block, ok := r.blockValue, !r.blockValue
		cases := []ciliumDeepNearMiss{
			{"previous hop, blocking value", "proposed", r.prevFrom, r.prevTo, &yes, &block},
			{"previous hop, negative value", "proposed", r.prevFrom, r.prevTo, &yes, &ok},
			{"next hop, blocking value", "proposed", r.nextFrom, r.nextTo, &yes, &block},
			{"next hop, negative value", "proposed", r.nextFrom, r.nextTo, &yes, &ok},
			{"skipped hop, blocking value", "proposed", r.from, r.skipTo, &yes, &block},
			{"skipped hop, negative value", "proposed", r.from, r.skipTo, &yes, &ok},
			{"target patch, blocking value", "proposed", r.from, depthPatch(r.to), &yes, &block},
			{"target patch, negative value", "proposed", r.from, depthPatch(r.to), &yes, &ok},
			{"source patch, blocking value", "proposed", depthPatch(r.from), r.to, &yes, &block},
			{"source patch, negative value", "proposed", depthPatch(r.from), r.to, &yes, &ok},
			{"condition fact missing", "proposed", r.from, r.to, &yes, nil},
			{"facts only on the current side, blocking value", "current", r.from, r.to, &yes, &block},
			{"facts only on the current side, negative value", "current", r.from, r.to, &yes, &ok},
		}
		if r.guard != "" {
			cases = append(cases,
				ciliumDeepNearMiss{"guard false, blocking value", "proposed", r.from, r.to, &no, &block},
				ciliumDeepNearMiss{"guard false, negative value", "proposed", r.from, r.to, &no, &ok},
				ciliumDeepNearMiss{"guard missing, blocking value", "proposed", r.from, r.to, nil, &block},
				ciliumDeepNearMiss{"guard missing, negative value", "proposed", r.from, r.to, nil, &ok},
				ciliumDeepNearMiss{"guard only", "proposed", r.from, r.to, &yes, nil},
			)
		}
		for _, tc := range cases {
			if got := ciliumDeepStatus(t, r, tc.side, tc.from, tc.to, tc.guard, tc.value); got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s %s: status=%s", r.id, tc.name, got)
			}
		}
	}
}

// A declared fact of the wrong kind of state is never read as a value.
func TestCiliumDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	for _, r := range ciliumDeepRules {
		unsupported := func(id string) string { return `{"id":"` + id + `","state":"unsupported"}` }
		var sets []string
		sets = append(sets, depthFacts(unsupported(r.fact)))
		if r.guard != "" {
			sets = append(sets,
				depthFacts(depthBool(r.guard, true), unsupported(r.fact)),
				depthFacts(unsupported(r.guard), depthBool(r.fact, r.blockValue)),
				depthFacts(unsupported(r.guard), depthBool(r.fact, !r.blockValue)),
			)
		}
		for _, facts := range sets {
			cur := depthSide(depthComponent{ciliumDeepPurl, r.from, ""})
			prop := depthSide(depthComponent{ciliumDeepPurl, r.to, facts})
			if got := depthEngine(t, depthEntry(t, ciliumDeepFile, r.id), cur, prop).Status; got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s: status=%s", r.id, got)
			}
		}
	}
}

func TestCiliumDeepCandidateEvidenceAndWording(t *testing.T) {
	pins := map[string][]string{}
	for id, pin := range ciliumDeepPins {
		pins[id] = []string{pin[0], pin[1]}
	}
	depthWording(t, ciliumDeepFile, pins, ciliumDeepQuotes)
}

// Every description says that BLOCKED is a reason to look, not proof.
func TestCiliumDeepScopeStatements(t *testing.T) {
	for _, r := range ciliumDeepRules {
		if !strings.Contains(depthEntry(t, ciliumDeepFile, r.id).Description, ciliumDeepLookup) {
			t.Fatalf("%s: description lost the scope statement", r.id)
		}
	}
}

// The sources of a rule are one to eight, strictly ascending by id in byte
// order, and each cites the whole-file digest of the pinned document.
func TestCiliumDeepSourcesSortedUniqueAndPinned(t *testing.T) {
	for _, r := range ciliumDeepRules {
		entry := depthEntry(t, ciliumDeepFile, r.id)
		var body struct {
			Evidence struct {
				Sources []struct {
					ID            string `json:"id"`
					URL           string `json:"url"`
					Revision      string `json:"revision"`
					ContentDigest string `json:"contentDigest"`
					StartLine     int    `json:"startLine"`
					EndLine       int    `json:"endLine"`
				} `json:"sources"`
			} `json:"evidence"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		sources := body.Evidence.Sources
		if len(sources) < 1 || len(sources) > 8 {
			t.Fatalf("%s: %d sources", r.id, len(sources))
		}
		pin := ciliumDeepPins[r.id]
		for i, source := range sources {
			if i > 0 && sources[i-1].ID >= source.ID {
				t.Fatalf("%s: sources are not strictly ascending by id at %s", r.id, source.ID)
			}
			if source.Revision != pin[0] || source.ContentDigest != "sha256:"+pin[1] {
				t.Fatalf("%s: source %s is not pinned to the expected revision and digest", r.id, source.ID)
			}
			if source.URL != ciliumDeepURLBase+pin[0]+"/"+ciliumDeepPaths[pin[0]] {
				t.Fatalf("%s: source %s cites %s", r.id, source.ID, source.URL)
			}
			if source.StartLine < 1 || source.EndLine < source.StartLine {
				t.Fatalf("%s: source %s has a bad line span", r.id, source.ID)
			}
		}
	}
}

// Each rule names its hop exactly and reads proposed-side bool facts of its
// own component.
func TestCiliumDeepRulesNameTheirHopAndFacts(t *testing.T) {
	for _, r := range ciliumDeepRules {
		entry := depthEntry(t, ciliumDeepFile, r.id)
		var body struct {
			Subject struct {
				Component string `json:"component"`
				From      string `json:"from"`
				To        string `json:"to"`
			} `json:"subject"`
			Condition struct {
				FactID    string `json:"factId"`
				BoolValue bool   `json:"boolValue"`
			} `json:"condition"`
			AppliesWhen []struct {
				FactID    string `json:"factId"`
				BoolValue bool   `json:"boolValue"`
			} `json:"appliesWhen"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		hop := strings.ReplaceAll(r.from, ".", "-") + "-to-" + strings.ReplaceAll(r.to, ".", "-")
		if body.Subject.Component != ciliumDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if body.Condition.FactID != r.fact || body.Condition.BoolValue != r.blockValue {
			t.Fatalf("%s: condition %+v", r.id, body.Condition)
		}
		if r.guard == "" && len(body.AppliesWhen) != 0 {
			t.Fatalf("%s: unexpected guard", r.id)
		}
		if r.guard != "" && (len(body.AppliesWhen) != 1 || body.AppliesWhen[0].FactID != r.guard || !body.AppliesWhen[0].BoolValue) {
			t.Fatalf("%s: guard %+v", r.id, body.AppliesWhen)
		}
		want := 1
		if r.guard != "" {
			want = 2
		}
		if len(entry.RequiredFacts) != want {
			t.Fatalf("%s: %d required facts", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != ciliumDeepPurl {
				t.Fatalf("%s: fact %s is not a proposed bool fact of the component", r.id, fact.ID)
			}
		}
	}
}

func TestCiliumDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, ciliumDeepFile)
}
