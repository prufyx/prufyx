// SPDX-License-Identifier: AGPL-3.0-only

package knowledgefixture

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
)

// SyntheticKubernetesFlowControlBundle returns one unsigned operator envelope
// holding one synthetic exact rule, Kubernetes 1.31.0 to 1.32.0 on the removed
// FlowControl v1beta3 fact, for tests of the signed-store path. The rule takes
// its sources from the embedded one; its evidence dates are test data around
// now, not a maintainer review. It neither signs nor publishes knowledge.
func SyntheticKubernetesFlowControlBundle(now time.Time) ([]byte, error) {
	const fact = "component.kubernetes.flowcontrol_v1beta3_removed_gvk_present"
	raw, err := EmbeddedProjectBundle("kubernetes", "1")
	if err != nil {
		return nil, err
	}
	var envelope struct {
		Pack map[string]any `json:"pack"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, err
	}
	requirements, err := cncfcheck.ExternalProfileRequirements()
	if err != nil {
		return nil, err
	}
	entries, _ := envelope.Pack["entries"].([]any)
	for _, item := range entries {
		entry, _ := item.(map[string]any)
		rule, _ := entry["rule"].(map[string]any)
		condition, _ := rule["condition"].(map[string]any)
		subject, _ := rule["subject"].(map[string]any)
		evidence, _ := rule["evidence"].(map[string]any)
		if condition["factId"] != fact || subject["to"] != "1.32.0" || evidence == nil {
			continue
		}
		rule["id"] = "kubernetes.synthetic-test-flowcontrol.1-31-0-to-1-32-0"
		rule["reasonCode"] = "REVIEWED_SOURCE_CONSTRAINT"
		delete(rule, "range")
		for _, name := range []string{"basis", "derivedAt", "extractor", "lease"} {
			delete(evidence, name)
		}
		evidence["reviewedAt"] = now.UTC().Add(-time.Hour).Format(time.RFC3339)
		evidence["validUntil"] = now.UTC().Add(24 * time.Hour).Format(time.RFC3339)
		entry["description"] = "Synthetic test-only rule. Never published."
		for _, section := range []string{"lineAttestations", "pathPolicies", "servedAPIs"} {
			delete(envelope.Pack, section)
		}
		envelope.Pack["schema"] = requirements.PackSchema
		envelope.Pack["entries"] = []any{entry}
		pack, err := json.Marshal(envelope.Pack)
		if err != nil {
			return nil, err
		}
		return cncfcheck.ExportExternalBundleFromPack(pack, "1")
	}
	return nil, errors.New("synthetic Kubernetes source rule is unavailable")
}
