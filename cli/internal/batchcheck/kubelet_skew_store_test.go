// SPDX-License-Identifier: AGPL-3.0-only

package batchcheck

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// signedKubernetesBatchStore imports a signed store holding one synthetic
// Kubernetes rule.
func signedKubernetesBatchStore(t *testing.T) string {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	repo, err := knowledgefixture.NewProjectsRepository(now)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()
	bundle, err := knowledgefixture.SyntheticKubernetesFlowControlBundle(now)
	if err != nil {
		t.Fatalf("test bundle refused: %v", err)
	}
	signed, err := repo.Package(knowledgefixture.ProjectsPackage{Version: 1, Targets: map[string][]byte{knowledge.ConstraintsTargetPath: bundle}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	root, path, store := filepath.Join(dir, "root.json"), filepath.Join(dir, "package.tar"), filepath.Join(dir, "store")
	if os.WriteFile(root, repo.Root, 0o600) != nil || os.WriteFile(path, signed, 0o600) != nil {
		t.Fatal("write store inputs")
	}
	if _, err := knowledge.ImportConstraints(knowledge.ImportRequest{StoreRoot: store, PackagePath: path, BootstrapRootPath: root, BootstrapRootDigest: repo.RootDigest}); err != nil {
		t.Fatalf("test store import refused: %v", err)
	}
	return store
}

// TestEvaluateWithStoreAppliesKubeletSkewStatement: a batch item decided on a
// signed revision answers as one decided on the built-in knowledge does.
func TestEvaluateWithStoreAppliesKubeletSkewStatement(t *testing.T) {
	t.Parallel()
	const skew = "component.kubernetes.kubelet_version_skew_unsupported_for_target"
	store := signedKubernetesBatchStore(t)
	removed := boolFact("component.kubernetes.flowcontrol_v1beta3_removed_gvk_present", false)
	for _, row := range []struct {
		name, outcome string
		exit          int
		facts         []any
	}{
		{"not stated", "UNKNOWN", 11, []any{removed}},
		{"declared supported", "PASS", 0, []any{removed, boolFact(skew, false)}},
		{"declared unsupported", "BLOCKED", 10, []any{removed, boolFact(skew, true)}},
	} {
		t.Run(row.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			writeBatchFile(t, filepath.Join(root, "input.json"), canonical("pkg:github/kubernetes/kubernetes", "1.31.0", "1.32.0", []any{}, row.facts))
			plan := signedKnowledgePlan([]Item{{ID: "k", Kind: "cncf", Project: "kubernetes", From: "1.31.0", To: "1.32.0", InputPath: "input.json"}})
			report, exit, err := EvaluateWithStore(writeBatchFile(t, filepath.Join(root, "plan.json"), plan), root, store)
			if err != nil || len(report.Items) != 1 || exit != row.exit || report.Items[0].Outcome != row.outcome || report.Items[0].KnowledgeOrigin != "external_signed_local" {
				t.Fatalf("exit=%d report=%+v err=%v", exit, report, err)
			}
		})
	}
}
