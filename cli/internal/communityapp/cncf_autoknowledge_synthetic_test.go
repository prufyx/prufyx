// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package communityapp

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/knowledge"
)

// Run with: go test -tags prufyx_synthetic_knowledge -run TestDefaultStoreTemplateFollowsTheRulePack ./internal/communityapp/
//
// The default store of the automatic-knowledge tests is built once per rule
// pack (defaultStoreTemplate). Under a second generation of the synthetic
// pack installDefaultStore hands out a store built from that generation,
// never a copy of the store of the generation before.

// selectedBundleDigest is the digest of the index the per-project store at
// root selected: two stores built from the same pack at the same revision
// have the same one, whatever repository signed them.
func selectedBundleDigest(t *testing.T, root string) string {
	t.Helper()
	status, err := knowledge.InspectConstraintsProjects(root)
	if err != nil || status.State != "READY" {
		t.Fatalf("status of %s: %+v err=%v", root, status, err)
	}
	return status.SelectedBundleDigest
}

func TestDefaultStoreTemplateFollowsTheRulePack(t *testing.T) {
	pass := syntheticKubernetesEntry("kubernetes.synthetic-pass-store-key.1-38-0-to-1-39-0", "require_component_version", "REVIEWED_SOURCE_CONSTRAINT", "keep the reviewed version", `,"dependency":{"side":"proposed","component":"pkg:github/kubernetes/kubernetes","comparison":"gte","version":"1.39.0"}`)
	support := syntheticKubernetesEntry("kubernetes.synthetic-support-store-key.1-38-0-to-1-39-0", "require_component_version", "ADDON_KUBERNETES_SUPPORT_RANGE", "move to a release line whose documented support range includes the target", `,"dependency":{"side":"proposed","component":"pkg:github/kubernetes/kubernetes","comparison":"gte","version":"1.39.0"}`)
	// referenceStore imports the pack of this process at revision 5 without
	// the template: what the template built under that pack must equal.
	referenceStore := func(t *testing.T) string {
		t.Helper()
		root := filepath.Join(t.TempDir(), "reference")
		if _, err := importProjectsInto(t, root, time.Now().UTC().Truncate(time.Second), "5"); err != nil {
			t.Fatal(err)
		}
		return root
	}

	restore, err := cncfcheck.UseSyntheticKnowledge(nil, []cncfcheck.Entry{pass})
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	useDefaultStoreHome(t)
	first := selectedBundleDigest(t, installDefaultStore(t).root)
	if got := selectedBundleDigest(t, referenceStore(t)); got != first {
		t.Fatalf("the default store under the first pack was not built from it: %s, want %s", first, got)
	}

	restoreSecond, err := cncfcheck.UseSyntheticKnowledge(nil, []cncfcheck.Entry{pass, support})
	if err != nil {
		t.Fatal(err)
	}
	defer restoreSecond()
	useDefaultStoreHome(t)
	second := selectedBundleDigest(t, installDefaultStore(t).root)
	if got := selectedBundleDigest(t, referenceStore(t)); got != second {
		t.Fatalf("the default store under the second pack was not built from it: %s, want %s", second, got)
	}
	if second == first {
		t.Fatal("the default store under the second pack is the store of the first pack")
	}
}
