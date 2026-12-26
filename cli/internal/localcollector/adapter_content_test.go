// SPDX-License-Identifier: AGPL-3.0-only

package localcollector

import "testing"

// The digest of assets/component-configuration-adapters.json (registry v2) as
// last reviewed.
const reviewedAdapterRegistryV2Digest = "sha256:cd5766d38d7e735903b58f2a4752ab4d9f74325167a5ec7ce3fd8a2451fa7782"

// The registry decides which images are recognised and which of their flags are
// read. TestEmbeddedAdapterRegistriesMatchShippedDataContracts only holds the
// two copies equal, so an edit of both would pass it; this holds the content.
func TestAdapterRegistryV2ContentIsPinned(t *testing.T) {
	t.Parallel()
	registry, err := loadAdapterAssets("v2")
	if err != nil {
		t.Fatal(err)
	}
	if registry.RegistryDigest != reviewedAdapterRegistryV2Digest {
		t.Fatalf("assets/component-configuration-adapters.json changed: digest %s, reviewed %s.\n"+
			"If the change is intended, review the identities, workload kinds, predicates and flags it changes, "+
			"apply the same bytes to scripts/component-configuration-adapters.json, "+
			"and set reviewedAdapterRegistryV2Digest to the new digest in the same change. "+
			"The asset is a gate path: the change also needs an owner approval.",
			registry.RegistryDigest, reviewedAdapterRegistryV2Digest)
	}
}
