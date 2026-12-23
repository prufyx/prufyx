// SPDX-License-Identifier: AGPL-3.0-only

package lineattest

import "testing"

// HoldsAny answers for the component and the families asked, whatever the line
// and whatever the state of the record.
func TestIndexHoldsAny(t *testing.T) {
	var expired = reviewed("1.28")
	expired.Evidence.ValidUntil = "2020-01-01T00:00:00Z"
	ix := NewIndex([]LineAttestation{reviewed("1.25"), expired})
	if !ix.HoldsAny(k8s, FamilyKubernetesRemovedServedGVK) {
		t.Fatal("a held record is not found")
	}
	if !ix.HoldsAny(k8s, "other.family", FamilyKubernetesRemovedServedGVK) {
		t.Fatal("a held family among several is not found")
	}
	if ix.HoldsAny(k8s, FamilyCustomResourceVersions) {
		t.Fatal("a family the index does not hold is reported")
	}
	if ix.HoldsAny("pkg:github/other/project", FamilyKubernetesRemovedServedGVK) {
		t.Fatal("another component is reported")
	}
	if ix.HoldsAny(k8s) || ix.HoldsAny("") || NewIndex(nil).HoldsAny(k8s, FamilyKubernetesRemovedServedGVK) {
		t.Fatal("no family, no component or an empty index reports a record")
	}
}
