// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A custom-resource family PASS may only stand when every object of the
// project's own API groups has a Kind the knowledge holds and a version the
// target release serves. These tests run on the embedded knowledge.

const (
	certificateDoc = "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: served\n  namespace: web\n"
	// v1alpha2 is a version cert-manager once served and 1.20.0 does not.
	certificateRemovedVersionDoc = "apiVersion: cert-manager.io/v1alpha2\nkind: Certificate\nmetadata:\n  name: questioned\n  namespace: web\n"
	// v1alpha9 is a version cert-manager never had.
	certificateNoSuchVersionDoc = "apiVersion: cert-manager.io/v1alpha9\nkind: Certificate\nmetadata:\n  name: questioned\n  namespace: web\n"
	// The group is cert-manager's and the Kind is none of its definitions.
	certManagerNoSuchKindDoc = "apiVersion: cert-manager.io/v1\nkind: CertificateNoSuchKind\nmetadata:\n  name: questioned\n  namespace: web\n"
)

// ownObjectScan scans the documents on cert-manager 1.19.6 -> 1.20.0, declared
// complete, and returns the result with the families of the one hop.
func ownObjectScan(t *testing.T, docs ...string) (Result, []scanreport.FamilyResult) {
	t.Helper()
	_, paths := files(t, map[string]string{"manifests.yaml": strings.Join(docs, "---\n")})
	// The embedded knowledge itself: the test knowledge of newKnowledge holds
	// line reviews for Kubernetes only.
	embedded, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	result := mustScan(t, embedded, args(paths,
		"--from", "cert-manager=1.19.6", "--to", "cert-manager=1.20.0")...)
	for _, path := range result.Report.Paths {
		if path.Component == "cert-manager" {
			if len(path.Hops) != 1 {
				t.Fatalf("cert-manager path %+v", path)
			}
			return result, path.Hops[0].Families
		}
	}
	t.Fatalf("no cert-manager path %+v", result.Report.Paths)
	return Result{}, nil
}

// requireNoFamilyPass holds for an input with an own object the knowledge
// cannot answer for: no family PASS, and the object is listed but is not
// reported as evaluated with no finding.
func requireNoFamilyPass(t *testing.T, result Result, families []scanreport.FamilyResult) {
	t.Helper()
	for _, family := range families {
		if family.Status == scanreport.FamilyPass {
			t.Errorf("family PASS stands beside an own object the knowledge cannot answer for: %+v", family)
		}
	}
	cr := crByName(t, result.Report, "questioned")
	if cr.Status == scanreport.CRStatusEvaluated && cr.Verdict == scanreport.CRVerdictNoFinding {
		t.Errorf("the object is reported as evaluated with no finding: %+v", cr)
	}
	if result.Exit == scanreport.ExitPass {
		t.Errorf("exit %d", result.Exit)
	}
}

func TestScanOwnObjectVersionNotServedByTargetIsNoFamilyPass(t *testing.T) {
	t.Parallel()
	for name, doc := range map[string]string{
		"removed version": certificateRemovedVersionDoc,
		"no such version": certificateNoSuchVersionDoc,
	} {
		for beside, docs := range map[string][]string{"alone": {doc}, "beside a served object": {certificateDoc, doc}} {
			t.Run(name+" "+beside, func(t *testing.T) {
				t.Parallel()
				result, families := ownObjectScan(t, docs...)
				requireNoFamilyPass(t, result, families)
			})
		}
	}
}

func TestScanOwnObjectUnlistedKindIsNoFamilyPass(t *testing.T) {
	t.Parallel()
	for beside, docs := range map[string][]string{"alone": {certManagerNoSuchKindDoc}, "beside a served object": {certificateDoc, certManagerNoSuchKindDoc}} {
		t.Run(beside, func(t *testing.T) {
			t.Parallel()
			result, families := ownObjectScan(t, docs...)
			requireNoFamilyPass(t, result, families)
		})
	}
}

// The good case: an object of a known Kind at a served version keeps the
// family PASS.
func TestScanOwnObjectServedVersionKeepsFamilyPass(t *testing.T) {
	t.Parallel()
	result, families := ownObjectScan(t, certificateDoc)
	if len(families) != 1 || families[0].Status != scanreport.FamilyPass {
		t.Fatalf("families %+v", families)
	}
	if cr := crByName(t, result.Report, "served"); cr.Status != scanreport.CRStatusEvaluated || cr.Verdict != scanreport.CRVerdictNoFinding {
		t.Fatalf("object %+v", cr)
	}
}
