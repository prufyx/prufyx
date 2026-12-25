// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"errors"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/knowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// A package whose signed metadata has expired is refused with a reason and a
// next step that say so, with the exit code of any refused package, and it
// leaves the store usable for the next good package.
func TestKnowledgeUpdateExpiredPackageIsNamedAndLeavesTheStoreUsable(t *testing.T) {
	env := newDefaultUpdateEnv(t)
	if code, _, stderr := runDefaultUpdate(t, perProjectPackage(t, env.repo, 1, "4")); code != ExitOK {
		t.Fatal(code, stderr)
	}
	index, projects, err := buildEmbeddedForOldClient("5")
	if err != nil {
		t.Fatal(err)
	}
	targets := map[string][]byte{index.Path: index.Bytes}
	for _, project := range projects {
		targets[project.Path] = project.Bytes
	}
	expired, err := env.repo.Package(knowledgefixture.ProjectsPackage{Version: 2, Targets: targets, Expired: []string{"timestamp"}})
	if err != nil {
		t.Fatal(err)
	}
	code, out, _ := runDefaultUpdate(t, expired)
	if code != ExitIntegrity || out.ReasonCode != "KNOWLEDGE_PACKAGE_METADATA_EXPIRED" || !strings.Contains(out.NextAction, "expired") || out.PackageRetained {
		t.Fatalf("code=%d out=%+v", code, out)
	}
	if st, err := knowledge.InspectConstraintsProjects(env.store); err != nil || st.SelectedRevision != "4" {
		t.Fatalf("store moved: %+v %v", st, err)
	}
	if code, _, stderr := runDefaultUpdate(t, perProjectPackage(t, env.repo, 3, "6")); code != ExitOK {
		t.Fatalf("the next good package: %d %s", code, stderr)
	}
}

// When only the targets of the package have expired, on a store that holds a
// state, the trust did advance: the package is not used, its newer signatures
// are recorded, and every check waits for a newer package. The text says so,
// the scan answer is the same, and the next good package ends the wait. When
// the timestamp has expired nothing is recorded, and the text says that.
func TestKnowledgeUpdateExpiredTextFollowsWhatWasRecorded(t *testing.T) {
	for _, role := range []string{"targets", "timestamp"} {
		t.Run(role, func(t *testing.T) {
			env := newDefaultUpdateEnv(t)
			if code, _, stderr := runDefaultUpdate(t, perProjectPackage(t, env.repo, 1, "4")); code != ExitOK {
				t.Fatal(code, stderr)
			}
			index, projects, err := buildEmbeddedForOldClient("5")
			if err != nil {
				t.Fatal(err)
			}
			targets := map[string][]byte{index.Path: index.Bytes}
			for _, project := range projects {
				targets[project.Path] = project.Bytes
			}
			project, ok := cncfcheck.ProjectFromTargetPath(projects[0].Path)
			if !ok {
				t.Fatal("not a project target")
			}
			expired, err := env.repo.Package(knowledgefixture.ProjectsPackage{Version: 2, Targets: targets, Expired: []string{role}})
			if err != nil {
				t.Fatal(err)
			}
			code, out, _ := runDefaultUpdate(t, expired)
			if code != ExitIntegrity || out.ReasonCode != "KNOWLEDGE_PACKAGE_METADATA_EXPIRED" || out.PackageRetained {
				t.Fatalf("code=%d out=%+v", code, out)
			}
			_, scanErr := knowledge.OpenSelectedCNCF(knowledge.SelectionRequest{StoreRoot: env.store}, []string{project})
			if role == "targets" {
				want := "the signed metadata of the downloaded package has expired and the package is not used; its newer signatures were recorded, so checks against the local database wait until a newer package is imported; run db update again later, when the feed has been republished"
				if out.NextAction != want || strings.Contains(out.NextAction, "nothing was changed") {
					t.Fatalf("text: %q", out.NextAction)
				}
				if !errors.Is(scanErr, knowledge.ErrTrustAdvanced) {
					t.Fatalf("the scan between the refusal and the next package: %v", scanErr)
				}
			} else {
				want := "the signed metadata of the downloaded package has expired; nothing was changed; run db update again later, when the feed has been republished"
				if out.NextAction != want {
					t.Fatalf("text: %q", out.NextAction)
				}
				if scanErr != nil {
					t.Fatalf("the scan after a refusal that recorded nothing: %v", scanErr)
				}
			}
			if code, _, stderr := runDefaultUpdate(t, perProjectPackage(t, env.repo, 3, "6")); code != ExitOK {
				t.Fatalf("the next good package: %d %s", code, stderr)
			}
			if _, err := knowledge.OpenSelectedCNCF(knowledge.SelectionRequest{StoreRoot: env.store}, []string{project}); err != nil {
				t.Fatalf("scan after the next good package: %v", err)
			}
		})
	}
}

// `db import` follows the same rule, and a refusal that needs recovery keeps
// the recovery text even when the expiry is joined to it.
func TestRejectedImportExpiredTextFollowsWhatWasRecorded(t *testing.T) {
	advanced := rejectedKnowledgeImport(knowledge.ImportReceipt{Status: "REJECTED", TrustStateAdvanced: true}, knowledge.ErrExpired, "cncf-projects")
	if !strings.Contains(advanced.NextAction, "recorded") || !strings.Contains(advanced.NextAction, "wait until a newer package is imported") || strings.Contains(advanced.NextAction, "nothing was accepted") {
		t.Fatalf("advanced: %+v", advanced)
	}
	plain := rejectedKnowledgeImport(knowledge.ImportReceipt{Status: "REJECTED"}, knowledge.ErrExpired, "cncf-projects")
	if !strings.Contains(plain.NextAction, "nothing was accepted") || strings.Contains(plain.NextAction, "recorded") {
		t.Fatalf("plain: %+v", plain)
	}
	joined := rejectedKnowledgeImport(knowledge.ImportReceipt{Status: "REJECTED", TrustStateAdvanced: true}, errors.Join(knowledge.ErrExpired, knowledge.ErrRecoveryRequired), "cncf-projects")
	if joined.ReasonCode != "KNOWLEDGE_IMPORT_RECOVERY_REQUIRED" || strings.Contains(joined.NextAction, "nothing was accepted") || strings.Contains(joined.NextAction, "recorded") {
		t.Fatalf("joined: %+v", joined)
	}
}

// `db import` names the same thing.
func TestRejectedImportOfAnExpiredPackageSaysExpired(t *testing.T) {
	out := rejectedKnowledgeImport(knowledge.ImportReceipt{Status: "REJECTED"}, knowledge.ErrExpired, "cncf-projects")
	if out.ReasonCode != "KNOWLEDGE_TRUST_METADATA_EXPIRED" || !strings.Contains(out.NextAction, "expired") {
		t.Fatalf("out=%+v", out)
	}
}
