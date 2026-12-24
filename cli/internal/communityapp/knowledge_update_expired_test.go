// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"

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

// `db import` names the same thing.
func TestRejectedImportOfAnExpiredPackageSaysExpired(t *testing.T) {
	out := rejectedKnowledgeImport(knowledge.ImportReceipt{Status: "REJECTED"}, knowledge.ErrExpired, "cncf-projects")
	if out.ReasonCode != "KNOWLEDGE_TRUST_METADATA_EXPIRED" || !strings.Contains(out.NextAction, "expired") {
		t.Fatalf("out=%+v", out)
	}
}
