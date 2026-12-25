// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/knowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledgefixture"
)

// What the store was in before the run decides what the text may say after a
// refusal that changes nothing. A state that is not named is never read as
// "nothing waits".
func TestWaitFromStatus(t *testing.T) {
	cases := []struct {
		status knowledge.Status
		want   storeWait
	}{
		{knowledge.Status{State: "TRUST_ADVANCED"}, waitNewer},
		{knowledge.Status{State: "RECOVERY_REQUIRED", TrustSource: "none"}, waitFirstImport},
		{knowledge.Status{State: "RECOVERY_REQUIRED", TrustSource: "OPERATOR_PROVISIONED"}, waitStoppedUpdate},
		{knowledge.Status{State: "READY"}, waitNone},
		{knowledge.Status{State: "EXPIRED"}, waitNone},
		{knowledge.Status{State: "NO_SELECTION"}, waitNone},
		{knowledge.Status{State: "INTEGRITY_FAILURE"}, waitUnread},
		{knowledge.Status{State: "UNREADABLE"}, waitUnread},
		{knowledge.Status{}, waitUnread},
	}
	for _, c := range cases {
		if got := waitFromStatus(c.status); got != c.want {
			t.Errorf("%+v: got %d, want %d", c.status, got, c.want)
		}
	}
}

// The text of an expired package follows the state of the store, not only what
// the run recorded.
func TestExpiredPackageTextFollowsTheStateOfTheStore(t *testing.T) {
	text := func(advanced bool, wait storeWait) string {
		return expiredPackageNextAction(advanced, wait, "downloaded package", "nothing was changed", "run db update again later")
	}
	// The run recorded the newer signatures: as before.
	if got := text(true, waitNone); !strings.Contains(got, "its newer signatures were recorded") || strings.Contains(got, "nothing was changed") {
		t.Fatalf("advanced: %q", got)
	}
	// Nothing recorded now, and the store already waited: it still waits.
	got := text(false, waitNewer)
	if !strings.Contains(got, "already waits for a newer package") || strings.Contains(got, "nothing was changed") || strings.Contains(got, "recorded") {
		t.Fatalf("already waiting: %q", got)
	}
	// Nothing recorded, nothing waits: the old text, word for word.
	if got, want := text(false, waitNone), "the signed metadata of the downloaded package has expired; nothing was changed; run db update again later"; got != want {
		t.Fatalf("nothing waits: %q", got)
	}
	// Not read here: no claim about the store, and a way to see it.
	got = text(false, waitUnread)
	if !strings.Contains(got, "nothing was changed by this run") || !strings.Contains(got, "may still wait") || !strings.Contains(got, "`prufyx db status`") || strings.Contains(got, "recorded") {
		t.Fatalf("unread: %q", got)
	}
	// An unfinished first import keeps scans refused until a newer package.
	got = text(false, waitFirstImport)
	if !strings.Contains(got, "unfinished first import") || !strings.Contains(got, "refused until a newer package is imported") || !strings.Contains(got, "--knowledge=embedded") {
		t.Fatalf("first import: %q", got)
	}
}

// `db import` does not read the store, so a refusal that recorded nothing does
// not say "nothing was accepted" and stop there.
func TestRejectedImportOfAnExpiredPackageDoesNotClaimTheStoreIsUnchanged(t *testing.T) {
	out := rejectedKnowledgeImport(knowledge.ImportReceipt{Status: "REJECTED"}, knowledge.ErrExpired, "cncf-projects")
	if !strings.Contains(out.NextAction, "nothing was accepted by this run") || !strings.Contains(out.NextAction, "may still wait") || !strings.Contains(out.NextAction, "prufyx db status --profile cncf-projects") {
		t.Fatalf("out=%+v", out)
	}
}

// A second `db update` with the same package, whose targets have expired: the
// first run recorded the newer signatures, the second records nothing, and the
// database waits all the same. The text of the second run says so.
func TestKnowledgeUpdateSecondExpiredRunSaysTheDatabaseStillWaits(t *testing.T) {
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
	expired, err := env.repo.Package(knowledgefixture.ProjectsPackage{Version: 2, Targets: targets, Expired: []string{"targets"}})
	if err != nil {
		t.Fatal(err)
	}
	code, first, _ := runDefaultUpdate(t, expired)
	if code != ExitIntegrity || !strings.Contains(first.NextAction, "its newer signatures were recorded") {
		t.Fatalf("first run: code=%d %+v", code, first)
	}
	code, second, _ := runDefaultUpdate(t, expired)
	if code != ExitIntegrity || second.ReasonCode != "KNOWLEDGE_PACKAGE_METADATA_EXPIRED" {
		t.Fatalf("second run: code=%d %+v", code, second)
	}
	if !strings.Contains(second.NextAction, "already waits for a newer package") || strings.Contains(second.NextAction, "nothing was changed") {
		t.Fatalf("second run text: %q", second.NextAction)
	}
	// The text is true: the database does wait, and a newer package ends it.
	if _, err := knowledge.OpenSelectedCNCF(knowledge.SelectionRequest{StoreRoot: env.store}, []string{project}); err == nil {
		t.Fatal("the database does not wait after the second run")
	}
	if code, _, stderr := runDefaultUpdate(t, perProjectPackage(t, env.repo, 3, "6")); code != ExitOK {
		t.Fatalf("the next good package: %d %s", code, stderr)
	}
}
