// SPDX-License-Identifier: AGPL-3.0-only

package knowledgerelease

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
)

// The released-client check: will the released programs still accept the
// knowledge package built from this tree? It runs before a merge, with
// throwaway keys and a test root; no production key or secret is read. It does
// not read the live feed and proves nothing about the production root.
//
// The programs checked are the oldest supported client named by
// cli/knowledge/oldest-supported-client.txt and every release tagged after it.
const (
	// releasedCheckEnv turns the integration tests on. They build several
	// programs and need the release tags, so they are off by default.
	releasedCheckEnv = "PRUFYX_RELEASED_CLIENT_CHECK"
	// releasedBaseEnv names the base commit of a change. When the change
	// touches nothing the package is built from, the tests check nothing and
	// say so. An empty or unreadable base checks.
	releasedBaseEnv = "PRUFYX_RELEASED_CLIENT_BASE"
)

const okReceipt = `{"status":"VERIFIED"}`

func TestReleasedVersionsAreThePinAndEveryLaterRelease(t *testing.T) {
	tags := []string{"v0.1.0-beta.2", "v0.0.1-alpha.1", "v0.1.0", "v0.1.0-beta.1", "v0.1.0-beta.10", "v0.1.0-beta.0"}
	got, err := releasedVersions("v0.1.0-beta.1", tags)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"v0.1.0-beta.1", "v0.1.0-beta.2", "v0.1.0-beta.10", "v0.1.0"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	got, err = releasedVersions("v0.1.0-beta.2", tags)
	if err != nil || len(got) == 0 || got[0] != "v0.1.0-beta.2" || slices.Contains(got, "v0.1.0-beta.1") {
		t.Fatalf("a later pin: %v %v", got, err)
	}
	for name, c := range map[string]struct {
		pin  string
		tags []string
	}{
		"no tags":             {"v0.1.0-beta.1", nil},
		"pin not tagged":      {"v0.1.0-beta.3", tags},
		"unknown release tag": {"v0.1.0-beta.1", append([]string{"v0.2"}, tags...)},
		"bad pin":             {"beta.1", tags},
	} {
		if got, err := releasedVersions(c.pin, c.tags); err == nil {
			t.Errorf("%s: accepted, %v", name, got)
		}
	}
}

func TestOnlyAVerifiedPackageBehindAGoodControlIsAccepted(t *testing.T) {
	ok := clientRun{stdout: okReceipt}
	capability := clientRun{code: 15, stderr: "KNOWLEDGE CAPABILITY MISMATCH: x"}
	newer := clientRun{code: 15, stderr: "too new for this prufyx; upgrade prufyx to >= v9.0.0"}
	for name, c := range map[string]struct {
		control, got clientRun
		kind         verdictKind
		words        []string
	}{
		"accepted":                  {ok, ok, verdictAccepted, nil},
		"content refusal":           {ok, clientRun{code: 2, stderr: "invalid index"}, verdictRefused, []string{"exit 2", "invalid index"}},
		"integrity":                 {ok, clientRun{code: 3, stderr: "integrity"}, verdictRefused, []string{"exit 3"}},
		"needs newer client":        {ok, newer, verdictNeedsNewer, []string{"exit 15", "upgrade prufyx to >="}},
		"engine capability":         {ok, capability, verdictCapability, []string{"exit 15", "CAPABILITY", "not examined"}},
		"exit 15 without a cause":   {ok, clientRun{code: 15, stderr: "other"}, verdictRefused, []string{"exit 15"}},
		"exit 0 without a receipt":  {ok, clientRun{stdout: "VERIFIED"}, verdictRefused, []string{"exit 0"}},
		"exit 0 with another state": {ok, clientRun{stdout: `{"status":"UNKNOWN"}`}, verdictRefused, []string{"exit 0"}},
		"test root refused":         {clientRun{code: 3, stderr: "root mismatch"}, ok, verdictHarness, []string{"exit 3", "root mismatch", "nothing is proven"}},
		"control capability":        {capability, capability, verdictHarness, []string{"nothing is proven"}},
		"control not run":           {clientRun{}, ok, verdictHarness, []string{"nothing is proven"}},
	} {
		got := judgeClient(c.control, c.got)
		if got.kind != c.kind {
			t.Errorf("%s: kind %v, want %v (%s)", name, got.kind, c.kind, got.detail)
		}
		for _, w := range c.words {
			if !strings.Contains(got.detail, w) {
				t.Errorf("%s: %q lacks %q", name, got.detail, w)
			}
		}
	}
}

func TestReleasedCheckRunsWhenTheChangeCanReachThePackage(t *testing.T) {
	dirs := []string{"cli/internal/cncfcheck", "cli/internal/maintainer/knowledgerelease"}
	for name, changed := range map[string][]string{
		"rule data":       {"cli/internal/cncfcheck/data/rules.json"},
		"onboarding":      {"cli/knowledge/onboarding/x.json"},
		"pin":             {"cli/knowledge/oldest-supported-client.txt"},
		"publisher":       {"docs/a.md", "cli/internal/maintainer/knowledgerelease/knowledgerelease.go"},
		"vendor":          {"cli/vendor/modules.txt"},
		"module":          {"cli/go.mod"},
		"this workflow":   {".github/workflows/ci.yml"},
		"empty diff":      {},
		"only blank line": {""},
	} {
		if !reachesPackage(changed, dirs) {
			t.Errorf("%s: %v not checked", name, changed)
		}
	}
	if reachesPackage([]string{"README.md", "changelog.d/a.md", "cli/internal/cncfcheckother/a.go", "site/x"}, dirs) {
		t.Error("an unrelated change is checked")
	}
	if !reachesPackage([]string{"README.md"}, nil) {
		t.Error("without the package directories nothing may be skipped")
	}
}

// TestReleasedClientsAcceptTheTreePackage builds the package of this tree, as
// the publisher does for the oldest supported client, and has every released
// program run `db verify` on it. Each program first has to accept a control:
// a package made by its own release code with the same keys and test root.
// Without that a refusal could be the harness and not the package. Any answer
// other than VERIFIED fails the test.
func TestReleasedClientsAcceptTheTreePackage(t *testing.T) {
	releases := releasedClients(t)
	if releases == nil {
		return
	}
	now := time.Now().UTC().Truncate(time.Second)
	o := projectsFixture(t)
	o.Now = now
	o.OldestClient = pinFileVersion(t)
	if _, err := Run(o); err != nil {
		t.Fatalf("this tree's package cannot be built; nothing is proven: %v", err)
	}
	tree := filepath.Join(o.OutputDir, "cncf-projects-"+o.Revision+".tar")
	for _, r := range releases {
		t.Run(r.version, func(t *testing.T) {
			control := r.run(t, r.signer(t, now), o, now, false)
			v := judgeClient(control, runVerify(t, r.client, tree, o, o.Revision))
			t.Logf("released %s on this tree's package: %s", r.version, v.detail)
			if v.kind != verdictAccepted {
				t.Errorf("released %s: %s", r.version, v.detail)
			}
		})
	}
}

// TestReleasedClientsRefuseAnUnknownCommunityProject is the seeded proof that
// the check sees a package a released program refuses for its content: the
// released code signs its own knowledge plus one community project that the
// released program does not know. The package has the program's own engine
// capability, so the refusal is not a capability refusal.
func TestReleasedClientsRefuseAnUnknownCommunityProject(t *testing.T) {
	releases := releasedClients(t)
	if releases == nil {
		return
	}
	now := time.Now().UTC().Truncate(time.Second)
	for _, r := range releases {
		t.Run(r.version, func(t *testing.T) {
			if !belowVersion(t, r.version, cncfcheck.CommunityTargetFloor) {
				t.Logf("%s reads unknown community projects: nothing to seed", r.version)
				return
			}
			o := projectsFixture(t)
			signer := r.signer(t, now)
			control := r.run(t, signer, o, now, false)
			seeded := r.run(t, signer, o, now, true)
			v := judgeClient(control, seeded)
			t.Logf("released %s on the seeded package: %s", r.version, v.detail)
			if v.kind != verdictRefused {
				t.Fatalf("released %s must refuse the seeded package for its content, got kind %v: %s", r.version, v.kind, v.detail)
			}
		})
	}
}

// The receipt constant must be what judgeClient reads.
func TestOKReceiptIsJSON(t *testing.T) {
	if !json.Valid([]byte(okReceipt)) {
		t.Fatal(okReceipt)
	}
}

// releasedClients returns the released programs to check, or nil when there
// is nothing to check (the reason is logged, or the test is skipped).
func releasedClients(t *testing.T) []releasedClient {
	t.Helper()
	if os.Getenv(releasedCheckEnv) != "1" {
		t.Skipf("integration test: set %s=1 (needs the release tags)", releasedCheckEnv)
	}
	root, err := filepath.Abs(filepath.Join("..", "..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if base := os.Getenv(releasedBaseEnv); base != "" {
		changed, ok := changedSince(root, base)
		if ok && !reachesPackage(changed, packageDirs(t, root)) {
			t.Logf("NOT CHECKED: the change since %s touches nothing the knowledge package is built from", base)
			return nil
		}
	}
	return buildReleasedClients(t, root, pinFile(t))
}
