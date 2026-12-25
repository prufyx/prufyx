// SPDX-License-Identifier: AGPL-3.0-only

package knowledgerelease

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
)

// pinnedProbeTest is written into a temporary copy of a released source tree
// as a test of its cncfcheck package, so it reaches that release's own index
// parser. It builds that release's own index (its own engine capability) and
// changes one thing at a time. It only reports what the parser does, in lines
// that start with PROBE; the test that runs it holds the expectations, which
// differ between the releases.
const pinnedProbeTest = `// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"errors"
	"sort"
	"testing"
)

func probeIndex(t *testing.T, edit func(doc *externalIndexDocument)) error {
	t.Helper()
	index, _, _, err := BuildEmbeddedExternalTargetsPinned("5", nil, "v0.1.0-beta.1")
	if err != nil {
		t.Fatalf("the release does not build its own index: %v", err)
	}
	var doc externalIndexDocument
	if err := json.Unmarshal(index.Bytes, &doc); err != nil {
		t.Fatal(err)
	}
	edit(&doc)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ParseExternalIndex(raw)
	return err
}

func probeOutcome(err error) string {
	invalid, integrity := errors.Is(err, ErrInvalid), errors.Is(err, ErrIntegrity)
	switch {
	case err == nil:
		return "accepted"
	case invalid && !integrity:
		return "invalid"
	case integrity && !invalid:
		return "integrity"
	}
	return "other"
}

func TestPinnedBaseCapabilityProbe(t *testing.T) {
	base, err := load()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PROBE base capability: %s", baseCapabilityDigest(base))
}

func TestPinnedClientProbe(t *testing.T) {
	// The index of the release itself is read.
	if err := probeIndex(t, func(*externalIndexDocument) {}); err != nil {
		t.Fatalf("control: the release refuses its own index: %v", err)
	}
	// An index of the release's capability that lists one community project the
	// release does not know. The entry is a copy of a landscape entry of that
	// index, so it is well formed in every field; only its name, its community
	// path and its community marker are new.
	err := probeIndex(t, func(doc *externalIndexDocument) {
		for _, entry := range doc.Projects {
			if entry.Catalog == "" {
				entry.Project = "zz-future-operator"
				entry.TargetPath = ExternalCommunityTargetPrefix + "zz-future-operator" + ExternalProjectTargetSuffix
				entry.Catalog = CatalogCommunity
				doc.Projects = append(doc.Projects, entry)
				sort.Slice(doc.Projects, func(i, j int) bool { return doc.Projects[i].Project < doc.Projects[j].Project })
				doc.Schema = ExternalIndexSchemaCommunity
				return
			}
		}
		t.Fatal("the release lists no landscape project to copy")
	})
	t.Logf("PROBE unknown community project listed: %s (%v)", probeOutcome(err), err)
	// A project the release knows as a community project, listed under the CNCF
	// path (it changed catalogue): its entry is the index's own entry with the
	// path and the marker of a landscape project, so only the catalogue is wrong.
	err = probeIndex(t, func(doc *externalIndexDocument) {
		for i := range doc.Projects {
			if doc.Projects[i].Catalog == CatalogCommunity {
				doc.Projects[i].TargetPath = ExternalProjectTargetPrefix + doc.Projects[i].Project + ExternalProjectTargetSuffix
				doc.Projects[i].Catalog = ""
				return
			}
		}
		t.Fatal("the release lists no community project: nothing to move")
	})
	t.Logf("PROBE known community project under the CNCF path: %s (%v)", probeOutcome(err), err)
}
`

var (
	probeUnknownRE = regexp.MustCompile(`PROBE unknown community project listed: (\w+)`)
	probeMovedRE   = regexp.MustCompile(`PROBE known community project under the CNCF path: (\w+)`)
	probeBaseRE    = regexp.MustCompile(`PROBE base capability: (sha256:[0-9a-f]{64})`)
)

// probeReleasedParser runs the probe in a copy of the released source tree src
// and returns what that release's own index parser does: the outcome for an
// unknown community project, the outcome for a known one under the CNCF path,
// and the base capability the release compiles.
func probeReleasedParser(t *testing.T, src, version string, now time.Time) (unknown, moved, base string) {
	t.Helper()
	cli := filepath.Join(src, "cli")
	copyCLI := buildPinnedControl(t, cli, version, filepath.Join(t.TempDir(), "pinned-control"), now)
	if err := os.WriteFile(filepath.Join(copyCLI, "internal", "cncfcheck", "zz_probe_test.go"), []byte(pinnedProbeTest), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "test", "-count=1", "-timeout", "20m", "-run", "TestPinnedClientProbe|TestPinnedBaseCapabilityProbe", "-v", "./internal/cncfcheck/")
	cmd.Dir = copyCLI
	cmd.Env = append(os.Environ(), "GOTOOLCHAIN=local", "GOPROXY=off")
	output, err := cmd.CombinedOutput()
	t.Logf("%s parser probe:\n%s", version, output)
	if err != nil {
		t.Fatalf("the parser probe of %s failed: %v", version, err)
	}
	if !strings.Contains(string(output), "--- PASS: TestPinnedClientProbe") {
		t.Fatalf("the probe of %s did not run", version)
	}
	found := [3][]byte{}
	for i, re := range []*regexp.Regexp{probeUnknownRE, probeMovedRE, probeBaseRE} {
		m := re.FindSubmatch(output)
		if m == nil {
			t.Fatalf("the probe of %s printed no %s", version, re.String())
		}
		found[i] = m[1]
	}
	return string(found[0]), string(found[1]), string(found[2])
}

// TestOldestClientRefusesListedFamilyTooNewCommunityTargets states what the
// pinned oldest supported client and the releases below it do with community
// targets, as far as a test can show it. The name keeps it in the CI step that
// builds the pinned client.
//
//  1. The package this tree's publisher builds for the pinned client from the
//     real knowledge, read by the pinned binary (`db verify`): exit 0 and
//     VERIFIED. The index carries the base capability, so the pinned client
//     reads the package although its engine capability may differ from this
//     tree's. Exit 15 is not accepted: it would mean the feed has stopped for
//     the oldest supported client, as it did before the publisher wrote the
//     mark. This is the guard against that. It says nothing about the live
//     feed, which no test reads.
//  2. Each release's own parser (a probe test run inside a copy of its source
//     tree) on an index of that release's engine capability. The pinned client
//     is at the community floor: it accepts one community project it does not
//     know and still refuses a community project it knows when it is listed
//     under the CNCF path (integrity). The releases below the floor
//     (v0.1.0-beta.1, v0.1.0-beta.2) refuse the unknown project as invalid, and
//     the moved one as integrity. These are the two things the publisher leaves
//     out below the floor. The base capability each release compiles must be the
//     one this tree publishes: the guard against a change that would make
//     released programs refuse every package.
//
// What it does not show: a signed package that lists a community project a
// release below the floor does not know, read by that release's binary. The
// release step refuses to sign such a package below the floor, so it cannot be
// built here. By reading the old source, its targets are checked before the
// index is read, so such a package would be an integrity failure (exit 3), not
// exit 15; the probe in 2 shows the index parser alone. The mark does not make
// an unknown project readable for them. Since the pin is at the floor the
// publisher no longer leaves such a project out, so an older release can meet
// it.
func TestOldestClientRefusesListedFamilyTooNewCommunityTargets(t *testing.T) {
	src := os.Getenv(pinnedClientSourceEnv)
	if src == "" {
		t.Skipf("integration test: set %s to the source tree of the oldest supported client", pinnedClientSourceEnv)
	}
	pinCLI := filepath.Join(src, "cli")
	if _, err := os.Stat(filepath.Join(pinCLI, "go.mod")); err != nil {
		t.Fatalf("%s=%s holds no cli/go.mod: %v", pinnedClientSourceEnv, src, err)
	}
	pinVersion := pinFileVersion(t)
	now := time.Now().UTC().Truncate(time.Second)
	bin := t.TempDir()
	pinned := filepath.Join(bin, "pinned")
	buildClient(t, pinCLI, "prufyx-community", pinVersion, pinned)

	// 1. The package of this tree's publisher for the pinned client.
	o := projectsFixture(t)
	o.Now = now
	o.OldestClient = pinVersion
	result, err := Run(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("publisher for %s: %d community projects left out %v", pinVersion, result.CommunityProjectsExcluded, result.CommunityProjectsLeftOut)
	got := runVerify(t, pinned, filepath.Join(o.OutputDir, "cncf-projects-"+o.Revision+".tar"), o, o.Revision)
	t.Logf("pinned %s on that package: exit %d stdout=%.200q stderr=%q", pinVersion, got.code, got.stdout, strings.TrimSpace(got.stderr))
	if got.code != 0 || !strings.Contains(got.stdout, "VERIFIED") {
		t.Fatalf("pinned client on the publisher's package: exit %d, want 0 with VERIFIED; stdout=%q stderr=%q", got.code, got.stdout, got.stderr)
	}
	var mark struct {
		Base string `json:"baseCapabilityDigest"`
	}
	if err := json.Unmarshal(writtenIndex(t, o), &mark); err != nil {
		t.Fatal(err)
	}

	// 2. Each release's own parser, inside a copy of its tree.
	type release struct{ version, tree string }
	releases := []release{{pinVersion, src}}
	for _, c := range releasedClientsBelowThePin {
		releases = append(releases, release{c.version, ""})
	}
	for _, r := range releases {
		r := r
		t.Run("parser of "+r.version, func(t *testing.T) {
			tree := r.tree
			if tree == "" {
				for _, c := range releasedClientsBelowThePin {
					if c.version == r.version {
						tree = releasedClientSource(t, c)
					}
				}
			}
			unknown, moved, base := probeReleasedParser(t, tree, r.version, now)
			wantUnknown := "invalid"
			if buildidentity.AtLeast(r.version, cncfcheck.CommunityTargetFloor) {
				wantUnknown = "accepted"
			}
			if unknown != wantUnknown {
				t.Fatalf("%s: an unknown community project is %q, want %q", r.version, unknown, wantUnknown)
			}
			if moved != "integrity" {
				t.Fatalf("%s: a known community project under the CNCF path is %q, want integrity", r.version, moved)
			}
			// The base capability of every release is the one this tree
			// publishes: the guard against a change that would make released
			// programs refuse every package.
			if mark.Base == "" || mark.Base != base {
				t.Fatalf("this tree publishes base capability %q, %s compiles %s: that release will refuse every package; change the base capability only on purpose and together with the oldest supported client", mark.Base, r.version, base)
			}
		})
	}
}
