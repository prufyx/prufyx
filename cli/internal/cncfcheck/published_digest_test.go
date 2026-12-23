// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"sort"
	"strings"
	"testing"
)

// publishedDigest is the digest of the published index and project targets of
// the embedded knowledge at a revision: one line per target (path and digest
// of its bytes), in path order, digested again.
func publishedDigest(t *testing.T, revision string) (string, []string) {
	t.Helper()
	index, projects, err := BuildEmbeddedExternalTargets(revision, nil)
	if err != nil {
		t.Fatal(err)
	}
	targets := append([]ExternalTarget{index}, projects...)
	sort.Slice(targets, func(i, j int) bool { return targets[i].Path < targets[j].Path })
	lines := make([]string, 0, len(targets))
	for _, target := range targets {
		sum := sha256.Sum256(target.Bytes)
		lines = append(lines, target.Path+" "+hex.EncodeToString(sum[:]))
	}
	all := sha256.Sum256([]byte(strings.Join(lines, "\n") + "\n"))
	return hex.EncodeToString(all[:]), lines
}

// TestPublishedTargetsDigest compares the published targets with the digest of
// a build that does not consult the identity list (the commit before the list
// existed). It runs only when PRUFYX_EXPECT_TARGETS_DIGEST holds that digest:
// the targets change with every knowledge merge, so no digest is pinned in the
// tree. PRUFYX_PRINT_TARGETS_DIGEST=1 prints the digest and every line.
func TestPublishedTargetsDigest(t *testing.T) {
	want := os.Getenv("PRUFYX_EXPECT_TARGETS_DIGEST")
	printIt := os.Getenv("PRUFYX_PRINT_TARGETS_DIGEST") == "1"
	if want == "" && !printIt {
		t.Skip("PRUFYX_EXPECT_TARGETS_DIGEST is not set")
	}
	got, lines := publishedDigest(t, "5")
	if printIt {
		t.Logf("digest %s", got)
		for _, line := range lines {
			t.Log(line)
		}
	}
	if want != "" && got != want {
		t.Fatalf("published targets digest %s, want %s", got, want)
	}
}
