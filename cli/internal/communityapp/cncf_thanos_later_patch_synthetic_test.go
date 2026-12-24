// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package communityapp

import (
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// useThanosLaterPatchRanges widens the five packaged target-argv removal rules
// in place with a reviewed range to the later 0.42 patches, for this test only.
// The packaged pack is not changed.
func useThanosLaterPatchRanges(t *testing.T) func() {
	t.Helper()
	raw, err := os.ReadFile("../cncfcheck/data/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	var pack struct {
		Entries []cncfcheck.Entry `json:"entries"`
	}
	if err := json.Unmarshal(raw, &pack); err != nil {
		t.Fatal(err)
	}
	var widened []cncfcheck.Entry
	for _, entry := range pack.Entries {
		var rule map[string]json.RawMessage
		if json.Unmarshal(entry.Rule, &rule) != nil || !strings.HasPrefix(string(rule["id"]), `"thanos.receive-store-flags-target-argv.`) {
			continue
		}
		var subject struct {
			From string `json:"from"`
		}
		var evidence struct {
			Sources []constraintengine.SourceEvidence `json:"sources"`
		}
		if json.Unmarshal(rule["subject"], &subject) != nil || json.Unmarshal(rule["evidence"], &evidence) != nil || len(evidence.Sources) == 0 {
			t.Fatal("rule shape")
		}
		patch := subject.From[strings.LastIndex(subject.From, ".")+1:]
		number, err := strconv.Atoi(patch)
		if err != nil {
			t.Fatal(err)
		}
		next := strings.TrimSuffix(subject.From, patch) + strconv.Itoa(number+1)
		bound := func(name, basis string) map[string]string {
			return map[string]string{"bound": name, "basis": basis, "sourceId": evidence.Sources[0].ID}
		}
		rule["range"], err = json.Marshal(map[string]any{
			"from": map[string]string{"gte": subject.From, "lt": next},
			"to":   map[string]string{"gte": "0.42.4", "lt": "0.43.0"},
			"bounds": []any{
				bound("from.gte", constraintengine.BasisAnchorOnly), bound("from.lt", constraintengine.BasisAnchorOnly),
				bound("to.gte", constraintengine.BasisAnchorOnly), bound("to.lt", constraintengine.BasisReviewedThroughMinorLine),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if entry.Rule, err = json.Marshal(rule); err != nil {
			t.Fatal(err)
		}
		widened = append(widened, entry)
	}
	if len(widened) != 5 {
		t.Fatalf("widened %d rules, want 5", len(widened))
	}
	restore, err := cncfcheck.UseSyntheticRangeWidening(widened)
	if err != nil {
		t.Fatal(err)
	}
	return restore
}

func runThanosLaterPatch(t *testing.T, from, to, command, args string) (int, string) {
	t.Helper()
	raw := thanosNativeWorkload(`{"name":"thanos","image":"quay.io/thanos/thanos:v` + to + `",` + command + `"args":` + args + `}`)
	path := writeCNCFFile(t, "thanos-later.json", []byte(raw), 0o600)
	code, stdout, stderr := runCNCFCLI(t, "check", "cncf", "--project", "thanos", "--native-resource", path, "--from", from, "--to", to, "--now", "2026-12-24T12:00:00Z", "--format", "json")
	if stderr != "" || strings.Contains(stdout, "private-receive") {
		t.Fatalf("stdout=%q stderr=%q", stdout, stderr)
	}
	return code, stdout
}

const (
	thanosExplicit       = `"command":["/bin/thanos"],`
	thanosReceiveRemoved = `["receive","--shipper.ignore-unequal-block-size"]`
	thanosStoreRemoved   = `["store","--debug.advertise-compatibility-label=true"]`
	thanosReceiveClean   = `["receive","--log.level=info"]`
	thanosStoreClean     = `["store","--log.level=info"]`
)

// With the reviewed range, a removed option blocks on the later patch and its
// absence never passes there. Not parallel: it replaces the process-wide
// packaged knowledge.
func TestThanosRemovedOptionHoldsForLaterPatch(t *testing.T) {
	restore := useThanosLaterPatchRanges(t)
	defer restore()
	for _, from := range []string{"0.37.2", "0.38.0", "0.39.2", "0.40.1", "0.41.0"} {
		for _, command := range []string{thanosExplicit, ""} {
			for _, args := range []string{thanosReceiveRemoved, thanosStoreRemoved} {
				if code, stdout := runThanosLaterPatch(t, from, "0.42.5", command, args); code != ExitBlocked || !strings.Contains(stdout, "REVIEWED_SOURCE_CONSTRAINT") {
					t.Fatalf("from=%s command=%q args=%s code=%d stdout=%q", from, command, args, code, stdout)
				}
			}
			for _, args := range []string{thanosReceiveClean, thanosStoreClean} {
				if code, stdout := runThanosLaterPatch(t, from, "0.42.5", command, args); code != ExitUnknown {
					t.Fatalf("from=%s command=%q args=%s code=%d stdout=%q", from, command, args, code, stdout)
				}
			}
		}
	}
	// The historical command spelling stays unread.
	if code, stdout := runThanosLaterPatch(t, "0.41.0", "0.42.5", `"command":["thanos"],`, thanosReceiveRemoved); code != ExitUnknown {
		t.Fatalf("legacy command code=%d stdout=%q", code, stdout)
	}
	// Past the last patch that was read, and past the line, nothing is said.
	for _, to := range []string{"0.42.6", "0.43.0"} {
		if code, stdout := runThanosLaterPatch(t, "0.41.0", to, thanosExplicit, thanosReceiveRemoved); code != ExitUnknown {
			t.Fatalf("unread to=%s code=%d stdout=%q", to, code, stdout)
		}
	}
	// The exact reviewed pair keeps both of its answers.
	if code, stdout := runThanosLaterPatch(t, "0.41.0", "0.42.4", thanosExplicit, thanosReceiveRemoved); code != ExitBlocked {
		t.Fatalf("exact pair blocker code=%d stdout=%q", code, stdout)
	}
	if code, stdout := runThanosLaterPatch(t, "0.41.0", "0.42.4", thanosExplicit, thanosReceiveClean); code != ExitOK {
		t.Fatalf("exact pair clean code=%d stdout=%q", code, stdout)
	}
}

// Without a reviewed widening in the pack, the code alone answers nothing for a
// later patch.
func TestThanosLaterPatchNeedsReviewedKnowledge(t *testing.T) {
	t.Parallel()
	for _, args := range []string{thanosReceiveRemoved, thanosReceiveClean} {
		if code, stdout := runThanosLaterPatch(t, "0.41.0", "0.42.5", thanosExplicit, args); code != ExitUnknown {
			t.Fatalf("args=%s code=%d stdout=%q", args, code, stdout)
		}
	}
}
