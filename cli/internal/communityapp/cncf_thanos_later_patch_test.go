// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strconv"
	"strings"
	"testing"
)

const (
	thanosExplicit       = `"command":["/bin/thanos"],`
	thanosReceiveRemoved = `["receive","--shipper.ignore-unequal-block-size"]`
	thanosStoreRemoved   = `["store","--debug.advertise-compatibility-label=true"]`
	thanosReceiveClean   = `["receive","--log.level=info"]`
	thanosStoreClean     = `["store","--log.level=info"]`
)

func runThanosLaterPatch(t *testing.T, from, to, command, args string) (int, string) {
	t.Helper()
	raw := thanosNativeWorkload(`{"name":"thanos","image":"quay.io/thanos/thanos:v` + to + `",` + command + `"args":` + args + `}`)
	path := writeCNCFFile(t, "thanos-later.json", []byte(raw), 0o600)
	code, stdout, stderr := runCNCFCLI(t, "check", "cncf", "--project", "thanos", "--native-resource", path, "--from", from, "--to", to, "--now", "2026-12-25T00:00:00Z", "--format", "json")
	if stderr != "" || strings.Contains(stdout, "private-receive") {
		t.Fatalf("stdout=%q stderr=%q", stdout, stderr)
	}
	return code, stdout
}

// A removed Receive or Store option blocks on the later 0.42 patches that were
// read, and its absence never passes there.
func TestThanosRemovedOptionHoldsForLaterPatches(t *testing.T) {
	t.Parallel()
	blocked := map[string][]string{"0.42.5": {"0.37.2", "0.38.0", "0.39.2", "0.40.1", "0.41.0"}, "0.42.1": {"0.41.0"}, "0.42.2": {"0.41.0"}, "0.42.3": {"0.41.0"}}
	for to, origins := range blocked {
		for _, from := range origins {
			for _, command := range []string{thanosExplicit, ""} {
				for _, args := range []string{thanosReceiveRemoved, thanosStoreRemoved} {
					if code, stdout := runThanosLaterPatch(t, from, to, command, args); code != ExitBlocked || !strings.Contains(stdout, "REVIEWED_SOURCE_CONSTRAINT") {
						t.Fatalf("%s -> %s command=%q args=%s code=%d stdout=%q", from, to, command, args, code, stdout)
					}
				}
				for _, args := range []string{thanosReceiveClean, thanosStoreClean} {
					if code, stdout := runThanosLaterPatch(t, from, to, command, args); code != ExitUnknown {
						t.Fatalf("%s -> %s command=%q args=%s code=%d stdout=%q", from, to, command, args, code, stdout)
					}
				}
			}
			// The historical command spelling stays unread.
			if code, stdout := runThanosLaterPatch(t, from, to, `"command":["thanos"],`, thanosReceiveRemoved); code != ExitUnknown {
				t.Fatalf("%s -> %s legacy command code=%d stdout=%q", from, to, code, stdout)
			}
		}
	}
}

// runThanosDeclared gives the same question as a caller-declared input, where
// the fact can be stated false as well as true.
func runThanosDeclared(t *testing.T, from, to string, present bool) (int, string) {
	t.Helper()
	raw := `{"schema":"prufyx.io/operator-declared-constraint-input/v1alpha1","authority":"OPERATOR_DECLARED_MINIMIZED",` +
		`"current":{"components":[{"component":"pkg:github/thanos-io/thanos","facts":[],"version":"` + from + `"}]},` +
		`"proposed":{"components":[{"component":"pkg:github/thanos-io/thanos","facts":[{"boolValue":` + strconv.FormatBool(present) +
		`,"id":"component.thanos.removed_subcommand_flags_present","state":"declared"}],"version":"` + to + `"}]}}`
	path := writeCNCFFile(t, "thanos-declared.json", []byte(raw), 0o600)
	code, stdout, stderr := runCNCFCLI(t, "check", "cncf", "--project", "thanos", "--input", path, "--now", "2026-12-25T00:00:00Z", "--format", "json")
	if stderr != "" {
		t.Fatalf("stdout=%q stderr=%q", stdout, stderr)
	}
	return code, stdout
}

// A later patch only blocks: a declared absence of the removed options is no
// answer there, and an unread patch has no answer either way.
func TestThanosLaterPatchNeverPassesOnADeclaredAbsence(t *testing.T) {
	t.Parallel()
	blocked := map[string][]string{"0.42.5": {"0.37.2", "0.38.0", "0.39.2", "0.40.1", "0.41.0"}, "0.42.1": {"0.41.0"}, "0.42.2": {"0.41.0"}, "0.42.3": {"0.41.0"}}
	for to, origins := range blocked {
		for _, from := range origins {
			if code, stdout := runThanosDeclared(t, from, to, true); code != ExitBlocked {
				t.Fatalf("%s -> %s present code=%d stdout=%q", from, to, code, stdout)
			}
			if code, stdout := runThanosDeclared(t, from, to, false); code != ExitUnknown || strings.Contains(stdout, `"status":"PASS"`) {
				t.Fatalf("%s -> %s absent code=%d stdout=%q", from, to, code, stdout)
			}
		}
	}
	for _, from := range []string{"0.37.2", "0.38.0", "0.39.2", "0.40.1", "0.41.0"} {
		for _, to := range []string{"0.42.6", "0.42.10", "0.43.0"} {
			for _, present := range []bool{true, false} {
				if code, stdout := runThanosDeclared(t, from, to, present); code != ExitUnknown {
					t.Fatalf("%s -> %s present=%v code=%d stdout=%q", from, to, present, code, stdout)
				}
			}
		}
		// The exact 0.42.4 pair keeps both of its answers.
		if code, stdout := runThanosDeclared(t, from, "0.42.4", true); code != ExitBlocked {
			t.Fatalf("%s -> 0.42.4 present code=%d stdout=%q", from, code, stdout)
		}
		if code, stdout := runThanosDeclared(t, from, "0.42.4", false); code != ExitOK {
			t.Fatalf("%s -> 0.42.4 absent code=%d stdout=%q", from, code, stdout)
		}
	}
}

// No rule, no answer: an unread patch, the next line, and an origin without a
// reviewed rule for the earlier patches.
func TestThanosRemovedOptionStopsAtWhatWasRead(t *testing.T) {
	t.Parallel()
	for _, pair := range [][2]string{{"0.41.0", "0.42.6"}, {"0.41.0", "0.43.0"}, {"0.40.1", "0.42.1"}, {"0.40.1", "0.42.3"}, {"0.41.1", "0.42.5"}} {
		if code, stdout := runThanosLaterPatch(t, pair[0], pair[1], thanosExplicit, thanosReceiveRemoved); code != ExitUnknown {
			t.Fatalf("%s -> %s code=%d stdout=%q", pair[0], pair[1], code, stdout)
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
