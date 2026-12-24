// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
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
