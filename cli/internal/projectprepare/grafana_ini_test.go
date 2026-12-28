// SPDX-License-Identifier: AGPL-3.0-only

package projectprepare

import "testing"

// prepareGrafanaINI prepares a grafana.ini and checks the fact: want nil means
// the file is not read exactly, so the value of the key is not known.
func prepareGrafanaINI(t *testing.T, raw string, want *bool) {
	t.Helper()
	prepared, err := PrepareEffectiveConfig(GrafanaProject, []byte(raw), GrafanaFrom, GrafanaTo, true, true)
	if err != nil {
		t.Fatalf("%q: %v", raw, err)
	}
	state := "PREPARED"
	if want == nil {
		state = "UNKNOWN"
	}
	if prepared.State != state {
		t.Fatalf("%q: state %s, want %s", raw, prepared.State, state)
	}
	assertCanonicalFact(t, prepared.CanonicalInputJSON, GrafanaFact, want)
}

// Grafana reads grafana.ini with gopkg.in/ini.v1. Where that library would read
// a text as something else than this check does, or would refuse it, the check
// does not decide.
func TestPrepareGrafanaDoesNotReadWhatGrafanaReadsDifferently(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		// The library keeps the spaces: it is another section.
		"space before the name":      "[ alerting]\nenabled = true\n",
		"tab after the name":         "[alerting\t]\nenabled = true\n",
		"spaces in the header, off":  "[ alerting ]\nenabled = false\n",
		"spaces in another header":   "[ server ]\nroot_url = /\n[alerting]\nenabled = true\n",
		"continued line":             "[server]\nx = a \\\n[alerting]\nenabled = true\n",
		"continued after a comment":  "[server]\nx = a # c \\\n[alerting]\nenabled = true\n",
		"continued in the section":   "[alerting]\nx = a \\\nenabled = true\n",
		"continued with CRLF":        "[server]\r\nx = a \\\r\n[alerting]\r\nenabled = true\r\n",
		"closed in the section":      "[server]\nx = \"\"\"\n[alerting]\nenabled = true\n\"\"\"\n",
		"backtick value":             "[server]\nx = `\n[alerting]\nenabled = true\n`\n",
		"backtick value after colon": "[server]\nx: `a\n[alerting]\nenabled = true\nb`\n",
		"backtick behind a key":      "[server]\n\"k=y\" = `\n[alerting]\nenabled = true\n`\n",
		"backtick quoted key":        "[alerting]\n`enabled` = true\n",
		"single quoted key":          "[alerting]\n'enabled' = true\n",
		"colon delimiter":            "[alerting]\nenabled: true\n",
		"colon before the equals":    "[alerting]\nenabled: a = true\n",
		"quoted key beside":          "[alerting]\nenabled = true\n\"enabled\" = false\n",
		"unclosed key quote":         "[server]\n\"x = 1\n[unified_alerting]\nenabled = true\n",
		"two byte order marks":       "\ufeff\ufeff[alerting]\nenabled = true\n",
		"byte order mark inside":     "[server]\n\ufeff[alerting]\nenabled = true\n",
		"line without a key":         "[server]\nnonsense\n",
		"empty key outside":          "[server]\n= 1\n",
		"empty key in the section":   "[alerting]\n= true\n",
		"empty section name":         "[]\nx = 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			prepareGrafanaINI(t, raw, nil)
		})
	}
}

func TestPrepareGrafanaStillReadsOrdinaryINI(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"plain":                       "[alerting]\nenabled = true\n",
		"byte order mark and comment": "\ufeff# c\n[alerting]\nenabled = true\n",
		"comment ends in a backslash": "# c \\\n; d \\\n[alerting]\nenabled = true\n",
		"backslash inside a value":    "[server]\nx = a\\b\n[alerting]\nenabled = true\n",
		"colon in a value":            "[alerting]\nurl = http://x:1\nenabled = true\n",
		"colon delimiter elsewhere":   "[server]\nx: 1\n[alerting]\nenabled = true\n",
		"quoted value elsewhere":      "[server]\nx = \"a\"\n[alerting]\nenabled = true\n",
		"spaces around the header":    "  [alerting]  \n  enabled = true\n",
	} {
		t.Run(name, func(t *testing.T) {
			prepareGrafanaINI(t, raw, boolPointer(true))
		})
	}
}

// A key that a child section lacks is the key of its parent in ini.v1, so what
// is written under [alerting.x] can change [alerting].
func TestPrepareGrafanaDoesNotDecideChildSectionsOfAlerting(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"child turns it on":    "[alerting]\nenabled = false\n[alerting.x]\nenabled = true\n",
		"child alone":          "[alerting.x]\nenabled = true\n",
		"child turns it off":   "[alerting]\nenabled = true\n[alerting.x]\nenabled = false\n",
		"child before parent":  "[alerting.x]\nenabled = true\n[alerting]\nenabled = false\n",
		"deeper child":         "[alerting]\nenabled = false\n[alerting.a.b]\nenabled = true\n",
		"nothing behind":       "[alerting]\nenabled = false\n[alerting.]\nenabled = true\n",
		"child without a key":  "[alerting]\nenabled = false\n[alerting.x]\n",
		"other letter case":    "[alerting]\nenabled = false\n[Alerting.x]\nenabled = true\n",
		"upper case child":     "[ALERTING.X]\nenabled = true\n",
		"child with other key": "[alerting]\nenabled = false\n[alerting.x]\nurl = a\n",
	} {
		t.Run(name, func(t *testing.T) {
			prepareGrafanaINI(t, raw, nil)
		})
	}
}

func TestPrepareGrafanaStillDecidesUnifiedAlertingSections(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		raw  string
		want bool
	}{
		"child, on":    {"[alerting]\nenabled = true\n[unified_alerting.screenshots]\nenabled = false\n", true},
		"child, off":   {"[alerting]\nenabled = false\n[unified_alerting.screenshots]\nenabled = true\n", false},
		"child alone":  {"[unified_alerting.screenshots]\nenabled = true\n", false},
		"parent alone": {"[unified_alerting]\nenabled = true\n", false},
		"other prefix": {"[alerting_x]\nenabled = true\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			prepareGrafanaINI(t, tc.raw, boolPointer(tc.want))
		})
	}
}

// These four texts were read differently by this check.
func TestPrepareGrafanaReadsReportedFormsAsGrafanaDoes(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		raw  string
		want *bool
	}{
		"spaces in the header": {"[ alerting ]\nenabled = true\n", nil},
		"triple quoted value":  {"[server]\nx = \"\"\"\n[alerting]\nenabled = true\n[paths]\n\"\"\"\n", nil},
		"quoted key":           {"[alerting]\n\"enabled\" = true\n", nil},
		"byte order mark":      {"\ufeff[alerting]\nenabled = true\n", boolPointer(true)},
	} {
		t.Run(name, func(t *testing.T) {
			prepareGrafanaINI(t, tc.raw, tc.want)
		})
	}
}
