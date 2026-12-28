// SPDX-License-Identifier: AGPL-3.0-only

package projectprepare

import "testing"

// prepareGrafanaINI prepares a grafana.ini and checks that the key lookup used
// under GF_ALERTING_ENABLED agrees: want nil means the file is not read exactly,
// so neither the value nor the presence of the key is known.
func prepareGrafanaINI(t *testing.T, raw string, want *bool) {
	t.Helper()
	prepared, err := PrepareEffectiveConfig(GrafanaProject, []byte(raw), GrafanaFrom, GrafanaTo, true, true)
	if err != nil {
		t.Fatalf("%q: %v", raw, err)
	}
	present, keyErr := GrafanaAlertingKeyPresent([]byte(raw))
	if want == nil {
		if prepared.State != "UNKNOWN" {
			t.Fatalf("%q: state %s, want UNKNOWN", raw, prepared.State)
		}
		if keyErr == nil || present {
			t.Fatalf("%q: the key is reported: present %v, error %v", raw, present, keyErr)
		}
	} else {
		if prepared.State != "PREPARED" {
			t.Fatalf("%q: state %s, want PREPARED", raw, prepared.State)
		}
		if keyErr != nil {
			t.Fatalf("%q: %v", raw, keyErr)
		}
	}
	assertCanonicalFact(t, prepared.CanonicalInputJSON, GrafanaFact, want)
}

// Grafana reads grafana.ini with gopkg.in/ini.v1. Where that library would read
// a text as something else than this check does, the check does not decide.
func TestPrepareGrafanaDoesNotReadWhatGrafanaReadsDifferently(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		// The library keeps the spaces: it is another section.
		"spaces in the header":       "[ alerting ]\nenabled = true\n",
		"space before the name":      "[ alerting]\nenabled = true\n",
		"tab after the name":         "[alerting\t]\nenabled = true\n",
		"spaces in the header, off":  "[ alerting ]\nenabled = false\n",
		"spaces in another header":   "[ server ]\nroot_url = /\n[alerting]\nenabled = true\n",
		"continued line":             "[server]\nx = a \\\n[alerting]\nenabled = true\n",
		"continued after a comment":  "[server]\nx = a # c \\\n[alerting]\nenabled = true\n",
		"continued in the section":   "[alerting]\nx = a \\\nenabled = true\n",
		"continued with CRLF":        "[server]\r\nx = a \\\r\n[alerting]\r\nenabled = true\r\n",
		"triple quoted value":        "[server]\nx = \"\"\"\n[alerting]\nenabled = true\n\"\"\"\n",
		"backtick value":             "[server]\nx = `\n[alerting]\nenabled = true\n`\n",
		"backtick value after colon": "[server]\nx: `a\n[alerting]\nenabled = true\nb`\n",
		"backtick behind a key":      "[server]\n\"k=y\" = `\n[alerting]\nenabled = true\n`\n",
		"quoted key":                 "[alerting]\n\"enabled\" = true\n",
		"backtick quoted key":        "[alerting]\n`enabled` = true\n",
		"single quoted key":          "[alerting]\n'enabled' = true\n",
		"colon delimiter":            "[alerting]\nenabled: true\n",
		"colon before the equals":    "[alerting]\nenabled: a = true\n",
		"quoted key beside":          "[alerting]\nenabled = true\n\"enabled\" = false\n",
		"two byte order marks":       "\ufeff\ufeff[alerting]\nenabled = true\n",
		"byte order mark inside":     "[server]\n\ufeff[alerting]\nenabled = true\n",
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
		"byte order mark":             "\ufeff[alerting]\nenabled = true\n",
		"byte order mark and comment": "\ufeff# c\n[alerting]\nenabled = true\n",
		"comment ends in a backslash": "# c \\\n; d \\\n[alerting]\nenabled = true\n",
		"backslash inside a value":    "[server]\nx = a\\b\n[alerting]\nenabled = true\n",
		"colon in a value":            "[alerting]\nurl = http://x:1\nenabled = true\n",
		"quoted value elsewhere":      "[server]\nx = \"a\"\n[alerting]\nenabled = true\n",
		"spaces around the header":    "  [alerting]  \n  enabled = true\n",
	} {
		t.Run(name, func(t *testing.T) {
			prepareGrafanaINI(t, raw, boolPointer(true))
		})
	}
}
