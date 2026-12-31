// SPDX-License-Identifier: AGPL-3.0-only

package projectprepare

import (
	"strings"
	"testing"
)

// utf16NoMark writes an ASCII text as UTF-16 without a byte order mark. The
// result is still valid UTF-8, with a NUL byte beside every letter.
func utf16NoMark(text string, bigEndian bool) string {
	var out strings.Builder
	for _, b := range []byte(text) {
		if bigEndian {
			out.Write([]byte{0, b})
		} else {
			out.Write([]byte{b, 0})
		}
	}
	return out.String()
}

func TestPrepareKibanaDoesNotPassOtherEncodings(t *testing.T) {
	t.Parallel()
	const body = "server.name: demo\nxpack.reporting.roles.allow: [reporting_user]"
	for name, raw := range map[string]string{
		"UTF-16LE without a final newline": utf16NoMark(body, false),
		"UTF-16BE without a comment":       utf16NoMark(body+"\n", true),
		"UTF-16LE":                         utf16NoMark("# c\n"+body+"\n", false),
		"UTF-16BE behind a comment":        utf16NoMark("# c\n"+body+"\n", true),
		"NUL byte":                         "server.port: 1\n\x00xpack.reporting.roles.allow: [a]\n",
	} {
		t.Run(name, func(t *testing.T) {
			prepareKibanaYML(t, raw, nil)
			prepared, err := PrepareKibanaStatusPage([]byte(raw), "9.4.6", "9.5.3", true, true, true, true)
			if err != nil || prepared.State != "UNKNOWN" {
				t.Fatalf("status page: state %s err %v", prepared.State, err)
			}
		})
	}
	// The file of a person who ends lines with a carriage return alone.
	prepareKibanaYML(t, "# managed by hand\rserver.name: demo\rxpack.reporting.roles.allow: [reporting_user]\r", boolPointer(true))
	prepareKibanaYML(t, "# managed by hand\r\nserver.name: demo\r\nxpack.reporting.roles.allow: [reporting_user]\r\n", boolPointer(true))
}

func TestPrepareGrafanaDoesNotPassOtherEncodings(t *testing.T) {
	t.Parallel()
	const body = "[alerting]\nenabled = true\n"
	for name, raw := range map[string]string{
		"lone carriage return":           "# managed by hand\r[alerting]\renabled = true\r",
		"lone carriage return, no note":  "[alerting]\renabled = true\r",
		"one lone carriage return":       "[server]\n# c\r[alerting]\nenabled = true\n",
		"carriage return at the end":     "[alerting]\nenabled = true\r",
		"UTF-16LE":                       utf16NoMark(body, false),
		"UTF-16BE":                       utf16NoMark(body, true),
		"UTF-16LE behind a comment":      utf16NoMark("# managed by hand\n"+body, false),
		"UTF-16BE behind a comment":      utf16NoMark("# managed by hand\n"+body, true),
		"UTF-16LE without final newline": utf16NoMark("[alerting]\nenabled = true", false),
		"NUL byte":                       "[server]\nx = \x00\n",
	} {
		t.Run(name, func(t *testing.T) {
			prepareGrafanaINI(t, raw, nil)
		})
	}
	prepareGrafanaINI(t, "# managed by hand\r\n[alerting]\r\nenabled = true\r\n", boolPointer(true))
}
