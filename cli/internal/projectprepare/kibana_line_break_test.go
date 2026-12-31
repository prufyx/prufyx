// SPDX-License-Identifier: AGPL-3.0-only

package projectprepare

import "testing"

// The YAML library ends a line at U+2028, U+2029 and U+0085, the js-yaml that
// Kibana reads the file with does not: what follows one of them in a comment is
// still the comment for Kibana. A file holding one is not read on any route.
func TestPrepareKibanaDoesNotReadOtherLineBreaks(t *testing.T) {
	t.Parallel()
	for name, mark := range map[string]string{
		"line separator":      "\u2028",
		"paragraph separator": "\u2029",
		"next line":           "\u0085",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for label, raw := range map[string]string{
				"setting behind a comment": "# note" + mark + "status.statusPageBypassMonitorPrivilege: true\n",
				"anonymous behind one":     "server.name: a\n# note" + mark + "status.allowAnonymous: true\n",
				"inside a value":           "server.name: \"a" + mark + "b\"\n",
				"at the end":               "server.name: a" + mark,
			} {
				prepared, err := PrepareKibanaStatusPage([]byte(raw), "9.4.6", "9.5.3", true, true, true, true)
				if err != nil {
					t.Fatalf("%s %q: %v", label, raw, err)
				}
				if prepared.State != "UNKNOWN" {
					t.Fatalf("%s %q: state %s", label, raw, prepared.State)
				}
				assertCanonicalFacts(t, prepared.CanonicalInputJSON, map[string]*bool{KibanaStatusBypassFact: nil, KibanaStatusAuthFact: nil, KibanaFullStatusIntentFact: boolPointer(true)})
			}
			for _, raw := range []string{
				"# note" + mark + "xpack.reporting.roles.allow: [a]\n",
				"xpack.reporting.roles.allow: [a]\n# note" + mark + "\n",
				"server.name: a\n# note" + mark + "server.host: b\n",
				"{\"server.name\": \"a" + mark + "b\"}",
				"# note" + mark + "\n{\"server\": {}}",
			} {
				prepareKibanaYML(t, raw, nil)
			}
		})
	}
}
