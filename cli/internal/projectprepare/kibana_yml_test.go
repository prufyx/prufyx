// SPDX-License-Identifier: AGPL-3.0-only

package projectprepare

import "testing"

// prepareKibanaYML prepares a kibana.yml and checks the fact: want nil means
// the file is not read exactly, so the presence of the key is not known.
func prepareKibanaYML(t *testing.T, raw string, want *bool) {
	t.Helper()
	prepared, err := PrepareEffectiveConfig(KibanaProject, []byte(raw), KibanaFrom, KibanaTo, true, true)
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
	assertCanonicalFact(t, prepared.CanonicalInputJSON, KibanaFact, want)
}

// Kibana reads kibana.yml with js-yaml, which skips one byte order mark at the
// start, ends a line at a lone carriage return and reads a flow mapping.
func TestPrepareKibanaReadsTheKeyAsKibanaDoes(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"byte order mark":                   "\ufeffxpack.reporting.roles.allow: [a]\n",
		"byte order mark, nested":           "\ufeffxpack:\n  reporting:\n    roles:\n      allow: [a]\n",
		"byte order mark and comment":       "\ufeff# c\nxpack.reporting.roles.allow: [a]\n",
		"byte order mark, JSON":             "\ufeff{\"xpack.reporting.roles.allow\": [\"a\"]}\n",
		"JSON after a comment":              "# c\n{\"xpack.reporting.roles.allow\": [\"a\"]}\n",
		"flow after a comment":              "# c\n{xpack.reporting.roles.allow: [a]}\n",
		"nested flow after comments":        "# c\n\n# d\n{xpack: {reporting: {roles: {allow: [a]}}}}\n",
		"flow with quoted key after mark":   "\ufeff# c\n{'xpack.reporting.roles.allow': [a]}\n",
		"flow over lines":                   "# c\n{server.port: 1,\n xpack.reporting.roles.allow: [a]}\n",
		"comment ends at a carriage return": "# c\r{xpack.reporting.roles.allow: [a]}\n",
		"lone carriage return":              "server.port: 1\rxpack.reporting.roles.allow: [a]\n",
	} {
		t.Run(name, func(t *testing.T) {
			prepareKibanaYML(t, raw, boolPointer(true))
		})
	}
}

// Where the reading of a form is not shown here, the key is not called absent.
func TestPrepareKibanaDoesNotCallAnUnreadFormAbsent(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"two byte order marks":        "\ufeff\ufeffxpack.reporting.roles.allow: [a]\n",
		"byte order mark inside":      "server.port: 1\n\ufeffxpack.reporting.roles.allow: [a]\n",
		"flow without the key":        "# c\n{server.port: 1}\n",
		"flow behind a document mark": "--- {xpack.reporting.roles.allow: [a]}\n",
		"explicit key":                "? {xpack.reporting.roles.allow: [a]}\n: 1\n",
		"unsplittable key":            "[xpack.reporting.roles.allow]: [a]\n",
		"unclosed flow after comment": "# c\n{xpack.reporting.roles.allow: [a]\n",
		"indented siblings":           "  a:\n  xpack.reporting.roles.allow: [a]\n",
	} {
		t.Run(name, func(t *testing.T) {
			prepareKibanaYML(t, raw, nil)
		})
	}
}

func TestPrepareKibanaStillReadsOrdinaryForms(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"byte order mark":      "\ufeffserver.port: 1\n",
		"CRLF":                 "server.port: 1\r\nserver.host: a\r\n",
		"JSON after a comment": "# c\n{\"server.port\": 1}\n",
		"flow value":           "server.publicBaseUrl: a\nelasticsearch.hosts: [a, b]\nlogging: {root: {level: warn}}\n",
	} {
		t.Run(name, func(t *testing.T) {
			prepareKibanaYML(t, raw, boolPointer(false))
		})
	}
}

// A quoted value can go on at a lower indent. Its second line is not a key.
func TestPrepareKibanaQuotedValueOverLines(t *testing.T) {
	t.Parallel()
	const tail = "  reporting:\n    roles:\n      allow: [a]\n"
	for name, raw := range map[string]string{
		"double quotes":     "xpack:\n  security.loginAssistanceMessage: \"Welcome.\nNote: #\"\n" + tail,
		"single quotes":     "xpack:\n  security.loginAssistanceMessage: 'x\nbanner: #'\n" + tail,
		"comment after key": "xpack:\n  security.loginAssistanceMessage: \"x\ny: #\"\n" + tail,
	} {
		t.Run(name, func(t *testing.T) {
			prepareKibanaYML(t, raw, boolPointer(true))
		})
	}
	// The library refuses these, so the reading is not confirmed.
	for name, raw := range map[string]string{
		"unclosed quote":    "xpack:\n  security.loginAssistanceMessage: \"Welcome.\nNote: #\n" + tail,
		"template as value": "server.host: {{ host }}\n",
	} {
		t.Run(name, func(t *testing.T) {
			prepareKibanaYML(t, raw, nil)
		})
	}
	// Ordinary files stay decided.
	for name, raw := range map[string]string{
		"quoted over lines":   "server.name: \"a\nb: c\"\nserver.host: d\n",
		"dotted parent":       "xpack.reporting:\n  enabled: true\n",
		"empty parent":        "xpack:\n  reporting:\nserver.port: 1\n",
		"comments only":       "# c\n",
		"number keys":         "a:\n  1: x\n",
		"environment in text": "server.host: ${HOST}\n",
	} {
		t.Run(name, func(t *testing.T) {
			prepareKibanaYML(t, raw, boolPointer(false))
		})
	}
}

// The 9.5.3 status route reads the file with a YAML library, which skips the
// byte order mark itself.
func TestPrepareKibanaStatusPageWithByteOrderMark(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"mark":                 "\ufeffserver.port: 1\n",
		"mark and comment":     "\ufeff# c\nserver.port: 1\n",
		"flow after a comment": "# c\n{server.port: 1}\n",
	} {
		t.Run(name, func(t *testing.T) {
			prepared, err := PrepareKibanaStatusPage([]byte(raw), "9.4.6", "9.5.3", true, true, true, true)
			if err != nil {
				t.Fatalf("%q: %v", raw, err)
			}
			assertCanonicalFacts(t, prepared.CanonicalInputJSON, map[string]*bool{KibanaStatusBypassFact: boolPointer(false), KibanaStatusAuthFact: boolPointer(true), KibanaFullStatusIntentFact: boolPointer(true)})
		})
	}
}
