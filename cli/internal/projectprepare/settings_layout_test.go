// SPDX-License-Identifier: AGPL-3.0-only

package projectprepare

import (
	"slices"
	"strings"
	"testing"
)

const (
	layoutReason   = "NATIVE_CONFIG_NOT_IN_PROJECT_SETTINGS_FILE_LAYOUT"
	layoutOmission = "INPUT_NOT_IN_PROJECT_SETTINGS_FILE_LAYOUT_NOT_READ"
)

// assertNotRead checks that the file was not read and that the answer names why.
func assertNotRead(t *testing.T, project, raw, from, to, factID string) {
	t.Helper()
	prepared, err := PrepareEffectiveConfig(project, []byte(raw), from, to, true, true)
	if err != nil {
		t.Fatalf("%q: %v", raw, err)
	}
	if prepared.State != "UNKNOWN" || prepared.Reason != layoutReason || !slices.Contains(prepared.Omissions, layoutOmission) {
		t.Fatalf("%q: state %s, reason %s, omissions %v", raw, prepared.State, prepared.Reason, prepared.Omissions)
	}
	assertCanonicalFact(t, prepared.CanonicalInputJSON, factID, nil)
}

// A Helm values file, a JSON file or another text is not a grafana.ini: that it
// holds no [alerting] section says nothing about the settings of Grafana.
func TestPrepareGrafanaDoesNotReadAnotherLayout(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"parent chart":            "grafana:\n  grafana.ini:\n    alerting:\n      enabled: true\n",
		"chart values":            "grafana.ini:\n  alerting:\n    enabled: true\n",
		"global":                  "global:\n  grafana.ini:\n    alerting:\n      enabled: true\n",
		"dotted key":              "grafana.ini.alerting.enabled: true\n",
		"null value":              "grafana.ini:\n  alerting:\n    enabled: null\n",
		"two documents":           "# values\nreplicas: 1\n---\ngrafana.ini:\n  alerting:\n    enabled: true\n",
		"document mark":           "---\ngrafana.ini:\n  alerting:\n    enabled: true\n",
		"block holding the ini":   "grafana.ini: |\n  [alerting]\n  enabled = true\n",
		"block under other names": "a:\n  b: |\n    [alerting]\n    enabled = true\n",
		"one line JSON":           `{"id":7,"osd_objectstore":"filestore"}`,
		"JSON on lines":           "{\n  \"alerting\": {\"enabled\": true}\n}\n",
		"JSON array on one line":  `[{"alerting":true}]`,
		"JSON list of strings":    `["a","b"]`,
		"equals inside JSON":      `{"a=b":{"alerting":{"enabled":true}}}`,
		"values of kibana":        "kibanaConfig:\n  kibana.yml: |\n    server.host: 0.0.0.0\n",
		"kibana.yml":              "server.host: 0.0.0.0\nxpack.security.enabled: true\n",
		"sequence":                "- name: a\n  value: b\n",
		"environment file":        "GF_ALERTING_ENABLED=true\n",
		"no section":              "app_mode = production\n",
		"only comments":           "# nothing\n; here\n",
		"colon before a section":  "grafana:\n[alerting]\nenabled = false\n",
	} {
		t.Run(name, func(t *testing.T) {
			assertNotRead(t, GrafanaProject, raw, GrafanaFrom, GrafanaTo, GrafanaFact)
		})
	}
}

// The shape of the settings file Grafana ships: keys before the first section,
// both comment marks, dotted section names, values holding "=", ":", ";" and
// "#", quoted values and empty values.
const grafanaFullINI = `##################### Grafana Configuration Example #####################
#
# Everything has defaults so you only need to uncomment things you want to change

# possible values : production, development
;app_mode = production
app_mode = production

# instance name, defaults to HOSTNAME environment variable value or hostname
instance_name = ${HOSTNAME}

#################################### Paths ####################################
[paths]
# Path to where grafana can store temp files
;data = /var/lib/grafana
logs = /var/log/grafana
plugins=/var/lib/grafana/plugins

[server]
protocol = http
;http_addr =
http_port = 3000
root_url = %(protocol)s://%(domain)s:%(http_port)s/grafana/
serve_from_sub_path = false

[database]
url = mysql://grafana:pass@db:3306/grafana?tls=true&timeout=5s
password = "#secret;"
;cache_mode = private

[security]
admin_user = admin
secret_key = example-value
;content_security_policy_template = """script-src 'self' 'unsafe-eval';object-src 'none';"""
cookie_samesite = lax

[auth.generic_oauth]
scopes = openid profile email
role_attribute_path = contains(groups[*], 'admin') && 'Admin' || 'Viewer'

[log]
mode = console file
filters = rendering:debug

[smtp]
from_address = admin@grafana.localhost
from_name = "Grafana: alerts"

[external_image_storage.s3]
;bucket_url =

[unified_alerting]
enabled = true

[plugin.grafana-image-renderer]
rendering_timezone = Europe/Sofia
`

func TestPrepareGrafanaStillReadsAFullSettingsFile(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		raw  string
		want bool
	}{
		"not set":     {grafanaFullINI, false},
		"off":         {grafanaFullINI + "\n[alerting]\nenabled = false\n", false},
		"on":          {grafanaFullINI + "\n[alerting]\nenabled = true\n", true},
		"CRLF":        {strings.ReplaceAll(grafanaFullINI+"[alerting]\nenabled = true\n", "\n", "\r\n"), true},
		"one section": {"[server]\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			prepareGrafanaINI(t, tc.raw, boolPointer(tc.want))
		})
	}
}

// The removed key under any other parent, or a kibana.yml carried inside another
// document, is not the kibana.yml Kibana reads.
func TestPrepareKibanaDoesNotReadAWrappedKey(t *testing.T) {
	t.Parallel()
	for name, raw := range map[string]string{
		"parent chart":            "kibana:\n  xpack.reporting.roles.allow: [reporting_user]\n",
		"parent chart, nested":    "kibana:\n  xpack:\n    reporting:\n      roles:\n        allow: [reporting_user]\n",
		"global":                  "global:\n  xpack.reporting.roles.allow: [reporting_user]\n",
		"any parent":              "a:\n  b:\n    xpack.reporting:\n      roles.allow: [reporting_user]\n",
		"one dotted key":          "kibana.xpack.reporting.roles.allow: [reporting_user]\n",
		"deeper than the key":     "kibana:\n  xpack.reporting.roles.allow.extra: x\n",
		"inside a list":           "kibana:\n- xpack.reporting.roles.allow: [reporting_user]\n",
		"wrapper file name":       "kibanaConfig:\n  kibana.yml:\n    server.name: a\n",
		"beside a top setting":    "server.name: a\nkibana:\n  xpack.reporting.roles.allow: [reporting_user]\n",
		"JSON wrapper":            `{"kibana":{"xpack.reporting.roles.allow":["reporting_user"]}}`,
		"JSON nested wrapper":     `{"global":{"xpack":{"reporting":{"roles":{"allow":[]}}}}}`,
		"JSON list":               `{"items":[{"xpack.reporting.roles.allow":[]}]}`,
		"ConfigMap text":          `{"data":{"kibana.yml":"xpack.reporting.roles.allow: [x]\n"}}`,
		"text under another name": `{"data":{"config":"xpack.reporting.roles.allow: [x]\n"}}`,
		"flow YAML wrapper":       "{kibana: {xpack.reporting.roles.allow: [x]}}\n",
	} {
		t.Run(name, func(t *testing.T) {
			assertNotRead(t, KibanaProject, raw, KibanaFrom, KibanaTo, KibanaFact)
		})
	}
}

func TestPrepareKibanaStillReadsAFullSettingsFile(t *testing.T) {
	t.Parallel()
	full := "# Kibana configuration\nserver.port: 5601\nserver.host: \"0.0.0.0\"\nserver.publicBaseUrl: \"https://kibana.example:5601\"\n" +
		"elasticsearch.hosts: [\"https://es:9200\"]\nelasticsearch:\n  username: kibana_system\n  ssl:\n    verificationMode: certificate\n" +
		"logging.appenders.file:\n  type: file\n  fileName: /var/log/kibana/kibana.log\nxpack.reporting.enabled: true\nxpack.reporting.roles.enabled: false\n"
	for name, tc := range map[string]struct {
		raw  string
		want bool
	}{
		"not set":     {full, false},
		"set":         {full + "xpack.reporting.roles.allow: [reporting_user]\n", true},
		"JSON":        {`{"server":{"name":"a"},"xpack.reporting.enabled":true}`, false},
		"JSON set":    {`{"xpack.reporting.roles.allow":["reporting_user"]}`, true},
		"plain other": {"kibana:\n  index: a\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			prepareKibanaYML(t, tc.raw, boolPointer(tc.want))
		})
	}
}
