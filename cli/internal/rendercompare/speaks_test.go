// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import "testing"

func TestSpeaksOfShortNames(t *testing.T) {
	for _, name := range []string{"--client-ca", "--pw", "--pw=x", "DB_PW", "db.pw", "dbPw", "DBPW", "userpw", "pwfile", "CA", "ca", "ca2",
		"--client-ca-file=x", "clientCA", "clientCAFile", "client_ca", "rootca", "rootCA", "trusted-cas", "tls.ca", "cafile", "CAFILE",
		"caFile", "caBundle", "cert", "CERT", "clientCert", "DB_PWD", "pwd"} {
		if !speaks(name) {
			t.Errorf("%q is shown", name)
		}
	}
	for _, name := range []string{"replicas", "replicaCount", "maxReplicas", "replica", "cacheSize", "capacity", "cascade", "callback", "location", "scale", "image"} {
		if speaks(name) {
			t.Errorf("%q is hidden", name)
		}
	}
}
