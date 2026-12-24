// SPDX-License-Identifier: AGPL-3.0-only

package constraintengine

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// One truth: the packaged list is the oracle's list, byte for byte.
func TestOrderLimitDataIsTheOracleList(t *testing.T) {
	oracle, err := os.ReadFile("../../../scripts/qa-auto/source_floors.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(oracle, orderLimitData) {
		t.Fatal("data/source_floors.json differs from scripts/qa-auto/source_floors.json; copy the oracle file")
	}
}

// Every entry of the list is in a form this program reads.
func TestOrderLimitEveryEntryIsReadable(t *testing.T) {
	var document struct {
		Floors []json.RawMessage `json:"floors"`
	}
	if err := json.Unmarshal(orderLimitData, &document); err != nil {
		t.Fatal(err)
	}
	read := 0
	for component, entries := range packagedOrderLimits.byComponent {
		for _, entry := range entries {
			read++
			if !entry.readable {
				t.Errorf("unreadable limit of %s", component)
			}
		}
	}
	if packagedOrderLimits.broken || read != len(document.Floors) || read == 0 {
		t.Fatalf("read %d of %d entries", read, len(document.Floors))
	}
}

func TestOrderLimitPairs(t *testing.T) {
	const (
		etcd    = "pkg:github/etcd-io/etcd"
		harbor  = "pkg:github/goharbor/harbor"
		cilium  = "pkg:github/cilium/cilium"
		contour = "pkg:github/projectcontour/contour"
		ceph    = "pkg:github/ceph/ceph"
		mariadb = "pkg:github/mariadb-operator/mariadb-operator"
	)
	for _, c := range []struct {
		component, from, to string
		broken              bool
	}{
		{etcd, "3.5.25", "3.6.0", true}, {etcd, "3.5.26", "3.6.0", false}, {etcd, "3.5.17", "3.7.1", true},
		{ceph, "17.2.9", "21.2.0", true}, {cilium, "1.18.6", "1.20.0", true}, {cilium, "1.18.14", "1.20.0", false},
		{etcd, "3.6.0", "3.6.0-rc.1", true}, {etcd, "3.6.0-rc.1", "3.6.0", false}, {etcd, "3.6.0-rc.2", "3.6.0-rc.1", true},
		{etcd, "3.6.1", "3.6.0", true}, {etcd, "3.5.26-rc.1", "3.6.0", true}, {etcd, "3.4.1", "3.5.0", false},
		{etcd, "v3.5.26", "v3.6.0", false},
		{harbor, "2.11.2", "2.15.2", true}, {harbor, "2.12.4", "2.15.2", false},
		{cilium, "1.18.13", "1.19.0", true}, {cilium, "1.18.14", "1.19.0", false},
		{contour, "1.19.0", "1.20.0", true}, {contour, "1.19.1", "1.20.0", false},
		{ceph, "17.2.9", "20.2.4", true}, {ceph, "18.2.8", "20.2.4", false}, {ceph, "20.2.4", "18.2.8", true},
		{ceph, "18.2.8", "18.2.8", true}, {ceph, "18.2.3", "20.2.4", true}, {ceph, "", "20.2.4", true},
		{ceph, "18.2.8", "", true}, {ceph, "18.2", "20.2.4", true}, {ceph, "18.2.8+build", "20.2.4", true},
		{ceph, "18.2.08", "20.2.4", true}, {ceph, "latest", "20.2.4", true},
		{mariadb, "0.38.1", "25.0.0", true}, {mariadb, "25.8.4", "25.10.4", true}, {mariadb, "25.10.4", "26.3.0", false},
		{mariadb, "25.8.4", "26.3.0", true}, {mariadb, "25.10.3", "25.10.4", false}, {mariadb, "26.3.0", "26.6.0", false},
		{mariadb, "26.6.0", "26.3.0", true}, {mariadb, "25.10.3-rc.1", "25.10.4", true},
		{"pkg:github/example/unlisted", "2.0.0", "1.0.0", false},
	} {
		why, broken := UpgradeOrderLimit(c.component, c.from, c.to)
		if broken != c.broken {
			t.Errorf("%s %q -> %q: %t %s", c.component, c.from, c.to, broken, why)
		}
		if broken && (!strings.HasPrefix(why, orderLimitPrefix) || !strings.Contains(why, "https://github.com/") || !publicText(why)) {
			t.Errorf("%s %q -> %q: %q", c.component, c.from, c.to, why)
		}
	}
}

// The sentences say what is true and always fit, with their source.
func TestOrderLimitSentences(t *testing.T) {
	for _, c := range []struct {
		component, from, to string
		parts               []string
	}{
		{"pkg:github/ceph/ceph", "17.2.7", "18.2.0", []string{"18.2.0 was published before 17.2.7", "2023-08-07, 2023-10-30", "latest 18.2 release"}},
		{"pkg:github/cilium/cilium", "1.18.6", "1.19.0", []string{"this program's bound", "upstream names no number"}},
		{"pkg:github/mariadb-operator/mariadb-operator", "0.38.1", "25.0.0", []string{"25.0.0 is not in this program's list of releases"}},
		{"pkg:github/mariadb-operator/mariadb-operator", "25.8.4", "25.10.4", []string{"no skipping below 26.0.0"}},
		{"pkg:github/goharbor/harbor", "2.11.2", "2.15.2", []string{"upstream's steps to 2.15 start at 2.12.0"}},
	} {
		why, broken := UpgradeOrderLimit(c.component, c.from, c.to)
		for _, part := range append(c.parts, "; source: https://github.com/") {
			if !broken || !strings.Contains(why, part) {
				t.Errorf("%s %s -> %s: missing %q: %s", c.component, c.from, c.to, part, why)
			}
		}
	}
	why, broken := packagedOrderLimits.chartHop("pkg:github/cilium/cilium")
	if !broken || !strings.Contains(why, "a chart hop cannot be checked") || strings.Contains(why, "X.Y.Z") {
		t.Errorf("chart hop: %t %s", broken, why)
	}
	if _, broken := packagedOrderLimits.chartHop("pkg:github/example/unlisted"); broken {
		t.Error("chart hop of an unlisted component")
	}
}

// A list or an entry this program cannot interpret never lets a pair pass.
func TestOrderLimitUnknownFormsFailClosed(t *testing.T) {
	const good = `{"basis":"upstream","component":"pkg:github/a/b","targetLine":"2.0","minimumSource":"1.5.0","citations":[{"url":"https://github.com/a/b","line":1}]}`
	list := func(entry string) []byte {
		return []byte(`{"schema":"` + orderLimitSchema + `","floors":[` + entry + `]}`)
	}
	if why, broken := parseOrderLimits(list(good)).check("pkg:github/a/b", "1.5.0", "2.0.0"); broken {
		t.Fatalf("control: %s", why)
	}
	for name, raw := range map[string][]byte{
		"unknown kind":    list(strings.Replace(good, `{`, `{"kind":"new-kind",`, 1)),
		"empty kind":      list(strings.Replace(good, `{`, `{"kind":"",`, 1)),
		"unknown key":     list(strings.Replace(good, `{`, `{"exceptFrom":"1.0.0",`, 1)),
		"bad minimum":     list(strings.Replace(good, `"1.5.0"`, `"1.5"`, 1)),
		"no target":       list(strings.Replace(good, `"targetLine":"2.0",`, ``, 1)),
		"unknown basis":   list(strings.Replace(good, `"upstream"`, `"guess"`, 1)),
		"no citation":     list(strings.Replace(good, `[{"url":"https://github.com/a/b","line":1}]`, `[]`, 1)),
		"no component":    list(strings.Replace(good, `"component":"pkg:github/a/b",`, ``, 1)),
		"wrong schema":    []byte(`{"schema":"other","floors":[` + good + `]}`),
		"no floors":       list(``),
		"not a document":  []byte(`[]`),
		"empty":           nil,
		"bad no-skip":     list(`{"component":"pkg:github/a/b","kind":"no-skip","blockedBelow":"3.0.0","releases":["x","y"],"citations":[{"url":"u","line":1}]}`),
		"bad order dates": list(`{"component":"pkg:github/a/b","kind":"release-order","releases":{"1.5.0":"","2.0.0":""},"citations":[{"url":"u","line":1}]}`),
	} {
		if _, broken := parseOrderLimits(raw).check("pkg:github/a/b", "1.5.0", "2.0.0"); !broken {
			t.Errorf("%s: the pair was let through", name)
		}
	}
}

// The limit only ever turns a PASS into UNKNOWN.
func TestOrderLimitOnlyWithholdsPass(t *testing.T) {
	const component = "pkg:github/ceph/ceph"
	input := inputDocument{
		Current:  inputSide{Components: []inputComponent{{Component: component, Version: "15.2.17"}}},
		Proposed: inputSide{Components: []inputComponent{{Component: component, Version: "20.2.4"}}},
	}
	for _, status := range []string{"BLOCKED", "UNKNOWN", StatusNotice, StatusUnsupported, StatusNoKnownIssue} {
		claim := Claim{Status: status, ReasonCode: "KEPT"}
		if got := withholdPass(input, packagedOrderLimits, component, claim); got.Status != status || got.ReasonCode != "KEPT" {
			t.Errorf("%s became %s %s", status, got.Status, got.ReasonCode)
		}
	}
	got := withholdPass(input, packagedOrderLimits, component, Claim{Status: "PASS"})
	if got.Status != "UNKNOWN" || got.ReasonCode != orderLimitReason {
		t.Errorf("PASS became %s %s", got.Status, got.ReasonCode)
	}
}
