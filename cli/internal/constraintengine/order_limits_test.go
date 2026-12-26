// SPDX-License-Identifier: AGPL-3.0-only

package constraintengine

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Every limit of the oracle's list is in the program's list, identical or
// stricter, and everything beyond that list is named here.
func TestOrderLimitDataCoversTheOracleList(t *testing.T) {
	// Limits upstream states that the oracle list does not hold yet, or holds
	// lower: the minimum source each must have here.
	stricter := map[string]string{"etcd-3.6": "3.5.32"}
	extra := map[string]string{
		"etcd-3.7": "3.6.11", "harbor-2.16": "2.14.0", "contour-1.24": "1.23.2",
		"ceph-19.2": "17.2.0", "ceph-18.2": "17.2.0",
	}
	floors := func(raw []byte) map[string]map[string]any {
		var document struct {
			Floors []map[string]any `json:"floors"`
		}
		if err := json.Unmarshal(raw, &document); err != nil {
			t.Fatal(err)
		}
		out := map[string]map[string]any{}
		for _, floor := range document.Floors {
			id, _ := floor["id"].(string)
			if id == "" || out[id] != nil {
				t.Fatalf("missing or repeated limit id %q", id)
			}
			out[id] = floor
		}
		return out
	}
	oracleRaw, err := os.ReadFile("../../../scripts/qa-auto/source_floors.json")
	if err != nil {
		t.Fatal(err)
	}
	oracle, program := floors(oracleRaw), floors(orderLimitData)
	for id, want := range oracle {
		got := program[id]
		if got == nil {
			t.Errorf("%s: the oracle's limit is not in the program", id)
			continue
		}
		minimum, raised := stricter[id]
		if !raised {
			if !reflect.DeepEqual(got, want) {
				t.Errorf("%s differs from the oracle's and is not listed as stricter", id)
			}
			continue
		}
		for _, key := range []string{"project", "component", "targetLine", "kind", "basis"} {
			if !reflect.DeepEqual(got[key], want[key]) {
				t.Errorf("%s: %s changed", id, key)
			}
		}
		from, okFrom := plainVersion(fmt.Sprint(want["minimumSource"]))
		to, okTo := plainVersion(fmt.Sprint(got["minimumSource"]))
		if !okFrom || !okTo || got["minimumSource"] != minimum || versionOrder(to, from) < 0 {
			t.Errorf("%s: minimum %v is not %s, at least the oracle's %v", id, got["minimumSource"], minimum, want["minimumSource"])
		}
	}
	for id := range stricter {
		if oracle[id] == nil {
			t.Errorf("%s is listed as stricter than a limit the oracle does not hold", id)
		}
	}
	for id, got := range program {
		if oracle[id] == nil && (extra[id] == "" || got["minimumSource"] != extra[id]) {
			t.Errorf("%s is beyond the oracle list and not named here", id)
		}
	}
	for id := range extra {
		if program[id] == nil || oracle[id] != nil {
			t.Errorf("%s is not an extra limit of the program", id)
		}
	}
}

// etcd: no release before 3.6.11 goes to 3.7, none before 3.5.32 to 3.6.
func TestOrderLimitEtcdFloors(t *testing.T) {
	const etcd = "pkg:github/etcd-io/etcd"
	type pair struct{ from, to, source string }
	refused := []pair{
		{"3.2.32", "3.7.1", "upgrade_3_7.md#L19"}, {"3.3.27", "3.7.1", "upgrade_3_7.md#L19"},
		{"3.4.45", "3.7.1", "upgrade_3_7.md#L19"}, {"3.5.33", "3.7.1", "upgrade_3_7.md#L19"},
		{"3.6.10", "3.7.0", "upgrade_3_7.md#L19"},
		{"3.5.31", "3.6.14", "upgrade_3_6.md#L20"}, {"3.4.45", "3.6.0", "upgrade_3_6.md#L20"},
	}
	for patch := 26; patch <= 31; patch++ {
		refused = append(refused, pair{"3.5." + strconv.Itoa(patch), "3.6.0", "upgrade_3_6.md#L20"})
	}
	for _, c := range refused {
		why, broken := UpgradeOrderLimit(etcd, c.from, c.to)
		if !broken || !strings.Contains(why, c.source) || !publicText(why) {
			t.Errorf("%s -> %s: %t %s", c.from, c.to, broken, why)
		}
	}
	for _, c := range []pair{{from: "3.5.32", to: "3.6.0"}, {from: "3.5.33", to: "3.6.14"}, {from: "3.6.11", to: "3.7.1"}, {from: "3.6.14", to: "3.7.1"}} {
		if why, broken := UpgradeOrderLimit(etcd, c.from, c.to); broken {
			t.Errorf("%s -> %s is allowed: %s", c.from, c.to, why)
		}
	}
}

// The oldest source upstream names for a step to Harbor 2.16, Contour 1.24,
// Ceph 18.2 and Ceph 19.2: nothing older reaches that line or a later one.
func TestOrderLimitLaterLineFloors(t *testing.T) {
	const (
		harbor  = "pkg:github/goharbor/harbor"
		contour = "pkg:github/projectcontour/contour"
		ceph    = "pkg:github/ceph/ceph"
	)
	for _, c := range []struct{ component, from, to, source string }{
		{harbor, "2.13.5", "2.16.0", "upgrade/_index.md#L6"},
		{harbor, "2.12.0", "2.16.0", "upgrade/_index.md#L6"},
		{harbor, "2.14.0-rc.1", "2.16.0", "upgrade/_index.md#L6"},
		{harbor, "2.13.5", "2.17.0", "upgrade/_index.md#L6"},
		{contour, "1.23.1", "1.24.0", "upgrading.md#L121"},
		{contour, "1.19.0", "1.24.0", "upgrading.md#L121"},
		{contour, "1.23.1", "1.25.0", "upgrading.md#L121"},
		{ceph, "15.2.17", "18.2.0", "reef.rst#L25"},
		{ceph, "16.2.15", "18.2.0", "reef.rst#L25"},
		{ceph, "16.2.15", "18.2.8", "reef.rst#L25"},
		{ceph, "16.2.15", "19.2.0", "squid.rst#L2219"},
		{ceph, "15.2.17", "19.2.3", "squid.rst#L2219"},
	} {
		why, broken := UpgradeOrderLimit(c.component, c.from, c.to)
		if !broken || !strings.Contains(why, c.source) || !strings.Contains(why, "upstream's steps to ") || !publicText(why) {
			t.Errorf("%s %s -> %s: %t %s", c.component, c.from, c.to, broken, why)
		}
	}
	for _, c := range []struct{ component, from, to string }{
		{harbor, "2.14.0", "2.16.0"}, {harbor, "2.15.2", "2.16.0"}, {harbor, "2.12.0", "2.15.2"},
		{contour, "1.23.2", "1.24.0"}, {contour, "1.23.1", "1.23.2"},
		{ceph, "17.2.0", "18.2.0"}, {ceph, "17.2.9", "18.2.8"}, {ceph, "17.2.7", "19.2.3"}, {ceph, "18.2.4", "19.2.3"},
	} {
		if why, broken := UpgradeOrderLimit(c.component, c.from, c.to); broken {
			t.Errorf("%s %s -> %s is allowed: %s", c.component, c.from, c.to, why)
		}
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
		{etcd, "3.5.31", "3.6.0", true}, {etcd, "3.5.32", "3.6.0", false}, {etcd, "3.5.17", "3.7.1", true},
		{ceph, "17.2.9", "21.2.0", true}, {cilium, "1.18.6", "1.20.0", true}, {cilium, "1.18.14", "1.20.0", false},
		{etcd, "3.6.0", "3.6.0-rc.1", true}, {etcd, "3.6.0-rc.1", "3.6.0", false}, {etcd, "3.6.0-rc.2", "3.6.0-rc.1", true},
		{etcd, "3.6.1", "3.6.0", true}, {etcd, "3.5.32-rc.1", "3.6.0", true}, {etcd, "3.4.1", "3.5.0", false},
		{etcd, "v3.5.32", "v3.6.0", false},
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
