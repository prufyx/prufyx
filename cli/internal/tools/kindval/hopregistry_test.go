// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"strings"
	"testing"
)

// Rows of the run registry (see the format in hopverify_test.go). Every row
// starts from a registry that admits, changes one thing, and expects one REFUSE
// line with the closed code of that thing. The registry is checked as a whole
// before any run is looked up in it, so a registry that is wrong in itself is
// refused whatever the runs are.

func TestHopVerifyRegistryRows(t *testing.T) {
	other := strings.Repeat("7", 64)
	rows := []struct {
		name, want string
		f          func(r *hvReg)
	}{
		{"digest not listed", "run-not-registered", func(r *hvReg) { r.Entries[1].Runs = []string{other} }},
		{"digest listed twice in one entry", "run-registered-twice", func(r *hvReg) { r.Entries[0].Runs = append(r.Entries[0].Runs, r.Entries[0].Runs[0]) }},
		{"digest listed under two entries", "run-registered-twice", func(r *hvReg) { r.Entries[1].Runs = append(r.Entries[1].Runs, r.Entries[0].Runs[0]) }},
		{"two aliases one instance", "instance-shared", func(r *hvReg) { r.Entries[1].Instance = r.Entries[0].Instance }},
		{"one alias two instances", "alias-has-two-instances", func(r *hvReg) { r.Entries[1].Alias = r.Entries[0].Alias }},
		{"alias equals its instance identifier", "alias-equals-text", func(r *hvReg) { r.Entries[0].Instance = r.Entries[0].Alias }},
		{"alias equals another entry's instance identifier", "alias-equals-text", func(r *hvReg) { r.Entries[0].Instance = r.Entries[1].Alias }},
		{"alias equals another entry's alias", "alias-equals-text", func(r *hvReg) {
			r.Entries = append(r.Entries, hvEntry{Alias: "runner-one", Instance: r.Entries[0].Instance, From: hvFrom, Until: hvUntil, Runs: []string{strings.Repeat("7", 64)}})
		}},
		{"instances that differ only in case", "instance-shared", func(r *hvReg) { r.Entries[1].Instance = strings.ToUpper(r.Entries[0].Instance) }},
		{"writer equals the first alias", "writer-is-alias", func(r *hvReg) { r.Writer = "runner-one" }},
		{"writer equals the second alias", "writer-is-alias", func(r *hvReg) { r.Writer = "runner-two" }},
		{"alias equals a run digest of its own entry", "alias-equals-text", func(r *hvReg) {
			d := "a" + strings.Repeat("7", 63)
			r.Entries[0].Alias, r.Entries[0].Runs = d, []string{d}
		}},
		{"writer equals an instance identifier", "writer-is-alias", func(r *hvReg) { r.Writer = r.Entries[0].Instance }},
		{"writer equals an instance identifier in other case", "writer-is-alias", func(r *hvReg) {
			r.Entries[0].Instance = "Writer-One"
			r.Writer = "writer-one"
		}},
		{"both runs under one entry", "runs-not-independent", func(r *hvReg) {
			r.Entries[0].Runs = append(r.Entries[0].Runs, r.Entries[1].Runs[0])
			r.Entries = r.Entries[:1]
		}},
		{"first run taken before its window", "taken-outside-window", func(r *hvReg) { r.Entries[0].From = "2026-12-05T13:01:00Z" }},
		{"first run taken after its window", "taken-outside-window", func(r *hvReg) { r.Entries[0].Until = "2026-12-05T12:59:00Z" }},
		{"second run taken before its window", "taken-outside-window", func(r *hvReg) { r.Entries[1].From = "2026-12-05T13:06:00Z" }},
		{"second run taken after its window", "taken-outside-window", func(r *hvReg) { r.Entries[1].Until = "2026-12-05T13:04:59Z" }},
		{"no entries", "registry-invalid", func(r *hvReg) { r.Entries = []hvEntry{} }},
		{"entry without runs", "registry-invalid", func(r *hvReg) { r.Entries[0].Runs = []string{} }},
		{"wrong schema", "registry-invalid", func(r *hvReg) { r.Schema = "prufyx.io/hop-run-registry/v2" }},
		{"no writer", "registry-invalid", func(r *hvReg) { r.Writer = "" }},
		{"writer with a capital", "registry-invalid", func(r *hvReg) { r.Writer = "Writer-one" }},
		{"alias with a capital", "registry-invalid", func(r *hvReg) { r.Entries[0].Alias = "Runner-one" }},
		{"alias that reads as a host name", "registry-invalid", func(r *hvReg) { r.Entries[0].Alias = "runner-one.example.test" }},
		{"alias that starts with a digit", "registry-invalid", func(r *hvReg) { r.Entries[0].Alias = "1runner" }},
		{"empty instance identifier", "registry-invalid", func(r *hvReg) { r.Entries[0].Instance = "" }},
		{"window start is no time", "registry-invalid", func(r *hvReg) { r.Entries[0].From = "2026-12-05 12:00:00" }},
		{"window end is no time", "registry-invalid", func(r *hvReg) { r.Entries[0].Until = "soon" }},
		{"window ends before it starts", "registry-invalid", func(r *hvReg) { r.Entries[0].From, r.Entries[0].Until = hvUntil, hvFrom }},
		{"run digest in upper case", "registry-invalid", func(r *hvReg) { r.Entries[0].Runs[0] = strings.ToUpper(r.Entries[0].Runs[0]) }},
		{"run digest too short", "registry-invalid", func(r *hvReg) { r.Entries[0].Runs[0] = r.Entries[0].Runs[0][:63] }},
		{"run named by a path", "registry-invalid", func(r *hvReg) { r.Entries[0].Runs[0] = "runs/run-a.json" }},
		{"run named by an absolute path", "registry-invalid", func(r *hvReg) { r.Entries[0].Runs[0] = "/runs/run-a.json" }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			s := newHvSetup(t)
			s.setReg(row.f)
			s.want(nil, nil, hvExitRefuse, "REFUSE "+row.want)
		})
	}
}

// The registry is read as strictly as a run file: valid UTF-8, one object, no
// unknown, repeated or case-variant member, no data after it.
func TestHopVerifyRegistryIsStrict(t *testing.T) {
	rows := []struct {
		name string
		f    func(t *testing.T, b []byte) []byte
	}{
		{"unknown member", func(t *testing.T, b []byte) []byte {
			return bytes.Replace(b, []byte("{\n"), []byte("{\n  \"extra\": 1,\n"), 1)
		}},
		{"unknown member of an entry", func(t *testing.T, b []byte) []byte {
			return hwEdit(t, b, `"alias": "runner-one"`, `"extra": 1, "alias": "runner-one"`)
		}},
		{"a path member of an entry", func(t *testing.T, b []byte) []byte {
			return hwEdit(t, b, `"alias": "runner-one"`, `"path": "runs/run-a.json", "alias": "runner-one"`)
		}},
		{"member twice", func(t *testing.T, b []byte) []byte {
			return hwEdit(t, b, `"writer": "writer-one"`, `"writer": "writer-one", "writer": "writer-one"`)
		}},
		{"member of an entry twice", func(t *testing.T, b []byte) []byte {
			return hwEdit(t, b, `"alias": "runner-one"`, `"alias": "runner-one", "alias": "runner-one"`)
		}},
		{"case variant of a member", func(t *testing.T, b []byte) []byte { return hwEdit(t, b, `"writer":`, `"Writer":`) }},
		{"both spellings of a member", func(t *testing.T, b []byte) []byte {
			return hwEdit(t, b, `"writer": "writer-one"`, `"writer": "writer-one", "Writer": "writer-one"`)
		}},
		{"non-ASCII member name", func(t *testing.T, b []byte) []byte {
			return hwEdit(t, b, `"writer": "writer-one"`, `"writer": "writer-one", "writér": "x"`)
		}},
		{"data after the object", func(t *testing.T, b []byte) []byte { return append(append([]byte{}, b...), '{', '}') }},
		{"second object after the object", func(t *testing.T, b []byte) []byte { return append(append([]byte{}, b...), b...) }},
		{"not an object", func(t *testing.T, b []byte) []byte { return []byte("[]\n") }},
		{"not json", func(t *testing.T, b []byte) []byte { return []byte("nope\n") }},
		{"empty file", func(t *testing.T, b []byte) []byte { return nil }},
		{"byte that is no UTF-8", func(t *testing.T, b []byte) []byte {
			return hwEdit(t, b, `"instance": "i-1111111111111111"`, "\"instance\": \"i-\xff1111111111111111\"")
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			s := newHvSetup(t)
			s.setRegBytes(row.f(t, s.reg))
			s.want(nil, nil, hvExitRefuse, "REFUSE registry-invalid")
		})
	}
}

// The registry fixtures are synthetic and the registry holds no name of a
// real machine: aliases are ids of the checker's pattern and are never a host
// name, an address or a path, whatever the instance identifier says.
func TestHopVerifyRegistryAliasIsNeverAHostName(t *testing.T) {
	for _, alias := range []string{"runner-one.example.test", "runner_one", "runner-one/", "runner one", "address-one.example.test"} {
		s := newHvSetup(t)
		s.setReg(func(r *hvReg) { r.Entries[0].Alias = alias })
		s.want(nil, nil, hvExitRefuse, "REFUSE registry-invalid")
	}
}
