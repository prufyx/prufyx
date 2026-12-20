// SPDX-License-Identifier: AGPL-3.0-only

package attestlist

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
)

var (
	attestAnywhereRE = regexp.MustCompile(`"attest"`)
	attestLineRE     = regexp.MustCompile(`(?m)^    "attest": (true|false),$`)
	pathsLineRE      = regexp.MustCompile(`(?m)^    "paths": `)
)

// flipAttest returns the target file with attestation turned on by a
// byte-exact edit of one line: an existing `"attest": false,` line becomes
// true, or one `"attest": true,` line is added before the `"paths"` member. It
// refuses (an error, never a guess) a file whose layout it does not recognise,
// and one whose edited bytes do not decode to the same document apart from the
// attest member.
func flipAttest(raw []byte) ([]byte, error) {
	if bytes.Contains(raw, []byte("\r")) {
		return nil, errors.New("carriage return")
	}
	mentions := len(attestAnywhereRE.FindAll(raw, -1))
	exact := attestLineRE.FindAllIndex(raw, -1)
	var out []byte
	switch {
	case mentions == 1 && len(exact) == 1:
		loc := exact[0]
		line := raw[loc[0]:loc[1]]
		if !bytes.Contains(line, []byte("false")) {
			return nil, errors.New("already on")
		}
		out = append(append(append([]byte{}, raw[:loc[0]]...), []byte(`    "attest": true,`)...), raw[loc[1]:]...)
	case mentions == 0:
		locs := pathsLineRE.FindAllIndex(raw, -1)
		if len(locs) != 1 {
			return nil, errors.New("no unique paths line")
		}
		at := locs[0][0]
		out = append(append(append([]byte{}, raw[:at]...), []byte("    \"attest\": true,\n")...), raw[at:]...)
	default:
		return nil, errors.New("attest member in an unrecognised layout")
	}
	if why := onlyAttestChanged(raw, out); why != "" {
		return nil, errors.New(why)
	}
	return out, nil
}

// onlyAttestChanged says why head is not base with attest turned on, or ""
// when it is: both decode to the same document once the head's attest member
// is set back to what the base had. It is the gate's semantic compare
// (kind attest, onboarding_state.go) restated here as this tool's own check
// of its edit; the gate re-runs its own on the real head.
func onlyAttestChanged(baseRaw, headRaw []byte) string {
	var b, h map[string]any
	if json.Unmarshal(baseRaw, &b) != nil || json.Unmarshal(headRaw, &h) != nil {
		return "the target files do not decode"
	}
	ht, ok := h["target"].(map[string]any)
	if !ok {
		return "the head target file has no target"
	}
	if v, ok := ht["attest"].(bool); !ok || !v {
		return "the head target does not attest"
	}
	ht["attest"] = false
	if bt, ok := b["target"].(map[string]any); ok {
		if _, has := bt["attest"]; !has {
			delete(ht, "attest")
		}
	}
	if !reflect.DeepEqual(b, h) {
		return "more than the attest member changed"
	}
	return ""
}
