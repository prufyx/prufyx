// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// manifestKey names one cited file: the repository, the commit of its release
// and the repository path.
type manifestKey struct{ repo, commit, path string }

// manifestPins maps every cited manifest file to the digest its claim pins.
type manifestPins map[manifestKey]string

// strictMembers reads one JSON object whose member names are exactly in
// allowed: a repeated member, another case, an unknown member, a non-object
// and data after the object are all refused.
func strictMembers(raw []byte, allowed ...string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("not an object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, _ := tok.(string)
		known := false
		for _, a := range allowed {
			known = known || a == name
		}
		if !known {
			return nil, fmt.Errorf("unknown member %q", name)
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("member %q is repeated", name)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out[name] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("data after the object")
	}
	return out, nil
}

// validDigest is sha256: and 64 lower-case hex digits, the form of a result.
func validDigest(s string) bool {
	if len(s) != 71 || s[:7] != "sha256:" {
		return false
	}
	for _, c := range s[7:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// claimPins reads the evidence of a claim: exactly the member manifestPins,
// a list of {tag, path, sha256}, one entry per (tag, path).
func claimPins(evidence []byte) (map[[2]string]string, error) {
	members, err := strictMembers(evidence, "manifestPins")
	if err != nil {
		return nil, fmt.Errorf("evidence: %v", err)
	}
	raw, ok := members["manifestPins"]
	if !ok {
		return nil, errors.New("evidence: manifestPins is missing")
	}
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil || len(list) == 0 {
		return nil, errors.New("evidence: manifestPins is not a non-empty list")
	}
	pins := map[[2]string]string{}
	for i, item := range list {
		m, err := strictMembers(item, "tag", "path", "sha256")
		if err != nil {
			return nil, fmt.Errorf("manifestPins[%d]: %v", i, err)
		}
		var v [3]string
		for j, name := range []string{"tag", "path", "sha256"} {
			if err := json.Unmarshal(m[name], &v[j]); err != nil || v[j] == "" {
				return nil, fmt.Errorf("manifestPins[%d]: %s is missing or not a string", i, name)
			}
		}
		if !validDigest(v[2]) {
			return nil, fmt.Errorf("manifestPins[%d]: sha256 is not sha256: and 64 lower-case hex digits", i)
		}
		key := [2]string{v[0], v[1]}
		if _, dup := pins[key]; dup {
			return nil, fmt.Errorf("manifestPins[%d]: tag %q path %q is pinned twice", i, v[0], v[1])
		}
		pins[key] = v[2]
	}
	return pins, nil
}

// citedReleases lists the releases a custom-resource claim cites.
func citedReleases(cl Claim) ([]CRDRelease, error) {
	s := cl.Subject
	switch cl.Kind {
	case KindCRDVersion:
		if s.Release == nil {
			return nil, errors.New("no release")
		}
		return []CRDRelease{*s.Release}, nil
	case KindCRDRemoval, KindCRDPair, KindCRDField:
		from, err := releaseSubject(s.From)
		if err != nil {
			return nil, err
		}
		to, err := releaseSubject(s.To)
		if err != nil {
			return nil, err
		}
		return []CRDRelease{from, to}, nil
	}
	return nil, nil
}

// ManifestPins collects the digests the custom-resource claims pin. Every
// file a claim cites needs exactly one pin in that claim, no pin may cite a
// file the claim does not, and two claims may not pin one file to two
// digests: anything else refuses the whole file.
func (c Claims) ManifestPins() (manifestPins, error) {
	out := manifestPins{}
	// A reviewed control is pinned by the controls file, not by its own
	// evidence: the claims file holds exactly the reviewed controls.
	controls, err := reviewedControlPins()
	if err != nil {
		return nil, err
	}
	for _, cl := range c.Claims {
		releases, err := citedReleases(cl)
		if err != nil {
			return nil, fmt.Errorf("claim %s: %v", cl.ID, err)
		}
		if releases == nil {
			continue
		}
		// A control's own evidence is ignored: checkControls (Validate)
		// guarantees the claim equals the reviewed control, so its pins
		// are those of the controls file.
		pins := controls
		isControl := cl.Control != ""
		if !isControl {
			if pins, err = claimPins(cl.Evidence); err != nil {
				return nil, fmt.Errorf("claim %s: %v", cl.ID, err)
			}
		}
		used := map[[2]string]bool{}
		for _, rel := range releases {
			for _, file := range rel.Files {
				key := [2]string{rel.Tag, file}
				sum, ok := pins[key]
				if !ok {
					return nil, fmt.Errorf("claim %s: file %q of release %q has no pin", cl.ID, file, rel.Tag)
				}
				used[key] = true
				mk := manifestKey{cl.Subject.Repo, rel.Commit, file}
				if prev, seen := out[mk]; seen && prev != sum {
					return nil, fmt.Errorf("claim %s: file %q of release %q is pinned to two digests", cl.ID, file, rel.Tag)
				}
				out[mk] = sum
			}
		}
		for key := range pins {
			if !used[key] && !isControl {
				return nil, fmt.Errorf("claim %s: pin for tag %q path %q cites no file of the claim", cl.ID, key[0], key[1])
			}
		}
	}
	return out, nil
}

// pinnedFetcher hashes the bytes it hands on, the ones the caller parses, and
// refuses a file with no pin, another digest, or that cannot be read.
func pinnedFetcher(fetch fetcher, pins manifestPins) fetcher {
	return func(ctx context.Context, repo, commit, path string) ([]byte, error) {
		want, ok := pins[manifestKey{repo, commit, path}]
		if !ok {
			return nil, errors.New("manifest file has no pin in the claims")
		}
		data, err := fetch(ctx, repo, commit, path)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		if got := "sha256:" + hex.EncodeToString(sum[:]); got != want {
			return nil, fmt.Errorf("manifest file digest %s differs from its pin %s", got, want)
		}
		return data, nil
	}
}
