// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

const pinRepo = "github.com/fixture/fixture"

var zeros = strings.Repeat("0", 64)

func manifestSum(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func pinRelease(tag string, files ...string) CRDRelease {
	return CRDRelease{Tag: tag, Commit: strings.Repeat("b", 40), Files: files}
}

// pinClaims is one crd-pair claim over two releases with the given evidence.
func pinClaims(evidence string) Claims {
	from, to := pinRelease("v1", "a.yaml"), pinRelease("v2", "a.yaml", "b.yaml")
	return Claims{Schema: ClaimsSchema, Claims: []Claim{{
		ID: "pair", Kind: KindCRDPair,
		Subject:  Subject{Project: "fixture", Repo: pinRepo, From: rawObject(from), To: rawObject(to)},
		Evidence: []byte(evidence),
	}}}
}

var goodPins = `{"manifestPins":[` +
	`{"tag":"v1","path":"a.yaml","sha256":"sha256:` + zeros + `"},` +
	`{"tag":"v2","path":"a.yaml","sha256":"sha256:` + zeros + `"},` +
	`{"tag":"v2","path":"b.yaml","sha256":"sha256:` + zeros + `"}]}`

func TestManifestPinsAcceptsOnePinPerCitedFile(t *testing.T) {
	if _, err := pinClaims(goodPins).ManifestPins(); err != nil {
		t.Fatalf("complete pins refused: %v", err)
	}
}

func TestManifestPinsRefusesWhatIsNotExact(t *testing.T) {
	pin := func(tag, path, sum string) string {
		return `{"tag":"` + tag + `","path":"` + path + `","sha256":"` + sum + `"}`
	}
	ok := "sha256:" + zeros
	all := pin("v1", "a.yaml", ok) + "," + pin("v2", "a.yaml", ok) + "," + pin("v2", "b.yaml", ok)
	for name, ev := range map[string]string{
		"no evidence":        ``,
		"null":               `null`,
		"no pins":            `{}`,
		"empty list":         `{"manifestPins":[]}`,
		"not an object":      `[]`,
		"extra member":       `{"manifestPins":[` + all + `],"source":"x"}`,
		"repeated member":    `{"manifestPins":[` + all + `],"manifestPins":[` + all + `]}`,
		"wrong case member":  `{"ManifestPins":[` + all + `]}`,
		"trailing data":      `{"manifestPins":[` + all + `]} {}`,
		"missing file":       `{"manifestPins":[` + pin("v1", "a.yaml", ok) + "," + pin("v2", "a.yaml", ok) + `]}`,
		"uncited file":       `{"manifestPins":[` + all + "," + pin("v2", "c.yaml", ok) + `]}`,
		"unknown tag":        `{"manifestPins":[` + all + "," + pin("v3", "a.yaml", ok) + `]}`,
		"repeated pair":      `{"manifestPins":[` + all + "," + pin("v1", "a.yaml", ok) + `]}`,
		"pin extra member":   `{"manifestPins":[{"tag":"v1","path":"a.yaml","sha256":"` + ok + `","x":1},` + pin("v2", "a.yaml", ok) + "," + pin("v2", "b.yaml", ok) + `]}`,
		"pin repeated field": `{"manifestPins":[{"tag":"v1","tag":"v1","path":"a.yaml","sha256":"` + ok + `"},` + pin("v2", "a.yaml", ok) + "," + pin("v2", "b.yaml", ok) + `]}`,
		"pin wrong case":     `{"manifestPins":[{"Tag":"v1","path":"a.yaml","sha256":"` + ok + `"},` + pin("v2", "a.yaml", ok) + "," + pin("v2", "b.yaml", ok) + `]}`,
		"pin missing field":  `{"manifestPins":[{"tag":"v1","path":"a.yaml"},` + pin("v2", "a.yaml", ok) + "," + pin("v2", "b.yaml", ok) + `]}`,
		"upper case digest":  `{"manifestPins":[` + pin("v1", "a.yaml", "sha256:"+strings.Repeat("A", 64)) + "," + pin("v2", "a.yaml", ok) + "," + pin("v2", "b.yaml", ok) + `]}`,
		"short digest":       `{"manifestPins":[` + pin("v1", "a.yaml", "sha256:00") + "," + pin("v2", "a.yaml", ok) + "," + pin("v2", "b.yaml", ok) + `]}`,
		"no prefix":          `{"manifestPins":[` + pin("v1", "a.yaml", zeros) + "," + pin("v2", "a.yaml", ok) + "," + pin("v2", "b.yaml", ok) + `]}`,
		"digest not string":  `{"manifestPins":[{"tag":"v1","path":"a.yaml","sha256":1},` + pin("v2", "a.yaml", ok) + "," + pin("v2", "b.yaml", ok) + `]}`,
	} {
		if _, err := pinClaims(ev).ManifestPins(); err == nil {
			t.Errorf("%s: pins accepted", name)
		}
	}
}

func TestManifestPinsRefusesTwoDigestsForOneFile(t *testing.T) {
	ok := "sha256:" + zeros
	other := "sha256:" + strings.Repeat("1", 64)
	a := pinClaims(goodPins)
	b := pinClaims(strings.Replace(goodPins, ok, other, 1))
	b.Claims[0].ID = "pair-two"
	c := Claims{Schema: ClaimsSchema, Claims: append(a.Claims, b.Claims...)}
	if _, err := c.ManifestPins(); err == nil {
		t.Fatal("two digests for one cited file accepted")
	}
}

func TestPinnedFetcherPassesTheBytesThatMatch(t *testing.T) {
	body := []byte("apiVersion: v1\nkind: ConfigMap\n")
	pins := manifestPins{{pinRepo, strings.Repeat("b", 40), "a.yaml"}: manifestSum(body)}
	fetch := pinnedFetcher(func(context.Context, string, string, string) ([]byte, error) { return body, nil }, pins)
	got, err := fetch(context.Background(), pinRepo, strings.Repeat("b", 40), "a.yaml")
	if err != nil || string(got) != string(body) {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestPinnedFetcherRefusesDifferentUnpinnedAndUnreadable(t *testing.T) {
	body := []byte("apiVersion: v1\nkind: ConfigMap\n")
	commit := strings.Repeat("b", 40)
	pins := manifestPins{{pinRepo, commit, "a.yaml"}: manifestSum(body)}
	for name, c := range map[string]struct {
		path string
		data []byte
		err  error
	}{
		"different digest": {"a.yaml", append([]byte("# x\n"), body...), nil},
		"no pin":           {"other.yaml", body, nil},
		"unreadable":       {"a.yaml", nil, context.DeadlineExceeded},
	} {
		inner := func(context.Context, string, string, string) ([]byte, error) { return c.data, c.err }
		got, err := pinnedFetcher(inner, pins)(context.Background(), pinRepo, commit, c.path)
		if err == nil || got != nil {
			t.Errorf("%s: got %q, %v", name, got, err)
		}
	}
}

func TestPinMismatchRefusesTheReleaseBeforeAnyClusterWork(t *testing.T) {
	body := gadget(true, false)
	rel := pinRelease("v1", "a.yaml")
	pins := manifestPins{{pinRepo, rel.Commit, "a.yaml"}: "sha256:" + zeros}
	fetch := pinnedFetcher(func(context.Context, string, string, string) ([]byte, error) { return body, nil }, pins)
	if _, _, _, err := releaseManifest(context.Background(), fetch, pinRepo, rel); err == nil {
		t.Fatal("release read although the file differs from its pin")
	}
	pins[manifestKey{pinRepo, rel.Commit, "a.yaml"}] = manifestSum(body)
	_, _, files, err := releaseManifest(context.Background(), fetch, pinRepo, rel)
	if err != nil || len(files) != 1 || files[0].SHA256 != manifestSum(body) {
		t.Fatalf("files %+v, err %v", files, err)
	}
}
