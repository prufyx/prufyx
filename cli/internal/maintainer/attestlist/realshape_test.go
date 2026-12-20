package attestlist

import (
	"os"
	"path/filepath"
	"testing"
)

// realShapeTarget is the file shape of the attest-off targets in the fleet:
// one directory path with a guard, an empty exclude list, no remote, no
// channels, an optional catalog key and an optional upper bound. The slug is
// synthetic: the pool is decided by this structure, never by a project name.
func realShapeTarget(slug string, withCatalog, withMaxBefore bool) string {
	s := "{\n  \"schema\": \"prufyx.io/crd-version-target/v1\",\n  \"target\": {\n    \"project\": \"" + slug + "\",\n"
	if withCatalog {
		s += "    \"catalog\": \"community\",\n"
	}
	s += "    \"name\": \"" + slug + "\",\n" +
		"    \"repo\": \"github.com/synth/" + slug + "\",\n" +
		"    \"component\": \"pkg:github/synth/" + slug + "\",\n" +
		"    \"factProject\": \"" + slug + "\",\n" +
		"    \"tagPrefixes\": [\"\"],\n" +
		"    \"minFrom\": \"0.3\",\n"
	if withMaxBefore {
		s += "    \"maxBefore\": \"2.0.0\",\n"
	}
	s += "    \"paths\": [\n" +
		"      {\"path\": \"deploy/crd\", \"directory\": true, \"match\": \"^[^.][^/]*\\\\.ya?ml$\", \"guard\": \"(?i)crd\"}\n" +
		"    ],\n    \"exclude\": []\n  }\n}\n"
	return s
}

// The pool is structural: attest-off targets written in the real file shape,
// with or without a catalog key and with or without an upper bound, all enter
// the list as eligible, through the real target loader.
func TestRealTargetShapesEnterThePool(t *testing.T) {
	f := newFixture(t)
	f.opts.LoadTarget = nil // the real loader
	dir := filepath.Join(f.base, filepath.FromSlash(f.opts.Layout.Onboarding.TargetsDir))
	shapes := map[string]string{
		"alpha":   realShapeTarget("alpha", true, false),
		"bravo":   realShapeTarget("bravo", false, false),
		"india":   realShapeTarget("india", true, true),
		"juliet":  realShapeTarget("juliet", false, true),
		"hotel":   realShapeTarget("hotel", true, false),
		"charlie": realShapeTarget("charlie", true, false),
	}
	for slug, body := range shapes {
		if err := os.WriteFile(filepath.Join(dir, "target-"+slug+".json"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := rows(t, f.run(t))
	for slug := range shapes {
		if o := got[slug]; len(o) >= len(PrefixNotEligible) && o[:len(PrefixNotEligible)] == PrefixNotEligible {
			t.Errorf("%s: real-shape target is not in the pool: %q", slug, o)
		}
	}
}
