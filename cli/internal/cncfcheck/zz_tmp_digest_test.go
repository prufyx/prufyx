package cncfcheck

import "testing"

func TestTmpRegistryDigest(t *testing.T) {
	r, err := compiledRegistry()
	if err != nil {
		t.Fatal(err)
	}
	t.Log("REGISTRY", r.Digest())
}
