package crdversions

import (
	"os"
	"testing"
)

func TestRealCaseTmp(t *testing.T) {
	p := "/home/spasatanasov.guest/work/schemahero-0101/config/crds/v1beta1/databases.schemahero.io_databases.yaml"
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	_, values, note, err := decodeStrictNoted(data)
	t.Logf("bytes=%d docs=%d err=%v note=%q", len(data), len(values), err, note)
	if err != nil {
		t.Fatal(err)
	}
	rec, crds, legacy, err := parseInventoryFile("config/crds/v1beta1/databases.schemahero.io_databases.yaml", data)
	t.Logf("inventory: crds=%d legacy=%d err=%v dup=%q", len(crds), len(legacy), err, rec.DuplicateKeys)
}
