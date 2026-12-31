// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// The signer does not import the engine, so it repeats the index document. This
// holds the two field lists, their tags and their order equal by reading the
// engine's source.
func TestIndexFieldsAreTheEngines(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "..", "internal", "cncfcheck", "split.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	engine := map[string][]string{}
	ast.Inspect(file, func(node ast.Node) bool {
		spec, ok := node.(*ast.TypeSpec)
		if !ok {
			return true
		}
		if structure, ok := spec.Type.(*ast.StructType); ok {
			for _, field := range structure.Fields.List {
				if field.Tag == nil || len(field.Names) != 1 {
					continue
				}
				engine[spec.Name.Name] = append(engine[spec.Name.Name], field.Names[0].Name+" "+strings.Trim(field.Tag.Value, "`"))
			}
		}
		return true
	})
	for name, mirror := range map[string]any{"externalIndexDocument": index{}, "ExternalIndexEntry": indexEntry{}} {
		var got []string
		typ := reflect.TypeOf(mirror)
		for i := range typ.NumField() {
			got = append(got, typ.Field(i).Name+" "+string(typ.Field(i).Tag))
		}
		if !slices.Equal(got, engine[name]) {
			t.Errorf("%s: signer %v, engine %v", name, got, engine[name])
		}
	}
}
