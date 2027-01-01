// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"testing"

	"gopkg.in/yaml.v3"
)

// diagStrict mirrors the checks of strictValue and names the first one that
// fails, with the key path.
func diagStrict(node *yaml.Node, path string, depth int, budget *int) string {
	*budget--
	if *budget < 0 {
		return path + ": node budget"
	}
	if depth > maxDecodeDepth {
		return path + ": depth"
	}
	if node.Anchor != "" || node.Alias != nil || node.Kind == yaml.AliasNode {
		return path + ": anchor or alias"
	}
	switch node.Kind {
	case yaml.MappingNode:
		if node.ShortTag() != "!!map" || len(node.Content)%2 != 0 || len(node.Content)/2 > maxObjectMembers {
			return fmt.Sprintf("%s: mapping tag %s members %d", path, node.ShortTag(), len(node.Content)/2)
		}
		seen := map[string]bool{}
		for i := 0; i < len(node.Content); i += 2 {
			k := node.Content[i]
			if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" || k.Anchor != "" || k.Alias != nil || k.Value == "" || k.Value == "<<" {
				return fmt.Sprintf("%s: key %q line %d kind %d tag %s", path, k.Value, k.Line, k.Kind, k.ShortTag())
			}
			if seen[k.Value] {
				return fmt.Sprintf("%s: duplicate key %q line %d", path, k.Value, k.Line)
			}
			seen[k.Value] = true
			if r := diagStrict(node.Content[i+1], path+"."+k.Value, depth+1, budget); r != "" {
				return r
			}
		}
	case yaml.SequenceNode:
		if node.ShortTag() != "!!seq" || len(node.Content) > maxArrayItems {
			return fmt.Sprintf("%s: sequence tag %s items %d", path, node.ShortTag(), len(node.Content))
		}
		for i, c := range node.Content {
			if r := diagStrict(c, fmt.Sprintf("%s[%d]", path, i), depth+1, budget); r != "" {
				return r
			}
		}
	case yaml.ScalarNode:
		switch node.ShortTag() {
		case "!!str", "!!timestamp", "!!int", "!!float", "!!null":
		case "!!bool":
			switch node.Value {
			case "true", "True", "TRUE", "false", "False", "FALSE":
			default:
				return fmt.Sprintf("%s: bool spelling %q line %d", path, node.Value, node.Line)
			}
		default:
			return fmt.Sprintf("%s: scalar tag %s value %q line %d", path, node.ShortTag(), node.Value, node.Line)
		}
	default:
		return path + ": node kind"
	}
	return ""
}

func TestDecodeOneFile(t *testing.T) {
	p := os.Getenv("DECODE_ONE_FILE")
	if p == "" {
		t.Skip("DECODE_ONE_FILE not set")
	}
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("bytes=%d MaxFileBytes=%d\n", len(data), MaxFileBytes)
	_, _, derr := decodeStrict(data)
	fmt.Printf("decodeStrict err: %v\n", derr)
	_, _, _, perr := parseValues("file", data)
	fmt.Printf("parseValues err: %v\n", perr)
	info := summarize(kindData, data)
	fmt.Printf("summarize: decoded=%v kindLike=%v unread=%q legacyProblem=%q legacyNil=%v\n", info.decoded, info.kindLike, info.unread, info.legacyProblem, info.legacy == nil)
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for n := 1; ; n++ {
		var node yaml.Node
		err := dec.Decode(&node)
		if err == io.EOF {
			break
		}
		if err != nil {
			fmt.Printf("yaml.v3 decode doc %d: %v\n", n, err)
			break
		}
		fmt.Printf("doc %d kind=%d content=%d\n", n, node.Kind, len(node.Content))
		if len(node.Content) == 1 {
			budget := maxDecodeNodes
			fmt.Printf("first failing check: %q\n", diagStrict(node.Content[0], "$", 0, &budget))
		}
	}
}
