// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import "testing"

// Only the list of a webhook configuration is no secret.
func TestWebhooksIsSpared(t *testing.T) {
	shown := func(was, is any) string {
		c := &comparison{}
		return c.shownValues("webhooks", map[string]any{"webhooks": was}, map[string]any{"webhooks": is})
	}
	list := func(policy string) []any { return []any{map[string]any{"name": "a", "failurePolicy": policy}} }
	if shown(list("Ignore"), list("Fail")) == "" {
		t.Error("the list of a webhook configuration is hidden")
	}
	for name, sides := range map[string][2]any{
		"a text":          {"one", "two"},
		"a list of texts": {[]any{"one"}, []any{"two"}},
		"a map":           {map[string]any{"a": "one"}, map[string]any{"a": "two"}},
		"one side a text": {list("Fail"), "two"},
	} {
		if got := shown(sides[0], sides[1]); got != "" {
			t.Errorf("%s under webhooks is shown: %s", name, got)
		}
	}
}
