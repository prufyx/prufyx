// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// A refused change stays BLOCKED beside Replace=true; an object that Force=true
// creates anew is said to have no fixed field checked.
func TestCompareSyncOptions(t *testing.T) {
	switchCompare(t)
	set := func(service, options string) string {
		return "apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: db\n  namespace: shop\n" + options + "spec:\n  serviceName: " + service + "\n" +
			"  selector: {matchLabels: {app: db}}\n  template:\n    metadata: {labels: {app: db}}\n    spec:\n" +
			"      containers: [{name: db, image: \"registry.example/db:1.0.0\"}]\n"
	}
	option := func(value string) string { return "  annotations: {argocd.argoproj.io/sync-options: " + value + "}\n" }
	for name, tc := range map[string]struct {
		old, next string
		want      int
		words     bool
	}{
		"replace":           {set("one", option("Replace=true")), set("two", option("Replace=true")), ExitBlocked, false},
		"force that goes":   {set("one", option("Force=true")), set("two", ""), ExitBlocked, false},
		"force on the new":  {set("one", ""), set("two", option("Force=true")), ExitUnknown, true},
	} {
		code, out := countedRun(t, tc.old, tc.old, tc.next)
		if code != tc.want || strings.Contains(out, "fixed fields not checked") != tc.words {
			t.Errorf("%s: %d, want %d\n%s", name, code, tc.want, out)
		}
	}
}
