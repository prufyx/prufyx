// SPDX-License-Identifier: AGPL-3.0-only

package fixedfields

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

func TestUnreadAnnotationPlaces(t *testing.T) {
	of := func(apiVersion, kind string) Object { return Object{APIVersion: apiVersion, Kind: kind, Name: "x"} }
	deployment, pod := of("apps/v1", "Deployment"), of("v1", "Pod")
	cronJob, claim, job := of("batch/v1", "CronJob"), of("v1", "PersistentVolumeClaim"), of("batch/v1", "Job")
	own := func(key string) place { return at("metadata", "annotations", key) }
	template := at("spec", "template", "metadata", "annotations", "checksum/secret")
	for name, tc := range map[string]struct {
		object Object
		path   place
		want   bool
	}{
		"object":          {deployment, own("checksum/config"), true},
		"pod template":    {deployment, template, true},
		"cron template":   {cronJob, at("spec", "jobTemplate", "spec", "template", "metadata", "annotations", "a"), true},
		"cron job":        {cronJob, at("spec", "jobTemplate", "metadata", "annotations", "a"), true},
		"claim":           {claim, own("a"), true},
		"job":             {job, own("a"), true},
		"job template":    {job, template, false},
		"pod":             {pod, own("a"), false},
		"storage class":   {claim, own(storageClassAnnotation), false},
		"hook":            {deployment, own("helm.sh/hook"), false},
		"argo":            {deployment, own("argocd.argoproj.io/sync-options"), false},
		"flux":            {deployment, own("kustomize.toolkit.fluxcd.io/force"), false},
		"the map":         {deployment, at("metadata", "annotations"), false},
		"below an entry":  {deployment, at("metadata", "annotations", "a", "b"), false},
		"list in a map":   {deployment, at("metadata", "annotations", "a", 0), false},
		"label":           {deployment, at("metadata", "labels", "a"), false},
		"selector":        {deployment, at("spec", "selector", "matchLabels", "a"), false},
		"claim template":  {of("apps/v1", "StatefulSet"), at("spec", "volumeClaimTemplates", 0, "metadata", "annotations", "a"), false},
		"custom template": {of("example.com/v1", "Widget"), template, false},
		"object root":     {deployment, nil, false},
	} {
		empty := intake.Document{Value: map[string]any{}}
		if got := unreadAnnotation(tc.object, tc.path, empty, empty); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	written := func(value any) intake.Document {
		return intake.Document{Value: map[string]any{"metadata": map[string]any{"annotations": map[string]any{"a": value}}}}
	}
	for name, pair := range map[string][2]any{"a map": {"x", map[string]any{"b": "c"}}, "a list": {[]any{"c"}, "x"}, "a boolean": {true, "x"}} {
		if unreadAnnotation(deployment, own("a"), written(pair[0]), written(pair[1])) {
			t.Errorf("%s is taken as free", name)
		}
	}
}
