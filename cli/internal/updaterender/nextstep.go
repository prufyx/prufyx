// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import "strings"

const (
	stepByHand   = "check this change by hand, or render both versions yourself and give them to prufyx compare"
	stepOneStep  = "make the change one request per version step, with nothing else in the files the render reads"
	stepPlain    = "write the value as plain YAML with a plain name or version, then run again"
	stepBothSide = "render both versions with your own tool and settings and give them to prufyx compare"
)

var nextSteps = map[string]string{
	ReasonNoVersion:  "compare what you apply before and after the change with prufyx compare",
	reasonSteps:      stepOneStep,
	reasonMore:       stepOneStep,
	reasonNotAStep:   stepBothSide,
	reasonBase:       "make each file the step needs a regular text file of the repository, then run again",
	reasonYAML:       stepPlain,
	reasonVersion:    "pin an exact version X.Y.Z, then run again",
	reasonChartName:  stepPlain,
	reasonRelease:    "set a release name of lower case letters, digits, dots and dashes, then run again",
	reasonNamespace:  "set a namespace of lower case letters, digits and dashes, then run again",
	reasonHTTPS:      "name the chart repository by a plain https address, or give your own two renders to prufyx compare",
	reasonPrivate:    stepBothSide,
	reasonRepository: "declare the HelmRepository exactly once in the repository, then run again",
	reasonCluster:    stepBothSide,
	reasonSubstitute: stepBothSide,
	reasonPost:       "render both versions with your post renderer and give them to prufyx compare",
	reasonChartFiles: stepBothSide,
	reasonValuesFile: "give the repository-url and branch under which the source names this repository, or give your own two renders to prufyx compare",
	reasonParameters: stepBothSide,
	reasonSourceKind: stepBothSide,
	reasonOff:        stepBothSide,
	reasonImport:     stepBothSide,
	reasonGlobal:     "set each global value once, or give your own two renders to prufyx compare",
	reasonDigest:     "compare the two images that the digests pin by hand",
	reasonList:       stepBothSide,
	reasonTag:        stepPlain,
	reasonImage:      "write the image as repository:tag with only the tag changed, then run again",
	reasonTarget:     "declare the target with to (flag --to kubernetes=X.Y.Z) or in the configuration file",
	reasonCurrent:    "declare with from (flag --from kubernetes=X.Y.Z) a version that is not after the target",
	reasonDistro:     "set distribution to official_upstream or custom_build",
	reasonConfig:     "add the configuration file to the repository before the change, and name it by a relative path",
	reasonBuilt:      "build both versions with your own tool and give the results to prufyx compare",
	reasonKustomize:  "build both versions with your own kustomize settings and give the results to prufyx compare",
	reasonNotBuilt:   "name the file in the kustomization of its folder, or give your own two builds to prufyx compare",
	reasonOCI:        "render both versions with your own registry access and give them to prufyx compare",
	reasonShared:     "render each release that uses the source yourself and give the renders to prufyx compare",
	reasonTemplate:   stepBothSide,
	reasonGenerator:  stepBothSide,
	reasonHelmfile:   stepBothSide,

	reasonPinnedTag: "render both pinned charts yourself and give the renders to prufyx compare",
	reasonBudget:    stepBothSide,
}

// NextStep is what a user does about a plan that was not made. A reason of the
// diff reader has the general step.
func NextStep(reason string) string {
	if step, ok := nextSteps[reason]; ok {
		return step
	}
	if strings.HasPrefix(reason, reasonConfigMap) {
		return stepBothSide
	}
	return stepByHand
}
