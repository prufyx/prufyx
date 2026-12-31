// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import "path"

// The code the gate is built from: every package of this module in the import
// closure of the gate binary (cli/cmd/prufyx-maintainer) and of the onboarding
// signer (cli/cmd/prufyx-bot-signer). A change of their code changes the next
// gate or what the signer signs, so it is a gate change. Their data files are
// not on the list: a data change is judged by the gate itself.
// TestGateBuildDirsCoverTheGateBinary computes the closure from the imports and
// fails when this list misses a package or names one that is not in it.
var gateBuildDirs = []string{
	"cli/cmd/prufyx-bot-signer",
	"cli/cmd/prufyx-maintainer",
	"cli/internal/buildidentity",
	"cli/internal/chartidentity",
	"cli/internal/checkroutemetadata",
	"cli/internal/cloudeventsstructuredjson",
	"cli/internal/cncfcheck",
	"cli/internal/consensus",
	"cli/internal/constraintengine",
	"cli/internal/currentbundle",
	"cli/internal/customresources",
	"cli/internal/distribution",
	"cli/internal/extract",
	"cli/internal/extract/changelogattest",
	"cli/internal/extract/changelogcli",
	"cli/internal/extract/changelogentries",
	"cli/internal/extract/chartapisurface",
	"cli/internal/extract/chartrun",
	"cli/internal/extract/crdschema",
	"cli/internal/extract/crdversions",
	"cli/internal/extract/extractcli",
	"cli/internal/extract/extractpack",
	"cli/internal/extract/helmvalues",
	"cli/internal/extract/inventory",
	"cli/internal/extract/k8sfeaturegates",
	"cli/internal/extract/k8sservedapis",
	"cli/internal/extract/membercode",
	"cli/internal/extract/safefs",
	"cli/internal/helmvaluespath",
	"cli/internal/imageidentity",
	"cli/internal/k8sremovals",
	"cli/internal/k8sversion",
	"cli/internal/knowledge",
	"cli/internal/knowledgeage",
	"cli/internal/lineattest",
	"cli/internal/maintainer/botsigner",
	"cli/internal/maintainer/chartversions",
	"cli/internal/maintainer/contribution",
	"cli/internal/maintainer/corpusattest",
	"cli/internal/maintainer/coveragereport",
	"cli/internal/maintainer/coveragescorecard",
	"cli/internal/maintainer/docstables",
	"cli/internal/maintainer/evidencereattest",
	"cli/internal/maintainer/evidencerepin",
	"cli/internal/maintainer/factorymirror",
	"cli/internal/maintainer/gitread",
	"cli/internal/maintainer/k8sdeclared",
	"cli/internal/maintainer/knowledgeexport",
	"cli/internal/maintainer/knowledgegate",
	"cli/internal/maintainer/knowledgepack",
	"cli/internal/maintainer/knowledgepacket",
	"cli/internal/maintainer/knowledgepinguard",
	"cli/internal/maintainer/knowledgepublish",
	"cli/internal/maintainer/knowledgerelease",
	"cli/internal/maintainer/knowledgesign",
	"cli/internal/maintainer/knowledgetargets",
	"cli/internal/maintainer/latestrelease",
	"cli/internal/maintainer/localkind",
	"cli/internal/maintainer/onboardbundle",
	"cli/internal/maintainer/projectonboarding",
	"cli/internal/maintainer/providerexcerpt",
	"cli/internal/maintainer/qareport",
	"cli/internal/maintainer/rangepropose",
	"cli/internal/maintainer/releasedocs",
	"cli/internal/maintainer/releasefreshness",
	"cli/internal/maintainer/releasegate",
	"cli/internal/maintainer/releasehelpers",
	"cli/internal/maintainer/releasenotes",
	"cli/internal/maintainer/releasesign",
	"cli/internal/maintainer/releaseworkflow",
	"cli/internal/maintainer/repinbaselines",
	"cli/internal/maintainer/reviewrecord",
	"cli/internal/maintainer/rulecheck",
	"cli/internal/maintainer/sourcecapture",
	"cli/internal/maintainer/sourcecorpus",
	"cli/internal/maintainer/stagingreceipt",
	"cli/internal/maintainer/supportinventory",
	"cli/internal/maintainer/targetdraft",
	"cli/internal/maintainer/targetguard",
	"cli/internal/maintainer/treefs",
	"cli/internal/noreplace",
	"cli/internal/observation",
	"cli/internal/pathset",
	"cli/internal/projectcheck",
	"cli/internal/projectprepare",
	"cli/internal/servedapis",
	"cli/internal/servedlists",
	"cli/internal/spiffex509svid",
	"cli/internal/strictjson",
	"cli/internal/supersedepred",
	"cli/internal/tikvgcpv2",
	"cli/internal/upgradepath",
	"cli/internal/validation",
}

var gateBuildDirSet = func() map[string]bool {
	m := map[string]bool{}
	for _, d := range gateBuildDirs {
		m[d] = true
	}
	return m
}()

// gateBuildExt are the file endings the Go toolchain compiles or links into a
// package.
var gateBuildExt = map[string]bool{
	".go": true, ".s": true, ".S": true, ".sx": true, ".c": true, ".h": true, ".hh": true, ".hpp": true, ".hxx": true,
	".cc": true, ".cpp": true, ".cxx": true, ".m": true, ".f": true, ".F": true, ".for": true, ".f90": true,
	".swig": true, ".swigcxx": true, ".syso": true,
}

// gateBuildFile reports whether rel is code the gate is built from. Test files
// are not built into the binary.
func gateBuildFile(rel string) bool {
	if !gateBuildDirSet[path.Dir(rel)] || !gateBuildExt[path.Ext(rel)] {
		return false
	}
	name := path.Base(rel)
	return len(name) < len("_test.go") || name[len(name)-len("_test.go"):] != "_test.go"
}
