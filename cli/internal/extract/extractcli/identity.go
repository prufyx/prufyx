// SPDX-License-Identifier: AGPL-3.0-only

package extractcli

import (
	"fmt"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/chartrun"
)

// Identity is the extractor identity a Derive of ex records, computed from
// the source embedded in this binary alone, with no upstream read. It selects
// the framework as Derive does.
func Identity(ex extract.Extractor) (constraintengine.Extractor, error) {
	var files []extract.CodeFile
	var err error
	if cx, ok := chartrun.Unwrap(ex); ok {
		files, err = chartrun.CodeFiles(cx)
	} else {
		src, ok := ex.(extract.CodeSource)
		if !ok {
			return constraintengine.Extractor{}, fmt.Errorf("extractor %s does not expose its source for the code digest", ex.ID())
		}
		dir, own := src.SourceFiles()
		files, err = extract.CodeFiles(extract.FrameworkSource(), extract.SourceSet{Dir: dir, Files: own})
	}
	if err != nil {
		return constraintengine.Extractor{}, err
	}
	return constraintengine.Extractor{ID: ex.ID(), Version: ex.Version(), CodeDigest: extract.CodeDigest(files)}, nil
}
