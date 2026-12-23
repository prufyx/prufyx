// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"crypto/sha256"
	"encoding/binary"
	"maps"
	"slices"
	"time"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// The units of work Verify counts (Options.workProbe).
const (
	workReport    = "report"
	workPackCheck = "pack-check"
)

// verifyMemo belongs to one Verify call: Verify makes it on its own copy of
// the options and it is dropped with the call. A nil memo counts and keeps
// nothing: every caller outside Verify computes and checks in full. Only
// Verify's own goroutine uses it.
type verifyMemo struct {
	probe func(work string)
}

func newVerifyMemo(probe func(work string)) *verifyMemo {
	return &verifyMemo{probe: probe}
}

func (m *verifyMemo) note(work string) {
	if m != nil && m.probe != nil {
		m.probe(work)
	}
}

// checkPack is lineattest.CheckPack.
func (m *verifyMemo) checkPack(raw []byte) (lineattest.CheckedPack, error) {
	m.note(workPackCheck)
	return lineattest.CheckPack(raw)
}

// key hashes every input of a report, each with its length and whether it is
// there at all.
func (in *reportInputs) key() [sha256.Size]byte {
	h := sha256.New()
	add := func(raw []byte) {
		var head [9]byte
		if raw != nil {
			head[0] = 1
		}
		binary.BigEndian.PutUint64(head[1:], uint64(len(raw)))
		h.Write(head[:])
		h.Write(raw)
	}
	for _, raw := range [][]byte{in.lines, in.pack, in.inventory, in.community, in.additions, in.changelog, in.table.raw} {
		add(raw)
	}
	for _, name := range slices.Sorted(maps.Keys(in.targets)) {
		add([]byte(name))
		add(in.targets[name])
	}
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// report computes the coverage report of in.
func (m *verifyMemo) report(in *reportInputs) (coveragereport.Report, []byte, time.Time, error) {
	m.note(workReport)
	report, now, err := in.compute()
	if err != nil {
		return coveragereport.Report{}, nil, time.Time{}, err
	}
	return report, in.inventory, now, nil
}
