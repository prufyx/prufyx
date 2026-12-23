// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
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

// verifyMemo holds what one Verify call has already done on bytes it has seen:
// the coverage reports by a hash of their inputs, and the pack bytes that
// passed the shared strict check by a hash of the bytes. Keys are content,
// never paths, and only successes are kept. Verify makes one on its own copy
// of the options and it is dropped with the call. A nil memo counts and keeps
// nothing: every caller outside Verify computes and checks in full. Only
// Verify's own goroutine uses it.
type verifyMemo struct {
	// packs holds one kind of check only: lineattest.CheckPack. Another kind
	// of check needs its own map.
	packs   map[[sha256.Size]byte]lineattest.CheckedPack
	reports map[[sha256.Size]byte]computedReport
	probe   func(work string)
}

// computedReport is a report and its evaluation time. Its readers share the
// report's slices and must not change them.
type computedReport struct {
	report coveragereport.Report
	now    time.Time
}

func newVerifyMemo(probe func(work string)) *verifyMemo {
	return &verifyMemo{packs: map[[sha256.Size]byte]lineattest.CheckedPack{}, reports: map[[sha256.Size]byte]computedReport{}, probe: probe}
}

func (m *verifyMemo) note(work string) {
	if m != nil && m.probe != nil {
		m.probe(work)
	}
}

// checkPack is lineattest.CheckPack, run once for bytes that pass it.
func (m *verifyMemo) checkPack(raw []byte) (lineattest.CheckedPack, error) {
	key := sha256.Sum256(raw)
	if checked, ok := m.packs[key]; ok {
		return checked, nil
	}
	m.note(workPackCheck)
	checked, err := lineattest.CheckPack(raw)
	if err != nil {
		return lineattest.CheckedPack{}, err
	}
	m.packs[key] = checked
	return checked, nil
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

// readFailed reports whether any input could not be read. Such inputs have no
// bytes of their own, so they are never looked up.
func (in *reportInputs) readFailed() bool {
	return errors.Join(in.packErr, in.inventoryErr, in.communityErr, in.additionsErr, in.targetsErr, in.changelogErr, in.tableErr) != nil
}

// report returns the coverage report of in, computed once for inputs that
// yield one, with the inventory bytes of this read.
func (m *verifyMemo) report(in *reportInputs) (coveragereport.Report, []byte, time.Time, error) {
	var key [sha256.Size]byte
	keyed := m != nil && !in.readFailed()
	if keyed {
		key = in.key()
		if got, ok := m.reports[key]; ok {
			return got.report, in.inventory, got.now, nil
		}
	}
	m.note(workReport)
	report, now, err := in.compute()
	if err != nil {
		return coveragereport.Report{}, nil, time.Time{}, err
	}
	if keyed {
		m.reports[key] = computedReport{report: report, now: now}
	}
	return report, in.inventory, now, nil
}
