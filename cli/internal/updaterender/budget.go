// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import "time"

// The base tree is untrusted: a small one can ask for the same read, or for
// the same text to be written out, without end. One plan reads and writes out
// at most maxPlanBytes, within planTime, and gets no answer past either.

const (
	maxPlanBytes = 256 << 20
	planTime     = 2 * time.Minute
	// workUnit is charged for a step that reads nothing new.
	workUnit     = 64
	reasonBudget = "the repository is too large or too repetitive to plan within the bounds"
)

// spend charges n bytes against the bounds of the plan. Once over, it stays so.
func (p *planner) spend(n int) error {
	p.spent += n + 1
	if p.over || p.spent > maxPlanBytes || time.Now().After(p.until) {
		p.over = true
		return unknown(reasonBudget)
	}
	return nil
}
