// SPDX-License-Identifier: AGPL-3.0-only

//go:build !prufyx_synthetic_knowledge

package communityidentity

// active is the shipped list. This build holds no way to replace it.
func active() List { return shipped }
