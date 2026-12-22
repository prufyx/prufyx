// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package botsigner

import "errors"

// Harden refuses on a platform where it cannot be done; the helper is built
// for Linux hosts and never starts elsewhere.
func Harden() error { return errors.New("hardening is not available on this platform") }

// NoNewPrivs refuses for the same reason.
func NoNewPrivs() error { return errors.New("no_new_privs is not available on this platform") }
