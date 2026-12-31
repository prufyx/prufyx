// SPDX-License-Identifier: AGPL-3.0-only

package main

import "time"

// clock is the one time source of the signer. It takes no flag and no
// environment variable. The byte equality test of knowledgerelease replaces this
// file in its own build (go build -overlay) to sign at its fixed instant.
func clock() time.Time { return time.Now().UTC() }
