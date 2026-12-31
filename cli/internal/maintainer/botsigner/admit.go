// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// Admit checks the request and returns the frame the signing job reads, with
// the digest of its bytes. It holds no key.
func (j *Job) Admit() (frame []byte, digest string, err error) {
	return nil, "", Refusal("not built")
}
