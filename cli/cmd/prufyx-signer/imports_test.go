// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// Everything the signer is built from runs beside the signing keys. The lists
// below are the whole of it outside the standard library, and everything the two
// packages of this module import. A new import, or a new embedded file, fails
// here and is a change of a gate path.

// wantDirect is what the two packages of this module import.
var wantDirect = []string{
	"github.com/prufyx/prufyx/cli/cmd/prufyx-signer: bytes crypto/ed25519 encoding/json errors flag fmt github.com/prufyx/prufyx/cli/internal/maintainer/tufrole github.com/secure-systems-lab/go-securesystemslib/cjson github.com/theupdateframework/go-tuf/v2/metadata io io/fs os path/filepath regexp slices strconv time",
	"github.com/prufyx/prufyx/cli/internal/maintainer/tufrole: bytes crypto/ed25519 crypto/sha256 crypto/x509 encoding/hex encoding/pem errors github.com/secure-systems-lab/go-securesystemslib/cjson github.com/secure-systems-lab/go-securesystemslib/encrypted github.com/theupdateframework/go-tuf/v2/metadata regexp strings time",
}

// wantClosure is every package outside the standard library, with its embedded
// files.
const wantClosure = `
github.com/google/go-containerregistry/pkg/name
github.com/opencontainers/go-digest
github.com/prufyx/prufyx/cli/cmd/prufyx-signer
github.com/prufyx/prufyx/cli/internal/maintainer/tufrole
github.com/secure-systems-lab/go-securesystemslib/cjson
github.com/secure-systems-lab/go-securesystemslib/encrypted
github.com/sigstore/protobuf-specs/gen/pb-go/common/v1
github.com/sigstore/sigstore/pkg/cryptoutils
github.com/sigstore/sigstore/pkg/signature
github.com/sigstore/sigstore/pkg/signature/options
github.com/sigstore/sigstore/pkg/signature/payload
github.com/theupdateframework/go-tuf/v2/metadata
golang.org/x/crypto/internal/alias
golang.org/x/crypto/internal/poly1305
golang.org/x/crypto/nacl/secretbox
golang.org/x/crypto/pbkdf2
golang.org/x/crypto/salsa20/salsa
golang.org/x/crypto/scrypt
golang.org/x/sys/unix
golang.org/x/term
google.golang.org/genproto/googleapis/api
google.golang.org/genproto/googleapis/api/annotations
google.golang.org/protobuf/encoding/protowire
google.golang.org/protobuf/encoding/prototext
google.golang.org/protobuf/internal/descfmt
google.golang.org/protobuf/internal/descopts
google.golang.org/protobuf/internal/detrand
google.golang.org/protobuf/internal/editiondefaults editions_defaults.binpb
google.golang.org/protobuf/internal/encoding/defval
google.golang.org/protobuf/internal/encoding/messageset
google.golang.org/protobuf/internal/encoding/tag
google.golang.org/protobuf/internal/encoding/text
google.golang.org/protobuf/internal/errors
google.golang.org/protobuf/internal/filedesc
google.golang.org/protobuf/internal/filetype
google.golang.org/protobuf/internal/flags
google.golang.org/protobuf/internal/genid
google.golang.org/protobuf/internal/impl
google.golang.org/protobuf/internal/order
google.golang.org/protobuf/internal/pragma
google.golang.org/protobuf/internal/protolazy
google.golang.org/protobuf/internal/set
google.golang.org/protobuf/internal/strs
google.golang.org/protobuf/internal/version
google.golang.org/protobuf/proto
google.golang.org/protobuf/reflect/protoreflect
google.golang.org/protobuf/reflect/protoregistry
google.golang.org/protobuf/runtime/protoiface
google.golang.org/protobuf/runtime/protoimpl
google.golang.org/protobuf/types/descriptorpb
google.golang.org/protobuf/types/known/durationpb
google.golang.org/protobuf/types/known/timestamppb
`

// goList lists for the platform the signer runs on.
func goList(t *testing.T, args ...string) []string {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list"}, args...)...)
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	var lines []string
	for _, line := range strings.Split(string(out), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	slices.Sort(lines)
	return lines
}

func difference(t *testing.T, got, want []string) {
	t.Helper()
	for _, line := range got {
		if !slices.Contains(want, line) {
			t.Errorf("new beside the keys: %s", line)
		}
	}
	for _, line := range want {
		if !slices.Contains(got, line) {
			t.Errorf("listed but not built: %s", line)
		}
	}
	if !t.Failed() && len(got) != len(want) {
		t.Errorf("%d entries, want %d", len(got), len(want))
	}
}

func TestSignerImportsAreCounted(t *testing.T) {
	want := strings.Split(strings.TrimSpace(wantClosure), "\n")
	got := goList(t, "-deps", "-f", `{{if not .Standard}}{{.ImportPath}}{{range .EmbedFiles}} {{.}}{{end}}{{end}}`, ".")
	difference(t, got, want)
}

func TestSignerDirectImportsAreCounted(t *testing.T) {
	got := goList(t, "-f", `{{.ImportPath}}:{{range .Imports}} {{.}}{{end}}`, ".", "../../internal/maintainer/tufrole")
	difference(t, got, wantDirect)
}
