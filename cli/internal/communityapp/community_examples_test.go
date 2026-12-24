// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestCommunityExampleRunsNativeSyntheticCNCFJourneys(t *testing.T) {
	t.Parallel()

	if _, err := (runtime{}).runEtcdExample(); err != nil {
		t.Fatalf("direct etcd example: %v", err)
	}
	for _, example := range []string{"cncf-coredns-latest", "cncf-envoy-latest", "cncf-etcd", "cncf-kyverno-latest", "cncf-nats-latest", "cncf-opa-latest", "cncf-opentelemetry", "cncf-rook-latest", "knowledge-cert-manager", "knowledge-cncf", "project-ceph-latest"} {
		t.Run(example, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := Run(context.Background(), floorNowArgs([]string{"community-preview", "example", example}), &stdout, &stderr, "test")
			if code != ExitOK || stderr.Len() != 0 {
				t.Fatalf("code=%d stderr=%q output=%s", code, stderr.String(), stdout.String())
			}
			if strings.Contains(stdout.String(), "synthetic-private-node") || !json.Valid(stdout.Bytes()) {
				t.Fatalf("private example data crossed output: %s", stdout.String())
			}
			var envelope struct {
				Data communityExampleResult `json:"data"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &envelope); err != nil {
				t.Fatal(err)
			}
			if envelope.Data.Example != example || envelope.Data.Aggregate != "UNKNOWN" || envelope.Data.NetworkUsed || envelope.Data.ClusterUsed || envelope.Data.PrivateRetained || envelope.Data.RuntimeObserved || envelope.Data.ProcessExecuted || !envelope.Data.ScopedClaimOnly {
				t.Fatalf("result=%#v", envelope.Data)
			}
			needsClean := example == "cncf-coredns-latest" || example == "cncf-envoy-latest" || example == "cncf-etcd" || example == "cncf-kyverno-latest" || example == "cncf-nats-latest" || example == "cncf-opa-latest" || example == "cncf-opentelemetry" || example == "cncf-rook-latest" || example == "project-ceph-latest"
			wantClean, wantBlocked := ExitOK, ExitBlocked
			if example == "cncf-kyverno-latest" {
				// Every Kyverno rule is withdrawn: each witness of each origin
				// answers UNKNOWN and exits 11.
				wantClean, wantBlocked = ExitUnknown, ExitUnknown
				wantByOrigin := map[string]int{}
				for _, from := range []string{"1.14.5", "1.15.3", "1.16.4", "1.17.2", "1.18.2"} {
					wantByOrigin[from] = ExitUnknown
				}
				if !reflect.DeepEqual(envelope.Data.CleanExitsByOrigin, wantByOrigin) {
					t.Fatalf("clean exits by origin %v, want %v", envelope.Data.CleanExitsByOrigin, wantByOrigin)
				}
			} else if example == "project-ceph-latest" {
				// 20.2 is one step from 18.2 or later only.
				wantByOrigin := map[string]int{"19.2.6": ExitOK, "18.2.8": ExitOK, "17.2.9": ExitUnknown, "16.2.15": ExitUnknown, "15.2.17": ExitUnknown}
				if !reflect.DeepEqual(envelope.Data.CleanExitsByOrigin, wantByOrigin) {
					t.Fatalf("clean exits by origin %v, want %v", envelope.Data.CleanExitsByOrigin, wantByOrigin)
				}
			} else if envelope.Data.CleanExitsByOrigin != nil {
				t.Fatalf("clean exits by origin on %s: %v", example, envelope.Data.CleanExitsByOrigin)
			}
			if envelope.Data.BlockedExit != wantBlocked || envelope.Data.UnknownExit != ExitUnknown || (needsClean && envelope.Data.CleanExit != wantClean) {
				t.Fatalf("exit result=%#v", envelope.Data)
			}
		})
	}
}

func TestCommunityExampleRejectsUnknownName(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	if code := Run(context.Background(), floorNowArgs([]string{"community-preview", "example", "unknown"}), &stdout, &stderr, "test"); code != ExitUsage || stdout.Len() != 0 || stderr.Len() == 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}
