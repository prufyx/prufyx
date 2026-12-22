// SPDX-License-Identifier: AGPL-3.0-only

// Command kindval checks Prufyx's Kubernetes knowledge against real API
// servers (kind clusters). It never creates a cluster itself:
// scripts/kind-val.sh creates one cluster per release line and calls the
// subcommands against it. The evaluation is offline; only snapshot,
// verdicts, crd and hop talk to a cluster, crd fetches manifests from GitHub
// and hop fetches chart packages from public repositories.
//
//	kindval claims   --lines 1.30,1.31 [--crd FILE] [--schema v1|v2|v4] --out FILE
//	kindval snapshot --kubeconfig FILE --line L --image REF --out FILE
//	kindval verdicts --kubeconfig FILE --line L --dir DIR --out FILE [--claims FILE] [--prufyx BIN --from-version X --to-version Y]
//	kindval crd      --kubeconfig FILE --line L --image REF --claims FILE --out FILE [--pair ID]
//	kindval hop      --kubeconfig FILE --line L --image REF --cluster-config FILE --claims FILE --out FILE [--id ID ...] [--observed-digests D] [--redact-box NAME ...]
//	kindval evaluate --claims FILE --runs DIR --out FILE [--summary FILE] [--prufyx BIN] [--prufyx-commit SHA] [--log FILE] [--records DIR] [--redact-box NAME ...]
//	kindval record   --run-a FILE [--run-b FILE] --claims FILE --id ID --tooling FILE --runner-a NAME [--runner-b NAME] --writer NAME --out FILE
//
//	kindval verify   --claims FILE --id ID --tooling FILE --run-a FILE [--run-b FILE] [--record FILE] --registry FILE
//
// `record` reads files only (no network, no cluster) and writes a hop record
// (prufyx.io/hop-record/v1) when two ready runs of two distinct runners, both
// other than the writer, agree. It creates --out and never replaces it: it
// refuses to start when --out exists in any form. A hold prints one line, HOLD
// and a closed reason, and exits 0; a case the record checker refuses prints
// REFUSE and the checker's reason and exits 4. Nothing is written for either.
// Probe ids are derived as pNN-kind-when from claim order
// (the claim carries none); definition digests come from the claim probe bytes;
// the tooling file carries the dependency set digest, the node image digest and
// the tool and harness pins.
//
// `verify` asks the record checker whether a written record holds, over local
// files only, and prints one line: ADMIT with the record digest and the digest
// of the registry (exit 0), HOLD and a reason (exit 3), REFUSE and a reason
// (exit 4), or ERROR and a code (exit 1). It derives the pins from the claims
// file and the tooling file, never from the record; the derived probe ids and
// definition digests are echoes with one source, shared with the writer, and
// are not a second check of the claims. It has no runner flag and
// no writer flag: the registry (prufyx.io/hop-run-registry/v1, kept by the
// operator of the boxes) lists each run file by its sha256 under an alias, a
// box instance identifier and the window the instance was held, and gives the
// writer name. What an ADMIT shows is that two run files were registered to two
// box instances by the operator of the boxes; it is not a proof of two machines.
// Reference-only; the real registry and run files stay on the private side.
// The command opens a file only after it has looked at it and found it regular,
// and a file swapped for a named pipe in between can make it wait: run it on a
// private directory that no one else writes.
//
// Files: claims (prufyx.io/kind-val-claims/v1, v2 or v4) is the input, one
// claim per statement (see docs/kind-val.md for the contract); a v2 or v4
// file also carries the reviewed control claims of its lines. Snapshot,
// verdicts and crd outputs are one file per cluster under the runs
// directory; evaluate writes the results (prufyx.io/kind-val-results/v1, v2
// for a v2 claims file, v4 for a v4 one): every claim confirmed, refuted,
// undetermined or error (v2 adds a verdict, a reason code and the controls),
// the served-API differences between consecutive lines, and the findings.
// `hop` runs the addon-hop claims of a v4 file on a kind cluster it is given
// and writes one hop run file under the runs directory; `evaluate --records`
// writes the test record of every decided addon-hop claim of a v4 file.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: kindval claims|snapshot|verdicts|crd|hop|evaluate|record|verify [flags]")
		return 2
	}
	ctx := context.Background()
	var err error
	switch args[0] {
	case "claims":
		err = cmdClaims(args[1:])
	case "snapshot":
		err = cmdSnapshot(ctx, args[1:])
	case "verdicts":
		err = cmdVerdicts(ctx, args[1:])
	case "crd":
		err = cmdCRD(ctx, args[1:])
	case "hop":
		err = cmdHop(ctx, args[1:])
	case "evaluate":
		err = cmdEvaluate(args[1:], stdout)
	case "record":
		err = cmdRecord(args[1:], stdout)
	case "verify":
		return cmdVerify(args[1:], stdout, stderr)
	default:
		err = fmt.Errorf("unknown subcommand %q", args[0])
	}
	if errors.Is(err, errQuiet) {
		return vfExitRefuse
	}
	if err != nil {
		fmt.Fprintf(stderr, "kindval %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

// fileDigest is the "sha256:..." digest of a file.
func fileDigest(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

func readJSON(path string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := decodeJSON(data, v); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return nil
}

// decodeJSON reads a JSON document strictly: a member no field names is
// refused.
func decodeJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func splitLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, ",") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func cmdClaims(args []string) error {
	fs := flag.NewFlagSet("claims", flag.ContinueOnError)
	lines := fs.String("lines", "", "comma-separated release lines of the matrix (1.30,1.31,...)")
	extra := fs.String("crd", "", "claims file whose claims are merged in (custom-resource claims, or any other)")
	out := fs.String("out", "", "output file")
	schema := fs.String("schema", "v1", "claims schema to write: v1; v2 (verdicts, reason codes and the reviewed controls); v4 (v2 plus add-on upgrade hop claims)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *lines == "" || *out == "" {
		return errors.New("--lines and --out are required")
	}
	if claimsSchemas[*schema] == "" {
		return fmt.Errorf("--schema %q is neither v1, v2 nor v4", *schema)
	}
	matrix := uniqueLines(splitLines(*lines))
	claims := Claims{Schema: ClaimsSchema, Claims: KubernetesClaims(matrix)}
	if *extra != "" {
		more, err := loadExtraClaims(*extra)
		if err != nil {
			return err
		}
		claims.Claims = append(claims.Claims, more.Claims...)
	}
	if *schema != "v1" {
		// The controls of every kind the claims have join the run, so the
		// same clusters decide them.
		claims.Schema, claims.Lines = claimsSchemas[*schema], matrix
		controls, err := loadControls()
		if err != nil {
			return err
		}
		claims.Claims = append(claims.Claims, reviewedControls(controls, matrix, claimKinds(claims.Claims))...)
	}
	if err := claims.Validate(); err != nil {
		return err
	}
	return writeJSON(*out, claims)
}

// claimsSchemas maps the --schema flag of the claims command to a schema.
var claimsSchemas = map[string]string{"v1": ClaimsSchema, "v2": ClaimsSchemaV2, "v4": ClaimsSchemaV4}

// loadExtraClaims reads a claims file to merge (v1, v2 or v4). Controls come
// only from the binary: a file that carries controls or lines (a claims file
// written by a v2 or v4 run) is refused. A project's add-on upgrade hop
// claims come in a v4 file of this shape.
func loadExtraClaims(path string) (Claims, error) {
	var claims Claims
	data, err := os.ReadFile(path)
	if err != nil {
		return claims, err
	}
	if err := decodeJSON(data, &claims); err != nil {
		return claims, fmt.Errorf("%s: %w", path, err)
	}
	if len(claims.Lines) > 0 {
		return claims, fmt.Errorf("%s: a claims file to merge names no lines", path)
	}
	for _, c := range claims.Claims {
		if c.Control != "" || strings.HasPrefix(c.ID, "control.") {
			return claims, fmt.Errorf("%s: claim %s: the control member and ids starting with control. are reserved for the reviewed controls file", path, c.ID)
		}
	}
	// Validate as v1: the members of the claims themselves are the same. A
	// v4 file is validated as v4, since only v4 may hold addon-hop claims.
	check := claims
	if check.Schema == ClaimsSchemaV2 {
		check.Schema = ClaimsSchema
	}
	if claims.Schema == ClaimsSchemaV4 {
		err = claims.validate(false)
	} else {
		err = check.Validate()
	}
	if err != nil {
		return claims, fmt.Errorf("%s: %w", path, err)
	}
	return claims, checkClaimEncoding(path, data, claims)
}

// loadClaims reads and validates a claims file.
func loadClaims(path string) (Claims, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Claims{}, err
	}
	return parseClaims(path, data)
}

// parseClaims validates the bytes of a claims file read from path.
func parseClaims(path string, data []byte) (Claims, error) {
	var claims Claims
	if err := decodeJSON(data, &claims); err != nil {
		return claims, fmt.Errorf("%s: %w", path, err)
	}
	if err := claims.Validate(); err != nil {
		return claims, fmt.Errorf("%s: %w", path, err)
	}
	return claims, checkClaimEncoding(path, data, claims)
}

// checkClaimEncoding refuses a claims file whose claim is not written as the
// tool encodes it. A claim digests as the tool writes it, the decoded claim
// marshaled again; only a claim written in that same canonical form digests
// as the bytes of the file, and the two must be one number. Only a v4 claims
// file is held to that form: the digest of the bytes binds an addon-hop
// claim to its run, and a v1 or v2 file is read as it was before the form
// existed.
func checkClaimEncoding(path string, data []byte, claims Claims) error {
	if claims.Schema != ClaimsSchemaV4 {
		return nil
	}
	var file struct {
		Claims []json.RawMessage `json:"claims"`
	}
	if err := json.Unmarshal(data, &file); err != nil || len(file.Claims) != len(claims.Claims) {
		return fmt.Errorf("%s: not a claims file: %v", path, err)
	}
	for i, raw := range file.Claims {
		encoded, err := json.Marshal(claims.Claims[i])
		if err != nil {
			return fmt.Errorf("%s: claim %s: %v", path, claims.Claims[i].ID, err)
		}
		asWritten, err1 := canonicalJSON(raw)
		asEncoded, err2 := canonicalJSON(encoded)
		if err1 != nil || err2 != nil || !bytes.Equal(asWritten, asEncoded) {
			return fmt.Errorf("%s: claim %s is not written as the tool encodes it, so its digest would not be the digest of the file", path, claims.Claims[i].ID)
		}
	}
	return nil
}

func cmdSnapshot(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("snapshot", flag.ContinueOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig of the cluster")
	line := fs.String("line", "", "release line of the cluster (1.32)")
	image := fs.String("image", "", "node image reference, pinned by @sha256: digest")
	observed := fs.String("observed-digests", "", "repository digests of the image the node container runs (docker inspect), comma or space separated")
	out := fs.String("out", "", "output file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kubeconfig == "" || *line == "" || *out == "" {
		return errors.New("--kubeconfig, --line and --out are required")
	}
	if err := requireDigest(*image); err != nil {
		return err
	}
	k := kube{run: execRunner, kubeconfig: *kubeconfig}
	s, err := k.snapshot(ctx, *line, *image, splitDigests(*observed), time.Now())
	if err != nil {
		return err
	}
	return writeJSON(*out, s)
}

func cmdVerdicts(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("verdicts", flag.ContinueOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig of the cluster")
	line := fs.String("line", "", "release line of the cluster (1.32)")
	dir := fs.String("dir", "", "directory the corpus manifests are written to")
	out := fs.String("out", "", "output file")
	prufyx := fs.String("prufyx", "", "prufyx binary; without it only the server dry runs are recorded")
	fromVersion := fs.String("from-version", "", "version of the previous line the scan starts from (1.31.14)")
	toVersion := fs.String("to-version", "", "version of this line the scan targets (1.32.11)")
	claimsPath := fs.String("claims", "", "claims file; its k8s-removal claims join the corpus")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kubeconfig == "" || *line == "" || *dir == "" || *out == "" {
		return errors.New("--kubeconfig, --line, --dir and --out are required")
	}
	if (*prufyx == "") != (*fromVersion == "") || (*prufyx != "" && *toVersion == "") {
		return errors.New("--prufyx, --from-version and --to-version go together")
	}
	var claims Claims
	if *claimsPath != "" {
		var err error
		if claims, err = loadClaims(*claimsPath); err != nil {
			return err
		}
	}
	k := kube{run: execRunner, kubeconfig: *kubeconfig}
	vr, err := runVerdicts(ctx, k, execRunner, *dir, *line, *prufyx, *fromVersion, *toVersion, corpus(claims.Claims))
	if err != nil {
		return err
	}
	return writeJSON(*out, vr)
}

func cmdCRD(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("crd", flag.ContinueOnError)
	kubeconfig := fs.String("kubeconfig", "", "kubeconfig of the cluster")
	line := fs.String("line", "", "release line of the cluster (1.37)")
	image := fs.String("image", "", "node image reference, pinned by @sha256: digest")
	observed := fs.String("observed-digests", "", "repository digests of the image the node container runs (docker inspect), comma or space separated")
	claimsPath := fs.String("claims", "", "claims file with the custom-resource claims")
	out := fs.String("out", "", "output file")
	only := fs.String("pair", "", "run only the pair with this id (<project>.<fromTag>-to-<toTag>); with v2 claims the controls left out are undetermined and void their kinds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kubeconfig == "" || *line == "" || *claimsPath == "" || *out == "" {
		return errors.New("--kubeconfig, --line, --claims and --out are required")
	}
	if err := requireDigest(*image); err != nil {
		return err
	}
	claims, err := loadClaims(*claimsPath)
	if err != nil {
		return err
	}
	k := kube{run: execRunner, kubeconfig: *kubeconfig}
	cr := CRDRun{Schema: CRDRunSchema, Line: *line, Image: *image, ObservedImageDigests: splitDigests(*observed), Pairs: []CRDPairResult{}}
	if err := runCRDClaims(ctx, k, httpFetcher, claims, *only, &cr); err != nil {
		return err
	}
	return writeJSON(*out, cr)
}

// runCRDClaims decides the pairs and releases of the claims into cr. Every
// cited file is pinned in the claims, or nothing runs.
func runCRDClaims(ctx context.Context, k kube, fetch fetcher, claims Claims, only string, cr *CRDRun) error {
	pins, err := claims.ManifestPins()
	if err != nil {
		return err
	}
	// Every cited file is fetched once and checked here, before the first
	// cluster call; the runs below are served these same bytes.
	memo := map[manifestKey][]byte{}
	pinned := pinnedFetcher(fetch, pins)
	var pairs []CRDPair
	for _, pair := range claims.Pairs() {
		if only == "" || pair.ID == only {
			pairs = append(pairs, pair)
		}
	}
	var singles []CRDSingle
	if only == "" {
		singles = claims.Singles()
	}
	prefetch := func(repo string, rel CRDRelease) error {
		for _, file := range rel.Files {
			key := manifestKey{repo, rel.Commit, file}
			if _, done := memo[key]; done {
				continue
			}
			data, err := pinned(ctx, repo, rel.Commit, file)
			if err != nil {
				return fmt.Errorf("%s@%s %s: %w", repo, rel.Commit, file, err)
			}
			memo[key] = data
		}
		return nil
	}
	for _, pair := range pairs {
		if err := errors.Join(prefetch(pair.Repo, pair.From), prefetch(pair.Repo, pair.To)); err != nil {
			return err
		}
	}
	for _, single := range singles {
		if err := prefetch(single.Repo, single.Release); err != nil {
			return err
		}
	}
	fetch = func(_ context.Context, repo, commit, path string) ([]byte, error) {
		data, ok := memo[manifestKey{repo, commit, path}]
		if !ok {
			return nil, errors.New("manifest file was not fetched before the run")
		}
		return data, nil
	}
	for _, pair := range pairs {
		fmt.Fprintf(os.Stderr, "kindval crd: %s %s -> %s\n", pair.Project, pair.From.Tag, pair.To.Tag)
		res, fields := runPairFields(ctx, k, fetch, pair)
		cr.Pairs = append(cr.Pairs, res)
		cr.Fields = append(cr.Fields, fields...)
	}
	if only == "" {
		for _, single := range singles {
			fmt.Fprintf(os.Stderr, "kindval crd: %s %s on its own\n", single.Project, single.Release.Tag)
			cr.Releases = append(cr.Releases, runSingle(ctx, k, fetch, single))
		}
	}
	return nil
}

// loadRuns reads every snapshot, verdicts, crd and hop run file under dir
// (by their schema, whatever the file name).
func loadRuns(dir string) (Runs, error) {
	runs := Runs{Snapshots: map[string]Snapshot{}, Verdicts: map[string]VerdictRun{}, Hops: []HopRun{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return runs, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			return runs, err
		}
		var head struct {
			Schema string `json:"schema"`
		}
		if err := json.Unmarshal(data, &head); err != nil {
			return runs, fmt.Errorf("%s: %w", path, err)
		}
		switch head.Schema {
		case SnapshotSchema:
			var s Snapshot
			if err := readJSON(path, &s); err != nil {
				return runs, err
			}
			runs.Snapshots[s.Line] = s
		case VerdictsSchema:
			var v VerdictRun
			if err := readJSON(path, &v); err != nil {
				return runs, err
			}
			runs.Verdicts[v.Line] = v
		case CRDRunSchema:
			var c CRDRun
			if err := readJSON(path, &c); err != nil {
				return runs, err
			}
			runs.CRD = append(runs.CRD, c)
		case HopRunSchema:
			var h HopRun
			if err := readJSON(path, &h); err != nil {
				return runs, err
			}
			// The evaluation recomputes the digest of the file: bind it to
			// the bytes it was read from. A hop run that breaks its
			// contract is refused whole: its results would be read as
			// evidence.
			if err := h.bindRun(data); err != nil {
				return runs, fmt.Errorf("%s: %w", path, err)
			}
			if err := h.validate(); err != nil {
				return runs, fmt.Errorf("%s: %w", path, err)
			}
			runs.Hops = append(runs.Hops, h)
		default:
			// A hop run of a schema the tool does not know, the v1 draft
			// among them, is refused: it is not evidence.
			if strings.HasPrefix(head.Schema, "prufyx.io/kind-val-hop-run/") {
				return runs, fmt.Errorf("%s: schema %q is not %s", path, head.Schema, HopRunSchema)
			}
		}
	}
	return runs, nil
}

func cmdEvaluate(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("evaluate", flag.ContinueOnError)
	claimsPath := fs.String("claims", "", "claims file")
	dir := fs.String("runs", "", "directory with the snapshot, verdicts, crd and hop run files")
	out := fs.String("out", "", "results file")
	summary := fs.String("summary", "", "summary file (Markdown); the summary is also printed")
	prufyxCommit := fs.String("prufyx-commit", "", "source revision the scanned prufyx binary was built from")
	prufyxBin := fs.String("prufyx", "", "the scanned prufyx binary, for its digest")
	logPath := fs.String("log", "", "run log, for its digest")
	records := fs.String("records", "", "directory for the test record of every decided addon-hop claim: a v4 claims file, --prufyx and --log, and an empty directory")
	var boxes boxNames
	fs.Var(&boxes, "redact-box", "name of a build or gate box, redacted from every free text and refused by the reader (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *claimsPath == "" || *dir == "" || *out == "" {
		return errors.New("--claims, --runs and --out are required")
	}
	// The names join the boxes the writer redacts and the reader refuses
	// for this evaluation.
	before := redactBoxes
	redactBoxes = append(redactBoxes, boxes...)
	defer func() { redactBoxes = before }()
	claims, err := loadClaims(*claimsPath)
	if err != nil {
		return err
	}
	runs, err := loadRuns(*dir)
	if err != nil {
		return err
	}
	prov := Provenance{Prufyx: Binary{Commit: *prufyxCommit}}
	if *prufyxBin != "" {
		if prov.Prufyx.SHA256, err = fileDigest(*prufyxBin); err != nil {
			return err
		}
	}
	if *logPath != "" {
		if prov.LogDigest, err = fileDigest(*logPath); err != nil {
			return err
		}
	}
	if *records != "" {
		// Nothing is written for a v1 or v2 file: a record is the evidence
		// of an addon-hop claim, and only v4 holds the kind.
		if claims.Schema != ClaimsSchemaV4 {
			return fmt.Errorf("--records needs a %s claims file", ClaimsSchemaV4)
		}
		if *prufyxBin == "" || *logPath == "" {
			return errors.New("--records needs --prufyx and --log: the record carries both digests")
		}
		if err := checkRecordsDir(*records); err != nil {
			return err
		}
		if prov.ClaimsDigest, err = fileDigest(*claimsPath); err != nil {
			return err
		}
	}
	now := time.Now()
	res := Evaluate(claims, runs, prov, now)
	if err := writeJSON(*out, res); err != nil {
		return err
	}
	text := Summary(res)
	if *summary != "" {
		if err := os.WriteFile(*summary, []byte(text), 0o600); err != nil {
			return err
		}
	}
	if *records != "" {
		if err := writeRecords(*records, claims, res, prov, now); err != nil {
			return err
		}
	}
	_, err = io.WriteString(stdout, text)
	return err
}

var imageDigestRef = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// boxNames is the value of the repeatable --redact-box flag.
type boxNames []string

func (b *boxNames) String() string { return strings.Join(*b, ", ") }

func (b *boxNames) Set(name string) error {
	if name == "" {
		return errors.New("--redact-box names a box")
	}
	*b = append(*b, name)
	return nil
}

// requireDigest refuses a node image reference that is not pinned by a
// sha256 digest: a tag names whatever the registry serves today.
func requireDigest(image string) error {
	if !imageDigestRef.MatchString(image) {
		return fmt.Errorf("--image %q must be pinned by an @sha256:<64 hex> digest", image)
	}
	return nil
}

// splitDigests reads a comma or space separated list of digest references.
func splitDigests(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' }) {
		out = append(out, f)
	}
	return out
}
