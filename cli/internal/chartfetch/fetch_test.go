// SPDX-License-Identifier: AGPL-3.0-only

package chartfetch

// These tests are written before the package: they state the surface they
// expect (New, Options, Limits, Chart, Record, Fetch and the errors). Every
// host and chart is made up. The resolver and the dialer are replaced, and the
// server behind the dialer listens on this machine only.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	repo     = "https://charts.example.com/cache"
	registry = "oci://registry.example.com/charts/cache"
	public   = "1.1.1.1"
)

type entry struct {
	name, body, link string
	kind             byte
}

func pack(t *testing.T, extra ...entry) []byte {
	t.Helper()
	var out bytes.Buffer
	zipped := gzip.NewWriter(&out)
	archive := tar.NewWriter(zipped)
	for _, e := range append([]entry{{name: "cache/Chart.yaml", body: "apiVersion: v2\nname: cache\nversion: 1.2.0\n"}}, extra...) {
		kind := e.kind
		if kind == 0 {
			kind = tar.TypeReg
		}
		if err := archive.WriteHeader(&tar.Header{Name: e.name, Typeflag: kind, Linkname: e.link, Mode: 0o600, Size: int64(len(e.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if archive.Close() != nil || zipped.Close() != nil {
		t.Fatal("the archive cannot be closed")
	}
	return out.Bytes()
}

func sum(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func index(url, digest string) []byte {
	stated := ""
	if digest != "" {
		stated = "      digest: " + digest + "\n"
	}
	return []byte("apiVersion: v1\nentries:\n  cache:\n    - name: cache\n      version: 1.2.0\n" + stated + "      urls:\n        - " + url + "\n")
}

// fake is one server for every host name, and what was asked of it.
type fake struct {
	t       *testing.T
	server  *httptest.Server
	roots   *x509.CertPool
	mu      sync.Mutex
	asked   []string
	headers []http.Header
	dialed  []string
	answers map[string]http.HandlerFunc
	resolve func(host string, call int) []string
	calls   int
}

func newFake(t *testing.T) *fake {
	f := &fake{t: t, answers: map[string]http.HandlerFunc{}}
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.asked = append(f.asked, r.Host+r.URL.Path)
		f.headers = append(f.headers, r.Header.Clone())
		answer := f.answers[r.Host+r.URL.Path]
		f.mu.Unlock()
		if answer == nil {
			http.NotFound(w, r)
			return
		}
		answer(w, r)
	}))
	t.Cleanup(f.server.Close)
	f.roots = x509.NewCertPool()
	f.roots.AddCert(f.server.Certificate())
	return f
}

func body(raw []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }
}

func (f *fake) serveIndex(archive []byte, digest string) {
	f.answers["charts.example.com/cache/index.yaml"] = body(index(repo+"/cache-1.2.0.tgz", digest))
	f.answers["charts.example.com/cache/cache-1.2.0.tgz"] = body(archive)
}

// serveRegistry answers as a registry that wants an anonymous token from realm.
func (f *fake) serveRegistry(archive []byte, layerDigest, realm string) {
	manifest, err := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{"mediaType": "application/vnd.cncf.helm.config.v1+json", "digest": "sha256:" + sum([]byte("{}")), "size": 2},
		"layers": []any{map[string]any{"mediaType": "application/vnd.cncf.helm.chart.content.v1.tar+gzip", "digest": layerDigest, "size": len(archive)}}})
	if err != nil {
		f.t.Fatal(err)
	}
	guarded := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer anonymous-token" {
				w.Header().Set("Www-Authenticate", `Bearer realm="`+realm+`",service="registry.example.com",scope="repository:charts/cache:pull"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			next(w, r)
		}
	}
	f.answers["registry.example.com/token"] = body([]byte(`{"token":"anonymous-token"}`))
	f.answers["registry.example.com/v2/charts/cache/manifests/1.2.0"] = guarded(body(manifest))
	f.answers["registry.example.com/v2/charts/cache/blobs/"+layerDigest] = guarded(body(archive))
}

func (f *fake) options(limits Limits) Options {
	return Options{
		Resolve: func(_ context.Context, host string) ([]netip.Addr, error) {
			f.mu.Lock()
			f.calls++
			call := f.calls
			f.mu.Unlock()
			answers := []string{public}
			if f.resolve != nil {
				answers = f.resolve(host, call)
			}
			var out []netip.Addr
			for _, a := range answers {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		},
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			f.mu.Lock()
			f.dialed = append(f.dialed, address)
			f.mu.Unlock()
			return (&net.Dialer{}).DialContext(ctx, network, f.server.Listener.Addr().String())
		},
		RootCAs: f.roots,
		Limits:  limits,
	}
}

func (f *fake) fetch(limits Limits, source string) (Record, string, error) {
	dir := f.t.TempDir()
	record, err := New(f.options(limits)).Fetch(context.Background(), Chart{Repository: source, Name: "cache", Version: "1.2.0"}, dir)
	return record, dir, err
}

func empty(t *testing.T, dir string) {
	t.Helper()
	found, err := os.ReadDir(dir)
	if err != nil || len(found) != 0 {
		t.Errorf("left on disk: %v %v", found, err)
	}
}

func (f *fake) refused(limits Limits, source string, want error) {
	f.t.Helper()
	_, dir, err := f.fetch(limits, source)
	if !errors.Is(err, want) {
		f.t.Errorf("want %v, got %v", want, err)
	}
	empty(f.t, dir)
}

func TestFetchIndexRecordsDigests(t *testing.T) {
	for _, stated := range []bool{true, false} {
		f := newFake(t)
		archive := pack(t)
		digest := ""
		if stated {
			digest = sum(archive)
		}
		f.serveIndex(archive, digest)
		record, dir, err := f.fetch(DefaultLimits(), repo)
		if err != nil {
			t.Fatal(err)
		}
		written, err := os.ReadFile(filepath.Join(dir, sum(archive)+".tgz"))
		if err != nil || !bytes.Equal(written, archive) {
			t.Fatalf("the archive is not written by its digest: %v", err)
		}
		if record.Kind != "index" || record.Asked != repo || record.Served != repo+"/cache-1.2.0.tgz" || record.Chart != "cache" || record.Version != "1.2.0" ||
			record.ArchiveSHA256 != sum(archive) || record.IndexSHA256 != sum(index(repo+"/cache-1.2.0.tgz", digest)) || record.IndexStatedDigest != digest ||
			record.Bytes != int64(len(archive)) || record.Time.IsZero() || record.Tool == "" {
			t.Errorf("record: %+v", record)
		}
		if !slices.Equal(f.dialed, slices.Repeat([]string{public + ":443"}, len(f.dialed))) || len(f.dialed) == 0 {
			t.Errorf("dialed %v, not the checked address", f.dialed)
		}
	}
}

func TestFetchOCIRecordsDigests(t *testing.T) {
	f := newFake(t)
	archive := pack(t)
	f.serveRegistry(archive, "sha256:"+sum(archive), "https://registry.example.com/token")
	record, dir, err := f.fetch(DefaultLimits(), registry)
	if err != nil {
		t.Fatal(err)
	}
	if record.Kind != "oci" || record.ArchiveSHA256 != sum(archive) || record.LayerDigest != "sha256:"+sum(archive) || !strings.HasPrefix(record.ManifestDigest, "sha256:") || len(record.ManifestDigest) != 71 {
		t.Errorf("record: %+v", record)
	}
	if _, err := os.Stat(filepath.Join(dir, sum(archive)+".tgz")); err != nil {
		t.Error(err)
	}
}

func TestFetchRefusesWrongDigest(t *testing.T) {
	t.Run("index", func(t *testing.T) {
		f := newFake(t)
		f.serveIndex(pack(t), strings.Repeat("c", 64))
		f.refused(DefaultLimits(), repo, ErrDigest)
	})
	t.Run("layer", func(t *testing.T) {
		f := newFake(t)
		f.serveRegistry(pack(t), "sha256:"+strings.Repeat("c", 64), "https://registry.example.com/token")
		f.refused(DefaultLimits(), registry, ErrDigest)
	})
}

func TestFetchRefusesSource(t *testing.T) {
	for _, source := range []string{
		"http://charts.example.com/cache", "file:///etc/hostname", "ftp://charts.example.com/cache",
		"https://user:word@charts.example.com/cache", "https://charts.example.com/cache?a=b", "https://charts.example.com/cache#a",
		"https://127.0.0.1/cache", "https://[::1]/cache", "https://169.254.169.254/cache", "https://charts.example.com:8443/cache",
		"https://localhost/cache", "https://charts.apps.svc/cache", "https://charts.internal/cache", "https://charts/cache",
		"oci://registry.example.com:5000/charts/cache", "oci://localhost/charts/cache",
	} {
		t.Run(source, func(t *testing.T) {
			f := newFake(t)
			f.refused(DefaultLimits(), source, ErrSource)
			if f.calls != 0 || len(f.dialed) != 0 {
				t.Errorf("resolved %d times, dialed %v", f.calls, f.dialed)
			}
		})
	}
}

func TestFetchRefusesAddress(t *testing.T) {
	for _, address := range []string{
		"127.0.0.1", "0.0.0.0", "10.1.2.3", "172.16.0.1", "192.168.0.1", "100.64.0.1", "169.254.169.254", "224.0.0.1",
		"::1", "::", "fd00::1", "fe80::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
	} {
		t.Run(address, func(t *testing.T) {
			f := newFake(t)
			f.serveIndex(pack(t), "")
			f.resolve = func(string, int) []string { return []string{address} }
			f.refused(DefaultLimits(), repo, ErrAddress)
			if len(f.dialed) != 0 || len(f.asked) != 0 {
				t.Errorf("dialed %v, asked %v", f.dialed, f.asked)
			}
		})
	}
	t.Run("a private answer beside a public one is never dialed", func(t *testing.T) {
		f := newFake(t)
		f.serveIndex(pack(t), "")
		f.resolve = func(string, int) []string { return []string{"10.0.0.1", public} }
		_, _, _ = f.fetch(DefaultLimits(), repo)
		for _, address := range f.dialed {
			if address != public+":443" {
				t.Errorf("dialed %s", address)
			}
		}
	})
	t.Run("the name is rebound between the index and the archive", func(t *testing.T) {
		f := newFake(t)
		f.serveIndex(pack(t), "")
		f.resolve = func(_ string, call int) []string {
			if call > 1 {
				return []string{"127.0.0.1"}
			}
			return []string{public}
		}
		f.refused(DefaultLimits(), repo, ErrAddress)
		if !slices.Equal(f.dialed, []string{public + ":443"}) || len(f.asked) != 1 {
			t.Errorf("dialed %v, asked %v", f.dialed, f.asked)
		}
	})
}

func TestFetchFollowsNothing(t *testing.T) {
	redirect := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.example.com/x", http.StatusFound)
	}
	for _, at := range []string{"charts.example.com/cache/index.yaml", "charts.example.com/cache/cache-1.2.0.tgz"} {
		t.Run("redirect of "+filepath.Base(at), func(t *testing.T) {
			f := newFake(t)
			f.serveIndex(pack(t), "")
			f.answers[at] = redirect
			f.refused(DefaultLimits(), repo, ErrRedirect)
			if f.asked[len(f.asked)-1] != at {
				t.Errorf("asked %v", f.asked)
			}
		})
	}
	for _, url := range []string{"https://other.example.com/cache-1.2.0.tgz", "http://charts.example.com/cache/cache-1.2.0.tgz", "https://127.0.0.1/c.tgz"} {
		t.Run("chart address "+url, func(t *testing.T) {
			f := newFake(t)
			f.answers["charts.example.com/cache/index.yaml"] = body(index(url, ""))
			f.refused(DefaultLimits(), repo, ErrSource)
			if len(f.asked) != 1 {
				t.Errorf("asked %v", f.asked)
			}
		})
	}
	for _, realm := range []string{"https://other.example.com/token", "http://registry.example.com/token", "https://169.254.169.254/token"} {
		t.Run("token realm "+realm, func(t *testing.T) {
			f := newFake(t)
			archive := pack(t)
			f.serveRegistry(archive, "sha256:"+sum(archive), realm)
			f.refused(DefaultLimits(), registry, ErrSource)
			if len(f.asked) != 1 {
				t.Errorf("asked %v", f.asked)
			}
		})
	}
}

func TestFetchDefaultLimits(t *testing.T) {
	want := Limits{Index: 32 << 20, Manifest: 1 << 20, Archive: 10 << 20, Unpacked: 50 << 20, Files: 2000, Downloads: 16, Total: 200 << 20, Time: 5 * time.Minute}
	if got := DefaultLimits(); got != want {
		t.Errorf("limits: %+v", got)
	}
}

func TestFetchRefusesSize(t *testing.T) {
	small := func(edit func(l *Limits)) Limits {
		l := DefaultLimits()
		edit(&l)
		return l
	}
	filler := strings.Repeat("a", 1<<20)
	zipBomb := pack(t, entry{name: "cache/zeros", body: filler})
	for name, one := range map[string]struct {
		limits  Limits
		archive []byte
	}{
		"index":    {small(func(l *Limits) { l.Index = 16 }), pack(t)},
		"archive":  {small(func(l *Limits) { l.Archive = 16 }), pack(t)},
		"unpacked": {small(func(l *Limits) { l.Unpacked = 1024 }), zipBomb},
		"files":    {small(func(l *Limits) { l.Files = 1 }), pack(t, entry{name: "cache/values.yaml", body: "a: 1\n"})},
		"total":    {small(func(l *Limits) { l.Total = 64 }), pack(t)},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			f.serveIndex(one.archive, "")
			f.refused(one.limits, repo, ErrSize)
		})
	}
	t.Run("streamed without a length", func(t *testing.T) {
		f := newFake(t)
		f.serveIndex(nil, "")
		f.answers["charts.example.com/cache/cache-1.2.0.tgz"] = func(w http.ResponseWriter, _ *http.Request) {
			for i := 0; i < 64; i++ {
				if _, err := w.Write([]byte(filler)); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
		}
		f.refused(DefaultLimits(), repo, ErrSize)
	})
	t.Run("manifest", func(t *testing.T) {
		f := newFake(t)
		archive := pack(t)
		f.serveRegistry(archive, "sha256:"+sum(archive), "https://registry.example.com/token")
		f.refused(small(func(l *Limits) { l.Manifest = 16 }), registry, ErrSize)
	})
	t.Run("downloads of one run", func(t *testing.T) {
		f := newFake(t)
		f.serveIndex(pack(t), "")
		fetcher := New(f.options(small(func(l *Limits) { l.Downloads = 1 })))
		chart := Chart{Repository: repo, Name: "cache", Version: "1.2.0"}
		if _, err := fetcher.Fetch(context.Background(), chart, t.TempDir()); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if _, err := fetcher.Fetch(context.Background(), chart, dir); !errors.Is(err, ErrSize) {
			t.Errorf("the second download: %v", err)
		}
		empty(t, dir)
	})
	t.Run("time", func(t *testing.T) {
		f := newFake(t)
		release := make(chan struct{})
		f.answers["charts.example.com/cache/index.yaml"] = func(http.ResponseWriter, *http.Request) { <-release }
		defer close(release)
		started := time.Now()
		_, dir, err := f.fetch(small(func(l *Limits) { l.Time = 200 * time.Millisecond }), repo)
		if err == nil || time.Since(started) > 5*time.Second {
			t.Errorf("after %s: %v", time.Since(started), err)
		}
		empty(t, dir)
	})
}

func TestFetchRefusesArchive(t *testing.T) {
	for name, one := range map[string]entry{
		"parent path":    {name: "cache/../../escaped", body: "x"},
		"absolute path":  {name: "/escaped", body: "x"},
		"symbolic link":  {name: "cache/link", kind: tar.TypeSymlink, link: "/etc/hostname"},
		"hard link":      {name: "cache/link", kind: tar.TypeLink, link: "cache/Chart.yaml"},
		"device":         {name: "cache/dev", kind: tar.TypeChar},
		"pipe":           {name: "cache/pipe", kind: tar.TypeFifo},
		"duplicate name": {name: "cache/Chart.yaml", body: "name: second\n"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			f.serveIndex(pack(t, one), "")
			f.refused(DefaultLimits(), repo, ErrArchive)
		})
	}
}

// No credential of the machine is read or sent, and no proxy is used.
func TestFetchSendsNoCredential(t *testing.T) {
	home := t.TempDir()
	const planted = "PLANTEDCREDENTIAL"
	for name, text := range map[string]string{
		".netrc":                            "default login a password " + planted + "\n",
		".docker/config.json":               `{"auths":{"registry.example.com":{"auth":"` + planted + `"}}}`,
		".config/helm/repositories.yaml":    "repositories:\n  - {name: a, url: " + repo + ", username: a, password: " + planted + "}\n",
		".config/helm/registry/config.json": `{"auths":{"registry.example.com":{"auth":"` + planted + `"}}}`,
	} {
		path := filepath.Join(home, name)
		if os.MkdirAll(filepath.Dir(path), 0o700) != nil || os.WriteFile(path, []byte(text), 0o600) != nil {
			t.Fatal("cannot plant")
		}
	}
	for name, value := range map[string]string{
		"HOME": home, "NETRC": filepath.Join(home, ".netrc"), "DOCKER_CONFIG": filepath.Join(home, ".docker"),
		"HELM_REPOSITORY_CONFIG": filepath.Join(home, ".config/helm/repositories.yaml"),
		"HELM_REGISTRY_CONFIG":   filepath.Join(home, ".config/helm/registry/config.json"),
		"HTTPS_PROXY":            "http://a:" + planted + "@127.0.0.1:1", "HTTP_PROXY": "http://127.0.0.1:1",
	} {
		t.Setenv(name, value)
	}
	for _, source := range []string{repo, registry} {
		f := newFake(t)
		archive := pack(t)
		f.serveIndex(archive, "")
		f.serveRegistry(archive, "sha256:"+sum(archive), "https://registry.example.com/token")
		if _, _, err := f.fetch(DefaultLimits(), source); err != nil {
			t.Fatal(err)
		}
		for i, header := range f.headers {
			authorization := header.Get("Authorization")
			if header.Get("Cookie") != "" || header.Get("Proxy-Authorization") != "" || authorization != "" && authorization != "Bearer anonymous-token" {
				t.Errorf("%s was sent %v", f.asked[i], header)
			}
		}
		if !slices.Equal(f.dialed, slices.Repeat([]string{public + ":443"}, len(f.dialed))) {
			t.Errorf("dialed %v", f.dialed)
		}
	}
}
