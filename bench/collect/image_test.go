package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseReference(t *testing.T) {
	d := "sha256:" + strings.Repeat("ab", 32)
	for in, want := range map[string]Reference{
		"postgres":                          {"docker.io", "library/postgres", "latest", ""},
		"postgres:17.12-alpine@" + d:        {"docker.io", "library/postgres", "17.12-alpine", d},
		"authzed/spicedb:v1.57.1":           {"docker.io", "authzed/spicedb", "v1.57.1", ""},
		"ghcr.io/zitadel/zitadel@" + d:      {"ghcr.io", "zitadel/zitadel", "", d},
		"localhost:5000/authz:bench":        {"localhost:5000", "authz", "bench", ""},
		"localhost/authz":                   {"localhost", "authz", "latest", ""},
		"127.0.0.1:5000/a/b/c:v1":           {"127.0.0.1:5000", "a/b/c", "v1", ""},
		"quay.io/oauth2-proxy/oauth2-proxy": {"quay.io", "oauth2-proxy/oauth2-proxy", "latest", ""},
		"[::1]:5000/authz":                  {"[::1]:5000", "authz", "latest", ""},
	} {
		got, err := ParseReference(in)
		if err != nil || got != want {
			t.Errorf("%q: %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, bad := range []string{
		"", "Postgres", "postgres@sha256:abc", "postgres@md5:" + strings.Repeat("a", 32),
		"postgres:", "postgres:-x", "a//b", "bad_host.io:x/y", "ghcr.io/", "x/..",
	} {
		if r, err := ParseReference(bad); err == nil {
			t.Errorf("%q accepted as %+v", bad, r)
		}
	}
	r, _ := ParseReference("postgres:17@" + d)
	if r.String() != "docker.io/library/postgres:17@"+d {
		t.Errorf("String %q", r.String())
	}
}

func digestOf(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// fakeRegistry serves repository "bench/app" with an index (tag "multi"),
// a single-platform Docker manifest (tag "single"), and asks for a bearer
// token from its own /token endpoint when auth is set.
type fakeRegistry struct {
	t       *testing.T
	srv     *httptest.Server
	auth    bool
	blobs   map[string][]byte // manifests by digest
	tags    map[string]string // tag -> digest
	types   map[string]string // digest -> Content-Type
	tokens  atomic.Int32
	corrupt string // digest whose body is served altered
	header  bool   // send Docker-Content-Digest
}

func newFakeRegistry(t *testing.T, auth bool) *fakeRegistry {
	f := &fakeRegistry{t: t, auth: auth, blobs: map[string][]byte{}, tags: map[string]string{}, types: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)

	amd := mustJSON(t, map[string]any{
		"schemaVersion": 2, "mediaType": mediaOCIManifest,
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "size": 1500, "digest": "sha256:" + strings.Repeat("1", 64)},
		"layers": []map[string]any{{"size": 3_000_000}, {"size": 2_500_000}},
	})
	arm := mustJSON(t, map[string]any{
		"schemaVersion": 2, "mediaType": mediaOCIManifest,
		"config": map[string]any{"size": 1400}, "layers": []map[string]any{{"size": 4_000_000}},
	})
	att := mustJSON(t, map[string]any{"schemaVersion": 2, "mediaType": mediaOCIManifest, "config": map[string]any{"size": 10}, "layers": []map[string]any{{"size": 900}}})
	f.add(amd, mediaOCIManifest)
	f.add(arm, mediaOCIManifest)
	f.add(att, mediaOCIManifest)
	index := mustJSON(t, map[string]any{
		"schemaVersion": 2, "mediaType": mediaOCIIndex,
		"manifests": []map[string]any{
			{"mediaType": mediaOCIManifest, "digest": digestOf(att), "size": len(att), "platform": map[string]string{"os": "unknown", "architecture": "unknown"}},
			{"mediaType": mediaOCIManifest, "digest": digestOf(arm), "size": len(arm), "platform": map[string]string{"os": "linux", "architecture": "arm64", "variant": "v8"}},
			{"mediaType": mediaOCIManifest, "digest": digestOf(amd), "size": len(amd), "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
		},
	})
	f.tags["multi"] = f.add(index, mediaOCIIndex)
	// A Docker manifest that leaves its media type to the header.
	single := mustJSON(t, map[string]any{"schemaVersion": 2, "config": map[string]any{"size": 700}, "layers": []map[string]any{{"size": 100}, {"size": 200}, {"size": 300}}})
	f.tags["single"] = f.add(single, mediaDockerManifest+"; charset=utf-8")
	return f
}

func (f *fakeRegistry) add(b []byte, media string) string {
	d := digestOf(b)
	f.blobs[d], f.types[d] = b, media
	return d
}

func (f *fakeRegistry) host() string { return strings.TrimPrefix(f.srv.URL, "http://") }

func (f *fakeRegistry) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/token" {
		if r.URL.Query().Get("service") != "fake" || r.URL.Query().Get("scope") != "repository:bench/app:pull" {
			http.Error(w, "bad scope", http.StatusBadRequest)
			return
		}
		f.tokens.Add(1)
		w.Write([]byte(`{"access_token":"t0k"}`))
		return
	}
	if f.auth && r.Header.Get("Authorization") != "Bearer t0k" {
		w.Header().Set("Www-Authenticate", `Bearer realm="`+f.srv.URL+`/token",service="fake",scope="repository:bench/app:pull"`)
		http.Error(w, `{"errors":[{"code":"UNAUTHORIZED"}]}`, http.StatusUnauthorized)
		return
	}
	name, ok := strings.CutPrefix(r.URL.Path, "/v2/bench/app/manifests/")
	if !ok || !strings.Contains(r.Header.Get("Accept"), mediaOCIIndex) {
		http.NotFound(w, r)
		return
	}
	if d, ok := f.tags[name]; ok {
		name = d
	}
	b, ok := f.blobs[name]
	if !ok {
		http.Error(w, `{"errors":[{"code":"MANIFEST_UNKNOWN"}]}`, http.StatusNotFound)
		return
	}
	if f.header {
		w.Header().Set("Docker-Content-Digest", name)
	}
	if name == f.corrupt {
		b = append([]byte(" "), b...)
	}
	w.Header().Set("Content-Type", f.types[name])
	w.Write(b)
}

func TestImageSize(t *testing.T) {
	ctx := context.Background()
	for _, auth := range []bool{false, true} {
		f := newFakeRegistry(t, auth)
		reg := &Registry{}
		got, err := reg.ImageSize(ctx, f.host()+"/bench/app:multi", "linux/amd64")
		if err != nil {
			t.Fatalf("auth %v: %v", auth, err)
		}
		if got.Index != f.tags["multi"] || got.MediaType != mediaOCIManifest || got.Platform != "linux/amd64" ||
			got.ConfigBytes != 1500 || len(got.LayerBytes) != 2 || got.CompressedBytes != 5_501_500 {
			t.Errorf("auth %v: %+v", auth, got)
		}
		if f.blobs[got.Digest] == nil || got.Reference != f.host()+"/bench/app:multi" {
			t.Errorf("auth %v: digest %s, reference %s", auth, got.Digest, got.Reference)
		}
		if auth && f.tokens.Load() != 1 {
			t.Errorf("%d tokens fetched for one image, want 1", f.tokens.Load())
		}

		arm, err := reg.ImageSize(ctx, f.host()+"/bench/app@"+f.tags["multi"], "linux/arm64/v8")
		if err != nil || arm.CompressedBytes != 4_001_400 {
			t.Errorf("arm64: %+v, %v", arm, err)
		}
		single, err := reg.ImageSize(ctx, f.host()+"/bench/app:single", "linux/amd64")
		if err != nil || single.Index != "" || single.MediaType != mediaDockerManifest || single.CompressedBytes != 1300 {
			t.Errorf("single: %+v, %v", single, err)
		}
	}
}

func TestImageSizeFailures(t *testing.T) {
	ctx := context.Background()
	f := newFakeRegistry(t, true)
	reg := &Registry{}
	h := f.host()
	for _, tc := range []struct{ ref, platform, fail string }{
		{h + "/bench/app:multi", "windows/amd64", "no windows/amd64 image"},
		{h + "/bench/app:multi", "linux", "want os/arch"},
		{h + "/bench/app:multi", "linux//", "want os/arch"},
		{h + "/bench/app:nope", "linux/amd64", "MANIFEST_UNKNOWN"},
		{h + "/bench/app@sha256:" + strings.Repeat("0", 64), "linux/amd64", "404"},
		{h + "/Bench", "linux/amd64", "bad repository"},
		{h + "/other/app:multi", "linux/amd64", "404"},
	} {
		if _, err := reg.ImageSize(ctx, tc.ref, tc.platform); err == nil || !strings.Contains(err.Error(), tc.fail) {
			t.Errorf("%s %s: %v, want %q", tc.ref, tc.platform, err, tc.fail)
		}
	}

	// A manifest that does not hash to the digest it was fetched by.
	var amd string
	for d, b := range f.blobs {
		if strings.Contains(string(b), "3000000") {
			amd = d
		}
	}
	f.corrupt = amd
	if _, err := reg.ImageSize(ctx, h+"/bench/app:multi", "linux/amd64"); err == nil || !strings.Contains(err.Error(), "manifest has digest") {
		t.Errorf("corrupt child: %v", err)
	}
	f.corrupt = f.tags["multi"]
	if _, err := reg.ImageSize(ctx, h+"/bench/app@"+f.tags["multi"], "linux/amd64"); err == nil || !strings.Contains(err.Error(), "manifest has digest") {
		t.Errorf("corrupt index: %v", err)
	}
	// By tag, without a digest header, the body is not checked against
	// anything; with one it must match.
	if _, err := reg.ImageSize(ctx, h+"/bench/app:multi", "linux/amd64"); err != nil {
		t.Errorf("tag with altered index body: %v", err)
	}
	f.header = true
	if _, err := reg.ImageSize(ctx, h+"/bench/app:multi", "linux/amd64"); err == nil || !strings.Contains(err.Error(), "the registry says") {
		t.Errorf("tag with altered index body and a digest header: %v", err)
	}
	f.corrupt = ""
	if _, err := reg.ImageSize(ctx, h+"/bench/app:multi", "linux/amd64"); err != nil {
		t.Errorf("digest header: %v", err)
	}
	f.header = false

	// Bad manifests and indexes.
	for name, body := range map[string]string{
		"notjson":  `{`,
		"badtype":  `{"mediaType":"application/vnd.oci.image.config.v1+json"}`,
		"nolayers": `{"mediaType":"` + mediaOCIManifest + `","config":{"size":5},"layers":[]}`,
		"zero":     `{"mediaType":"` + mediaOCIManifest + `","config":{"size":5},"layers":[{"size":0}]}`,
		"badman":   `{"mediaType":"` + mediaOCIManifest + `","config":{"size":"5"}}`,
		"badidx":   `{"mediaType":"` + mediaOCIIndex + `","manifests":{}}`,
		"baddig":   `{"mediaType":"` + mediaOCIIndex + `","manifests":[{"digest":"md5:x","platform":{"os":"linux","architecture":"amd64"}}]}`,
		"big":      `{"mediaType":"` + mediaOCIManifest + `","pad":"` + strings.Repeat("x", maxManifest) + `"}`,
	} {
		f.tags[name] = f.add([]byte(body), "")
		if _, err := reg.ImageSize(ctx, h+"/bench/app:"+name, "linux/amd64"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestImageSizeAuthFailures(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		challenge string
		token     func(w http.ResponseWriter)
		fail      string
	}{
		"basic":     {challenge: `Basic realm="registry"`, fail: "needs credentials"},
		"no realm":  {challenge: `Bearer service="x"`, fail: "needs credentials"},
		"bad realm": {challenge: `Bearer realm="ftp://x/token"`, fail: "bad token realm"},
		"refused":   {token: func(w http.ResponseWriter) { http.Error(w, "denied", http.StatusForbidden) }, fail: "403"},
		"empty":     {token: func(w http.ResponseWriter) { w.Write([]byte(`{}`)) }, fail: "no token"},
		"garbage":   {token: func(w http.ResponseWriter) { w.Write([]byte(`<html>`)) }, fail: "token from"},
		"rejected":  {token: func(w http.ResponseWriter) { w.Write([]byte(`{"token":"wrong"}`)) }, fail: "401"},
	} {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/token" {
				// The scope defaults to pulling the repository.
				if r.URL.Query().Get("scope") != "repository:bench/app:pull" {
					http.Error(w, "scope", http.StatusBadRequest)
					return
				}
				tc.token(w)
				return
			}
			ch := tc.challenge
			if ch == "" {
				ch = `Bearer realm="` + srv.URL + `/token"`
			}
			w.Header().Set("Www-Authenticate", ch)
			w.WriteHeader(http.StatusUnauthorized)
		}))
		_, err := (&Registry{}).ImageSize(ctx, strings.TrimPrefix(srv.URL, "http://")+"/bench/app:v1", "linux/amd64")
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), tc.fail) {
			t.Errorf("%s: %v, want %q", name, err, tc.fail)
		}
	}
	// A registry that cannot be reached.
	if _, err := (&Registry{PlainHTTP: func(string) bool { return true }}).ImageSize(ctx, "127.0.0.1:1/x:y", "linux/amd64"); err == nil {
		t.Error("unreachable registry answered")
	}
}

func TestParseBearer(t *testing.T) {
	p, ok := parseBearer(`Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:a/b:pull"`)
	if !ok || p["realm"] != "https://auth.docker.io/token" || p["service"] != "registry.docker.io" || p["scope"] != "repository:a/b:pull" {
		t.Errorf("%v %v", p, ok)
	}
	p, ok = parseBearer(`bearer Realm=https://x/t, service=y`)
	if !ok || p["realm"] != "https://x/t" || p["service"] != "y" {
		t.Errorf("unquoted: %v %v", p, ok)
	}
	for _, bad := range []string{`Basic realm="x"`, `Bearer realm`, `Bearer realm="x`, ``} {
		if _, ok := parseBearer(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestBase(t *testing.T) {
	for ref, want := range map[string]string{
		"postgres":             "https://registry-1.docker.io",
		"ghcr.io/a/b":          "https://ghcr.io",
		"localhost:5000/a":     "http://localhost:5000",
		"127.0.0.1:5000/a":     "http://127.0.0.1:5000",
		"localhost/a":          "http://localhost",
		"registry.local:443/a": "https://registry.local:443",
		"[::1]:5000/a":         "https://[::1]:5000",
	} {
		r, err := ParseReference(ref)
		if err != nil {
			t.Fatal(err)
		}
		if got := (&registryConn{r: &Registry{}, ref: r}).base(); got != want {
			t.Errorf("%s: %s, want %s", ref, got, want)
		}
	}
}

// TestImageSizeLive measures two of the pinned competitor images on their
// public registries when AUTHZ_COLLECT_LIVE is set (it needs the network).
func TestImageSizeLive(t *testing.T) {
	if os.Getenv("AUTHZ_COLLECT_LIVE") == "" {
		t.Skip("set AUTHZ_COLLECT_LIVE=1 to read manifests from Docker Hub and ghcr.io")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, ref := range []string{
		"authzed/spicedb:v1.57.1@sha256:9ea6df2d3cca23ed63aa7205639cf6babaaf1dc9a264ffb1f50c6455658fd6ba",
		"ghcr.io/zitadel/zitadel:v4.20.6@sha256:169179455987c52d89c6c719bcd2871d6797e8a8df7c44396cd96d34eec56363",
	} {
		got, err := (&Registry{}).ImageSize(ctx, ref, "linux/amd64")
		if err != nil {
			t.Fatal(err)
		}
		if got.CompressedBytes < 1<<20 {
			t.Errorf("%s: %+v", ref, got)
		}
		t.Logf("%s: %d bytes in %d layers (manifest %s)", ref, got.CompressedBytes, len(got.LayerBytes), got.Digest)
	}
}
