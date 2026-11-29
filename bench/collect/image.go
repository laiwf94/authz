package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Reference is an image reference split into what the registry API needs.
type Reference struct {
	Registry   string // host[:port] the API is served on
	Repository string // such as library/postgres or authzed/spicedb
	Tag        string // empty when only a digest is given
	Digest     string // sha256:..., empty when only a tag is given
}

// String is the reference written out in full.
func (r Reference) String() string {
	s := r.Registry + "/" + r.Repository
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}

var (
	repoRE   = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)
	tagRE    = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hostRE   = regexp.MustCompile(`^(?:[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*|\[[0-9a-fA-F:]+\])(?::[0-9]+)?$`)
)

// ParseReference reads an image reference as docker does: the first path
// component is a registry when it holds a dot or a colon or is localhost,
// and docker.io otherwise, whose one-component names are under library/.
// A reference with neither tag nor digest means the tag latest; with both,
// the digest decides what is fetched.
func ParseReference(s string) (Reference, error) {
	var r Reference
	name := s
	if i := strings.IndexByte(name, '@'); i >= 0 {
		name, r.Digest = name[:i], name[i+1:]
		if !digestRE.MatchString(r.Digest) {
			return Reference{}, fmt.Errorf("collect: image %q: digest must be sha256:<64 hex>", s)
		}
	}
	if i := strings.LastIndexByte(name, ':'); i >= 0 && !strings.Contains(name[i:], "/") {
		name, r.Tag = name[:i], name[i+1:]
		if !tagRE.MatchString(r.Tag) {
			return Reference{}, fmt.Errorf("collect: image %q: bad tag %q", s, r.Tag)
		}
	}
	first, rest, ok := strings.Cut(name, "/")
	if ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		if !hostRE.MatchString(first) {
			return Reference{}, fmt.Errorf("collect: image %q: bad registry %q", s, first)
		}
		r.Registry, r.Repository = first, rest
	} else {
		r.Registry, r.Repository = "docker.io", name
		if !ok {
			r.Repository = "library/" + name
		}
	}
	if !repoRE.MatchString(r.Repository) {
		return Reference{}, fmt.Errorf("collect: image %q: bad repository %q", s, r.Repository)
	}
	if r.Tag == "" && r.Digest == "" {
		r.Tag = "latest"
	}
	return r, nil
}

// Media types of manifests and indexes, OCI and Docker.
const (
	mediaOCIIndex       = "application/vnd.oci.image.index.v1+json"
	mediaDockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
	mediaOCIManifest    = "application/vnd.oci.image.manifest.v1+json"
	mediaDockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
)

var acceptManifests = strings.Join([]string{mediaOCIIndex, mediaDockerList, mediaOCIManifest, mediaDockerManifest}, ", ")

// maxManifest bounds a manifest or index read from a registry.
const maxManifest = 4 << 20

// ImageSize is an image's size as its registry manifest lists it.
type ImageSize struct {
	Reference string `json:"reference"`
	// Index is the digest of the index the platform's manifest was picked
	// from, empty when the reference names a manifest itself.
	Index     string `json:"index_digest,omitempty"`
	Digest    string `json:"manifest_digest"`
	MediaType string `json:"media_type"`
	Platform  string `json:"platform"`
	// ConfigBytes and LayerBytes are the blob sizes the manifest lists;
	// CompressedBytes is their sum, what a pull downloads.
	ConfigBytes     int64   `json:"config_bytes"`
	LayerBytes      []int64 `json:"layer_bytes"`
	CompressedBytes int64   `json:"compressed_bytes"`
}

// Registry reads manifests over the OCI distribution API, anonymously, with
// a bearer token when the registry asks for one.
type Registry struct {
	Client *http.Client // nil for http.DefaultClient
	// PlainHTTP says whether a registry is reached without TLS; nil means
	// only localhost and 127.0.0.1, as a local registry:2 serves.
	PlainHTTP func(host string) bool
}

// ImageSize fetches ref's manifest, picks platform (os/arch or
// os/arch/variant, such as linux/amd64) from an index, and adds up the
// sizes of its config and layers. Every manifest fetched by digest must
// have that digest.
func (r *Registry) ImageSize(ctx context.Context, ref, platform string) (ImageSize, error) {
	rf, err := ParseReference(ref)
	if err != nil {
		return ImageSize{}, err
	}
	osName, arch, variant, err := parsePlatform(platform)
	if err != nil {
		return ImageSize{}, err
	}
	c := &registryConn{r: r, ref: rf}
	want := rf.Digest
	if want == "" {
		want = rf.Tag
	}
	body, media, digest, err := c.manifest(ctx, want, rf.Digest)
	if err != nil {
		return ImageSize{}, err
	}
	size := ImageSize{Reference: rf.String(), Platform: platform}
	if media == mediaOCIIndex || media == mediaDockerList {
		var idx struct {
			Manifests []struct {
				MediaType string `json:"mediaType"`
				Digest    string `json:"digest"`
				Size      int64  `json:"size"`
				Platform  *struct {
					OS           string `json:"os"`
					Architecture string `json:"architecture"`
					Variant      string `json:"variant"`
				} `json:"platform"`
			} `json:"manifests"`
		}
		if err := json.Unmarshal(body, &idx); err != nil {
			return ImageSize{}, fmt.Errorf("collect: %s: index: %w", rf, err)
		}
		found := ""
		for _, m := range idx.Manifests {
			p := m.Platform
			if p != nil && p.OS == osName && p.Architecture == arch && (variant == "" || p.Variant == variant) {
				if !digestRE.MatchString(m.Digest) {
					return ImageSize{}, fmt.Errorf("collect: %s: index lists bad digest %q", rf, m.Digest)
				}
				found = m.Digest
				break
			}
		}
		if found == "" {
			return ImageSize{}, fmt.Errorf("collect: %s has no %s image", rf, platform)
		}
		size.Index = digest
		if body, media, digest, err = c.manifest(ctx, found, found); err != nil {
			return ImageSize{}, err
		}
	}
	if media != mediaOCIManifest && media != mediaDockerManifest {
		return ImageSize{}, fmt.Errorf("collect: %s: unexpected manifest type %q", rf, media)
	}
	var m struct {
		Config struct {
			Size int64 `json:"size"`
		} `json:"config"`
		Layers []struct {
			Size int64 `json:"size"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(body, &m); err != nil {
		return ImageSize{}, fmt.Errorf("collect: %s: manifest: %w", rf, err)
	}
	if m.Config.Size <= 0 || len(m.Layers) == 0 {
		return ImageSize{}, fmt.Errorf("collect: %s: manifest lists no config or no layers", rf)
	}
	size.Digest, size.MediaType = digest, media
	size.ConfigBytes = m.Config.Size
	size.CompressedBytes = m.Config.Size
	for _, l := range m.Layers {
		if l.Size <= 0 {
			return ImageSize{}, fmt.Errorf("collect: %s: manifest lists a layer of %d bytes", rf, l.Size)
		}
		size.LayerBytes = append(size.LayerBytes, l.Size)
		size.CompressedBytes += l.Size
	}
	return size, nil
}

// parsePlatform splits os/arch[/variant].
func parsePlatform(p string) (osName, arch, variant string, err error) {
	parts := strings.Split(p, "/")
	if len(parts) < 2 || len(parts) > 3 || slices.Contains(parts, "") {
		return "", "", "", fmt.Errorf("collect: platform %q: want os/arch or os/arch/variant", p)
	}
	if len(parts) == 3 {
		variant = parts[2]
	}
	return parts[0], parts[1], variant, nil
}

// registryConn is one image's conversation with its registry.
type registryConn struct {
	r     *Registry
	ref   Reference
	token string
}

func (c *registryConn) base() string {
	host := c.ref.Registry
	if host == "docker.io" {
		host = "registry-1.docker.io"
	}
	plain := c.r.PlainHTTP
	if plain == nil {
		plain = func(h string) bool {
			name := h
			if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.HasSuffix(h, "]") {
				name = h[:i]
			}
			return name == "localhost" || name == "127.0.0.1"
		}
	}
	if plain(c.ref.Registry) {
		return "http://" + host
	}
	return "https://" + host
}

func (c *registryConn) client() *http.Client {
	if c.r.Client != nil {
		return c.r.Client
	}
	return http.DefaultClient
}

// manifest fetches the manifest named by tag or digest. The body must hash
// to digest when that is set, and to the Docker-Content-Digest header when
// the registry sends one. It returns the body, its media type and its
// digest.
func (c *registryConn) manifest(ctx context.Context, name, digest string) ([]byte, string, string, error) {
	u := c.base() + "/v2/" + c.ref.Repository + "/manifests/" + name
	resp, err := c.get(ctx, u, acceptManifests)
	if err != nil {
		return nil, "", "", err
	}
	if resp.StatusCode == http.StatusUnauthorized && c.token == "" {
		challenge := resp.Header.Get("Www-Authenticate")
		resp.Body.Close()
		if err := c.authorize(ctx, challenge); err != nil {
			return nil, "", "", err
		}
		if resp, err = c.get(ctx, u, acceptManifests); err != nil {
			return nil, "", "", err
		}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifest+1))
	if err != nil {
		return nil, "", "", fmt.Errorf("collect: %s: %w", u, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, "", "", fmt.Errorf("collect: GET %s: %s: %s", u, resp.Status, snippet(body))
	}
	if len(body) > maxManifest {
		return nil, "", "", fmt.Errorf("collect: GET %s: manifest over %d bytes", u, maxManifest)
	}
	sum := sha256.Sum256(body)
	got := "sha256:" + hex.EncodeToString(sum[:])
	if digest != "" && got != digest {
		return nil, "", "", fmt.Errorf("collect: GET %s: manifest has digest %s", u, got)
	}
	// Fetched by tag, the registry's own digest header is the check.
	if h := resp.Header.Get("Docker-Content-Digest"); h != "" && h != got {
		return nil, "", "", fmt.Errorf("collect: GET %s: manifest has digest %s, the registry says %s", u, got, h)
	}
	var head struct {
		MediaType string `json:"mediaType"`
	}
	if err := json.Unmarshal(body, &head); err != nil {
		return nil, "", "", fmt.Errorf("collect: GET %s: %w", u, err)
	}
	media := head.MediaType
	if media == "" {
		media, _, _ = strings.Cut(resp.Header.Get("Content-Type"), ";")
		media = strings.TrimSpace(media)
	}
	return body, media, got, nil
}

func (c *registryConn) get(ctx context.Context, u, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("collect: %w", err)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("collect: %w", err)
	}
	return resp, nil
}

// authorize answers a Bearer challenge with an anonymous token for pulling
// the repository.
func (c *registryConn) authorize(ctx context.Context, challenge string) error {
	params, ok := parseBearer(challenge)
	if !ok || params["realm"] == "" {
		return fmt.Errorf("collect: %s needs credentials (challenge %q); only anonymous pulls are measured", c.ref.Registry, challenge)
	}
	realm, err := url.Parse(params["realm"])
	if err != nil || (realm.Scheme != "https" && realm.Scheme != "http") {
		return fmt.Errorf("collect: %s: bad token realm %q", c.ref.Registry, params["realm"])
	}
	q := realm.Query()
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	scope := params["scope"]
	if scope == "" {
		scope = "repository:" + c.ref.Repository + ":pull"
	}
	q.Set("scope", scope)
	realm.RawQuery = q.Encode()
	resp, err := c.get(ctx, realm.String(), "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("collect: token from %s: %w", realm.Host, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("collect: token from %s: %s: %s", realm.Host, resp.Status, snippet(body))
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		return fmt.Errorf("collect: token from %s: %w", realm.Host, err)
	}
	c.token = tok.Token
	if c.token == "" {
		c.token = tok.AccessToken
	}
	if c.token == "" {
		return errors.New("collect: token from " + realm.Host + ": no token in the answer")
	}
	return nil
}

// parseBearer reads `Bearer k="v",k2="v2"`.
func parseBearer(h string) (map[string]string, bool) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return nil, false
	}
	params := map[string]string{}
	rest = strings.TrimSpace(rest)
	for rest != "" {
		k, v, ok := strings.Cut(rest, "=")
		if !ok {
			return nil, false
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, `"`) {
			end := strings.IndexByte(v[1:], '"')
			if end < 0 {
				return nil, false
			}
			params[k], rest = v[1:1+end], v[2+end:]
		} else {
			end := strings.IndexByte(v, ',')
			if end < 0 {
				end = len(v)
			}
			params[k], rest = v[:end], v[end:]
		}
		rest = strings.TrimPrefix(strings.TrimSpace(rest), ",")
		rest = strings.TrimSpace(rest)
	}
	return params, true
}

func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}
