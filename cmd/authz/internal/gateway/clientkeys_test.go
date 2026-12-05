package gateway

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/cmd/authz/internal/part"
	"github.com/laiwf94/authz/internal/platform/jose"
	"github.com/laiwf94/authz/internal/platform/keys"
)

// writeKeyedConfig writes a wicket configuration whose provider signs in
// with private_key_jwt and RS256 assertions.
func writeKeyedConfig(t *testing.T, dir string) string {
	t.Helper()
	cfg := map[string]any{
		"public_url": "https://auth.example.com",
		"providers": []any{map[string]any{"id": "corp", "type": "oidc", "issuer": "https://idp.example.com",
			"client_id": "c", "client_auth": "private_key_jwt", "client_key_alg": "RS256"}},
		"apps": []any{map[string]any{"id": "app", "hosts": []string{"app.example.com"}, "providers": []string{"corp"},
			"allow": map[string]any{"any_user": true}}},
	}
	b, _ := json.Marshal(cfg)
	p := filepath.Join(dir, "keyed.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func clientKids(t *testing.T, c *http.Client, public string) []string {
	t.Helper()
	resp, err := c.Get("http://" + public + "/jwks/client")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	set, err := jose.ParseKeySet(b)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("/jwks/client: %d %s %v", resp.StatusCode, b, err)
	}
	var out []string
	for _, k := range set.Keys {
		if _, ok := k.Public.(interface{ Size() int }); !ok {
			t.Fatalf("key %s is not an RSA key", k.ID)
		}
		out = append(out, k.ID)
	}
	return out
}

// TestClientKeysFromKeysFile starts the gateway with a private_key_jwt
// provider: the keys file gains a client-rs256 ring, /jwks/client
// publishes it and follows its rotations, and a restart keeps it (#88).
func TestClientKeysFromKeysFile(t *testing.T) {
	g := newKeysGateway(t, 0)
	vars := g.vars(map[string]string{"WICKET_CONFIG": writeKeyedConfig(t, g.dir),
		"WICKET_CLIENT_ROTATE_EVERY": fast.RotateEvery.String(), "WICKET_CLIENT_OVERLAP": fast.Overlap.String()})
	g.start(part.Host{}, vars)
	set, err := keys.Load(g.keysFile)
	if err != nil {
		t.Fatal(err)
	}
	ring := set.Ring("client-rs256")
	if ring == nil || ring.Alg() != keys.RS256 || ring.Policy() != fast {
		t.Fatalf("keys file rings %v; client-rs256 %v", set.Names(), ring)
	}
	c := &http.Client{Timeout: 5 * time.Second}
	first := clientKids(t, c, g.public)
	if len(first) < 2 || !slices.Contains(first, ring.Current().ID()) || !slices.Contains(first, ring.Next().ID()) {
		t.Fatalf("/jwks/client lists %v, want the ring's current %s and next %s", first, ring.Current().ID(), ring.Next().ID())
	}
	waitFor(t, func() bool { return strings.Contains(g.log.String(), `"ring":"client-rs256"`) })
	waitFor(t, func() bool { return !slices.Equal(clientKids(t, c, g.public), first) })
	g.stop()

	saved, err := keys.Load(g.keysFile)
	if err != nil {
		t.Fatal(err)
	}
	cur := saved.Ring("client-rs256").Current().ID()
	g.start(part.Host{}, vars)
	defer g.stop()
	if got := clientKids(t, c, g.public); !slices.Contains(got, cur) {
		t.Fatalf("after a restart /jwks/client lists %v, without the saved current key %s", got, cur)
	}
}

// TestClientKeysNeedKeysFile refuses a private_key_jwt provider without a
// keys file, and a client rotation policy the ring would not accept.
func TestClientKeysNeedKeysFile(t *testing.T) {
	g := newKeysGateway(t, 0)
	vars := g.vars(map[string]string{"WICKET_CONFIG": writeKeyedConfig(t, g.dir), "WICKET_COOKIE_KEYS": cookieKey})
	delete(vars, "WICKET_KEYS_FILE")
	err := serveIn(context.Background(), part.Host{}, env(vars), "", io.Discard, nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "provider corp: client_auth private_key_jwt needs a client key ring; set the gateway's keys_file") {
		t.Fatalf("without a keys file: %v", err)
	}
	vars = g.vars(map[string]string{"WICKET_CLIENT_ROTATE_EVERY": "1h", "WICKET_CLIENT_OVERLAP": "0s"})
	err = serveIn(context.Background(), part.Host{}, env(vars), "", io.Discard, nil, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "WICKET_CLIENT_ROTATE_EVERY, WICKET_CLIENT_OVERLAP") {
		t.Fatalf("a rotating client ring with no overlap: %v", err)
	}
	if _, err := (&fileKeys{}).clientRing(keys.HS256); err == nil {
		t.Fatal("an HS256 client ring")
	}
}
