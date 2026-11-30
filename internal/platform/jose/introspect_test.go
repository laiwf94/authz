package jose

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func introBody(t testing.TB, change func(map[string]any)) []byte {
	t.Helper()
	c := atClaims()
	c["active"] = true
	delete(c, "jti")
	delete(c, "iat")
	if change != nil {
		change(c)
	}
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestIntrospectionActive(t *testing.T) {
	in, err := ParseIntrospection(introBody(t, func(c map[string]any) {
		c["token_type"] = "Bearer"
		c["auth_time"] = atNow.Unix() - 60
		c["acr"] = "mfa"
		c["email"] = "alice@example.com"
	}))
	if err != nil || !in.Active {
		t.Fatalf("%+v %v", in, err)
	}
	if exp, ok := in.Expiry(); !ok || exp.Time() != atNow.Add(300*time.Second) {
		t.Fatalf("expiry %v %v", exp, ok)
	}
	// jti and iat are optional in an introspection answer, and so is iss.
	a, err := in.Verify(atExpect())
	if err != nil {
		t.Fatal(err)
	}
	if a.Subject != "alice" || a.ClientID != "cli" || a.JTI != "" || a.ACR != "mfa" || a.AuthTime == nil ||
		strings.Join(a.Scopes, " ") != "read write" || a.String("email") != "alice@example.com" {
		t.Fatalf("claims %+v", a)
	}
	noIss, err := ParseIntrospection(introBody(t, func(c map[string]any) { delete(c, "iss") }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noIss.Verify(atExpect()); err != nil {
		t.Fatalf("no iss: %v", err)
	}
	// One answer is checked again for every request, at its own time and
	// for its own resource server, and is not changed by it.
	later := atExpect()
	later.Now = atNow.Add(10 * time.Minute)
	if _, err := in.Verify(later); AccessReason(err) != ReasonExpired {
		t.Fatalf("later: %v", err)
	}
	other := atExpect()
	other.Audiences = []string{"https://other.example"}
	if _, err := in.Verify(other); AccessReason(err) != ReasonAudience {
		t.Fatalf("other audience: %v", err)
	}
	if _, err := in.Verify(atExpect()); err != nil {
		t.Fatalf("again: %v", err)
	}
}

func TestIntrospectionInactive(t *testing.T) {
	// Whatever else an inactive answer says is not read.
	in, err := ParseIntrospection([]byte(`{"active":false,"sub":"alice","exp":"soon"}`))
	if err != nil || in.Active {
		t.Fatalf("%+v %v", in, err)
	}
	if _, ok := in.Expiry(); ok {
		t.Fatal("an inactive answer has an expiry")
	}
	if _, err := in.Verify(atExpect()); AccessReason(err) != ReasonInactive {
		t.Fatalf("got %v", err)
	}
}

func TestIntrospectionRefusals(t *testing.T) {
	cases := []struct {
		name   string
		change func(map[string]any)
		reason string
	}{
		{"other issuer", func(c map[string]any) { c["iss"] = "https://evil.example" }, ReasonIssuer},
		{"other API", func(c map[string]any) { c["aud"] = "https://other.example" }, ReasonAudience},
		{"no audience", func(c map[string]any) { delete(c, "aud") }, ReasonAudience},
		{"no exp", func(c map[string]any) { delete(c, "exp") }, ReasonMissing},
		{"expired", func(c map[string]any) { c["exp"] = atNow.Unix() - 31 }, ReasonExpired},
		{"not yet", func(c map[string]any) { c["nbf"] = atNow.Unix() + 60 }, ReasonNotYet},
		{"issued in the future", func(c map[string]any) { c["iat"] = atNow.Unix() + 60 }, ReasonIssuedAt},
		{"lives two hours", func(c map[string]any) { c["iat"] = atNow.Unix() - 7200 }, ReasonLifetime},
		{"no sub", func(c map[string]any) { delete(c, "sub") }, ReasonMissing},
		{"no client_id", func(c map[string]any) { delete(c, "client_id") }, ReasonMissing},
		{"bad scope", func(c map[string]any) { c["scope"] = "read  write" }, ReasonScope},
		{"refresh token", func(c map[string]any) { c["token_type"] = "refresh_token" }, ReasonTokenType},
		{"bad cnf", func(c map[string]any) { c["cnf"] = map[string]string{"jkt": "short"} }, ReasonMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in, err := ParseIntrospection(introBody(t, c.change))
			if err != nil {
				t.Fatal(err)
			}
			if a, err := in.Verify(atExpect()); AccessReason(err) != c.reason {
				t.Fatalf("got %+v %v, want %s", a, err, c.reason)
			}
		})
	}
	// DPoP tokens are access tokens too; their cnf is checked by the caller.
	in, err := ParseIntrospection(introBody(t, func(c map[string]any) {
		c["token_type"] = "DPoP"
		c["cnf"] = map[string]string{"jkt": enc(make([]byte, 32))}
	}))
	if err != nil {
		t.Fatal(err)
	}
	if a, err := in.Verify(atExpect()); err != nil || a.Confirmation == nil {
		t.Fatalf("DPoP: %+v %v", a, err)
	}
}

// An answer that cannot be read is no answer: ReasonMalformed, which the
// caller reports as the server failing.
func TestParseIntrospectionMalformed(t *testing.T) {
	for name, body := range map[string]string{
		"empty":           ``,
		"not an object":   `[true]`,
		"no active":       `{"sub":"alice"}`,
		"active a string": `{"active":"true"}`,
		"trailing data":   `{"active":false} {}`,
		"bad claims":      `{"active":true,"exp":"soon"}`,
		"bad extra":       `{"active":true,"client_id":5}`,
		"huge":            `{"active":false,"x":"` + strings.Repeat("a", MaxIntrospectionBytes) + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			in, err := ParseIntrospection([]byte(body))
			var ce *ClaimError
			if !errors.As(err, &ce) || ce.Reason != ReasonMalformed {
				t.Fatalf("got %+v %v", in, err)
			}
		})
	}
}

func FuzzParseIntrospection(f *testing.F) {
	f.Add(introBody(f, nil))
	f.Add(introBody(f, func(c map[string]any) { c["cnf"] = map[string]string{"x5t#S256": enc(make([]byte, 32))} }))
	f.Add([]byte(`{"active":false}`))
	f.Add([]byte(`{"active":true,"token_type":"refresh_token"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		in, err := ParseIntrospection(b)
		if err != nil {
			if AccessReason(err) != ReasonMalformed {
				t.Fatalf("parse error %v without ReasonMalformed", err)
			}
			return
		}
		a, err := in.Verify(atExpect())
		if err != nil {
			if AccessReason(err) == "" {
				t.Fatal("error without a reason")
			}
			return
		}
		// Whatever passes is active and meets every rule.
		exp, ok := in.Expiry()
		if !in.Active || !ok || !atNow.Before(exp.Time().Add(30*time.Second)) || a.Subject == "" || a.ClientID == "" ||
			!contains(a.Audience, "https://api.example") || (a.Issuer != "" && a.Issuer != "https://as.example") {
			t.Fatalf("accepted %+v", a)
		}
	})
}

func BenchmarkIntrospectionVerify(b *testing.B) {
	in, err := ParseIntrospection(introBody(b, nil))
	if err != nil {
		b.Fatal(err)
	}
	e := atExpect()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := in.Verify(e); err != nil {
			b.Fatal(err)
		}
	}
}
