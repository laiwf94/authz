package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/laiwf94/authz/internal/platform/jose"
	"github.com/laiwf94/authz/internal/platform/logging/logtest"
)

// The API of docs/API.md end to end, through the built `authz fakeidp`,
// `authz gateway` and `authz login`: one orders API behind a TLS proxy
// set up as docs/proxies.md sets up nginx (auth_request, the verified
// client certificate forwarded in an RFC 9440 Client-Cert header), taken
// by every kind of caller at once.
//
//   - alice in a browser signs in over OpenID Connect and reads the
//     orders and the admin area, but cannot place an order, which only
//     services with orders:write may;
//   - bob, a developer, runs `authz login` with the device flow for the
//     API's resource and calls it with `authz login token`: the opaque
//     token is introspected, lets him read, not write; after
//     `authz login logout` it stops working once the cached answer ends;
//   - billing, a backend service, gets an RFC 9068 JWT with the client
//     credentials grant and reads and writes; a token it gets for another
//     API is refused;
//   - reports holds a DPoP-bound token and calls with a fresh proof per
//     request; a replayed proof and the token sent as Bearer are refused;
//   - ledger holds a token bound to its client certificate; the token
//     with another certificate, with none, or with a Client-Cert header
//     the client wrote itself is refused;
//   - a caller with no credentials gets the challenges of every scheme
//     the API takes, and a browser with none is sent to sign in.
//
// The app sees the identity of each caller in the gateway's headers and
// nothing else, and no token, proof, cookie or secret reaches the
// gateway's log or audit chain.
func TestAPIForBrowsersAndServices(t *testing.T) {
	const (
		api          = "https://orders.example"
		webSecret    = "orders-web-secret-0123456789abcdef"
		billingSec   = "billing-secret-0123456789abcdef"
		reportsSec   = "reports-secret-0123456789abcdef"
		ledgerSec    = "ledger-secret-0123456789abcdef"
		cacheTTL     = 2 * time.Second
		devicePollMs = 5000
	)
	dir := t.TempDir()
	chain := filepath.Join(dir, "audit.jsonl")
	gwLog := filepath.Join(dir, "gateway.log")
	scan := logtest.Check(t).Known(webSecret, billingSec, reportsSec, ledgerSec, gatewayCookieKey)
	scan.File(chain)
	scan.File(gwLog)

	// The identity provider, over TLS with demo certificates.
	if out, err := mainCommand("fakeidp gencert -dir " + dir + " -hosts 127.0.0.1").CombinedOutput(); err != nil {
		t.Fatalf("gencert: %v %s", err, out)
	}
	caFile := filepath.Join(dir, "ca.pem")
	idpAddr := freeLoopbackAddr(t)
	issuer := "https://" + idpAddr

	// The proxy's address is the gateway's public URL and the API's host.
	proxy := httptest.NewUnstartedServer(nil)
	public := "https://" + proxy.Listener.Addr().String()
	appHost := proxy.Listener.Addr().String()

	writeJSONFile(t, filepath.Join(dir, "fakeidp.json"), map[string]any{
		"issuer": issuer,
		"clients": []any{
			map[string]any{"id": "orders-web", "secret_env": "ORDERS_WEB_SECRET", "redirect_uris": []string{public + "/callback/corp"}},
			map[string]any{"id": "authz-cli", "public": true, "redirect_uris": []string{"http://127.0.0.1/callback"}},
			map[string]any{"id": "billing", "secret_env": "BILLING_SECRET", "scopes": []string{"orders:read", "orders:write"}},
			map[string]any{"id": "reports", "secret_env": "REPORTS_SECRET", "scopes": []string{"orders:read"}},
			map[string]any{"id": "ledger", "secret_env": "LEDGER_SECRET", "scopes": []string{"orders:read", "orders:write"}},
		},
	})
	idpCmd, idpLogs := startChild(t, "authz", fmt.Sprintf("fakeidp -config %s -addr %s -tls-cert %s -tls-key %s",
		filepath.Join(dir, "fakeidp.json"), idpAddr, filepath.Join(dir, "tls.pem"), filepath.Join(dir, "tls-key.pem")), true,
		"ORDERS_WEB_SECRET="+webSecret, "BILLING_SECRET="+billingSec, "REPORTS_SECRET="+reportsSec, "LEDGER_SECRET="+ledgerSec)
	waitLog(t, idpLogs, "msg", "fakeidp listening")
	go func() {
		for range idpLogs {
		}
	}()

	// The gateway: the API takes browsers signed in to corp, and tokens
	// for its resource: RFC 9068 JWTs, opaque tokens introspected at
	// corp, DPoP-bound and certificate-bound tokens.
	writeJSONFile(t, filepath.Join(dir, "gateway.json"), map[string]any{
		"public_url": public,
		"providers": []any{map[string]any{"id": "corp", "type": "oidc", "issuer": issuer, "ca_file": caFile,
			"client_id": "orders-web", "client_secret_env": "ORDERS_WEB_SECRET",
			"introspection": map[string]any{"endpoint": issuer + "/introspect", "cache_ttl": cacheTTL.String(), "negative_ttl": "1s"}}},
		"apps": []any{map[string]any{
			"id": "orders", "hosts": []string{appHost}, "providers": []string{"corp"},
			"allow":  map[string]any{"any_user": true},
			"public": []string{"/health"},
			"bearer": map[string]any{"audiences": []string{api}, "introspect": "corp", "mtls": map[string]any{"format": "rfc9440"}},
			"paths": []any{
				map[string]any{"path": "/orders", "methods": []string{"GET"}, "allow": map[string]any{"any_user": true, "scopes": []string{"orders:read"}}},
				map[string]any{"path": "/orders", "methods": []string{"POST"}, "allow": map[string]any{"scopes": []string{"orders:write"}}},
				map[string]any{"path": "/admin", "allow": map[string]any{"groups": []string{"admins"}}},
			},
		}},
	})
	gw := mainCommand("gateway")
	gw.Env = append(gw.Env, "WICKET_CONFIG="+filepath.Join(dir, "gateway.json"), "WICKET_COOKIE_KEYS="+gatewayCookieKey,
		"WICKET_ADDR=127.0.0.1:0", "WICKET_ADMIN_ADDR=127.0.0.1:0", "WICKET_SESSION_FILE="+filepath.Join(dir, "sessions.log"),
		"WICKET_SIGNING_KEYS=", "WICKET_ADMIN_TOKEN=", "WICKET_AUDIT_LOG="+chain, "ORDERS_WEB_SECRET="+webSecret)
	logFile, err := os.Create(gwLog)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	gw.Stdout, gw.Stderr = logFile, os.Stderr
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gw.Process.Kill(); gw.Wait() })
	gwAddr := waitFileLog(t, gwLog, "listening")["addr"].(string)

	// The proxy, as nginx with auth_request and ssl_verify_client
	// optional_no_ca: the gateway's own paths go to the gateway; every
	// other request is decided by a forward-auth subrequest that carries
	// the caller's cookie, Authorization and DPoP headers and the client
	// certificate of the TLS connection, never one the caller wrote. A
	// browser that must sign in is redirected; any other refusal is
	// passed on with its challenge.
	gwURL, _ := url.Parse("http://" + gwAddr)
	toGateway := httputil.NewSingleHostReverseProxy(gwURL)
	type seen struct{ User, Email, Groups, Provider, Method, Path, Forged string }
	proxy.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	proxy.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, p := range []string{"/login", "/callback/", "/logout", "/logged-out"} {
			if strings.HasPrefix(r.URL.Path, p) {
				r.Header.Set("X-Forwarded-Proto", "https")
				r.Header.Set("X-Forwarded-Host", r.Host)
				toGateway.ServeHTTP(w, r)
				return
			}
		}
		sub, _ := http.NewRequest("GET", "http://"+gwAddr+"/auth", nil)
		for _, h := range []string{"Cookie", "Authorization", "Dpop", "Accept"} {
			sub.Header[h] = r.Header[h]
		}
		sub.Header.Set("X-Forwarded-Proto", "https")
		sub.Header.Set("X-Forwarded-Host", r.Host)
		sub.Header.Set("X-Forwarded-Uri", r.URL.RequestURI())
		sub.Header.Set("X-Forwarded-Method", r.Method)
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			sub.Header.Set("Client-Cert", ":"+base64.StdEncoding.EncodeToString(r.TLS.PeerCertificates[0].Raw)+":")
		}
		resp, err := http.DefaultClient.Do(sub)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			if loc := resp.Header.Get("X-Auth-Redirect"); resp.StatusCode == http.StatusUnauthorized && loc != "" &&
				strings.Contains(r.Header.Get("Accept"), "text/html") {
				http.Redirect(w, r, loc, http.StatusFound)
				return
			}
			w.Header()["Www-Authenticate"] = resp.Header["Www-Authenticate"]
			w.WriteHeader(resp.StatusCode)
			return
		}
		// The app: what reached it, with the identity headers the gateway
		// answered with in place of any the caller sent.
		forged := r.Header.Get("X-Auth-User")
		for _, h := range []string{"X-Auth-User", "X-Auth-Email", "X-Auth-Groups", "X-Auth-Provider"} {
			r.Header[h] = resp.Header[h]
		}
		json.NewEncoder(w).Encode(seen{r.Header.Get("X-Auth-User"), r.Header.Get("X-Auth-Email"), r.Header.Get("X-Auth-Groups"),
			r.Header.Get("X-Auth-Provider"), r.Method, r.URL.Path, forged})
	})
	proxy.StartTLS()
	defer proxy.Close()

	idpCA, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(idpCA)
	roots.AddCert(proxy.Certificate())
	client := func(certs ...tls.Certificate) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: certs}},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}

	// call makes one API request and returns its status, challenge and,
	// on 200, what the app saw.
	type answer struct {
		status    int
		challenge string
		app       seen
	}
	call := func(c *http.Client, method, path string, hdr ...string) answer {
		t.Helper()
		req, _ := http.NewRequest(method, public+path, nil)
		req.Header.Set("Accept", "application/json")
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Add(hdr[i], hdr[i+1])
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		a := answer{status: resp.StatusCode, challenge: strings.Join(resp.Header.Values("Www-Authenticate"), " | ")}
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&a.app); err != nil {
				t.Fatal(err)
			}
		}
		return a
	}
	allowed := func(what string, a answer, user, method, path string) {
		t.Helper()
		if a.status != http.StatusOK || a.app.User != user || a.app.Provider != "corp" || a.app.Method != method || a.app.Path != path {
			t.Fatalf("%s: %+v\ngateway log:\n%s", what, a, tail(gwLog, 20))
		}
	}
	refused := func(what string, a answer, status int, scheme, code, reason string) {
		t.Helper()
		if a.status != status || !strings.HasPrefix(a.challenge, scheme+` realm="wicket", error="`+code+`"`) ||
			(reason != "" && !strings.Contains(a.challenge, ": "+reason+`"`)) {
			t.Fatalf("%s: got %d %q, want %d %s %s %s\ngateway log:\n%s", what, a.status, a.challenge, status, scheme, code, reason, tail(gwLog, 20))
		}
	}

	// No credentials: an API client is told every scheme the API takes,
	// a browser is sent to sign in, and the public path needs nothing.
	anon := call(client(), "GET", "/orders")
	if anon.status != http.StatusUnauthorized || !strings.HasPrefix(anon.challenge, `Cookie realm="wicket" | Bearer realm="wicket" | DPoP realm="wicket", algs="`) ||
		!strings.Contains(anon.challenge, "DPoP realm=") || !strings.Contains(anon.challenge, "algs=") {
		t.Fatalf("anonymous API call: %+v", anon)
	}
	if a := call(client(), "GET", "/health"); a.status != http.StatusOK || a.app.User != "" {
		t.Fatalf("public path: %+v", a)
	}

	// alice, in a browser.
	jar, _ := cookiejar.New(nil)
	browser := client()
	browser.Jar = jar
	browser.CheckRedirect = nil
	page := browserGet(t, browser, public+"/orders")
	action, form := loginForm(t, page)
	form.Set("username", "alice")
	form.Set("password", "alice-pass")
	resp, err := browser.PostForm(action, form)
	if err != nil {
		t.Fatal(err)
	}
	var app seen
	json.NewDecoder(resp.Body).Decode(&app)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Request.URL.String() != public+"/orders" || app.User != "alice" ||
		app.Email != "alice@example.org" || app.Groups != "eng,admins" || app.Provider != "corp" {
		t.Fatalf("alice after sign-in: %d at %s, app saw %+v", resp.StatusCode, resp.Request.URL, app)
	}
	allowed("alice reads the admin area", call(browser, "GET", "/admin"), "alice", "GET", "/admin")
	if a := call(browser, "POST", "/orders"); a.status != http.StatusForbidden {
		t.Fatalf("alice places an order from her browser: %+v", a)
	}
	if a := call(browser, "GET", "/orders", "X-Auth-User", "root"); a.app.User != "alice" || a.app.Forged != "root" {
		t.Fatalf("a forged identity header reached the app as the identity: %+v", a)
	}

	// bob, a developer, signs in with `authz login` over the device flow.
	loginEnv := []string{"AUTHZ_LOGIN_DIR=" + filepath.Join(dir, "logins"), "AUTHZ_LOGIN_ISSUER=" + issuer,
		"AUTHZ_LOGIN_CLIENT_ID=authz-cli"}
	login := mainCommand("login -flow device -store file -ca-file " + caFile + " -timeout 1m -resource " + api)
	login.Env = append(login.Env, loginEnv...)
	login.Env = append(login.Env, "AUTHZ_LOGIN_SCOPE=openid offline_access orders:read")
	stderr, err := login.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := login.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { login.Process.Kill(); login.Wait() })
	userCode, loginOut := deviceCode(t, stderr)
	resp, err = client().PostForm(issuer+"/device", url.Values{"user_code": {userCode}, "username": {"bob"},
		"password": {"bob-pass"}, "action": {"allow"}})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bob approves the device: %v %v", err, resp)
	}
	resp.Body.Close()
	if err := waitExitWithin(login, 2*devicePollMs*time.Millisecond+10*time.Second); err != nil {
		t.Fatalf("authz login: %v\n%s", err, loginOut())
	}
	if out := loginOut(); !strings.Contains(out, "Logged in to "+issuer+" as bob (bob@example.org)") {
		t.Fatalf("authz login said:\n%s", out)
	}
	tokCmd := mainCommand("login token -store file")
	tokCmd.Env = append(tokCmd.Env, loginEnv...)
	out, err := tokCmd.Output()
	if err != nil {
		t.Fatalf("authz login token: %v", err)
	}
	devToken := strings.TrimSpace(string(out))
	scan.Known(devToken)
	bob := client()
	allowed("bob reads with his CLI token", call(bob, "GET", "/orders", "Authorization", "Bearer "+devToken), "bob", "GET", "/orders")
	refused("bob places an order", call(bob, "POST", "/orders", "Authorization", "Bearer "+devToken),
		http.StatusForbidden, "Bearer", "insufficient_scope", "")
	if a := call(bob, "GET", "/admin", "Authorization", "Bearer "+devToken); a.status != http.StatusForbidden {
		t.Fatalf("bob in the admin area: %+v", a)
	}
	logout := mainCommand("login logout -store file")
	logout.Env = append(logout.Env, loginEnv...)
	if out, err := logout.CombinedOutput(); err != nil {
		t.Fatalf("authz login logout: %v %s", err, out)
	}
	loggedOut := time.Now()
	for {
		a := call(bob, "GET", "/orders", "Authorization", "Bearer "+devToken)
		if a.status == http.StatusUnauthorized {
			refused("bob's token after logout", a, http.StatusUnauthorized, "Bearer", "invalid_token", "access_token_inactive")
			break
		}
		if a.status != http.StatusOK || time.Since(loggedOut) > cacheTTL+2*time.Second {
			t.Fatalf("bob's revoked token %s after logout: %+v", time.Since(loggedOut), a)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// billing, a service with an RFC 9068 token for the API.
	billing := client()
	tok, typ := serviceToken(t, billing, issuer, "billing", billingSec, api, "orders:read orders:write", "")
	scan.Known(tok)
	if typ != "Bearer" {
		t.Fatalf("billing's token type %q", typ)
	}
	allowed("billing reads", call(billing, "GET", "/orders", "Authorization", "Bearer "+tok), "billing", "GET", "/orders")
	allowed("billing places an order", call(billing, "POST", "/orders", "Authorization", "Bearer "+tok), "billing", "POST", "/orders")
	if a := call(billing, "GET", "/admin", "Authorization", "Bearer "+tok); a.status != http.StatusForbidden {
		t.Fatalf("billing in the admin area: %+v", a)
	}
	other, _ := serviceToken(t, billing, issuer, "billing", billingSec, "https://stock.example", "orders:write", "")
	scan.Known(other)
	refused("a token for another API", call(billing, "POST", "/orders", "Authorization", "Bearer "+other),
		http.StatusUnauthorized, "Bearer", "invalid_token", "access_token_wrong_audience")
	if a := call(billing, "POST", "/orders", "Authorization", "Bearer "+tok, "Cookie", cookieHeader(jar.Cookies(mustURL(public)))); a.app.User != "billing" {
		t.Fatalf("a session sent with a token lent it its user: %+v", a)
	}

	// reports, a service holding a DPoP-bound token.
	reports := client()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dtok, typ := serviceToken(t, reports, issuer, "reports", reportsSec, api, "orders:read",
		apiDPoPProof(t, key, "POST", issuer+"/token", ""))
	scan.Known(dtok)
	if typ != "DPoP" {
		t.Fatalf("reports' token type %q", typ)
	}
	proof := apiDPoPProof(t, key, "GET", public+"/orders", dtok)
	scan.Known(proof)
	allowed("reports reads with a proof", call(reports, "GET", "/orders", "Authorization", "DPoP "+dtok, "DPoP", proof),
		"reports", "GET", "/orders")
	refused("a replayed proof", call(reports, "GET", "/orders", "Authorization", "DPoP "+dtok, "DPoP", proof),
		http.StatusUnauthorized, "DPoP", "invalid_dpop_proof", "dpop_replay")
	refused("reports places an order", call(reports, "POST", "/orders", "Authorization", "DPoP "+dtok,
		"DPoP", apiDPoPProof(t, key, "POST", public+"/orders", dtok)), http.StatusForbidden, "DPoP", "insufficient_scope", "")
	refused("the bound token as Bearer", call(reports, "GET", "/orders", "Authorization", "Bearer "+dtok),
		http.StatusUnauthorized, "Bearer", "invalid_token", "access_token_sender_constrained")

	// ledger, a service holding a token bound to its certificate.
	ledgerCert, thiefCert := selfSignedClientCert(t, "ledger"), selfSignedClientCert(t, "thief")
	ledger := client(ledgerCert)
	ctok, _ := serviceToken(t, ledger, issuer, "ledger", ledgerSec, api, "orders:write", "")
	scan.Known(ctok)
	allowed("ledger places an order over mTLS", call(ledger, "POST", "/orders", "Authorization", "Bearer "+ctok),
		"ledger", "POST", "/orders")
	refused("ledger's token with another certificate", call(client(thiefCert), "POST", "/orders", "Authorization", "Bearer "+ctok),
		http.StatusUnauthorized, "Bearer", "invalid_token", "mtls_certificate_mismatch")
	refused("ledger's token with no certificate", call(client(), "POST", "/orders", "Authorization", "Bearer "+ctok),
		http.StatusUnauthorized, "Bearer", "invalid_token", "mtls_certificate_missing")
	refused("ledger's certificate written by the caller", call(client(), "POST", "/orders", "Authorization", "Bearer "+ctok,
		"Client-Cert", ":"+base64.StdEncoding.EncodeToString(ledgerCert.Certificate[0])+":"),
		http.StatusUnauthorized, "Bearer", "invalid_token", "mtls_certificate_missing")

	// Every decision is in the gateway's log under its reason, and the
	// sign-in in the audit chain.
	stop(t, gw)
	stop(t, idpCmd)
	logText, _ := os.ReadFile(gwLog)
	for _, reason := range []string{"access_token_inactive", "access_token_wrong_audience", "dpop_replay",
		"access_token_sender_constrained", "mtls_certificate_mismatch", "mtls_certificate_missing", "insufficient_scope"} {
		if !strings.Contains(string(logText), `"`+reason+`"`) {
			t.Errorf("no %s in the gateway's log", reason)
		}
	}
	if chainText, _ := os.ReadFile(chain); !strings.Contains(string(chainText), "login_succeeded") {
		t.Errorf("no login_succeeded in the audit chain")
	}
}

// mainCommand runs main in a child process with args, as `authz args`.
func mainCommand(args string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), "AUTHZ_TEST_MAIN_ARGS="+args, "AUTHZ_TEST_MAIN_ARGV0=authz")
	return cmd
}

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// waitFileLog waits for the JSON log line with message msg in the file.
func waitFileLog(t *testing.T, path, msg string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		b, _ := os.ReadFile(path)
		for _, line := range strings.Split(string(b), "\n") {
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) == nil && m["msg"] == msg {
				return m
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no %q line in %s", msg, path)
	return nil
}

// tail is the last n lines of a file, for failure messages.
func tail(path string, n int) string {
	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// browserGet opens u in a browser that follows redirects and returns the
// page it lands on.
func browserGet(t *testing.T, c *http.Client, u string) string {
	t.Helper()
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("Accept", "text/html")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d at %s\n%s", u, resp.StatusCode, resp.Request.URL, b)
	}
	return string(b)
}

var userCodeLine = regexp.MustCompile(`enter the code (\S+)`)

// deviceCode reads `authz login`'s output until it shows the user code,
// and keeps reading in the background; the function returned gives
// everything it wrote so far.
func deviceCode(t *testing.T, r io.Reader) (string, func() string) {
	t.Helper()
	lines := make(chan string, 64)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	var out strings.Builder
	deadline := time.After(10 * time.Second)
	code := ""
	for code == "" {
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatalf("authz login ended before showing a code:\n%s", out.String())
			}
			out.WriteString(l + "\n")
			if m := userCodeLine.FindStringSubmatch(l); m != nil {
				code = m[1]
			}
		case <-deadline:
			t.Fatalf("authz login showed no code:\n%s", out.String())
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for l := range lines {
			out.WriteString(l + "\n")
		}
	}()
	return code, func() string {
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		return out.String()
	}
}

// waitExitWithin waits for cmd to end, and wants exit 0.
func waitExitWithin(cmd *exec.Cmd, d time.Duration) error {
	errc := make(chan error, 1)
	go func() { errc <- cmd.Wait() }()
	select {
	case err := <-errc:
		return err
	case <-time.After(d):
		cmd.Process.Kill()
		return fmt.Errorf("still running after %s", d)
	}
}

// serviceToken gets a client credentials token for resource from the
// identity provider, with a DPoP proof when proof is set. It returns the
// token and its type.
func serviceToken(t *testing.T, c *http.Client, issuer, id, secret, resource, scope, proof string) (string, string) {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}, "resource": {resource}, "scope": {scope}}
	req, _ := http.NewRequest("POST", issuer+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(id, secret)
	if proof != "" {
		req.Header.Set("DPoP", proof)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusOK || out.AccessToken == "" {
		t.Fatalf("%s's token: %d %v", id, resp.StatusCode, err)
	}
	return out.AccessToken, out.TokenType
}

// apiDPoPProof signs an ES256 DPoP proof for a request, with the hash of
// the access token it goes with unless token is empty.
func apiDPoPProof(t *testing.T, key *ecdsa.PrivateKey, method, u, token string) string {
	t.Helper()
	jwk := jose.PublicJWK(&key.PublicKey, "")
	delete(jwk, "kid")
	claims := map[string]any{"jti": rand.Text(), "htm": method, "htu": u, "iat": time.Now().Unix()}
	if token != "" {
		sum := sha256.Sum256([]byte(token))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	hb, _ := json.Marshal(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk})
	pb, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// selfSignedClientCert is a service's own certificate, as RFC 8705's
// self-signed method has it.
func selfSignedClientCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}
