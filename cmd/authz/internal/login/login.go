// Package login implements "authz login": a developer signs in to an
// OpenID provider from the terminal and gets an access token for CLI use,
// such as calling an API that authz gateway protects with bearer tokens.
//
//	authz login -issuer https://idp.example -client-id authz-cli
//	curl -H "Authorization: Bearer $(authz login token)" https://api.example/
//
// The browser flow (loopback redirect with PKCE) is used where a browser
// can open, and the device flow (a code to enter on another device) over
// SSH or without a display. Logins are kept in the macOS keychain or the
// Secret Service keyring where there is one, and in a file only the user
// can read otherwise. "authz login token" prints the access token,
// renewing it with the refresh token first when it is about to expire.
package login

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/laiwf94/authz/internal/authn/devlogin"
	"github.com/laiwf94/authz/internal/authn/oidc"
)

// Summary is the one-line description shown in "authz help".
const Summary = "sign in to an OpenID provider and get an access token for CLI use"

// Exit codes of "authz login".
const (
	OK          = 0 // done
	Failed      = 1 // the sign-in, refresh, revocation or store failed
	Usage       = 2 // bad flags or arguments
	NotLoggedIn = 3 // token and status: no login, or it has ended at the provider
)

const usage = `usage: authz login [flags]                sign in and keep the tokens
       authz login token [-min-valid 1m]   print a valid access token
       authz login status                  print who is signed in, where and until when
       authz login logout                  revoke the tokens and forget them

Sign-in flags:
  -issuer url            the OpenID provider (default $AUTHZ_LOGIN_ISSUER)
  -client-id id          the client registered there (default $AUTHZ_LOGIN_CLIENT_ID)
  -client-secret-env VAR for a confidential client: the variable holding its
                         secret, read now and at every refresh, never stored
  -scope "openid offline_access"
                         the scopes (default $AUTHZ_LOGIN_SCOPE, or these);
                         openid is required, offline_access asks for the
                         refresh token that "authz login token" renews with
  -resource uri          an API the token is for (RFC 8707); repeatable
  -flow auto             loopback (browser), device (a code to enter elsewhere),
                         or auto: device over SSH, without a display or with
                         -no-browser when the provider has it, loopback otherwise
  -port 0                the loopback port; 0 picks a free one
  -no-browser            print the URL instead of opening a browser
  -ca-file pem           extra CA certificates to trust for the provider
  -timeout 10m           how long to wait for the sign-in

Every command takes:
  -profile name          which login (default $AUTHZ_PROFILE or "default")
  -store auto            keychain, file, or auto: the keychain where there is
                         one (macOS keychain, Secret Service), the file otherwise

Register the client at the provider as a public native client with the
redirect URI http://127.0.0.1/callback (any port, RFC 8252) and, for the
device flow, the device code grant. The file store is
$AUTHZ_LOGIN_DIR, or authz/logins under the user's configuration directory.

Exit codes: 0 done, 1 failed, 2 usage error, 3 not logged in or the login
has ended at the provider.
`

// deps are what the command takes from the system, so tests can stand in.
type deps struct {
	goos     string
	lookPath func(string) (string, error)
	run      devlogin.Runner
	open     func(goos, url string) error
	now      func() time.Time
	sleep    func(ctx context.Context, d time.Duration) error
}

var system = deps{goos: runtime.GOOS, lookPath: exec.LookPath, run: devlogin.ExecRunner, open: openBrowser, now: time.Now}

// Run is the "authz login" subcommand.
func Run(ctx context.Context, args []string, getenv func(string) string, _ io.Reader, stdout, stderr io.Writer) int {
	return run(ctx, args, getenv, stdout, stderr, system)
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer, d deps) int {
	cmd := "login"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(fs.Output(), usage) }
	profile := fs.String("profile", def(getenv("AUTHZ_PROFILE"), "default"), "the login `name`")
	storeKind := fs.String("store", "auto", "auto, keychain or file")
	var o loginOptions
	var minValid time.Duration
	switch cmd {
	case "login":
		fs.StringVar(&o.issuer, "issuer", getenv("AUTHZ_LOGIN_ISSUER"), "")
		fs.StringVar(&o.clientID, "client-id", getenv("AUTHZ_LOGIN_CLIENT_ID"), "")
		fs.StringVar(&o.secretEnv, "client-secret-env", "", "")
		fs.StringVar(&o.scope, "scope", def(getenv("AUTHZ_LOGIN_SCOPE"), devlogin.DefaultScope), "")
		fs.Func("resource", "", func(s string) error { o.resources = append(o.resources, s); return nil })
		fs.StringVar(&o.flow, "flow", "auto", "")
		fs.IntVar(&o.port, "port", 0, "")
		fs.BoolVar(&o.noBrowser, "no-browser", false, "")
		fs.StringVar(&o.caFile, "ca-file", "", "")
		fs.DurationVar(&o.timeout, "timeout", 10*time.Minute, "")
	case "token":
		fs.DurationVar(&minValid, "min-valid", time.Minute, "")
	case "status", "logout":
	default:
		fmt.Fprintf(stderr, "authz login: unknown command %q\n", cmd)
		fs.Usage()
		return Usage
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return OK
		}
		return Usage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "authz login: unexpected argument %q\n", fs.Arg(0))
		return Usage
	}
	if err := devlogin.ValidProfile(*profile); err != nil {
		fmt.Fprintln(stderr, "authz login:", err)
		return Usage
	}
	store, err := openStore(*storeKind, getenv, stderr, d)
	if err != nil {
		fmt.Fprintln(stderr, "authz login:", err)
		return Usage
	}
	switch cmd {
	case "login":
		return doLogin(ctx, o, *profile, store, getenv, stderr, d)
	case "token":
		return doToken(ctx, *profile, minValid, store, getenv, stdout, stderr, d)
	case "status":
		return doStatus(*profile, store, stdout, stderr, d)
	}
	return doLogout(ctx, *profile, store, getenv, stderr, d)
}

func def(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

// openStore picks where logins are kept.
func openStore(kind string, getenv func(string) string, stderr io.Writer, d deps) (devlogin.Store, error) {
	dir := getenv("AUTHZ_LOGIN_DIR")
	if dir == "" {
		base, err := configDir(d.goos, getenv)
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(base, "authz", "logins")
	}
	file := devlogin.FileStore{Dir: dir}
	kc, ok := devlogin.DetectKeychain(d.goos, d.lookPath, getenv, d.run)
	switch kind {
	case "file":
		return file, nil
	case "keychain":
		if !ok {
			return nil, errors.New("-store keychain: this system has no keychain authz can use (security on macOS, secret-tool with a session bus elsewhere)")
		}
		return kc, nil
	case "auto":
		s := devlogin.Stores{File: file, Fallback: func(err error) {
			fmt.Fprintf(stderr, "authz login: the keychain did not take the login (%v); keeping it in %s\n", err, dir)
		}}
		if ok {
			s.Keychain = kc
		}
		return s, nil
	}
	return nil, fmt.Errorf("-store %q is not one of auto, keychain, file", kind)
}

// configDir is os.UserConfigDir, reading the environment through getenv.
func configDir(goos string, getenv func(string) string) (string, error) {
	var dir string
	switch goos {
	case "windows":
		dir = getenv("AppData")
	case "darwin", "ios":
		if h := getenv("HOME"); h != "" {
			dir = filepath.Join(h, "Library", "Application Support")
		}
	default:
		dir = getenv("XDG_CONFIG_HOME")
		if dir == "" || !filepath.IsAbs(dir) {
			dir = ""
			if h := getenv("HOME"); h != "" {
				dir = filepath.Join(h, ".config")
			}
		}
	}
	if dir == "" {
		return "", errors.New("no configuration directory: set HOME or AUTHZ_LOGIN_DIR")
	}
	return dir, nil
}

type loginOptions struct {
	issuer, clientID, secretEnv, scope, flow, caFile string
	resources                                        []string
	port                                             int
	noBrowser                                        bool
	timeout                                          time.Duration
}

// httpClient trusts the system roots and, when caFile is set, the
// certificates in it too.
func httpClient(caFile string) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no PEM certificates", caFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return oidc.NewHTTPClient(tr), nil
}

// client builds the provider client for a login, reading a confidential
// client's secret from its variable.
func client(ctx context.Context, t *devlogin.Token, getenv func(string) string, d deps) (*devlogin.Client, error) {
	hc, err := httpClient(t.CAFile)
	if err != nil {
		return nil, err
	}
	var secret string
	if t.ClientSecretEnv != "" {
		if secret = getenv(t.ClientSecretEnv); secret == "" {
			return nil, fmt.Errorf("the client secret variable %s is empty", t.ClientSecretEnv)
		}
	}
	return devlogin.New(ctx, devlogin.Config{Issuer: t.Issuer, ClientID: t.ClientID, ClientSecret: secret,
		Scopes: t.Scopes, Resources: t.Resources, HTTPClient: hc, Now: d.now, Sleep: d.sleep})
}

// chooseFlow resolves -flow auto: the device flow when no browser can be
// opened here (an SSH session, no display on Linux and the BSDs, or
// -no-browser) and the provider has it, the loopback flow otherwise.
func chooseFlow(flow string, noBrowser bool, goos string, getenv func(string) string, c *devlogin.Client) (string, error) {
	switch flow {
	case "loopback", "device":
		return flow, nil
	case "auto":
	default:
		return "", fmt.Errorf("-flow %q is not one of auto, loopback, device", flow)
	}
	headless := noBrowser || getenv("SSH_CONNECTION") != "" || getenv("SSH_TTY") != ""
	if goos != "darwin" && goos != "windows" && getenv("DISPLAY") == "" && getenv("WAYLAND_DISPLAY") == "" {
		headless = true
	}
	if (headless || !c.SupportsLoopback()) && c.SupportsDevice() {
		return "device", nil
	}
	return "loopback", nil
}

func doLogin(ctx context.Context, o loginOptions, profile string, store devlogin.Store, getenv func(string) string, stderr io.Writer, d deps) int {
	if o.issuer == "" || o.clientID == "" {
		fmt.Fprintln(stderr, "authz login: -issuer and -client-id are required (or AUTHZ_LOGIN_ISSUER and AUTHZ_LOGIN_CLIENT_ID)")
		return Usage
	}
	if o.timeout <= 0 {
		fmt.Fprintln(stderr, "authz login: -timeout must be positive")
		return Usage
	}
	if o.caFile != "" {
		abs, err := filepath.Abs(o.caFile)
		if err != nil {
			fmt.Fprintln(stderr, "authz login:", err)
			return Usage
		}
		o.caFile = abs
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	spec := &devlogin.Token{Issuer: o.issuer, ClientID: o.clientID, Scopes: strings.Fields(o.scope), Resources: o.resources,
		ClientSecretEnv: o.secretEnv, CAFile: o.caFile}
	c, err := client(ctx, spec, getenv, d)
	if err != nil {
		fmt.Fprintln(stderr, "authz login:", err)
		return Failed
	}
	flow, err := chooseFlow(o.flow, o.noBrowser, d.goos, getenv, c)
	if err != nil {
		fmt.Fprintln(stderr, "authz login:", err)
		return Usage
	}
	var t *devlogin.Token
	if flow == "device" {
		t, err = c.LoginDevice(ctx, func(dc devlogin.DeviceCode) {
			fmt.Fprintf(stderr, "To sign in, open %s and enter the code %s\n", dc.VerificationURI, dc.UserCode)
			if dc.VerificationURIComplete != "" {
				fmt.Fprintf(stderr, "or open %s\n", dc.VerificationURIComplete)
			}
			fmt.Fprintf(stderr, "The code expires in %s. Waiting...\n", dc.ExpiresIn.Round(time.Second))
		})
	} else {
		lo := devlogin.LoopbackOptions{Port: o.port, Show: func(u string) {
			fmt.Fprintf(stderr, "Opening your browser to sign in. If it does not open, visit:\n\n  %s\n\nWaiting...\n", u)
		}}
		if !o.noBrowser {
			lo.Open = func(u string) error { return d.open(d.goos, u) }
		}
		t, err = c.LoginLoopback(ctx, lo)
	}
	if err != nil {
		fmt.Fprintln(stderr, "authz login:", err)
		return Failed
	}
	t.ClientSecretEnv, t.CAFile = o.secretEnv, o.caFile
	if err := store.Save(profile, t); err != nil {
		fmt.Fprintln(stderr, "authz login: keeping the login:", err)
		return Failed
	}
	fmt.Fprintf(stderr, "Logged in to %s as %s%s (profile %s).\n", t.Issuer, t.Subject, paren(t.Email), profile)
	if t.RefreshToken == "" {
		fmt.Fprintln(stderr, "The provider gave no refresh token, so authz login token cannot renew the access token; ask for offline_access.")
	}
	return OK
}

func paren(s string) string {
	if s == "" {
		return ""
	}
	return " (" + s + ")"
}

func load(profile string, store devlogin.Store, stderr io.Writer) (*devlogin.Token, int) {
	t, err := store.Load(profile)
	if errors.Is(err, devlogin.ErrNotFound) {
		fmt.Fprintf(stderr, "authz login: profile %s is not logged in; run authz login\n", profile)
		return nil, NotLoggedIn
	}
	if err != nil {
		fmt.Fprintln(stderr, "authz login:", err)
		return nil, Failed
	}
	return t, OK
}

// doToken prints a valid access token, renewing it first when it expires
// within minValid. If the refresh token was already used by another
// "authz login token" running at the same time (providers rotate them),
// the login that one stored is used.
func doToken(ctx context.Context, profile string, minValid time.Duration, store devlogin.Store, getenv func(string) string, stdout, stderr io.Writer, d deps) int {
	t, code := load(profile, store, stderr)
	if t == nil {
		return code
	}
	if !t.Valid(d.now(), minValid) {
		c, err := client(ctx, t, getenv, d)
		if err != nil {
			fmt.Fprintln(stderr, "authz login:", err)
			return Failed
		}
		nt, err := c.Refresh(ctx, t)
		stored := false
		if errors.Is(err, devlogin.ErrRefreshRefused) {
			if again, lerr := store.Load(profile); lerr == nil && again.RefreshToken != t.RefreshToken && again.Valid(d.now(), minValid) {
				nt, err, stored = again, nil, true
			}
		}
		switch {
		case errors.Is(err, devlogin.ErrRefreshRefused):
			fmt.Fprintln(stderr, "authz login:", err)
			return NotLoggedIn
		case err != nil:
			fmt.Fprintln(stderr, "authz login: renewing the access token:", err)
			return Failed
		}
		if !stored {
			if err := store.Save(profile, nt); err != nil {
				fmt.Fprintln(stderr, "authz login: keeping the renewed login:", err)
				return Failed
			}
		}
		t = nt
	}
	fmt.Fprintln(stdout, t.AccessToken)
	return OK
}

func doStatus(profile string, store devlogin.Store, stdout, stderr io.Writer, d deps) int {
	t, code := load(profile, store, stderr)
	if t == nil {
		return code
	}
	where := store.Name()
	if s, ok := store.(devlogin.Stores); ok {
		where = s.Where(profile)
	}
	fmt.Fprintf(stdout, "profile:  %s\nissuer:   %s\nclient:   %s\nsubject:  %s%s\n", profile, t.Issuer, t.ClientID, t.Subject, paren(t.Email))
	if t.Scope != "" {
		fmt.Fprintf(stdout, "scope:    %s\n", t.Scope)
	}
	switch now := d.now(); {
	case t.Expiry.IsZero():
		fmt.Fprintln(stdout, "expires:  not stated")
	case now.Before(t.Expiry):
		fmt.Fprintf(stdout, "expires:  %s (in %s)\n", t.Expiry.UTC().Format(time.RFC3339), t.Expiry.Sub(now).Round(time.Second))
	default:
		fmt.Fprintf(stdout, "expires:  %s (expired)\n", t.Expiry.UTC().Format(time.RFC3339))
	}
	renew := "no"
	if t.RefreshToken != "" {
		renew = "yes"
	}
	fmt.Fprintf(stdout, "renews:   %s\nstore:    %s\n", renew, where)
	return OK
}

// doLogout revokes the tokens at the provider and forgets them. The login
// is forgotten even when revocation fails, and the exit code says so.
func doLogout(ctx context.Context, profile string, store devlogin.Store, getenv func(string) string, stderr io.Writer, d deps) int {
	t, code := load(profile, store, stderr)
	if t == nil {
		return code
	}
	status := OK
	c, err := client(ctx, t, getenv, d)
	var revoked bool
	if err == nil {
		revoked, err = c.Revoke(ctx, t)
	}
	if err != nil {
		fmt.Fprintln(stderr, "authz login: the tokens were not revoked at the provider:", err)
		status = Failed
	}
	if err := store.Delete(profile); err != nil {
		fmt.Fprintln(stderr, "authz login: forgetting the login:", err)
		return Failed
	}
	switch {
	case revoked:
		fmt.Fprintf(stderr, "Logged out of %s: the tokens are revoked and forgotten.\n", t.Issuer)
	case status == OK:
		fmt.Fprintf(stderr, "Logged out: the tokens are forgotten; %s has no revocation endpoint, so they stay valid until they expire.\n", t.Issuer)
	}
	return status
}

// openBrowser opens url in the system browser without a shell, so nothing
// in the URL is ever interpreted.
func openBrowser(goos, url string) error {
	var cmd *exec.Cmd
	switch goos {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
