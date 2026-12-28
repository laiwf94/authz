package attacks

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Class is a kind of attack. Every class the plan names must have cases.
type Class string

// The classes.
const (
	SSRF           Class = "ssrf"
	PathTraversal  Class = "path-traversal"
	Encoding       Class = "encoding"
	Unicode        Class = "unicode"
	ToolPoisoning  Class = "tool-poisoning"
	RugPull        Class = "rug-pull"
	SessionHijack  Class = "session-hijack"
	LoginCSRF      Class = "login-csrf"
	TokenConfusion Class = "token-confusion"
	OpenRedirect   Class = "open-redirect"
	// Password sign-in (#94).
	UserEnumeration  Class = "user-enumeration"
	PasswordSpraying Class = "password-spraying"
	LockoutBypass    Class = "lockout-bypass"
)

// required are the classes the corpus must cover (#102, "Done when"),
// and those of password sign-in (#94).
var required = []Class{SSRF, PathTraversal, Encoding, Unicode, ToolPoisoning, RugPull, SessionHijack, LoginCSRF, TokenConfusion,
	UserEnumeration, PasswordSpraying, LockoutBypass}

// Surface is the part of the product an attack is aimed at.
type Surface string

// The surfaces.
const (
	SignIn   Surface = "sign-in"
	Check    Surface = "check"
	ToolCall Surface = "tool call"
)

// Control is a defence in the product. File and Anchor say where it is
// implemented: TestControlsExist fails when the anchor is no longer in
// the file, so a control cannot be renamed or removed while the corpus
// still credits it.
type Control struct {
	Name   string
	File   string
	Anchor string
}

// controls by id. A case names one of these ids.
var controls = map[string]Control{
	// Tool calls.
	"agents.origin":          {"Origin checked on every request (DNS rebinding)", "internal/agents/mcp/server.go", "func (s *Server) originAllowed("},
	"agents.bearer":          {"Every request authenticates the agent", "internal/agents/identity/identity.go", "func (a *Authenticator) Authenticate("},
	"agents.token-claims":    {"Signed agent tokens: HS256 header as minted, issuer, audience and lifetime", "internal/agents/identity/identity.go", "func (a *Authenticator) verifySigned("},
	"agents.session-binding": {"Legacy sessions bound to the agent that opened them", "internal/agents/mcp/server.go", "func (s *Server) SessionCount("},
	"agents.default-deny":    {"Default-deny policy; tools no rule allows are neither listed nor callable", "internal/agents/policy/policy.go", "default-deny"},
	"agents.url-strict":      {"URLs must follow RFC 3986 with a host that is an address or a name not ending in a number, and no user information", "internal/agents/schema/schema.go", "func (s *Schema) checkURL("},
	"agents.host-allowlist":  {"x-allowed-hosts: exact host, scheme and port allow-list", "internal/agents/schema/schema.go", "URL host is not in the allowed list"},
	"agents.path-canonical":  {"Paths must already be canonical: no '..', '.', repeated slashes, backslashes or control characters", "internal/agents/schema/schema.go", "func checkCanonicalPath("},
	"agents.path-prefix":     {"x-path-prefix: the path must be under an allowed directory, on a segment boundary", "internal/agents/schema/schema.go", "path is outside the allowed directories"},
	"agents.deny-rule":       {"Explicit deny rules on argument patterns", "internal/agents/policy/policy.go", "forbids this call"},
	"agents.schema-strict":   {"Argument schemas: additionalProperties false and types", "internal/agents/schema/schema.go", "func (s *Schema) Validate("},
	"agents.duplicate-keys":  {"Duplicate JSON object keys rejected before anything reads the request", "internal/agents/jsonrpc/jsonrpc.go", "ErrDuplicateKey"},
	"agents.param-headers":   {"Mcp-Name and Mcp-Param headers must match the body", "internal/agents/mcp/protocol.go", "CodeHeaderMismatch"},
	"agents.tool-names":      {"Tool names restricted to [A-Za-z0-9_.-] and namespaced by upstream", "internal/agents/mcp/protocol.go", "func ValidToolName("},
	"agents.tool-duplicates": {"A tool an upstream lists twice is not offered at all", "internal/agents/gateway/gateway.go", "ignoring tool listed twice"},
	"agents.pins":            {"Tool definitions pinned by hash; changes quarantined until approved", "internal/agents/pins/pins.go", "func (s *Store) Observe("},
	"agents.output-guard":    {"Results scanned: secrets redacted per rule", "internal/agents/guard/guard.go", "[REDACTED]"},
	"agents.credential":      {"Upstream credentials injected by the gateway; agent credentials never forwarded", "internal/agents/gateway/config.go", "credential_env"},

	// Sign-in.
	"authn.state":            {"Login state bound to the browser by a sealed cookie, single use", "internal/authn/server/login.go", "func (s *Server) takeLoginState("},
	"authn.pkce":             {"PKCE binds the authorization code to the browser that started the login", "internal/authn/oidc/oidc.go", "code_verifier"},
	"authn.session-seal":     {"Session cookies sealed (AEAD) for one purpose with the gateway's keys", "internal/platform/seal/seal.go", "func (kr *Keyring) Seal("},
	"authn.session-store":    {"Sessions live on the server: a cookie names a session that must still exist", "internal/authn/session/session.go", "func (s *Store) Get("},
	"authn.session-rotate":   {"A new session id at every sign-in (no fixation)", "internal/authn/server/login.go", "func (s *Server) finishLogin("},
	"authn.logout-csrf":      {"Sign-out needs a POST with a token sealed for the session", "internal/authn/server/logout.go", "purposeLogout"},
	"authn.access-token":     {"Access tokens: RFC 9068 type, signature, issuer, audience, lifetime", "internal/authn/oidc/access.go", "func (p *Provider) VerifyAccessToken("},
	"authn.bearer-request":   {"Exactly one well-formed Bearer credential", "internal/authn/server/bearer.go", "ReasonBearerRequest"},
	"authn.redirect":         {"Redirect targets only to configured hosts, parsed strictly", "internal/authn/redirect/redirect.go", "func (v *Validator) Validate("},
	"authn.path-rules":       {"Forward-auth paths must be canonical before rules are matched", "internal/authn/policy/paths.go", "func (p *Policy) Decide("},
	"authn.password-uniform": {"One answer for every wrong username or password, whichever it was", "internal/authn/server/password.go", "msgBadCredentials = "},
	"authn.password-pace":    {"Refusals wait out the slowest kind of hash checked in the tenant, decoy or stored", "internal/authn/password/pace.go", "func (s *Store) Wait("},
	"authn.lockout-user":     {"Failures counted per account, across all its names and every address, or per name when no account has it", "internal/authn/lockout/lockout.go", "user = digest(key, account, a.Account)"},
	"authn.lockout-addr":     {"Failures counted per client address, IPv6 per /64, and not cleared by a success", "internal/authn/lockout/lockout.go", "func NormalAddr("},
	"authn.lockout-inflight": {"Tries under way count as failures, so a burst gets no more guesses than tries one at a time", "internal/authn/lockout/lockout.go", "func (s *Store) Begin("},
	"authn.client-ip":        {"The client address is the connection's, or the nearest untrusted hop a trusted proxy reports", "internal/authn/server/ratelimit.go", "func clientIP("},

	// Checks.
	"authz.api-keys":     {"Every API request needs one of the configured API keys", "internal/authz/api/api.go", "func (s *Server) SetAPIKeys("},
	"authz.zedtoken":     {"Consistency tokens are MACed by this server and not from the future", "internal/authz/token/token.go", "func (i *Issuer) Decode("},
	"authz.strict-json":  {"Request bodies: one JSON object, no unknown fields, no duplicate keys", "internal/authz/api/strictjson.go", "func checkDuplicateKeys("},
	"authz.object-names": {"Object types and ids restricted to an ASCII grammar", "internal/authz/store/relationship.go", "func ValidID("},
}

// Case is one attack.
type Case struct {
	ID      string // class/name, unique
	Class   Class
	Surface Surface
	Attack  string // what the attacker does, in a sentence
	Control string // the id of the control that stops it
	// Run performs the attack and fails t unless the control named
	// stopped it: refused with the answer that control gives, and with no
	// effect (no upstream call, no session, no grant).
	Run func(t *testing.T)
}

// corpus is every case; each surface's file adds its own in init.
var corpus []Case

func register(cs ...Case) { corpus = append(corpus, cs...) }

var idRe = regexp.MustCompile(`^[a-z0-9-]+/[a-z0-9-]+$`)

// TestAttackCorpus runs every case as a subtest named by its id, and logs
// the control that stopped it.
func TestAttackCorpus(t *testing.T) {
	for _, c := range corpus {
		t.Run(c.ID, func(t *testing.T) {
			c.Run(t)
			if !t.Failed() {
				t.Logf("%s against %s: stopped by %s (%s)", c.Class, c.Surface, controls[c.Control].Name, c.Control)
			}
		})
	}
}

// TestCorpusComplete holds the corpus to its rules: unique, well-formed
// ids under their class, a known control and surface, an attack
// described, and every required class covered.
func TestCorpusComplete(t *testing.T) {
	seen := map[string]bool{}
	classes := map[Class]int{}
	surfaces := map[Surface]int{}
	for _, c := range corpus {
		if !idRe.MatchString(c.ID) || !strings.HasPrefix(c.ID, string(c.Class)+"/") {
			t.Errorf("case %q: the id must be %s/<name> in lower case", c.ID, c.Class)
		}
		if seen[c.ID] {
			t.Errorf("case %q listed twice", c.ID)
		}
		seen[c.ID] = true
		if _, ok := controls[c.Control]; !ok {
			t.Errorf("case %q names unknown control %q", c.ID, c.Control)
		}
		if c.Surface != SignIn && c.Surface != Check && c.Surface != ToolCall {
			t.Errorf("case %q: unknown surface %q", c.ID, c.Surface)
		}
		if len(c.Attack) < 20 || c.Run == nil {
			t.Errorf("case %q: describe the attack and give it a Run", c.ID)
		}
		classes[c.Class]++
		surfaces[c.Surface]++
	}
	for _, cl := range required {
		if classes[cl] == 0 {
			t.Errorf("no case for class %s", cl)
		}
	}
	for _, s := range []Surface{SignIn, Check, ToolCall} {
		if surfaces[s] == 0 {
			t.Errorf("no case against %s", s)
		}
	}
}

// TestControlsExist checks that every control is still where the corpus
// says it is, and that every control is credited by some case.
func TestControlsExist(t *testing.T) {
	root := moduleRoot(t)
	used := map[string]bool{}
	for _, c := range corpus {
		used[c.Control] = true
	}
	ids := make([]string, 0, len(controls))
	for id := range controls {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		c := controls[id]
		src, err := os.ReadFile(filepath.Join(root, c.File))
		if err != nil {
			t.Errorf("control %s: %v", id, err)
			continue
		}
		if !strings.Contains(string(src), c.Anchor) {
			t.Errorf("control %s: %s no longer contains %q", id, c.File, c.Anchor)
		}
		if !used[id] {
			t.Errorf("control %s is not credited by any case", id)
		}
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
