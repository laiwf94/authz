package server

import (
	"context"
	"errors"
	"html/template"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/laiwf94/authz/internal/authn/breach"
	"github.com/laiwf94/authz/internal/authn/challenge"
	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/directory"
	"github.com/laiwf94/authz/internal/authn/oidc"
	"github.com/laiwf94/authz/internal/authn/password"
	"github.com/laiwf94/authz/internal/authn/session"
	"github.com/laiwf94/authz/internal/platform/audit"
)

// kindRegister is the login cookie kind of a registration form.
const kindRegister = "register"

// registration is a password provider's registration as the gateway
// runs it: its settings, the challenges its form carries (the honeypot
// first) and the Content-Security-Policy of its page.
type registration struct {
	cfg        *config.Registration
	challenges []challenge.Challenge
	csp        string
}

// newRegistration builds rc's registration; client makes a third-party
// challenge's verification calls.
func newRegistration(rc *config.Registration, client *http.Client) (*registration, error) {
	reg := &registration{cfg: rc, challenges: []challenge.Challenge{challenge.Honeypot{MinFillTime: time.Duration(rc.MinFillTime)}}}
	if c := rc.Challenge; c != nil {
		sv, err := challenge.NewSiteVerify(c.Type, c.SiteKey, c.Secret)
		if err != nil {
			return nil, err
		}
		sv.VerifyURL, sv.Client, sv.Timeout = c.VerifyURL, client, time.Duration(c.Timeout)
		reg.challenges = append(reg.challenges, sv)
	}
	var src challenge.Sources
	for _, c := range reg.challenges {
		s := c.Sources()
		src.Script = append(src.Script, s.Script...)
		src.Frame = append(src.Frame, s.Frame...)
		src.Style = append(src.Style, s.Style...)
		src.Connect = append(src.Connect, s.Connect...)
	}
	reg.csp = registrationPolicy(src)
	return reg, nil
}

// registrationPolicy is the registration page's Content-Security-Policy:
// the page's three stylesheets by hash, and the origins a third-party
// challenge loads its script, frame, styles and calls from.
func registrationPolicy(src challenge.Sources) string {
	styles := []string{styleHash(pageCSS), styleHash(formCSS), styleHash(registerCSS)}
	p := "default-src 'none'; style-src " + strings.Join(append(styles, src.Style...), " ")
	if len(src.Script) > 0 {
		p += "; script-src " + strings.Join(src.Script, " ")
	}
	if len(src.Frame) > 0 {
		p += "; frame-src " + strings.Join(src.Frame, " ")
	}
	if len(src.Connect) > 0 {
		p += "; connect-src " + strings.Join(src.Connect, " ")
	}
	return p + "; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'"
}

// registerURL is the registration page of provider providerID, for a
// login to app appID that returns to rd.
func registerURL(base, providerID, appID, rd string) string {
	q := url.Values{"app": {appID}}
	if rd != "" {
		q.Set("rd", rd)
	}
	return base + "/register/" + providerID + "?" + q.Encode()
}

// Reasons a registration is refused, besides the challenges' and the
// password policy's, in audit records and metrics.
const (
	reasonFieldMissing    = "field_missing"
	reasonFieldInvalid    = "field_invalid"
	reasonUsernameTaken   = "username_taken"
	reasonEmailTaken      = "email_taken"
	reasonConsentMissing  = "consent_missing"
	reasonConsentOutdated = "consent_outdated"
	reasonBreachDown      = "breach_check_unavailable"
)

// The messages the form shows.
const (
	msgNotAPerson      = "We couldn't confirm that you're a person. Please try again."
	msgChallengeDown   = "We couldn't check that you're a person just now. Please try again in a moment."
	msgUsernameTaken   = "That username is taken. Choose another."
	msgEmailTaken      = "An account already uses that email address. Sign in instead, or use another address."
	msgConsentOutdated = "The terms changed while you were filling in the form. Read them again, then accept them."
	msgBreachDown      = "We couldn't check your password just now. Please try again in a moment."
)

// regField is a field of the registration form as the template shows it.
type regField struct {
	Name, Label, Kind, Value, Hint, Step string
	MaxLength                            int
	Required, Checked                    bool
	Options                              []regOption
	attr                                 directory.Attribute
}

type regOption struct {
	Value    string
	Selected bool
}

type regConsent struct {
	Name, Version, Label, URL string
	Required, Checked         bool
}

// regForm is what a posted registration form holds, read and trimmed,
// and what it is refused for: Field is the form field at fault, if any.
type regForm struct {
	values  url.Values
	shown   time.Time
	reason  string
	field   string
	message string
	status  int
	err     error
}

func (f *regForm) refuse(status int, reason, field, msg string, err error) {
	f.status, f.reason, f.field, f.message, f.err = status, reason, field, msg, err
}

// regFields are the custom fields of reg's form, typed by the tenant's
// user schema: a string with an enum is a choice, a boolean a checkbox,
// a number or an integer a number, a list of strings a comma-separated
// line, and anything else (or an attribute of no schema) a text line.
// values, when set, fills them in.
func (s *Server) regFields(dl *DirectoryLogin, tn string, reg *registration, values url.Values) ([]regField, error) {
	if len(reg.cfg.Fields) == 0 {
		return nil, nil
	}
	sch, ok, err := dl.Users.Schema(tn, directory.KindUser)
	if err != nil {
		return nil, err
	}
	out := make([]regField, 0, len(reg.cfg.Fields))
	for _, f := range reg.cfg.Fields {
		a := directory.Attribute{Type: directory.TypeString}
		if ok {
			if sa, found := sch.Attributes[f.Attribute]; found {
				a = sa
			}
		}
		rf := regField{Name: "attr." + f.Attribute, Label: f.Label, Required: f.Required || a.Required, Kind: "text",
			MaxLength: a.MaxLength, attr: a}
		if rf.Label == "" {
			rf.Label = f.Attribute
		}
		v := strings.TrimSpace(values.Get(rf.Name))
		switch a.Type {
		case directory.TypeBoolean:
			rf.Kind, rf.Checked = "checkbox", v == "true"
		case directory.TypeInteger, directory.TypeNumber:
			rf.Kind, rf.Step, rf.MaxLength, rf.Value = "number", "1", 0, v
			if a.Type == directory.TypeNumber {
				rf.Step = "any"
			}
		case directory.TypeStrings:
			rf.Hint, rf.Value = "separate them with commas", v
			rf.MaxLength = 0
		default:
			if len(a.Enum) > 0 {
				rf.Kind = "select"
				for _, e := range a.Enum {
					rf.Options = append(rf.Options, regOption{Value: e, Selected: e == v})
				}
			} else {
				rf.Value = v
			}
		}
		out = append(out, rf)
	}
	return out, nil
}

// attributeValue is what field f holds, as its attribute's type, or why
// it cannot be read; present is false for an empty optional field.
func attributeValue(f regField, raw string) (v any, present bool, problem string) {
	raw = strings.TrimSpace(raw)
	switch f.attr.Type {
	case directory.TypeBoolean:
		if raw != "" && raw != "true" {
			return nil, false, "is not a yes or no"
		}
		if f.Required && raw == "" {
			return nil, false, "is required"
		}
		return raw == "true", true, ""
	case directory.TypeInteger, directory.TypeNumber:
		if raw == "" {
			break
		}
		n, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return nil, false, "is not a number"
		}
		return n, true, ""
	case directory.TypeStrings:
		var items []any
		for it := range strings.SplitSeq(raw, ",") {
			if it = strings.TrimSpace(it); it != "" {
				items = append(items, it)
			}
		}
		if len(items) > 0 {
			return items, true, ""
		}
		raw = ""
	default:
		if raw != "" {
			return raw, true, ""
		}
	}
	if f.Required {
		return nil, false, "is required"
	}
	return nil, false, ""
}

// regConsents are reg's consent checkboxes, ticked where values ticks
// them.
func regConsents(reg *registration, values url.Values) []regConsent {
	out := make([]regConsent, 0, len(reg.cfg.Consents))
	for _, c := range reg.cfg.Consents {
		name := "consent." + c.ID
		out = append(out, regConsent{Name: name, Version: c.Version, Label: c.Label, URL: c.URL, Required: c.Required,
			Checked: values.Get(name) != ""})
	}
	return out
}

// handleRegisterPage shows provider {provider}'s registration form:
// GET /register/{provider}?app=ID&rd=URL. The form is bound to this
// browser by a sealed, single-use login cookie, like a sign-in form, and
// the cookie says when the form was shown, for the honeypot's least fill
// time.
func (s *Server) handleRegisterPage(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	a, rd, ok := s.loginTarget(w, r, rt, r.URL.Query())
	if !ok {
		return
	}
	pid := r.PathValue("provider")
	p := rt.providers[pid]
	if p == nil || p.reg == nil || !contains(a.providers, pid) || s.opts.Directory == nil {
		s.errorPage(w, r, http.StatusNotFound, "Registration not available",
			"This application does not let you create an account here. Ask its owner for one.", loginURL(here.public, a.id, rd, ""))
		return
	}
	st := &loginState{Provider: p.id, App: a.id, Return: rd, State: oidc.RandomToken(), Expires: s.now().Add(loginTTL).Unix()}
	s.registerForm(w, r, here, p, st, &regForm{status: http.StatusOK})
}

// registerForm shows p's registration form for the login st, which it
// keeps in a new login cookie, filled in with what f was posted with
// (never the password) and saying why it was refused.
func (s *Server) registerForm(w http.ResponseWriter, r *http.Request, here *site, p *provider, st *loginState, f *regForm) {
	tn := tenantOf(here)
	fields, err := s.regFields(s.opts.Directory, tn, p.reg, f.values)
	if err != nil {
		s.loginFailed(w, r, s.runtimeOf(r), p.id, st.App, "internal_error", err)
		return
	}
	st.Kind = kindRegister
	s.setLoginCookie(w, r, here, st, http.SameSiteLaxMode)
	w.Header().Set("Content-Security-Policy", p.reg.csp)
	var widgets template.HTML
	for _, c := range p.reg.challenges {
		widgets += c.Widget()
	}
	rc := p.reg.cfg
	renderPage(w, f.status, "register", map[string]any{"Title": "Create your account", "Provider": p.display,
		"Action": here.public + "/register/" + p.id, "State": st.State, "Error": f.message,
		"Username": f.values.Get("username"),
		"Email":    rc.EmailField() != config.FieldOff, "EmailRequired": rc.EmailField() == config.FieldRequired, "EmailValue": f.values.Get("email"),
		"Name": rc.DisplayNameField() != config.FieldOff, "NameRequired": rc.DisplayNameField() == config.FieldRequired, "NameValue": f.values.Get("display_name"),
		"Fields": fields, "Consents": regConsents(p.reg, f.values), "Widgets": widgets,
		"SignIn": loginURL(here.public, st.App, st.Return, p.id)})
}

// handleRegister makes the account a registration form asks for and
// signs its new user in: POST /register/{provider}. The form passes
// every challenge (the honeypot, then any third-party one) before
// anything it holds is looked at; then its fields, its consents and its
// password, held to the tenant's password policy, are checked, before
// the user and its consents are written in one commit. A refused form
// is shown again, filled in but for the password, saying why.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	rt := s.runtimeOf(r)
	here := s.site(r, rt)
	pid := r.PathValue("provider")
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/x-www-form-urlencoded" {
		s.loginFailed(w, r, rt, pid, "", "malformed_request", errors.New("the registration form needs a form POST"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxFormBody)
	if err := r.ParseForm(); err != nil {
		s.loginFailed(w, r, rt, pid, "", "malformed_request", err)
		return
	}
	st, reason := s.takeLoginState(w, r, here, kindRegister, pid, r.PostForm.Get("state"), http.SameSiteLaxMode)
	if st == nil {
		s.loginFailed(w, r, rt, pid, "", reason, nil)
		return
	}
	p := rt.providers[pid]
	dl := s.opts.Directory
	if p == nil || p.reg == nil || dl == nil {
		s.loginFailed(w, r, rt, pid, st.App, "registration_off", nil)
		return
	}
	f := &regForm{values: r.PostForm, shown: time.Unix(st.Expires, 0).Add(-loginTTL)}
	tn := tenantOf(here)
	ip := clientIP(r, s.opts.TrustedProxies)
	u, consents, pw, passed := s.readRegistration(r.Context(), dl, tn, p.reg, f, here, ip)
	if f.reason == "" {
		u, f.err = s.createRegistered(r.Context(), dl, tn, u, consents, pw)
		if f.err != nil {
			s.registrationFailed(dl, tn, p.reg, u, f)
		}
	}
	if f.status == http.StatusInternalServerError {
		s.loginFailed(w, r, rt, pid, st.App, "internal_error", f.err)
		return
	}
	if f.reason != "" {
		s.registerRefused(w, r, here, p, st, f, ip)
		return
	}
	given := make([]string, len(consents))
	for i, c := range consents {
		given[i] = c.ID + "@" + c.Version
	}
	kinds := make([]string, len(passed))
	for i, c := range passed {
		kinds[i] = c.Kind()
	}
	s.audit(r.Context(), audit.Envelope{Tenant: tn, Actor: u.ID, Subject: "user:" + u.ID, Action: "register", Decision: audit.Allow},
		audit.UserRegistered{Provider: p.id, App: st.App, Consents: given, Challenges: kinds, ClientIP: ip},
		slog.String("provider", p.id), slog.String("app", st.App), slog.String("user", u.ID),
		slog.Any("consents", given), slog.Any("challenges", kinds), slog.String("client_ip", ip))
	s.m.Counter("wicket_registrations_total", `result="success",reason="ok"`, "Registrations by result.").Inc()
	s.verifyAfterRegistration(r.Context(), dl, here, u, r.Header.Get("Accept-Language"))
	id, err := s.directoryIdentity(dl, tn, p, &u)
	if err != nil {
		s.loginFailed(w, r, rt, pid, st.App, "internal_error", err)
		return
	}
	// 303 turns the form's POST into a GET of the return URL.
	s.finishLogin(w, r, rt, here, st, id, session.Extra{AuthTime: s.now()}, http.StatusSeeOther)
}

// readRegistration reads and checks a posted form f against reg: the
// challenges, the username, email address and full name, the custom
// fields, the consents and the password. It returns the user to make,
// the consents given, the password and the challenges passed, or leaves
// why it refuses in f.
func (s *Server) readRegistration(ctx context.Context, dl *DirectoryLogin, tn string, reg *registration, f *regForm,
	here *site, ip string) (directory.User, []directory.Consent, string, []challenge.Challenge) {
	in := challenge.Input{Form: f.values, Shown: f.shown, Now: s.now(), RemoteIP: ip, Host: originHost(here.origin)}
	for _, c := range reg.challenges {
		if err := c.Verify(ctx, in); err != nil {
			reason := challenge.ReasonOf(err)
			if reason == challenge.ReasonUnavailable {
				f.refuse(http.StatusServiceUnavailable, reason, "", msgChallengeDown, err)
			} else {
				f.refuse(http.StatusBadRequest, reason, "", msgNotAPerson, err)
			}
			return directory.User{}, nil, "", nil
		}
	}
	rc := reg.cfg
	v := f.values
	u := directory.User{Username: strings.TrimSpace(v.Get("username")), Attributes: map[string]any{}}
	switch {
	case u.Username == "":
		f.refuse(http.StatusBadRequest, reasonFieldMissing, "username", "Choose a username.", nil)
	case !validUsername(u.Username):
		f.refuse(http.StatusBadRequest, reasonFieldInvalid, "username",
			"A username has 1 to 128 letters, digits and the characters . _ - @ +, with no spaces.", nil)
	}
	if f.reason != "" {
		return u, nil, "", nil
	}
	if rc.EmailField() != config.FieldOff {
		u.Email = strings.TrimSpace(v.Get("email"))
		switch {
		case u.Email == "" && rc.EmailField() == config.FieldRequired:
			f.refuse(http.StatusBadRequest, reasonFieldMissing, "email", "Enter your email address.", nil)
		case u.Email != "" && !validEmail(u.Email):
			f.refuse(http.StatusBadRequest, reasonFieldInvalid, "email", "Enter an email address like name@example.com.", nil)
		}
		if f.reason != "" {
			return u, nil, "", nil
		}
	}
	if rc.DisplayNameField() != config.FieldOff {
		u.DisplayName = strings.TrimSpace(v.Get("display_name"))
		switch {
		case u.DisplayName == "" && rc.DisplayNameField() == config.FieldRequired:
			f.refuse(http.StatusBadRequest, reasonFieldMissing, "display_name", "Enter your full name.", nil)
		case len(u.DisplayName) > directory.MaxNameLen || !printable(u.DisplayName):
			f.refuse(http.StatusBadRequest, reasonFieldInvalid, "display_name", "Enter your name in at most 256 characters.", nil)
		}
		if f.reason != "" {
			return u, nil, "", nil
		}
	}
	fields, err := s.regFields(dl, tn, reg, nil)
	if err != nil {
		f.refuse(http.StatusInternalServerError, "internal_error", "", "", err)
		return u, nil, "", nil
	}
	for _, fd := range fields {
		val, present, problem := attributeValue(fd, v.Get(fd.Name))
		if problem != "" {
			reason := reasonFieldInvalid
			if problem == "is required" {
				reason = reasonFieldMissing
			}
			f.refuse(http.StatusBadRequest, reason, fd.Name, fieldMessage(fd.Label, problem), nil)
			return u, nil, "", nil
		}
		if present {
			u.Attributes[strings.TrimPrefix(fd.Name, "attr.")] = val
		}
	}
	var consents []directory.Consent
	for _, c := range rc.Consents {
		name := "consent." + c.ID
		got := v.Get(name)
		switch {
		case got == "" && c.Required:
			f.refuse(http.StatusBadRequest, reasonConsentMissing, name, "To create an account, accept: "+c.Label+".", nil)
		case got == "":
			continue
		case got != c.Version:
			// The form showed another version of the document than the
			// one in force: the user has not read this one.
			f.refuse(http.StatusBadRequest, reasonConsentOutdated, name, msgConsentOutdated, nil)
		}
		if f.reason != "" {
			return u, nil, "", nil
		}
		consents = append(consents, directory.Consent{ID: c.ID, Version: c.Version, Given: s.now()})
	}
	pw := v.Get("password")
	if pw == "" {
		f.refuse(http.StatusBadRequest, reasonFieldMissing, "password", "Choose a password.", nil)
		return u, nil, "", nil
	}
	ch, err := dl.Passwords.CheckNew(ctx, tn, u, pw)
	if ch.Breach.Err != nil {
		s.log.WarnContext(ctx, "breached-password check unavailable; password allowed unchecked",
			slog.String("tenant", tn), slog.String("error", ch.Breach.Err.Error()))
	}
	if err != nil {
		var pe *password.PolicyError
		switch {
		case errors.As(err, &pe):
			f.refuse(http.StatusBadRequest, pe.Reason, "password", policyMessage(pe), nil)
		case errors.Is(err, breach.ErrUnavailable):
			f.refuse(http.StatusServiceUnavailable, reasonBreachDown, "password", msgBreachDown, err)
		case errors.Is(err, password.ErrInvalid):
			f.refuse(http.StatusBadRequest, reasonFieldInvalid, "password", "Choose a password of at most 1,024 bytes.", nil)
		default:
			f.refuse(http.StatusInternalServerError, "internal_error", "", "", err)
		}
		return u, nil, "", nil
	}
	return u, consents, pw, reg.challenges
}

// createRegistered writes user u with its consents in one commit, then
// its password; a password that cannot be stored removes the user again,
// so a registration makes both or neither.
func (s *Server) createRegistered(ctx context.Context, dl *DirectoryLogin, tn string, u directory.User, consents []directory.Consent,
	pw string) (directory.User, error) {
	if len(u.Attributes) == 0 {
		u.Attributes = nil
	}
	made, err := dl.Users.CreateUserConsenting(tn, u, consents)
	if err != nil {
		return u, err
	}
	if err := dl.Passwords.Set(ctx, tn, made.ID, pw); err != nil {
		if derr := dl.Users.DeleteUser(tn, made.ID); derr != nil {
			err = errors.Join(err, derr)
		}
		return made, err
	}
	return made, nil
}

// registrationFailed says in f why the directory refused to make u.
func (s *Server) registrationFailed(dl *DirectoryLogin, tn string, reg *registration, u directory.User, f *regForm) {
	var ae *directory.AttributeError
	switch {
	case errors.Is(f.err, directory.ErrExists):
		if _, err := dl.Users.UserByUsername(tn, u.Username); err == nil {
			f.refuse(http.StatusConflict, reasonUsernameTaken, "username", msgUsernameTaken, f.err)
		} else {
			f.refuse(http.StatusConflict, reasonEmailTaken, "email", msgEmailTaken, f.err)
		}
	case errors.As(f.err, &ae):
		label := ae.Name
		for _, fd := range reg.cfg.Fields {
			if fd.Attribute == ae.Name && fd.Label != "" {
				label = fd.Label
			}
		}
		f.refuse(http.StatusBadRequest, reasonFieldInvalid, "attr."+ae.Name, fieldMessage(label, ae.Problem), f.err)
	case errors.Is(f.err, directory.ErrInvalid):
		f.refuse(http.StatusBadRequest, reasonFieldInvalid, "", "Check the details you entered, then try again.", f.err)
	default:
		f.refuse(http.StatusInternalServerError, "internal_error", "", "", f.err)
	}
}

// registerRefused audits and counts a refused form, then shows it again
// for a new login like st.
func (s *Server) registerRefused(w http.ResponseWriter, r *http.Request, here *site, p *provider, st *loginState, f *regForm, ip string) {
	attrs := []slog.Attr{slog.String("reason", f.reason), slog.String("provider", p.id), slog.String("app", st.App),
		slog.String("client_ip", ip)}
	rec := audit.RegistrationRejected{Reason: f.reason, Provider: p.id, App: st.App, Field: f.field, ClientIP: ip}
	if f.field != "" {
		attrs = append(attrs, slog.String("field", f.field))
	}
	if f.err != nil {
		attrs = append(attrs, slog.String("error", f.err.Error()))
		rec.Error = audit.Clean(f.err.Error(), 1024)
	}
	env := audit.Envelope{Tenant: tenantOf(here), Action: "register", Decision: audit.Deny}
	if st.App != "" {
		env.Subject = "app:" + st.App
	}
	s.audit(r.Context(), env, rec, attrs...)
	s.m.Counter("wicket_registrations_total", `result="failure",reason="`+f.reason+`"`, "Registrations by result.").Inc()
	s.registerForm(w, r, here, p, s.retryState(st), f)
}

// fieldMessage is what the form says about a field with problem, as the
// schema or the form words it: "Age is not a number.", "Check Company:
// longer than 20 characters."
func fieldMessage(label, problem string) string {
	if strings.HasPrefix(problem, "is ") {
		return label + " " + problem + "."
	}
	return "Check " + label + ": " + problem + "."
}

// policyMessage is a password policy refusal as the form says it.
func policyMessage(pe *password.PolicyError) string {
	msg := strings.TrimPrefix(pe.Error(), "password: ")
	if msg == "" {
		return ""
	}
	r, n := utf8.DecodeRuneInString(msg)
	return string(unicode.ToUpper(r)) + msg[n:] + "."
}

// originHost is the host (and port) of origin, a scheme://host.
func originHost(origin string) string {
	_, host, _ := strings.Cut(origin, "://")
	return host
}

// validUsername reports whether the directory takes name as a username.
func validUsername(name string) bool {
	_, err := directory.NormalUsername(name)
	return err == nil
}

// validEmail reports whether the directory takes e as an email address.
func validEmail(e string) bool {
	n, err := directory.NormalEmail(e)
	return err == nil && n != ""
}

// printable reports whether s holds no control characters.
func printable(s string) bool {
	return utf8.ValidString(s) && !slices.ContainsFunc([]rune(s), unicode.IsControl)
}
