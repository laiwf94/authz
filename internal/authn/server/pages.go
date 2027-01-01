package server

import (
	"crypto/sha256"
	"encoding/base64"
	"html/template"
	"net/http"
	"strings"
)

// pageCSS is the only style on wicket's pages. The Content-Security-Policy
// allows exactly this stylesheet by hash and no scripts at all.
const pageCSS = `
:root{--bg:#f4f5f7;--card:#fff;--text:#1d2330;--muted:#5b6475;--line:#d9dde4;--accent:#2f5bd3;--danger:#b42318}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--card:#1d2128;--text:#e8eaee;--muted:#a3abb9;--line:#343a45;--accent:#7c9cf5;--danger:#f97066}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;background:var(--bg);color:var(--text);font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{width:100%;max-width:400px;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px}
h1{font-size:20px;margin:0 0 8px}
p{margin:0 0 16px;color:var(--muted)}
.list{display:grid;gap:10px;margin:20px 0 0}
a.btn,button{display:block;width:100%;min-height:44px;padding:11px 14px;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--text);font:inherit;text-align:center;text-decoration:none;cursor:pointer}
a.btn:hover,button:hover{border-color:var(--accent)}
button.primary{background:var(--accent);border-color:var(--accent);color:#fff}
.code{font:13px ui-monospace,monospace;color:var(--muted)}
.who{color:var(--text);font-weight:600}
`

// sessionsCSS is the sessions page's own addition to pageCSS. It is a
// second stylesheet, allowed only on that page (sessionsPolicy), so every
// other page and its policy stay byte for byte what the golden transcripts
// recorded.
const sessionsCSS = `
main.wide{max-width:560px}
ul.sessions{list-style:none;margin:20px 0 0;padding:0;display:grid;gap:12px}
ul.sessions li{border:1px solid var(--line);border-radius:8px;padding:14px}
ul.sessions p{margin:0 0 4px;font-size:14px}
ul.sessions form{margin-top:10px}
.tag{font-size:13px;color:var(--accent);font-weight:600}
button.danger{color:var(--danger)}
form.all{margin-top:20px}
`

// formCSS is the password form's addition to pageCSS, allowed only on
// that page (formPolicy), like sessionsCSS.
const formCSS = `
form.login{display:grid;gap:14px;margin:20px 0 0}
form.login label{display:grid;gap:6px;font-size:14px;color:var(--muted)}
form.login input{min-height:44px;padding:10px 12px;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--text);font:inherit}
form.login input:focus{outline:2px solid var(--accent);outline-offset:1px}
p.error{color:var(--danger)}
`

// registerCSS is the registration form's addition to formCSS, allowed
// only on that page (registrationPolicy). The honeypot's field sits out of
// sight rather than hidden, which some form fillers look for.
const registerCSS = `
form.login select{min-height:44px;padding:10px 12px;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--text);font:inherit}
form.login label.check{display:flex;gap:10px;align-items:flex-start;color:var(--text)}
form.login label.check input{min-height:auto;margin-top:4px}
.hint{font-size:13px}
.hp{position:absolute;left:-10000px;top:auto;width:1px;height:1px;overflow:hidden}
p.alt{margin:16px 0 0;font-size:14px}
`

func styleHash(css string) string {
	sum := sha256.Sum256([]byte(css))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func cspWithStyles(css ...string) string {
	src := make([]string, len(css))
	for i, c := range css {
		src[i] = styleHash(c)
	}
	return "default-src 'none'; style-src " + strings.Join(src, " ") +
		"; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'"
}

var (
	contentSecurityPolicy = cspWithStyles(pageCSS)
	sessionsPolicy        = cspWithStyles(pageCSS, sessionsCSS)
	formPolicy            = cspWithStyles(pageCSS, formCSS)
)

var pages = template.Must(template.New("layout").Parse(`{{define "top"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer"><title>{{.Title}}</title><style>` + pageCSS + `</style></head><body><main>{{end}}
{{define "topwide"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer"><title>{{.Title}}</title><style>` + pageCSS + `</style><style>` + sessionsCSS + `</style></head><body><main class="wide">{{end}}
{{define "topform"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer"><title>{{.Title}}</title><style>` + pageCSS + `</style><style>` + formCSS + `</style></head><body><main>{{end}}
{{define "bottom"}}</main></body></html>{{end}}

{{define "password"}}{{template "topform" .}}
<h1>Sign in to continue</h1><p>Sign in with your {{.Provider}} account.</p>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<form class="login" method="post" action="{{.Action}}"><input type="hidden" name="state" value="{{.State}}">
<label>Username or email<input name="username" value="{{.Username}}" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="320" required{{if not .Username}} autofocus{{end}}></label>
<label>Password<input type="password" name="password" autocomplete="current-password" maxlength="1024" required{{if .Username}} autofocus{{end}}></label>
<button class="primary" type="submit">Sign in</button></form>
{{if .Register}}<p class="alt">New here? <a href="{{.Register}}">Create an account</a></p>{{end}}{{if .Forgot}}<p class="alt"><a href="{{.Forgot}}">Forgot your password?</a>{{if .Magic}} · <a href="{{.Magic}}">Email me a sign-in link</a>{{end}}</p>{{end}}
{{template "bottom" .}}{{end}}

{{define "recover"}}{{template "topform" .}}
<h1>{{.Heading}}</h1><p>{{.Text}}</p>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<form class="login" method="post" action="{{.Action}}"><input type="hidden" name="state" value="{{.State}}">
<label>Username or email<input name="username" value="{{.Username}}" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="320" required autofocus></label>
<button class="primary" type="submit">{{.Button}}</button></form>
<p class="alt"><a href="{{.SignIn}}">Back to sign in</a></p>
{{template "bottom" .}}{{end}}

{{define "recoversent"}}{{template "top" .}}
<h1>Check your email</h1><p role="status">{{.Message}}</p>
<div class="list"><a class="btn" href="{{.SignIn}}">Back to sign in</a></div>
{{template "bottom" .}}{{end}}

{{define "resetpassword"}}{{template "topform" .}}
<h1>Choose a new password</h1><p>For the account of <span class="who">{{.Email}}</span>. Choosing it signs the account out everywhere.</p>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<form class="login" method="post" action="{{.Action}}"><input type="hidden" name="token" value="{{.Token}}">
<label>New password<input type="password" name="password" autocomplete="new-password" maxlength="1024" required autofocus></label>
<label>New password again<input type="password" name="confirm" autocomplete="new-password" maxlength="1024" required></label>
<button class="primary" type="submit">Change password</button></form>
<p class="code">The link works until {{.Expires}}</p>
{{template "bottom" .}}{{end}}

{{define "passwordreset"}}{{template "top" .}}
<h1>Your password is changed</h1><p>{{if .Ended}}Every session of your account was signed out. {{end}}Sign in with your new password.</p>
{{if .SignIn}}<div class="list"><a class="btn" href="{{.SignIn}}">Sign in</a></div>{{end}}
{{template "bottom" .}}{{end}}

{{define "confirmmagic"}}{{template "top" .}}
<h1>Sign in</h1><p>Sign in to the account of <span class="who">{{.Email}}</span>.</p>
<form method="post" action="{{.Action}}"><input type="hidden" name="token" value="{{.Token}}"><button class="primary" type="submit">Sign in</button></form>
<p class="code">The link works until {{.Expires}}</p>
{{template "bottom" .}}{{end}}

{{define "register"}}<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer"><title>{{.Title}}</title><style>` + pageCSS + `</style><style>` + formCSS + `</style><style>` + registerCSS + `</style></head><body><main>
<h1>Create your account</h1><p>Create an account to sign in with {{.Provider}}.</p>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}
<form class="login" method="post" action="{{.Action}}"><input type="hidden" name="state" value="{{.State}}">
<label>Username<input name="username" value="{{.Username}}" autocomplete="username" autocapitalize="none" spellcheck="false" maxlength="128" required autofocus></label>
{{if .Email}}<label>Email{{if not .EmailRequired}} (optional){{end}}<input type="email" name="email" value="{{.EmailValue}}" autocomplete="email" autocapitalize="none" spellcheck="false" maxlength="320"{{if .EmailRequired}} required{{end}}></label>{{end}}
{{if .Name}}<label>Full name{{if not .NameRequired}} (optional){{end}}<input name="display_name" value="{{.NameValue}}" autocomplete="name" maxlength="256"{{if .NameRequired}} required{{end}}></label>{{end}}
<label>Password<input type="password" name="password" autocomplete="new-password" maxlength="1024" required></label>
{{range .Fields}}{{if eq .Kind "checkbox"}}<label class="check"><input type="checkbox" name="{{.Name}}" value="true"{{if .Checked}} checked{{end}}{{if .Required}} required{{end}}><span>{{.Label}}</span></label>
{{else if eq .Kind "select"}}<label>{{.Label}}{{if not .Required}} (optional){{end}}<select name="{{.Name}}"{{if .Required}} required{{end}}><option value=""></option>{{range .Options}}<option value="{{.Value}}"{{if .Selected}} selected{{end}}>{{.Value}}</option>{{end}}</select></label>
{{else}}<label>{{.Label}}{{if not .Required}} (optional){{end}}{{if .Hint}} <span class="hint">{{.Hint}}</span>{{end}}<input{{if eq .Kind "number"}} type="number" step="{{.Step}}"{{end}} name="{{.Name}}" value="{{.Value}}"{{if .MaxLength}} maxlength="{{.MaxLength}}"{{end}}{{if .Required}} required{{end}}></label>
{{end}}{{end}}{{range .Consents}}<label class="check"><input type="checkbox" name="{{.Name}}" value="{{.Version}}"{{if .Checked}} checked{{end}}{{if .Required}} required{{end}}><span>{{.Label}}{{if .URL}} (<a href="{{.URL}}" target="_blank" rel="noopener">read it</a>){{end}}{{if not .Required}} (optional){{end}}</span></label>
{{end}}{{.Widgets}}
<button class="primary" type="submit">Create account</button></form>
<p class="alt">Have an account? <a href="{{.SignIn}}">Sign in</a></p>
</main></body></html>{{end}}

{{define "choose"}}{{template "top" .}}
<h1>Sign in to continue</h1><p>Choose how you want to sign in.</p>
<div class="list">{{range .Providers}}<a class="btn" href="{{.URL}}">{{.Name}}</a>{{end}}</div>
{{template "bottom" .}}{{end}}

{{define "error"}}{{template "top" .}}
<h1>{{.Heading}}</h1><p>{{.Message}}</p>
{{if .Retry}}<div class="list"><a class="btn" href="{{.Retry}}">Try again</a></div>{{end}}
<p class="code">Reference: {{.RequestID}}</p>
{{template "bottom" .}}{{end}}

{{define "forbidden"}}{{template "top" .}}
<h1>You don't have access</h1>
<p>You are signed in as <span class="who">{{.User}}</span>, but this account is not allowed to use this application. Ask its owner for access, or sign in with another account.</p>
<form method="post" action="{{.LogoutURL}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">Sign out</button></form>
<p class="code">Reference: {{.RequestID}}</p>
{{template "bottom" .}}{{end}}

{{define "logout"}}{{template "top" .}}
<h1>Sign out?</h1><p>You are signed in as <span class="who">{{.User}}</span>.</p>
<form method="post" action="{{.LogoutURL}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="rd" value="{{.Return}}"><button class="primary" type="submit">Sign out</button></form>
{{template "bottom" .}}{{end}}

{{define "sessions"}}{{template "topwide" .}}
<h1>Your sessions</h1><p>Signed in as <span class="who">{{.User}}</span>. End any session you don't recognise.</p>
<ul class="sessions">{{range .Sessions}}<li>
<p class="who">{{.Device}}{{if .Current}} <span class="tag">This browser</span>{{end}}</p>
<p>Address {{.IP}}</p><p>Signed in {{.SignedIn}} · last used {{.LastUsed}}</p><p>Ends by {{.Ends}}</p>
<form method="post" action="{{$.EndURL}}"><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="id" value="{{.ID}}"><button class="danger" type="submit">{{if .Current}}End this session and sign out{{else}}End session{{end}}</button></form>
</li>{{end}}</ul>
{{if .Others}}<form class="all" method="post" action="{{.EndURL}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="all" value="others"><button class="primary" type="submit">End all other sessions</button></form>{{end}}
{{template "bottom" .}}{{end}}

{{define "invite"}}{{template "top" .}}
<h1>Join {{.Org}}</h1>
<p>You are invited to join <span class="who">{{.Org}}</span>{{if .Roles}} as {{.Roles}}{{end}}.{{if .Email}} The invitation is for {{.Email}}.{{end}}</p>
{{if .User}}<p>You are signed in as <span class="who">{{.User}}</span>.</p>{{end}}
{{if .AcceptURL}}<form method="post" action="{{.AcceptURL}}"><input type="hidden" name="token" value="{{.Token}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><button class="primary" type="submit">Accept invitation</button></form>{{end}}
{{if .Wrong}}<p>This account is not the one the invitation was sent to. Sign in with that account to accept.</p>{{end}}
{{if .Providers}}{{if not .Wrong}}<p>Sign in to accept.</p>{{end}}<div class="list">{{range .Providers}}<a class="btn" href="{{.URL}}">{{.Name}}</a>{{end}}</div>{{end}}
<p class="code">Expires {{.Expires}}</p>
{{template "bottom" .}}{{end}}

{{define "joined"}}{{template "top" .}}
<h1>You joined {{.Org}}</h1><p>You are a member as <span class="who">{{.User}}</span>{{if .Roles}}, with the roles {{.Roles}}{{end}}. You can close this window.</p>
{{template "bottom" .}}{{end}}

{{define "confirmemail"}}{{template "top" .}}
<h1>{{.Heading}}</h1>
<p>{{if .Change}}Confirm that you want your account's email address to be <span class="who">{{.Email}}</span>.{{else}}Confirm that <span class="who">{{.Email}}</span> is your email address.{{end}}</p>
<form method="post" action="{{.Action}}"><input type="hidden" name="token" value="{{.Token}}"><button class="primary" type="submit">{{.Button}}</button></form>
<p class="code">The link works until {{.Expires}}</p>
{{template "bottom" .}}{{end}}

{{define "emailconfirmed"}}{{template "top" .}}
<h1>{{.Heading}}</h1><p><span class="who">{{.Email}}</span> is your account's email address. Applications see it from your next sign-in. You can close this window.</p>
{{template "bottom" .}}{{end}}

{{define "accountemail"}}{{template "topform" .}}
<h1>Your email address</h1><p>Signed in as <span class="who">{{.User}}</span>.</p>
{{if .Error}}<p class="error" role="alert">{{.Error}}</p>{{end}}{{if .Notice}}<p role="status">{{.Notice}}</p>{{end}}
{{if .Email}}<p>Your address is <span class="who">{{.Email}}</span>{{if .Verified}}, confirmed.{{else}}, not yet confirmed.{{end}}</p>
{{if not .Verified}}<form method="post" action="{{.Action}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="action" value="resend"><button type="submit">Send a new confirmation link</button></form>{{end}}
{{else}}<p>Your account has no email address.</p>{{end}}
{{if .Pending}}<p>A change to <span class="who">{{.Pending}}</span> is waiting for its link, until {{.PendingExpires}}.</p>
<form method="post" action="{{.Action}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="action" value="cancel"><button type="submit">Cancel the change</button></form>{{end}}
<form class="login" method="post" action="{{.Action}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="action" value="change">
<label>New email address<input type="email" name="new_email" autocomplete="email" autocapitalize="none" spellcheck="false" maxlength="320" required></label>
<label>Current password<input type="password" name="password" autocomplete="current-password" maxlength="1024" required></label>
<button class="primary" type="submit">{{if .Email}}Change address{{else}}Add address{{end}}</button></form>
{{template "bottom" .}}{{end}}

{{define "loggedout"}}{{template "top" .}}
<h1>You are signed out</h1><p>You can close this window.</p>
{{template "bottom" .}}{{end}}
`))

type providerLink struct{ Name, URL string }

func renderPage(w http.ResponseWriter, status int, name string, data map[string]any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = pages.ExecuteTemplate(w, name, data)
}

func (s *Server) errorPage(w http.ResponseWriter, r *http.Request, status int, heading, msg, retry string) {
	renderPage(w, status, "error", map[string]any{"Title": heading, "Heading": heading, "Message": msg,
		"Retry": retry, "RequestID": requestIDFrom(r.Context())})
}
