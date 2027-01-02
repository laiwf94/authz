package gateway

import (
	"context"
	"errors"
	"fmt"
	netmail "net/mail"
	"os"
	"strings"

	"github.com/laiwf94/authz/internal/authn/mail"
	"github.com/laiwf94/authz/internal/platform/metrics"
)

// smtpSettings are the submission server that delivers the emails to
// directory users, from a queue in the store, in place of the pickup
// directory, and the DKIM key that signs them.
type smtpSettings struct {
	addr, security, username, password    string
	dkimDomain, dkimSelector, dkimKeyFile string
}

func (sm smtpSettings) set() bool { return sm != smtpSettings{} }

// smtp is the sender sm describes.
func (sm smtpSettings) smtp() *mail.SMTP {
	return &mail.SMTP{Addr: sm.addr, Security: sm.security, Username: sm.username, Password: sm.password}
}

// dkim reads sm's DKIM key; nil when sm signs nothing.
func (sm smtpSettings) dkim() (*mail.DKIM, error) {
	if sm.dkimDomain == "" && sm.dkimSelector == "" && sm.dkimKeyFile == "" {
		return nil, nil
	}
	b, err := os.ReadFile(sm.dkimKeyFile)
	if err != nil {
		return nil, fmt.Errorf("reading %q: %v", sm.dkimKeyFile, errors.Unwrap(err))
	}
	key, err := mail.ParseDKIMKey(b)
	if err != nil {
		return nil, fmt.Errorf("%q: %v", sm.dkimKeyFile, err)
	}
	d := &mail.DKIM{Domain: sm.dkimDomain, Selector: sm.dkimSelector, Key: key}
	if err := d.Check(); err != nil {
		return nil, err
	}
	return d, nil
}

// smtpSettings reads the section's SMTP and DKIM members.
func (s *Settings) smtpSettings() smtpSettings {
	return smtpSettings{addr: strings.TrimSpace(s.SMTPAddr), security: strings.TrimSpace(s.SMTPSecurity),
		username: s.SMTPUsername, password: s.SMTPPassword.Value(), dkimDomain: strings.TrimSpace(s.DKIMDomain),
		dkimSelector: strings.TrimSpace(s.DKIMSelector), dkimKeyFile: s.DKIMKeyFile}
}

// mailFromEnv reads WICKET_MAIL_DIR, WICKET_MAIL_FROM, WICKET_SMTP_* and
// WICKET_DKIM_* (mailProblem).
func mailFromEnv(getenv func(string) string) (dir, from string, sm smtpSettings, err error) {
	dir, from = getenv("WICKET_MAIL_DIR"), strings.TrimSpace(getenv("WICKET_MAIL_FROM"))
	sm = smtpSettings{addr: strings.TrimSpace(getenv("WICKET_SMTP_ADDR")), security: strings.TrimSpace(getenv("WICKET_SMTP_SECURITY")),
		username: getenv("WICKET_SMTP_USERNAME"), password: getenv("WICKET_SMTP_PASSWORD"),
		dkimDomain: strings.TrimSpace(getenv("WICKET_DKIM_DOMAIN")), dkimSelector: strings.TrimSpace(getenv("WICKET_DKIM_SELECTOR")),
		dkimKeyFile: getenv("WICKET_DKIM_KEY_FILE")}
	if field, msg := mailProblem(dir, from, sm); field != "" {
		return "", "", smtpSettings{}, fmt.Errorf("WICKET_%s: %s", strings.ToUpper(field), msg)
	}
	return dir, from, sm, nil
}

// mailProblem is what is wrong with the mail settings, as the member at
// fault and why, or "" when nothing is: a From address that is one
// address, with exactly one of a pickup directory that exists and a
// submission server that can be used; DKIM only for the server, with a
// domain, a selector and a key file that holds a usable key.
func mailProblem(dir, from string, sm smtpSettings) (field, msg string) {
	switch {
	case dir == "" && from == "" && !sm.set():
		return "", ""
	case dir != "" && sm.addr != "":
		return "smtp_addr", "cannot be set together with mail_dir: choose the submission server or the pickup directory"
	case sm.set() && sm.addr == "":
		return "smtp_addr", "is required with the other smtp_ and dkim_ members"
	case dir == "" && sm.addr == "":
		return "mail_dir", "or smtp_addr is required with mail_from"
	case from == "":
		if dir != "" {
			return "mail_from", "is required with mail_dir"
		}
		return "mail_from", "is required with smtp_addr"
	}
	if a, err := netmail.ParseAddress(from); err != nil || !strings.Contains(a.Address, "@") {
		return "mail_from", fmt.Sprintf("%q is not one email address", from)
	}
	if dir != "" {
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			return "mail_dir", fmt.Sprintf("%q is not a directory", dir)
		}
		return "", ""
	}
	switch sm.security {
	case "", mail.SecuritySTARTTLS, mail.SecurityTLS, mail.SecurityNone:
	default:
		return "smtp_security", fmt.Sprintf("%q is not starttls, tls or none", sm.security)
	}
	if sm.username == "" && sm.password != "" {
		return "smtp_username", "is required with smtp_password"
	}
	if sm.username != "" && sm.password == "" {
		return "smtp_password", "is required with smtp_username"
	}
	if err := sm.smtp().Check(); err != nil {
		return "smtp_addr", strings.TrimPrefix(err.Error(), mail.ErrSMTPConfig.Error()+": ")
	}
	if sm.dkimDomain != "" || sm.dkimSelector != "" || sm.dkimKeyFile != "" {
		switch {
		case sm.dkimDomain == "":
			return "dkim_domain", "is required with dkim_selector and dkim_key_file"
		case sm.dkimSelector == "":
			return "dkim_selector", "is required with dkim_domain and dkim_key_file"
		case sm.dkimKeyFile == "":
			return "dkim_key_file", "is required with dkim_domain and dkim_selector"
		}
		if _, err := sm.dkim(); err != nil {
			return "dkim_key_file", err.Error()
		}
	}
	return "", ""
}

// templatesFromEnv reads WICKET_MAIL_TEMPLATES and WICKET_MAIL_LANGUAGE
// (templatesProblem).
func templatesFromEnv(getenv func(string) string, mailing bool) (dir, lang string, err error) {
	dir, lang = getenv("WICKET_MAIL_TEMPLATES"), strings.TrimSpace(getenv("WICKET_MAIL_LANGUAGE"))
	if field, msg := templatesProblem(dir, lang, mailing); field != "" {
		return "", "", fmt.Errorf("WICKET_%s: %s", strings.ToUpper(field), msg)
	}
	return dir, lang, nil
}

// templatesProblem is what is wrong with the email template settings, as
// the member at fault and why, or "" when nothing is: both only where
// emails are sent (mailing), a language the built-in templates have, and
// a directory of overrides that loads (mail.LoadTemplates).
func templatesProblem(dir, lang string, mailing bool) (field, msg string) {
	if dir == "" && lang == "" {
		return "", ""
	}
	if !mailing {
		if dir != "" {
			return "mail_templates", "needs mail_dir or smtp_addr, which send the emails"
		}
		return "mail_language", "needs mail_dir or smtp_addr, which send the emails"
	}
	if _, err := loadTemplates("", lang); err != nil {
		return "mail_language", fmt.Sprintf("%q is not one of the built-in languages %s", lang, strings.Join(mail.BuiltinLanguages(), ", "))
	}
	if dir != "" {
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
			return "mail_templates", fmt.Sprintf("%q is not a directory", dir)
		}
		if _, err := loadTemplates(dir, lang); err != nil {
			return "mail_templates", strings.TrimPrefix(err.Error(), mail.ErrTemplate.Error()+": ")
		}
	}
	return "", ""
}

// loadTemplates is the built-in email templates with the overrides in
// dir, if any, in lang when the reader asks for no language they have
// ("" is mail.DefaultLanguage).
func loadTemplates(dir, lang string) (*mail.Templates, error) {
	if lang == "" {
		lang = mail.DefaultLanguage
	}
	if dir == "" {
		return mail.LoadTemplates(nil, lang)
	}
	return mail.LoadTemplates(os.DirFS(dir), lang)
}

// useTemplates writes the directory's emails from the templates of dir
// and lang (loadTemplates), when it sends any.
func (ss *sessionStorage) useTemplates(dir, lang string) error {
	if ss.directory == nil || ss.directory.Mail == nil {
		return nil
	}
	t, err := loadTemplates(dir, lang)
	if err != nil {
		return fmt.Errorf("email templates: %w", err)
	}
	ss.directory.Templates = t
	return nil
}

// mailOutcomes counts the mail queue's delivery attempts in reg.
func mailOutcomes(reg *metrics.Registry) func(mail.Outcome) {
	return func(o mail.Outcome) {
		reg.Counter("wicket_email_deliveries_total", metrics.Labels("kind", o.Kind, "result", o.Result),
			"Delivery attempts of queued emails, by kind and result.").Inc()
	}
}

// runMail starts delivering the mail queue, counting attempts in reg,
// and returns the function that stops it. Without a queue it does
// nothing.
func (ss *sessionStorage) runMail(ctx context.Context, reg *metrics.Registry) (stop func()) {
	if ss.mailQueue == nil {
		return func() {}
	}
	ss.mailObserve = mailOutcomes(reg)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ss.mailQueue.Run(ctx)
	}()
	return func() {
		cancel()
		<-done
	}
}
