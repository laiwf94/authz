package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRegistration(t *testing.T) {
	r := Check([]byte(passwordDoc(`{"id": "local", "type": "password", "registration": {}}`)), getenvSecret)
	expect(t, r.Problems)
	reg := r.Config.Providers[1].Registration
	if reg == nil || reg.EmailField() != FieldRequired || reg.DisplayNameField() != FieldOptional || reg.Challenge != nil {
		t.Fatalf("defaults: %+v", reg)
	}
	if r.Config.Providers[0].Registration != nil {
		t.Fatal("registration on the OpenID provider")
	}

	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("file-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r = Check([]byte(passwordDoc(`{"id": "local", "type": "password", "registration": {
      "email": "optional", "display_name": "off",
      "fields": [{"attribute": "company", "label": "Company", "required": true}, {"attribute": "team"}],
      "consents": [{"id": "terms", "version": "2026-12", "label": "I accept the terms", "url": "https://example.com/terms", "required": true},
                   {"id": "news.letter", "version": "v1", "label": "Send me news"}],
      "min_fill_time": "5s",
      "challenge": {"type": "turnstile", "site_key": "0x4AAA", "secret_file": "`+secret+`", "timeout": "3s",
                    "verify_url": "https://verify.example.com/siteverify"}}}`)), getenvSecret)
	expect(t, r.Problems)
	reg = r.Config.Providers[1].Registration
	if reg.EmailField() != FieldOptional || reg.DisplayNameField() != FieldOff || len(reg.Fields) != 2 || len(reg.Consents) != 2 ||
		time.Duration(reg.MinFillTime) != 5*time.Second {
		t.Fatalf("%+v", reg)
	}
	if c := reg.Challenge; c.Secret != "file-secret" || c.String() != "turnstile (site key 0x4AAA)" {
		t.Fatalf("challenge %+v", c)
	}
	r = Check([]byte(passwordDoc(`{"id": "local", "type": "password", "registration": {
      "challenge": {"type": "hcaptcha", "site_key": "k", "secret_env": "SECRET"}}}`)), getenvSecret)
	expect(t, r.Problems)
	if r.Config.Providers[1].Registration.Challenge.Secret != "s3cret" {
		t.Fatal("secret from the environment")
	}
}

func TestRegistrationInvalid(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reg   string
		wants []want
	}{
		{"field settings", `{"email": "maybe", "display_name": "yes"}`, []want{
			{"$.providers[1].registration.email", SeverityError, `must be "required", "optional" or "off"`},
			{"$.providers[1].registration.display_name", SeverityError, `must be "required", "optional" or "off"`}}},
		{"fields", `{"fields": [{"attribute": "9lives"}, {"attribute": "team", "label": ""}, {"attribute": "team"}]}`, []want{
			{"$.providers[1].registration.fields[0].attribute", SeverityError, "is not an attribute name"},
			{"$.providers[1].registration.fields[2].attribute", SeverityError, `"team" is asked for twice`}}},
		{"consents", `{"consents": [{"id": "Terms", "version": "1", "label": "x"}, {"id": "a", "version": "has space", "label": ""},
          {"id": "a", "version": "1", "label": "x", "url": "http://example.com/terms"}]}`, []want{
			{"$.providers[1].registration.consents[0].id", SeverityError, "lower-case letters"},
			{"$.providers[1].registration.consents[1].version", SeverityError, "printable characters without spaces"},
			{"$.providers[1].registration.consents[1].label", SeverityError, "is required"},
			{"$.providers[1].registration.consents[2].id", SeverityError, `duplicate consent id "a"`},
			{"$.providers[1].registration.consents[2].url", SeverityError, "absolute https URL"}}},
		{"fill time", `{"min_fill_time": "2m"}`, []want{
			{"$.providers[1].registration.min_fill_time", SeverityError, "must be between 0 and 1m0s"}}},
		{"challenge", `{"challenge": {"type": "captchaco", "secret_env": "SECRET", "secret_file": "/x", "verify_url": "http://v.example.com/", "timeout": "1m"}}`, []want{
			{"$.providers[1].registration.challenge.site_key", SeverityError, "is required"},
			{"$.providers[1].registration.challenge.type", SeverityError, `"turnstile", "hcaptcha" or "recaptcha"`},
			{"$.providers[1].registration.challenge.secret_file", SeverityError, "not both"},
			{"$.providers[1].registration.challenge.verify_url", SeverityError, "absolute https URL"},
			{"$.providers[1].registration.challenge.timeout", SeverityError, "must be between 0 and 30s"}}},
		{"no secret", `{"challenge": {"type": "recaptcha", "site_key": "k"}}`, []want{
			{"$.providers[1].registration.challenge", SeverityError, "a secret is required"}}},
		{"empty secret env", `{"challenge": {"type": "recaptcha", "site_key": "k", "secret_env": "UNSET"}}`, []want{
			{"$.providers[1].registration.challenge.secret_env", SeverityError, "environment variable UNSET is empty"}}},
		{"missing secret file", `{"challenge": {"type": "recaptcha", "site_key": "k", "secret_file": "/nonexistent/secret"}}`, []want{
			{"$.providers[1].registration.challenge.secret_file", SeverityError, "no such file"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Check([]byte(passwordDoc(`{"id": "local", "type": "password", "registration": `+tc.reg+`}`)), getenvSecret)
			expect(t, r.Problems, tc.wants...)
		})
	}
	empty := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(empty, []byte(" \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := Check([]byte(passwordDoc(`{"id": "local", "type": "password", "registration": {"challenge": {"type": "recaptcha", "site_key": "k", "secret_file": "`+empty+`"}}}`)), getenvSecret)
	expect(t, r.Problems, want{"$.providers[1].registration.challenge.secret_file", SeverityError, "is empty"})

	// Only a password provider registers users.
	r = Check([]byte(passwordDoc(`{"id": "local", "type": "password"}`)), getenvSecret)
	expect(t, r.Problems)
	doc := passwordDoc(`{"id": "local", "type": "password"}`)
	doc = replaceOnce(doc, `"client_secret_env": "SECRET"}`, `"client_secret_env": "SECRET", "registration": {}}`)
	r = Check([]byte(doc), getenvSecret)
	expect(t, r.Problems, want{"$.providers[0].registration", SeverityError, "only a password provider registers users"})
}

func TestRegistrationLimits(t *testing.T) {
	fields, consents := "", ""
	for i := range MaxRegistrationFields + 1 {
		if i > 0 {
			fields += ","
		}
		fields += `{"attribute": "a` + string(rune('a'+i%26)) + string(rune('a'+i/26)) + `"}`
	}
	for i := range MaxConsentTerms + 1 {
		if i > 0 {
			consents += ","
		}
		consents += `{"id": "c` + string(rune('a'+i)) + `", "version": "1", "label": "x"}`
	}
	r := Check([]byte(passwordDoc(`{"id": "local", "type": "password", "registration": {"fields": [`+fields+`], "consents": [`+consents+`]}}`)), getenvSecret)
	expect(t, r.Problems,
		want{"$.providers[1].registration.fields", SeverityError, "at most 32 fields"},
		want{"$.providers[1].registration.consents", SeverityError, "at most 8 consents"})
}

func replaceOnce(s, old, repl string) string {
	i := len(s)
	for j := range len(s) - len(old) + 1 {
		if s[j:j+len(old)] == old {
			i = j
			break
		}
	}
	if i == len(s) {
		return s
	}
	return s[:i] + repl + s[i+len(old):]
}
