package challenge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 30, 9, 0, 0, 0, time.UTC)

func TestHoneypot(t *testing.T) {
	h := Honeypot{}
	if h.Kind() != "honeypot" || len(h.Sources().Script) != 0 {
		t.Fatalf("kind %q sources %+v", h.Kind(), h.Sources())
	}
	w := string(h.Widget())
	if !strings.Contains(w, `name="website"`) || !strings.Contains(w, `class="hp"`) || !strings.Contains(w, `tabindex="-1"`) {
		t.Fatalf("widget %s", w)
	}
	for _, tc := range []struct {
		name   string
		h      Honeypot
		form   url.Values
		after  time.Duration
		reason string
	}{
		{"person", h, url.Values{}, 3 * time.Second, ""},
		{"filled", h, url.Values{HoneypotField: {"http://spam.example"}}, time.Minute, ReasonHoneypot},
		{"too fast", h, url.Values{}, time.Second, ReasonTooFast},
		{"exactly the least time", h, url.Values{}, DefaultMinFillTime, ""},
		{"clock went back", h, url.Values{}, -time.Second, ReasonTooFast},
		{"own least time", Honeypot{MinFillTime: 10 * time.Second}, url.Values{}, 5 * time.Second, ReasonTooFast},
		{"own least time met", Honeypot{MinFillTime: 10 * time.Second}, url.Values{}, 10 * time.Second, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.h.Verify(context.Background(), Input{Form: tc.form, Shown: t0, Now: t0.Add(tc.after)})
			if got := ReasonOf(err); got != tc.reason {
				t.Fatalf("reason %q, want %q (%v)", got, tc.reason, err)
			}
		})
	}
}

// fakeVerify is a siteverify endpoint: it answers with answer for every
// token but "good", and records what it was asked.
type fakeVerify struct {
	mu       sync.Mutex
	asked    []url.Values
	hostname string
	status   int
	body     string
}

func (f *fakeVerify) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f.mu.Lock()
	f.asked = append(f.asked, r.PostForm)
	f.mu.Unlock()
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if f.status != 0 {
		w.WriteHeader(f.status)
	}
	if f.body != "" {
		_, _ = io.WriteString(w, f.body)
		return
	}
	if r.PostForm.Get("secret") != "s3cret" || r.PostForm.Get("response") != "good" {
		_, _ = io.WriteString(w, `{"success":false,"error-codes":["invalid-input-response"]}`)
		return
	}
	fmt.Fprintf(w, `{"success":true,"hostname":%q,"challenge_ts":"2026-12-30T09:00:00Z"}`, f.hostname)
}

func newSiteVerify(t *testing.T, name string, f *fakeVerify) *SiteVerify {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	s, err := NewSiteVerify(name, "site-key", "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	s.VerifyURL, s.Client = srv.URL, srv.Client()
	return s
}

func TestSiteVerify(t *testing.T) {
	for name, p := range Providers {
		t.Run(name, func(t *testing.T) {
			f := &fakeVerify{hostname: "login.example.com"}
			s := newSiteVerify(t, name, f)
			if s.Kind() != name || len(s.Sources().Script) == 0 || len(s.Sources().Frame) == 0 {
				t.Fatalf("kind %q sources %+v", s.Kind(), s.Sources())
			}
			w := string(s.Widget())
			if !strings.Contains(w, `<script src="`+p.ScriptURL+`"`) || !strings.Contains(w, `class="`+p.WidgetClass+`" data-sitekey="site-key"`) {
				t.Fatalf("widget %s", w)
			}
			in := Input{Form: url.Values{p.ResponseField: {"good"}}, RemoteIP: "203.0.113.9", Host: "login.example.com:8443"}
			if err := s.Verify(context.Background(), in); err != nil {
				t.Fatal(err)
			}
			got := f.asked[0]
			if got.Get("remoteip") != "203.0.113.9" || got.Get("sitekey") != "site-key" || got.Get("secret") != "s3cret" {
				t.Fatalf("asked %v", got)
			}
			in.Form = url.Values{p.ResponseField: {"bad"}}
			if r := ReasonOf(s.Verify(context.Background(), in)); r != ReasonRejected {
				t.Fatalf("bad token: %q", r)
			}
		})
	}
}

func TestSiteVerifyRefusals(t *testing.T) {
	field := Providers["turnstile"].ResponseField
	good := url.Values{field: {"good"}}
	for _, tc := range []struct {
		name   string
		f      *fakeVerify
		form   url.Values
		host   string
		reason string
	}{
		{"no token", &fakeVerify{}, url.Values{}, "", ReasonMissing},
		{"token too long", &fakeVerify{}, url.Values{field: {strings.Repeat("a", MaxTokenLen+1)}}, "", ReasonMissing},
		{"another host's token", &fakeVerify{hostname: "evil.example"}, good, "login.example.com", ReasonRejected},
		{"host in another case", &fakeVerify{hostname: "LOGIN.example.com"}, good, "login.example.com", ""},
		{"no hostname answered", &fakeVerify{}, good, "login.example.com", ""},
		{"provider error status", &fakeVerify{status: http.StatusInternalServerError, body: "oops"}, good, "", ReasonUnavailable},
		{"not json", &fakeVerify{body: "<html>"}, good, "", ReasonUnavailable},
		{"answer too large", &fakeVerify{body: `{"success":true,"x":"` + strings.Repeat("a", maxAnswer) + `"}`}, good, "", ReasonUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSiteVerify(t, "turnstile", tc.f)
			err := s.Verify(context.Background(), Input{Form: tc.form, Host: tc.host})
			if got := ReasonOf(err); got != tc.reason {
				t.Fatalf("reason %q, want %q (%v)", got, tc.reason, err)
			}
			if tc.reason == ReasonMissing && len(tc.f.asked) != 0 {
				t.Fatal("asked the provider about a missing token")
			}
		})
	}
}

func TestSiteVerifyUnreachable(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
	}))
	defer srv.Close()
	s, _ := NewSiteVerify("hcaptcha", "k", "s")
	s.VerifyURL, s.Client, s.Timeout = srv.URL, srv.Client(), 20*time.Millisecond
	err := s.Verify(context.Background(), Input{Form: url.Values{"h-captcha-response": {"t"}}})
	if ReasonOf(err) != ReasonUnavailable || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("slow provider: %v", err)
	}
	s.VerifyURL = "http://127.0.0.1:1/"
	s.Client = nil
	if r := ReasonOf(s.Verify(context.Background(), Input{Form: url.Values{"h-captcha-response": {"t"}}})); r != ReasonUnavailable {
		t.Fatalf("closed port: %q", r)
	}
	s.VerifyURL = "::not a url"
	if r := ReasonOf(s.Verify(context.Background(), Input{Form: url.Values{"h-captcha-response": {"t"}}})); r != ReasonUnavailable {
		t.Fatalf("bad URL: %q", r)
	}
}

func TestNewSiteVerify(t *testing.T) {
	if _, err := NewSiteVerify("captchaco", "k", "s"); err == nil {
		t.Fatal("unknown provider accepted")
	}
	if _, err := NewSiteVerify("turnstile", "", "s"); err == nil {
		t.Fatal("missing site key accepted")
	}
	if _, err := NewSiteVerify("turnstile", "k", ""); err == nil {
		t.Fatal("missing secret accepted")
	}
}

func TestWidgetEscapes(t *testing.T) {
	s, _ := NewSiteVerify("turnstile", `k"><script>alert(1)</script>`, "s")
	if w := string(s.Widget()); strings.Contains(w, "<script>alert") {
		t.Fatalf("site key not escaped: %s", w)
	}
}

func TestErrorText(t *testing.T) {
	if got := (&Error{Reason: ReasonMissing}).Error(); got != "challenge: challenge_missing" {
		t.Fatal(got)
	}
	e := &Error{Reason: ReasonUnavailable, Err: io.EOF}
	if got := e.Error(); got != "challenge: challenge_unavailable: EOF" || !errors.Is(e, io.EOF) {
		t.Fatal(got)
	}
	if ReasonOf(io.EOF) != "" {
		t.Fatal("reason of a plain error")
	}
	if hostOnly("[::1]:443") != "::1" || hostOnly("a.example") != "a.example" || hostOnly("%zz") != "%zz" {
		t.Fatal("hostOnly")
	}
}
