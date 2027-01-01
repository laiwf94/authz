package config

import "testing"

func TestRecovery(t *testing.T) {
	r := Check([]byte(passwordDoc(`{"id": "local", "type": "password", "recovery": {}}`)), getenvSecret)
	expect(t, r.Problems)
	rc := r.Config.Providers[1].Recovery
	if rc == nil || rc.MagicLink || rc.Requests() != DefaultRecoveryRequests {
		t.Fatalf("defaults: %+v", rc)
	}
	if r.Config.Providers[0].Recovery != nil {
		t.Fatal("recovery on the OpenID provider")
	}
	r = Check([]byte(passwordDoc(`{"id": "local", "type": "password", "recovery": {"magic_link": true, "requests_per_hour": 1000}}`)), getenvSecret)
	expect(t, r.Problems)
	if rc := r.Config.Providers[1].Recovery; !rc.MagicLink || rc.Requests() != MaxRecoveryRequests {
		t.Fatalf("%+v", rc)
	}
	// Without the member, nothing is recovered.
	r = Check([]byte(passwordDoc(`{"id": "local", "type": "password"}`)), getenvSecret)
	expect(t, r.Problems)
	if r.Config.Providers[1].Recovery != nil {
		t.Fatal("recovery without the member")
	}
}

func TestRecoveryInvalid(t *testing.T) {
	for _, n := range []string{"-1", "1001"} {
		r := Check([]byte(passwordDoc(`{"id": "local", "type": "password", "recovery": {"requests_per_hour": `+n+`}}`)), getenvSecret)
		expect(t, r.Problems, want{"$.providers[1].recovery.requests_per_hour", SeverityError, "must be 1 to 1000, or 0 for 10"})
	}
	r := Check([]byte(passwordDoc(`{"id": "local", "type": "password", "recovery": {"magic": true}}`)), getenvSecret)
	if len(r.Problems) == 0 {
		t.Fatal("an unknown member is accepted")
	}
	doc := passwordDoc(`{"id": "local", "type": "password"}`)
	doc = replaceOnce(doc, `"client_secret_env": "SECRET"}`, `"client_secret_env": "SECRET", "recovery": {}}`)
	r = Check([]byte(doc), getenvSecret)
	expect(t, r.Problems, want{"$.providers[0].recovery", SeverityError, "only a password provider recovers accounts"})
}
