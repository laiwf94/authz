package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/authn/config"
	"github.com/laiwf94/authz/internal/authn/password"
)

// TestTunePasswords: tune-passwords prints a passwords section the
// gateway accepts, with the trials on stderr.
func TestTunePasswords(t *testing.T) {
	var stdout, stderr bytes.Buffer
	getenv := func(string) string { return "" }
	if code := Run(context.Background(), []string{"tune-passwords", "-target", "10ms", "-memory", "7", "-samples", "1"}, getenv, nil, &stdout, &stderr); code != tuneOK {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	printed := stdout.String()
	var out struct {
		Passwords config.Passwords `json:"passwords"`
	}
	dec := json.NewDecoder(strings.NewReader(printed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("output: %v", err)
	}
	p := out.Passwords.Argon2id.Params()
	if err := p.Validate(); err != nil || p.MemoryKiB != password.MinMemoryKiB || p.Threads != 1 {
		t.Fatalf("parameters %s: %v", p, err)
	}
	if !strings.Contains(stderr.String(), "argon2id "+p.String()+" takes ") || !strings.Contains(stderr.String(), "against a target of 10ms") {
		t.Errorf("stderr:\n%s", stderr.String())
	}
	// The printed member goes into a configuration as it is.
	var section map[string]json.RawMessage
	if err := json.Unmarshal([]byte(printed), &section); err != nil {
		t.Fatal(err)
	}
	doc := bytes.Replace(tenancyDoc(t, nil), []byte(`"public_url"`), []byte(`"passwords":`+string(section["passwords"])+`,"public_url"`), 1)
	cfg, err := config.Parse(doc, env(map[string]string{"CORP_SECRET": "s"}))
	if err != nil || cfg.Passwords.StoreOptions().Defaults != p {
		t.Fatalf("configuration with the output: %v", err)
	}

	for _, args := range [][]string{
		{"-target", "1ms"},
		{"-target", "1m"},
		{"-memory", "0"},
		{"-memory", "4"},
		{"-memory", "2048"},
		{"-threads", "17"},
		{"-samples", "0"},
		{"-samples", "1000"},
		{"-nosuchflag"},
		{"extra"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := Run(context.Background(), append([]string{"tune-passwords"}, args...), getenv, nil, &stdout, &stderr); code != tuneUsage || stdout.Len() != 0 {
			t.Errorf("%v: exit %d, stdout %q", args, code, stdout.String())
		}
	}
	stderr.Reset()
	if code := Run(context.Background(), []string{"tune-passwords", "-h"}, getenv, nil, &stdout, &stderr); code != tuneOK || !strings.Contains(stderr.String(), "-target") {
		t.Errorf("-h: exit %d: %s", code, stderr.String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(ctx, []string{"tune-passwords"}, getenv, nil, &stdout, &stderr); code != tuneFail {
		t.Errorf("cancelled: exit %d", code)
	}
}
