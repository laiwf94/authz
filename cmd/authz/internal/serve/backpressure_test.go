package serve

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/authz/api"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
)

// GRANTD_MAX_PENDING_WRITES and max_pending_writes set the API's write
// queue depth: 1024 by default, a positive number, or -1 for no limit.
func TestMaxPendingWritesConfig(t *testing.T) {
	base := func(kv ...string) map[string]string {
		e := map[string]string{"GRANTD_API_KEYS": "integration-key-0123"}
		for i := 0; i < len(kv); i += 2 {
			e[kv[i]] = kv[i+1]
		}
		return e
	}
	for _, c := range []struct {
		env  map[string]string
		want int
	}{
		{base(), api.DefaultMaxPendingWrites},
		{base("GRANTD_MAX_PENDING_WRITES", "1"), 1},
		{base("GRANTD_MAX_PENDING_WRITES", "50000"), 50000},
		{base("GRANTD_MAX_PENDING_WRITES", "-1"), -1},
	} {
		cfg, err := loadConfig(env(c.env))
		if err != nil || cfg.maxPending != c.want {
			t.Errorf("%v: %d %v, want %d", c.env, cfg.maxPending, err, c.want)
		}
	}
	for _, v := range []string{"0", "-2", "many", "1.5"} {
		e := base("GRANTD_MAX_PENDING_WRITES", v)
		const want = "GRANTD_MAX_PENDING_WRITES must be a positive integer, or -1 for no limit"
		if _, err := loadConfig(env(e)); err == nil || err.Error() != want {
			t.Errorf("%q: err = %v", v, err)
		}
		if errs := Check(env(e)); len(errs) != 1 || errs[0].Error() != want {
			t.Errorf("Check %q: %v", v, errs)
		}
	}

	sc := pcfg.MustSchema(Section())
	for doc, want := range map[string]string{
		`{}`:                                   "",
		`{"max_pending_writes": 1}`:            "",
		`{"max_pending_writes": -1}`:           "",
		`{"max_pending_writes": 0}`:            "$.serve.max_pending_writes: must be a positive number of writes, or -1 for no limit",
		`{"max_pending_writes": -5}`:           "$.serve.max_pending_writes: must be a positive number of writes, or -1 for no limit",
		`{"max_pending_writes": "a lot"}`:      "$.serve.max_pending_writes: must be",
		`{"max_pending_writes": 2, "x": true}`: "$.serve.x:",
	} {
		r := sc.Check([]byte(`{"version": 1, "serve": `+doc+`}`), []string{"AUTHZ_SERVE_API_KEYS=" + sectionKey})
		if got := fmt.Sprint(r.Problems.Err()); (want == "" && got != "<nil>") || (want != "" && !strings.HasPrefix(got, want)) {
			t.Errorf("%s: %s, want %q", doc, got, want)
		}
	}
	// The section starts the server as the variable with the same value does.
	for doc, v := range map[string]string{`{}`: "", `{"max_pending_writes": 9}`: "9", `{"max_pending_writes": -1}`: "-1"} {
		r := sc.Check([]byte(`{"version": 1, "serve": `+doc+`}`), []string{"AUTHZ_SERVE_API_KEYS=" + sectionKey})
		got, err := settingsConfig(pcfg.Get[Settings](r.Config, SectionName))
		if err != nil {
			t.Fatal(err)
		}
		want, err := loadConfig(env(map[string]string{"GRANTD_API_KEYS": sectionKey, "GRANTD_MAX_PENDING_WRITES": v}))
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n file %+v\n vars %+v", doc, got, want)
		}
	}

	a := config{maxPending: 1}
	b := a
	b.maxPending = 2
	if got := restartOnly(a, b); !reflect.DeepEqual(got, []string{"max_pending_writes"}) {
		t.Fatalf("restartOnly: %q", got)
	}
}
