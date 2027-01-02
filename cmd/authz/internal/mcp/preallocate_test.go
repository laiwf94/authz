//go:build unix

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/laiwf94/authz/internal/platform/audit"
	pcfg "github.com/laiwf94/authz/internal/platform/config"
)

// AUTHZ_MCP_AUDIT_PREALLOCATE and $.mcp.audit_preallocate choose whether
// the audit log grows its active segment ahead of its records: off (the
// default), on (audit.DefaultPreallocate) or a step in bytes within
// audit's limits. Anything else is refused, and a change needs a restart.
// The setting is new, so it has no TOOLGATE_ name.
func TestAuditPreallocateSettings(t *testing.T) {
	s := newSetup(t)
	c, err := loadConfig(s.getenv)
	if err != nil || c.preallocate != 0 {
		t.Fatalf("unset: %v %v", c.preallocate, err)
	}
	for v, want := range map[string]int64{
		"off": 0, "0": 0, " off ": 0, "on": audit.DefaultPreallocate, " on": audit.DefaultPreallocate,
		"65536": audit.MinPreallocate, "67108864": audit.MaxPreallocate, "4194304": 4 << 20,
	} {
		s.env["AUTHZ_MCP_AUDIT_PREALLOCATE"] = v
		if c, err = loadConfig(s.getenv); err != nil || c.preallocate != want {
			t.Errorf("%q: %v %v, want %v", v, c.preallocate, err, want)
		}
	}
	for _, v := range []string{"yes", "65535", "67108865", "-1", "1MiB", "1e6", "ON"} {
		s.env["AUTHZ_MCP_AUDIT_PREALLOCATE"] = v
		want := fmt.Sprintf(`AUTHZ_MCP_AUDIT_PREALLOCATE must be off, on or a step of 65536 to 67108864 bytes, not %q`, v)
		if _, err := loadConfig(s.getenv); err == nil || err.Error() != want {
			t.Errorf("%q: %v, want %q", v, err, want)
		}
	}
	// A bad value stops the gateway before it opens anything.
	s.env["AUTHZ_MCP_AUDIT_PREALLOCATE"] = "lots"
	var out, errb bytes.Buffer
	if code := Run(context.Background(), nil, s.getenv, nil, &out, &errb); code != 1 || !strings.Contains(errb.String(), `AUTHZ_MCP_AUDIT_PREALLOCATE must be`) {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if _, err := os.Stat(s.env["TOOLGATE_AUDIT_LOG"]); !os.IsNotExist(err) {
		t.Errorf("the audit log was opened: %v", err)
	}
	delete(s.env, "AUTHZ_MCP_AUDIT_PREALLOCATE")
	s.env["TOOLGATE_AUDIT_PREALLOCATE"] = "on"
	if c, err = loadConfig(s.getenv); err != nil || c.preallocate != 0 {
		t.Errorf("TOOLGATE_AUDIT_PREALLOCATE was read: %v %v", c.preallocate, err)
	}

	sc := mcpSchema(t, upstreamEnv)
	for extra, want := range map[string]string{
		`{"audit_preallocate": "on"}`:     "",
		`{"audit_preallocate": "off"}`:    "",
		`{"audit_preallocate": "131072"}`: "",
		`{"audit_preallocate": "1024"}`:   `$.mcp.audit_preallocate: must be off, on or a step of 65536 to 67108864 bytes, not "1024"`,
		`{"audit_preallocate": "always"}`: `$.mcp.audit_preallocate: must be off, on or a step of 65536 to 67108864 bytes, not "always"`,
		`{"audit_preallocate": true}`:     "$.mcp.audit_preallocate:",
		`{"audit_preallocate": 1048576}`:  "$.mcp.audit_preallocate:",
	} {
		var m map[string]any
		json.Unmarshal([]byte(extra), &m)
		r := sc.Check(goodSection(t, m), goodEnviron)
		if got := fmt.Sprint(r.Problems.Err()); (want == "" && got != "<nil>") || (want != "" && !strings.HasPrefix(got, want)) {
			t.Errorf("%s: %s, want %q", extra, got, want)
			continue
		}
		if want == "" {
			wantN, _ := parsePreallocate(m["audit_preallocate"].(string))
			c, err := sectionConfig(pcfg.Get[Settings](r.Config, SectionName))
			if err != nil || c.preallocate != wantN || (wantN == 0) != (m["audit_preallocate"] == "off") {
				t.Errorf("%s: config %v %v", extra, c.preallocate, err)
			}
		}
	}
	// AUTHZ_MCP_ overrides the section, as for every member.
	r := sc.Check(goodSection(t, map[string]any{"audit_preallocate": "off"}), append(goodEnviron, "AUTHZ_MCP_AUDIT_PREALLOCATE=on"))
	if s := pcfg.Get[Settings](r.Config, SectionName); r.Problems.Err() != nil || s.AuditPreallocate != "on" {
		t.Errorf("AUTHZ_MCP_AUDIT_PREALLOCATE: %v %q", r.Problems.Err(), s.AuditPreallocate)
	}

	a := config{auditPath: "/a"}
	b := a
	b.preallocate = audit.DefaultPreallocate
	f := newFileSetup(t)
	sc2 := Schema(f.getenv)
	pc, err := sc2.Load(f.path, sc2.Environ(f.getenv))
	if err != nil {
		t.Fatal(err)
	}
	ag := pcfg.Get[Settings](pc, SectionName).agents
	if got := restartOnly(a, b, ag, ag); !slices.Equal(got, []string{"audit_preallocate"}) {
		t.Errorf("restartOnly: %q", got)
	}
}

// With preallocation the running gateway's audit log runs about a step past
// its records, in zeros, and it answers each call only
// once both records are in it; the file still verifies while it runs. A
// clean stop cuts the file to its records, and a gateway started again
// over it, with preallocation or without, goes on with the same chain.
func TestAuditPreallocateInGateway(t *testing.T) {
	for _, tc := range []struct {
		value string
		step  int64
	}{{"on", audit.DefaultPreallocate}, {"65536", 65536}} {
		t.Run(tc.value, func(t *testing.T) {
			s := newSetup(t)
			s.env["AUTHZ_MCP_AUDIT_PREALLOCATE"] = tc.value
			s.env["AUTHZ_MCP_AUDIT_RESULT_SYNC"] = "after_answer"
			logPath := s.env["TOOLGATE_AUDIT_LOG"]
			records := func() (recs []audit.Record, size, end int64) {
				t.Helper()
				b, err := os.ReadFile(logPath)
				if err != nil {
					t.Fatal(err)
				}
				size = int64(len(b))
				e := bytes.IndexByte(b, 0)
				if e < 0 {
					e = len(b)
				}
				if tail := b[e:]; bytes.Count(tail, []byte{0}) != len(tail) {
					t.Fatalf("data after the zeros at byte %d", e)
				}
				end = int64(e)
				for _, line := range bytes.Split(bytes.TrimSuffix(b[:e], []byte("\n")), []byte("\n")) {
					var rec audit.Record
					if err := json.Unmarshal(line, &rec); err != nil {
						t.Fatalf("a torn or partial record was visible after an answer: %q", line)
					}
					recs = append(recs, rec)
				}
				return recs, size, end
			}
			tools := func(recs []audit.Record) (n int) {
				for _, r := range recs {
					if r.Event == "tool_call" {
						n++
					}
				}
				return n
			}

			r := s.start(t)
			var grown int64
			for i := range 4 {
				res := mcpCall(t, r.gw, agentKey, "tools/call", map[string]any{"name": "fake.echo", "arguments": map[string]any{"text": fmt.Sprint("hi", i)}})
				if !strings.Contains(fmt.Sprint(res["result"]), fmt.Sprint("hi", i)) {
					t.Fatalf("call %d: %v", i, res)
				}
				recs, size, end := records()
				if n := tools(recs); n != 2*(i+1) {
					t.Fatalf("after call %d: %d tool_call records", i, n)
				}
				// The file grew a whole step past the records once, and the
				// appends since then wrote into that space without growing it.
				if size < end+tc.step/2 || size < tc.step {
					t.Fatalf("after call %d: the file is %d bytes with its records ending at %d, not a %d-byte step ahead", i, size, end, tc.step)
				}
				if i > 0 && size != grown {
					t.Fatalf("after call %d: the file grew from %d to %d bytes", i, grown, size)
				}
				grown = size
			}
			if res, err := audit.VerifyFile(logPath, audit.Default()); err != nil || res.TornBytes != 0 {
				t.Fatalf("verify while running: %+v %v", res, err)
			}
			r.stop(t)
			before, size, _ := records()
			if b, _ := os.ReadFile(logPath); int64(len(b)) != size || bytes.IndexByte(b, 0) >= 0 || !bytes.HasSuffix(b, []byte("\n")) {
				t.Fatalf("after the stop the file is not cut to its records (%d bytes)", size)
			}
			f, err := os.Open(logPath)
			if err != nil {
				t.Fatal(err)
			}
			res, err := audit.VerifyWith(f, audit.Default())
			f.Close()
			if err != nil || res.TornBytes != 0 || res.Records != uint64(len(before)) {
				t.Fatalf("verify after the stop: %+v %v (%d records)", res, err, len(before))
			}

			// Started again without it, then with it: one chain.
			for _, v := range []string{"off", tc.value} {
				s.env["AUTHZ_MCP_AUDIT_PREALLOCATE"] = v
				r = s.start(t)
				if res := mcpCall(t, r.gw, agentKey, "tools/call", map[string]any{"name": "fake.echo", "arguments": map[string]any{"text": "again " + v}}); !strings.Contains(fmt.Sprint(res["result"]), "again "+v) {
					t.Fatalf("%s: %v", v, res)
				}
				r.stop(t)
			}
			after, _, _ := records()
			if tools(after) != tools(before)+4 {
				t.Fatalf("restarts: %d tool_call records, want %d", tools(after), tools(before)+4)
			}
			if res, err := audit.VerifyFile(logPath, audit.Default()); err != nil || res.Records != uint64(len(after)) {
				t.Fatalf("verify after the restarts: %+v %v", res, err)
			}
		})
	}
}
