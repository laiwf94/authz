package trace

import (
	"strings"
	"testing"
)

const (
	tpTrace  = "4bf92f3577b34da6a3ce929d0e0e4736"
	tpParent = "00f067aa0ba902b7"
)

func TestParseTraceparent(t *testing.T) {
	for _, c := range []struct {
		in    string
		ok    bool
		flags byte
	}{
		{"00-" + tpTrace + "-" + tpParent + "-01", true, 0x01},
		{"00-" + tpTrace + "-" + tpParent + "-00", true, 0x00},
		{"00-" + tpTrace + "-" + tpParent + "-03", true, 0x03},
		// A later version keeps only the sampled flag and may carry more.
		{"01-" + tpTrace + "-" + tpParent + "-03-extra", true, 0x01},
		{"cc-" + tpTrace + "-" + tpParent + "-02", true, 0x00},
		{"ff-" + tpTrace + "-" + tpParent + "-01", false, 0},
		{"00-" + tpTrace + "-" + tpParent + "-01-extra", false, 0},
		{"00-" + strings.ToUpper(tpTrace) + "-" + tpParent + "-01", false, 0},
		{"00-" + strings.Repeat("0", 32) + "-" + tpParent + "-01", false, 0},
		{"00-" + tpTrace + "-" + strings.Repeat("0", 16) + "-01", false, 0},
		{"00-" + tpTrace + "-" + tpParent, false, 0},
		{"", false, 0},
	} {
		sc, ok := ParseTraceparent(c.in)
		if ok != c.ok {
			t.Errorf("%q: ok %v, want %v", c.in, ok, c.ok)
			continue
		}
		if !ok {
			if sc != (SpanContext{}) {
				t.Errorf("%q: refused with %+v", c.in, sc)
			}
			continue
		}
		if sc.TraceID.String() != tpTrace || sc.SpanID.String() != tpParent || sc.Flags != c.flags {
			t.Errorf("%q: got %s %s %02x", c.in, sc.TraceID, sc.SpanID, sc.Flags)
		}
		if sc.Sampled() != (c.flags&1 == 1) {
			t.Errorf("%q: sampled %v", c.in, sc.Sampled())
		}
	}
}

func TestTraceparentRoundTrip(t *testing.T) {
	in := "00-" + tpTrace + "-" + tpParent + "-01"
	sc, _ := ParseTraceparent(in)
	if got := sc.Traceparent(); got != in {
		t.Fatalf("Traceparent() = %q, want %q", got, in)
	}
	if (SpanContext{TraceID: sc.TraceID}).Traceparent() != "" || (SpanContext{SpanID: sc.SpanID}).Traceparent() != "" {
		t.Fatal("an invalid span context gave a traceparent")
	}
	if !sc.IsValid() || (SpanContext{}).IsValid() || (TraceID{}).IsValid() || (SpanID{}).IsValid() {
		t.Fatal("IsValid")
	}
}

func TestParseTracestate(t *testing.T) {
	long := func(n int) string { return strings.Repeat("v", n) }
	for _, c := range []struct {
		name   string
		fields []string
		want   string
		ok     bool
	}{
		{"none", nil, "", true},
		{"one", []string{"congo=t61rcWkgMzE"}, "congo=t61rcWkgMzE", true},
		{"whitespace and empty members", []string{" rojo=00f067aa0ba902b7 ,\t, congo=t61rcWkgMzE ,"}, "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE", true},
		{"several fields are one list", []string{"rojo=1", "congo=2"}, "rojo=1,congo=2", true},
		{"only empty members", []string{" , ,"}, "", true},
		{"multi-tenant key", []string{"1tenant@vendor_x=ok", "t@s*/-_9=x y"}, "1tenant@vendor_x=ok,t@s*/-_9=x y", true},
		{"value with every allowed character", []string{"k=!\"#$%&'()*+-./09:;<>?@AZ[\\]^_`az{|}~"}, "k=!\"#$%&'()*+-./09:;<>?@AZ[\\]^_`az{|}~", true},
		{"key with every allowed character", []string{"az09_-*/=1"}, "az09_-*/=1", true},
		{"repeated key", []string{"a=1,b=2", "a=3"}, "", false},
		{"repeated key, prefix of another", []string{"ab=1,a=2"}, "ab=1,a=2", true},
		{"uppercase key", []string{"Rojo=1"}, "", false},
		{"key starts with a digit", []string{"1rojo=1"}, "", false},
		{"key too long", []string{strings.Repeat("k", 257) + "=1"}, "", false},
		{"longest key", []string{strings.Repeat("k", 256) + "=1"}, strings.Repeat("k", 256) + "=1", true},
		{"tenant too long", []string{strings.Repeat("t", 242) + "@s=1"}, "", false},
		{"system too long", []string{"t@" + strings.Repeat("s", 15) + "=1"}, "", false},
		{"system starts with a digit", []string{"t@1s=1"}, "", false},
		{"empty tenant", []string{"@s=1"}, "", false},
		{"two @", []string{"t@s@x=1"}, "", false},
		{"no =", []string{"rojo"}, "", false},
		{"empty value", []string{"rojo="}, "", false},
		{"value ends in a space", []string{"rojo=1 \t"}, "rojo=1", true},
		{"value with =", []string{"rojo=a=b"}, "", false},
		{"value with a control character", []string{"rojo=a\x01"}, "", false},
		{"value with non-ASCII", []string{"rojo=é"}, "", false},
		{"value too long", []string{"k=" + long(257)}, "", false},
		{"bad key char", []string{"ro.jo=1"}, "", false},
	} {
		got, ok := ParseTracestate(c.fields)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: ParseTracestate(%q) = %q, %v; want %q, %v", c.name, c.fields, got, ok, c.want, c.ok)
		}
	}
}

func TestTracestateMembers(t *testing.T) {
	var ms []string
	for i := range MaxTracestateMembers {
		ms = append(ms, "k"+strings.Repeat("a", i%3)+string(rune('a'+i%26))+string(rune('a'+i/26))+"=1")
	}
	got, ok := ParseTracestate([]string{strings.Join(ms, ",")})
	if !ok || got != strings.Join(ms, ",") {
		t.Fatalf("32 members: %q %v", got, ok)
	}
	if _, ok := ParseTracestate([]string{strings.Join(ms, ","), "zz=1"}); ok {
		t.Fatal("33 members were kept")
	}
}

// A list longer than 512 bytes loses its members over 128 bytes first, then
// members from the right, as section 3.3.1.5 suggests.
func TestTracestateCut(t *testing.T) {
	big := "big=" + strings.Repeat("b", 200)
	var ms []string
	for i := range 20 {
		ms = append(ms, string(rune('a'+i))+"="+strings.Repeat("x", 30))
	}
	got, ok := ParseTracestate([]string{ms[0] + "," + big + "," + strings.Join(ms[1:], ",")})
	if !ok || strings.Contains(got, "big=") || len(got) > MaxTracestateBytes {
		t.Fatalf("got %d bytes %q %v", len(got), got, ok)
	}
	// Each member is 32 bytes, so 15 fit with their commas (15*32+14).
	if want := strings.Join(ms[:15], ","); got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	// A long member stays when the list fits.
	if got, _ := ParseTracestate([]string{big}); got != big {
		t.Fatalf("lone long member: %q", got)
	}
}

func FuzzTracestate(f *testing.F) {
	for _, s := range []string{"rojo=00f067aa0ba902b7,congo=t61rcWkgMzE", " a=1 ,, b@c=2 ", "a=1,a=2", "A=1", "k=" + strings.Repeat("v", 300)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		got, ok := ParseTracestate([]string{in})
		if !ok {
			if got != "" {
				t.Fatalf("refused with %q", got)
			}
			return
		}
		if len(got) > MaxTracestateBytes {
			t.Fatalf("%d bytes", len(got))
		}
		// The normal form is a fixed point.
		again, ok := ParseTracestate([]string{got})
		if !ok || again != got {
			t.Fatalf("%q normalised to %q, then %q %v", in, got, again, ok)
		}
		if strings.ContainsAny(got, " \t") && strings.Contains(got, ", ") {
			t.Fatalf("whitespace kept around a member: %q", got)
		}
	})
}
