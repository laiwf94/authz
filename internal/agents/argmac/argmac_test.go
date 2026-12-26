package argmac

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, KeyBytes) }

func TestCheckID(t *testing.T) {
	for _, id := range []string{"a", "k1", "2027-01", "audit.key_2", "Z", strings.Repeat("x", MaxIDLen)} {
		if err := CheckID(id); err != nil {
			t.Errorf("CheckID(%q) = %v", id, err)
		}
	}
	for id, want := range map[string]string{
		"":                              "empty",
		strings.Repeat("x", MaxIDLen+1): "longer than 64",
		"-k":                            "start with a letter or digit",
		".k":                            "start with a letter or digit",
		"_k":                            "start with a letter or digit",
		"k 1":                           "may hold only",
		"k:1":                           "may hold only",
		"k,1":                           "may hold only",
		"kë":                            "may hold only",
		"k\n":                           "may hold only",
	} {
		if err := CheckID(id); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("CheckID(%q) = %v, want %q", id, err, want)
		}
	}
}

func TestParseKey(t *testing.T) {
	k, err := ParseKey(" " + strings.Repeat("ab", 32) + "\n")
	if err != nil || !bytes.Equal(k, bytes.Repeat([]byte{0xab}, 32)) {
		t.Fatalf("ParseKey = %x, %v", k, err)
	}
	for _, s := range []string{"", strings.Repeat("ab", 31), strings.Repeat("ab", 33), strings.Repeat("zz", 32)} {
		if _, err := ParseKey(s); err == nil || err.Error() != "must be 64 hex characters" {
			t.Errorf("ParseKey(%q) = %v", s, err)
		}
	}
}

func TestParseKeys(t *testing.T) {
	a, b := strings.Repeat("01", 32), strings.Repeat("02", 32)
	got, err := ParseKeys(" k1:" + a + " ,\n\nk2 : " + b + "\r\n,")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "k1" || !bytes.Equal(got[0].Secret, key(1)) || got[1].ID != "k2" || !bytes.Equal(got[1].Secret, key(2)) {
		t.Fatalf("ParseKeys = %+v", got)
	}
	if got, err := ParseKeys(" \n, "); err != nil || got != nil {
		t.Fatalf("ParseKeys(blank) = %v, %v", got, err)
	}
	for s, want := range map[string]string{
		a:                   `each entry must be "id:key"`,
		"k1=" + a:           `each entry must be "id:key"`,
		":" + a:             "key id is empty",
		"-k:" + a:           "must start with a letter or digit",
		"k1:" + a[:62]:      `key "k1" must be 64 hex characters`,
		"k1:" + a + ",k2:x": `key "k2" must be 64 hex characters`,
	} {
		if _, err := ParseKeys(s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ParseKeys(%q) = %v, want %q", s, err, want)
		}
	}
}

func TestNewRing(t *testing.T) {
	prev := []Key{{"k1", key(1)}, {"k2", key(2)}}
	r, err := NewRing(Key{"k3", key(3)}, prev)
	if err != nil {
		t.Fatal(err)
	}
	if r.CurrentID() != "k3" || strings.Join(r.IDs(), ",") != "k3,k1,k2" {
		t.Fatalf("ring ids %q %q", r.CurrentID(), r.IDs())
	}
	// The ring keeps its own copies.
	prev[0].Secret[0] = 9
	if c, id := r.Verify("k1", Sum(key(1), []byte("{}")), []byte("{}")); c != Match || id != "k1" {
		t.Fatalf("a changed caller slice changed the ring: %v %q", c, id)
	}
	if u, err := NewRing(Key{"", key(3)}, []Key{{"k1", key(1)}}); err != nil || u.CurrentID() != "" || strings.Join(u.IDs(), ",") != ",k1" {
		t.Fatalf("unnamed current key: %v %v", u, err)
	}

	many := make([]Key, MaxPrevious+1)
	for i := range many {
		many[i] = Key{ID: "k" + hex.EncodeToString([]byte{byte(i)}), Secret: key(byte(i + 10))}
	}
	for name, tc := range map[string]struct {
		cur  Key
		prev []Key
		want string
	}{
		"short current":          {Key{"k", key(1)[:31]}, nil, "current key must be 32 bytes"},
		"bad current id":         {Key{"k 1", key(1)}, nil, "may hold only"},
		"unnamed previous":       {Key{"k", key(1)}, []Key{{"", key(2)}}, "previous key id is empty"},
		"bad previous id":        {Key{"k", key(1)}, []Key{{"k/2", key(2)}}, "previous key id"},
		"short previous":         {Key{"k", key(1)}, []Key{{"k2", key(2)[:16]}}, `previous key "k2" must be 32 bytes`},
		"current id reused":      {Key{"k", key(1)}, []Key{{"k", key(2)}}, `previous key "k" has the current key's id`},
		"duplicate id":           {Key{"k", key(1)}, []Key{{"k2", key(2)}, {"k2", key(3)}}, `key id "k2" is given twice`},
		"current secret":         {Key{"k", key(1)}, []Key{{"old", key(1)}}, `previous key "old" is the current key`},
		"unnamed current secret": {Key{"", key(1)}, []Key{{"old", key(1)}}, `previous key "old" is the current key`},
		"too many":               {Key{"k", key(1)}, many, "more than 16 previous keys"},
	} {
		if _, err := NewRing(tc.cur, tc.prev); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: NewRing = %v, want %q", name, err, tc.want)
		}
	}
	if _, err := NewRing(Key{"k", key(1)}, many[:MaxPrevious]); err != nil {
		t.Errorf("%d previous keys: %v", MaxPrevious, err)
	}
}

func TestSumIsHMACSHA256(t *testing.T) {
	canon := []byte(`{"path":"reports/q1.txt"}`)
	m := hmac.New(sha256.New, key(7))
	m.Write(canon)
	if got, want := Sum(key(7), canon), hex.EncodeToString(m.Sum(nil)); got != want {
		t.Fatalf("Sum = %s, want %s", got, want)
	}
	r, _ := NewRing(Key{"k7", key(7)}, []Key{{"k1", key(1)}})
	if r.Sum(canon) != Sum(key(7), canon) {
		t.Fatal("Ring.Sum is not under the current key")
	}
}

// TestVerifyAcrossRotation checks records written by gateways before keys
// were named, under each named key in turn, and with keys the ring does
// not hold.
func TestVerifyAcrossRotation(t *testing.T) {
	canon, other := []byte(`{"q":"x"}`), []byte(`{"q":"y"}`)
	r, err := NewRing(Key{"k3", key(3)}, []Key{{"k1", key(1)}, {"k2", key(2)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		id     string
		mac    string
		want   Check
		wantID string
	}{
		{"current", "k3", Sum(key(3), canon), Match, "k3"},
		{"previous", "k1", Sum(key(1), canon), Match, "k1"},
		{"other previous", "k2", Sum(key(2), canon), Match, "k2"},
		{"other arguments", "k3", Sum(key(3), other), Mismatch, ""},
		// A named record is checked under its own key only, so a digest
		// under another key of the ring is not of these arguments.
		{"wrong named key", "k1", Sum(key(2), canon), Mismatch, ""},
		{"unknown key", "k0", Sum(key(9), canon), UnknownKey, ""},
		{"unknown key, ring digest", "k0", Sum(key(3), canon), UnknownKey, ""},
		// Records without args_key are tried under every key.
		{"unnamed under current", "", Sum(key(3), canon), Match, "k3"},
		{"unnamed under previous", "", Sum(key(2), canon), Match, "k2"},
		{"unnamed under no key", "", Sum(key(9), canon), Mismatch, ""},
		{"unnamed other arguments", "", Sum(key(1), other), Mismatch, ""},
		{"not hex", "k3", "zz" + Sum(key(3), canon)[2:], Mismatch, ""},
		{"short", "k3", Sum(key(3), canon)[:62], Mismatch, ""},
		{"empty", "", "", Mismatch, ""},
		{"empty named", "k0", "", Mismatch, ""},
	} {
		if c, id := r.Verify(tc.id, tc.mac, canon); c != tc.want || id != tc.wantID {
			t.Errorf("%s: Verify = %v %q, want %v %q", tc.name, c, id, tc.want, tc.wantID)
		}
	}

	// An unnamed current key matches unnamed records, reporting "".
	u, _ := NewRing(Key{"", key(5)}, []Key{{"k1", key(1)}})
	if c, id := u.Verify("", Sum(key(5), canon), canon); c != Match || id != "" {
		t.Fatalf("unnamed current: %v %q", c, id)
	}
	if c, id := u.Verify("k1", Sum(key(1), canon), canon); c != Match || id != "k1" {
		t.Fatalf("named previous with unnamed current: %v %q", c, id)
	}
}

func TestMatcherAgreesWithVerify(t *testing.T) {
	r, _ := NewRing(Key{"b", key(2)}, []Key{{"a", key(1)}})
	canon := []byte(`{"n":1}`)
	m := r.Matcher(canon)
	for _, id := range []string{"", "a", "b", "c"} {
		for _, k := range [][]byte{key(1), key(2), key(3)} {
			mac := Sum(k, canon)
			c1, id1 := m.Check(id, mac)
			c2, id2 := r.Verify(id, mac, canon)
			if c1 != c2 || id1 != id2 {
				t.Errorf("id %q key %x: matcher %v %q, verify %v %q", id, k[0], c1, id1, c2, id2)
			}
		}
	}
}

func BenchmarkMatcherCheck(b *testing.B) {
	r, _ := NewRing(Key{"k3", key(3)}, []Key{{"k1", key(1)}, {"k2", key(2)}})
	canon := []byte(`{"path":"reports/q1.txt"}`)
	m := r.Matcher(canon)
	mac := Sum(key(9), canon)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		m.Check("", mac)
	}
}
