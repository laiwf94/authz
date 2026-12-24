package release

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestBlake2bVectors(t *testing.T) {
	// RFC 7693, appendix A, and the BLAKE2 reference implementation's
	// digests of 0, 1, 2, ... n-1 at the block edges, for both sizes.
	cases := []struct {
		msg            []byte
		sum512, sum256 string
	}{
		{[]byte("abc"), "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923", ""},
		{seq(0), "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce", "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"},
		{seq(1), "2fa3f686df876995167e7c2e5d74c4c7b6e48f8068fe0e44208344d480f7904c36963e44115fe3eb2a3ac8694c28bcb4f5a0f3276f2e79487d8219057a506e4b", "03170a2e7597b7b7e3d84c05391d139a62b157e78786d8c082f29dcf4c111314"},
		{seq(127), "b6292669ccd38d5f01caae96ba272c76a879a45743afa0725d83b9ebb26665b731f1848c52f11972b6644f554c064fa90780dbbbf3a89d4fc31f67df3e5857ef", "f2fe67ff342e21b8f45e8f2e0bcd1d9243245d50ee6c78042e9c491388791c72"},
		{seq(128), "2319e3789c47e2daa5fe807f61bec2a1a6537fa03f19ff32e87eecbfd64b7e0e8ccff439ac333b040f19b0c4ddd11a61e24ac1fe0f10a039806c5dcc0da3d115", "c3582f71ebb2be66fa5dd750f80baae97554f3b015663c8be377cfcb2488c1d1"},
		{seq(129), "f59711d44a031d5f97a9413c065d1e614c417ede998590325f49bad2fd444d3e4418be19aec4e11449ac1a57207898bc57d76a1bcf3566292c20c683a5c4648f", "f7f3c46ba2564ff4c4c162da1f5b605f9f1c4aa6a20652a9f9a337c1a2f5b9c9"},
		{seq(256), "1ecc896f34d3f9cac484c73f75f6a5fb58ee6784be41b35f46067b9c65c63a6794d3d744112c653f73dd7deb6666204c5a9bfa5b46081fc10fdbe7884fa5cbf8", "39a7eb9fedc19aabc83425c6755dd90e6f9d0c804964a1f4aaeea3b9fb599835"},
		{seq(1000), "9fe687126e6566313081b43167cbfa0b4f721b45a5afd4076af327765d63a616478ffbd1cd5fbe4033e8638b8bcf8de6b3978b54a30f1d9d8d68fbe66c2b74cf", "c636324d47d89f2b2434dc2c994100663fbbaea880ff020fc5de89dd0f77a1ec"},
	}
	for _, c := range cases {
		if got := hex.EncodeToString(blake2bSum(64, c.msg)); got != c.sum512 {
			t.Errorf("BLAKE2b-512 of %d bytes = %s, want %s", len(c.msg), got, c.sum512)
		}
		if c.sum256 == "" {
			continue
		}
		if got := hex.EncodeToString(blake2bSum(32, c.msg)); got != c.sum256 {
			t.Errorf("BLAKE2b-256 of %d bytes = %s, want %s", len(c.msg), got, c.sum256)
		}
	}
}

func seq(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// Writing in pieces of any size gives the digest of the whole, including
// pieces that end exactly on a block, where the last block must be kept
// back for the final flag.
func TestBlake2bWrites(t *testing.T) {
	msg := seq(700)
	want := blake2bSum(64, msg)
	for _, step := range []int{1, 7, 64, 127, 128, 129, 256, 699, 700} {
		d := newBlake2b(64)
		for i := 0; i < len(msg); i += step {
			d.Write(msg[i:min(i+step, len(msg))])
		}
		if got := d.Sum(); !bytes.Equal(got, want) {
			t.Errorf("writes of %d bytes: digest differs", step)
		}
	}
	if !bytes.Equal(blake2bSum(64, msg[:300], nil, msg[300:]), want) {
		t.Error("parts: digest differs")
	}
}

func TestBlake2bSize(t *testing.T) {
	for _, size := range []int{0, 65} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("size %d accepted", size)
				}
			}()
			newBlake2b(size)
		}()
	}
}
