package segment

import (
	"encoding/binary"
	"math"
	"math/bits"
)

// The bloom filter is a bit array followed by one byte, the number of
// probes k. A key's probes are h, h+d, h+2d, ... modulo the bit count,
// where h is a 64-bit hash of the key and d is h rotated by 31 bits
// (Kirsch and Mitzenmacher's double hashing). The hash is FNV-1a with a
// murmur3 finalizer, fixed so a segment reads the same in every process.

const (
	fnvOffset = 14695981039346656037
	fnvPrime  = 1099511628211
)

func hashKey(key []byte) uint64 {
	h := uint64(fnvOffset)
	for _, c := range key {
		h ^= uint64(c)
		h *= fnvPrime
	}
	h ^= h >> 33
	h *= 0xff51afd7ed558ccd
	h ^= h >> 33
	h *= 0xc4ceb9fe1a85ec53
	h ^= h >> 33
	return h
}

// buildBloom returns the filter for the key hashes.
func buildBloom(hashes []uint64, bitsPerKey int) []byte {
	k := int(math.Round(float64(bitsPerKey) * math.Ln2))
	k = min(max(k, 1), 30)
	nbits := max(len(hashes)*bitsPerKey, 64)
	nbytes := (nbits + 7) / 8
	nbits = nbytes * 8
	f := make([]byte, nbytes+1)
	for _, h := range hashes {
		d := bits.RotateLeft64(h, 31)
		for range k {
			b := h % uint64(nbits)
			f[b/8] |= 1 << (b % 8)
			h += d
		}
	}
	f[nbytes] = byte(k)
	return f
}

// bloom is a parsed filter.
type bloom struct {
	bits  []byte
	nbits uint64
	k     int
}

func parseBloom(raw []byte) (bloom, error) {
	if len(raw) < 6 {
		return bloom{}, corrupt("bloom filter of %d bytes", len(raw))
	}
	body := raw[:len(raw)-4]
	if crcOf(body) != binary.LittleEndian.Uint32(raw[len(raw)-4:]) {
		return bloom{}, corrupt("bloom filter checksum mismatch")
	}
	k := int(body[len(body)-1])
	if k < 1 || k > 30 {
		return bloom{}, corrupt("bloom filter with %d probes", k)
	}
	bs := body[:len(body)-1]
	return bloom{bits: bs, nbits: uint64(len(bs)) * 8, k: k}, nil
}

// mayContain reports whether the key with hash h may be in the set.
func (f bloom) mayContain(h uint64) bool {
	d := bits.RotateLeft64(h, 31)
	for range f.k {
		b := h % f.nbits
		if f.bits[b/8]&(1<<(b%8)) == 0 {
			return false
		}
		h += d
	}
	return true
}
