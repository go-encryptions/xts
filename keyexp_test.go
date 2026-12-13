//go:build amd64 || arm64

package xts

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// refSbox computes the AES S-box a second way, from the definition with
// discrete logarithms to the generator 3 (a lookup-based, variable-time
// oracle: tests only).
func refSbox() [256]byte {
	var exp, log [256]int
	x := 1
	for i := 0; i < 255; i++ {
		exp[i] = x
		log[x] = i
		x ^= x<<1 ^ (x>>7)*0x11b // x*3 in GF(2^8)
		x &= 0xff
	}
	var s [256]byte
	for b := 0; b < 256; b++ {
		inv := 0
		if b != 0 {
			inv = exp[(255-log[b])%255]
		}
		r := inv
		for k := 1; k <= 4; k++ {
			r ^= (inv<<k | inv>>(8-k)) & 0xff
		}
		s[b] = byte(r ^ 0x63)
	}
	return s
}

// TestSboxMatchesDefinition: the constant-time S-box equals the definition on
// all 256 inputs, and the FIPS 197 section 5.1.1 examples.
func TestSboxMatchesDefinition(t *testing.T) {
	ref := refSbox()
	for b := 0; b < 256; b++ {
		if got := sbox(byte(b)); got != ref[b] {
			t.Fatalf("sbox(%#02x) = %#02x, want %#02x", b, got, ref[b])
		}
	}
	for in, want := range map[byte]byte{0x00: 0x63, 0x01: 0x7c, 0x53: 0xed, 0xff: 0x16} {
		if got := sbox(in); got != want {
			t.Fatalf("sbox(%#02x) = %#02x, want %#02x", in, got, want)
		}
	}
}

// TestGmulMatchesBranching: gmul and xtime agree with the textbook branching
// forms on all inputs.
func TestGmulMatchesBranching(t *testing.T) {
	xt := func(b byte) byte {
		if b&0x80 != 0 {
			return b<<1 ^ 0x1b
		}
		return b << 1
	}
	gm := func(a, b byte) byte {
		var p byte
		for range 8 {
			if b&1 != 0 {
				p ^= a
			}
			b >>= 1
			a = xt(a)
		}
		return p
	}
	for a := 0; a < 256; a++ {
		if xtime(byte(a)) != xt(byte(a)) {
			t.Fatalf("xtime(%#02x) differs", a)
		}
		for b := 0; b < 256; b++ {
			if gmul(byte(a), byte(b)) != gm(byte(a), byte(b)) {
				t.Fatalf("gmul(%#02x,%#02x) differs", a, b)
			}
		}
	}
}

// TestKeyExpansionFIPS197: the last round key of the FIPS 197 appendix A.1
// (AES-128) and A.3 (AES-256) key expansions.
func TestKeyExpansionFIPS197(t *testing.T) {
	for _, c := range []struct{ key, last string }{
		{"2b7e151628aed2a6abf7158809cf4f3c", "d014f9a8c9ee2589e13f0cc8b6630ca6"},
		{"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "fe4890d1e6188d0b046df344706c631e"},
	} {
		key, _ := hex.DecodeString(c.key)
		want, _ := hex.DecodeString(c.last)
		enc := expandEnc(key)
		if got := enc[len(enc)-16:]; !bytes.Equal(got, want) {
			t.Fatalf("key %s: last round key %x, want %x", c.key, got, want)
		}
	}
}
