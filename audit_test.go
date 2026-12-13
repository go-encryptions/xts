package xts

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"
)

// both returns an accelerated (AES) cipher and a portable one (Twofish, so
// never the assembly path): the overlap and size rules must hold for both.
func both(t *testing.T) map[string]*Cipher {
	t.Helper()
	out := map[string]*Cipher{}
	for name, f := range map[string]func([]byte) (cipher.Block, error){
		"aes": aes.NewCipher, "twofish": newTwofish,
	} {
		c, err := NewCipher(f, distinctKey(32))
		if err != nil {
			t.Fatal(err)
		}
		out[name] = c
	}
	return out
}

// TestInexactOverlapPanics: dst overlapping src at an offset used to produce a
// ciphertext that does not decrypt on the portable path, silently (audit L1).
func TestInexactOverlapPanics(t *testing.T) {
	for name, c := range both(t) {
		buf := make([]byte, 96)
		for _, off := range []int{1, 15, 16, 31, 32} {
			for _, dir := range []string{"dst-after", "dst-before"} {
				var dst, src []byte
				if dir == "dst-after" {
					src, dst = buf[:48], buf[off:off+48]
				} else {
					dst, src = buf[:48], buf[off:off+48]
				}
				if off >= 48 {
					continue
				}
				mustPanic(t, name+" Encrypt "+dir, func() { c.Encrypt(dst, src, 1) })
				mustPanic(t, name+" Decrypt "+dir, func() { c.Decrypt(dst, src, 1) })
				mustPanic(t, name+" EncryptSectors "+dir, func() { c.EncryptSectors(dst, src, 16, 1) })
				mustPanic(t, name+" DecryptSectors "+dir, func() { c.DecryptSectors(dst, src, 16, 1) })
			}
		}
	}
}

// TestOverlapBoundaries: exact overlap and adjacent buffers are fine, and
// give the same result as separate buffers; this pins both comparison
// operators of the overlap test.
func TestOverlapBoundaries(t *testing.T) {
	for name, c := range both(t) {
		plain := make([]byte, 64)
		for i := range plain {
			plain[i] = byte(i * 3)
		}
		want := make([]byte, 64)
		c.Encrypt(want, plain, 7)

		// Exactly overlapping.
		inPlace := bytes.Clone(plain)
		c.Encrypt(inPlace, inPlace, 7)
		if !bytes.Equal(inPlace, want) {
			t.Fatalf("%s: in-place Encrypt differs", name)
		}
		// Adjacent, dst right after src and right before src.
		buf := make([]byte, 128)
		copy(buf, plain)
		c.Encrypt(buf[64:], buf[:64], 7)
		if !bytes.Equal(buf[64:], want) {
			t.Fatalf("%s: dst adjacent after src differs", name)
		}
		buf = make([]byte, 128)
		copy(buf[64:], plain)
		c.Encrypt(buf[:64], buf[64:], 7)
		if !bytes.Equal(buf[:64], want) {
			t.Fatalf("%s: dst adjacent before src differs", name)
		}
		// A dst longer than src only counts its first len(src) bytes: the
		// tail of dst may overlap src's successor.
		buf = make([]byte, 128)
		copy(buf, plain)
		c.Encrypt(buf[64:], buf[:64], 7)
		long := make([]byte, 192)
		copy(long, plain)
		c.Encrypt(long[64:], long[:64], 7)
		if !bytes.Equal(long[64:128], want) {
			t.Fatalf("%s: longer dst differs", name)
		}
		// Sectors: adjacent and exact.
		sec := bytes.Clone(plain)
		c.EncryptSectors(sec, sec, 32, 3)
		ref := make([]byte, 64)
		c.EncryptSectors(ref, plain, 32, 3)
		if !bytes.Equal(sec, ref) {
			t.Fatalf("%s: in-place EncryptSectors differs", name)
		}
	}
}

// TestDataUnitLimit: SP 800-38E limits a data unit to 2^20 blocks (audit L7).
func TestDataUnitLimit(t *testing.T) {
	for name, c := range both(t) {
		ok := make([]byte, maxUnitSize)
		out := make([]byte, maxUnitSize)
		c.Encrypt(out, ok, 1) // exactly 2^20 blocks is allowed
		back := make([]byte, maxUnitSize)
		c.Decrypt(back, out, 1)
		if !bytes.Equal(back, ok) {
			t.Fatalf("%s: a 2^20-block unit does not round-trip", name)
		}
		over := make([]byte, maxUnitSize+blockSize)
		mustPanic(t, name+" Encrypt over", func() { c.Encrypt(over, over, 1) })
		mustPanic(t, name+" Decrypt over", func() { c.Decrypt(over, over, 1) })
		mustPanic(t, name+" EncryptSectors over", func() { c.EncryptSectors(over, over, len(over), 1) })
		mustPanic(t, name+" DecryptSectors over", func() { c.DecryptSectors(over, over, len(over), 1) })
		// Many sectors of the largest size are fine.
		c.EncryptSectors(out, ok, maxUnitSize, 1)
	}
}

// TestEmptyIsNoOp pins the documented behaviour of an empty unit: untouched
// destination, no panic, on both paths.
func TestEmptyIsNoOp(t *testing.T) {
	for name, c := range both(t) {
		dst := []byte{1, 2, 3}
		c.Encrypt(dst, nil, 1)
		c.Decrypt(dst, nil, 1)
		c.EncryptSectors(dst, nil, 16, 1)
		c.DecryptSectors(dst, nil, 16, 1)
		if !bytes.Equal(dst, []byte{1, 2, 3}) {
			t.Fatalf("%s: empty input modified dst", name)
		}
	}
}
