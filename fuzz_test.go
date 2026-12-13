package xts

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"testing"

	xref "golang.org/x/crypto/xts"
)

// FuzzEncryptDecrypt checks, for AES-128/192/256 (assembly path where there is
// one) and for Twofish (portable path), with the sector API as well:
//   - Decrypt inverts Encrypt;
//   - the result equals golang.org/x/crypto/xts, the reference;
//   - EncryptSectors equals Encrypt sector by sector;
//   - nothing panics for a length the package accepts.
func FuzzEncryptDecrypt(f *testing.F) {
	f.Add([]byte("0123456789abcdef0123456789abcdeG"), uint64(0), []byte("0123456789abcdef"), uint8(0))
	f.Add(bytes.Repeat([]byte{0xA5, 0x5A, 0x01}, 22), uint64(1<<40), bytes.Repeat([]byte{7}, 128), uint8(1))
	f.Add(bytes.Repeat([]byte{9, 8, 7, 6}, 16), uint64(^uint64(0)), bytes.Repeat([]byte{1, 2}, 160), uint8(2))
	f.Fuzz(func(t *testing.T, key []byte, sector uint64, data []byte, which uint8) {
		var newBlock func([]byte) (cipher.Block, error)
		var keyLen int
		switch which % 4 {
		case 0:
			newBlock, keyLen = aes.NewCipher, 32
		case 1:
			newBlock, keyLen = aes.NewCipher, 48
		case 2:
			newBlock, keyLen = aes.NewCipher, 64
		default:
			newBlock, keyLen = newTwofish, 64
		}
		if len(key) < keyLen {
			t.Skip()
		}
		key = key[:keyLen]
		data = data[:len(data)/blockSize*blockSize]
		if len(data) == 0 {
			t.Skip()
		}
		c, err := NewCipher(newBlock, key)
		if err != nil {
			return // equal key halves
		}
		ref, err := xref.NewCipher(newBlock, key)
		if err != nil {
			t.Fatal(err)
		}
		ct := make([]byte, len(data))
		c.Encrypt(ct, data, sector)
		want := make([]byte, len(data))
		ref.Encrypt(want, data, sector)
		if !bytes.Equal(ct, want) {
			t.Fatalf("Encrypt differs from x/crypto/xts\n got %x\nwant %x", ct, want)
		}
		pt := make([]byte, len(data))
		c.Decrypt(pt, ct, sector)
		if !bytes.Equal(pt, data) {
			t.Fatalf("Decrypt(Encrypt(x)) != x")
		}
		// Sectors: split the unit in blocks-aligned sectors of one block.
		sec := make([]byte, len(data))
		c.EncryptSectors(sec, data, blockSize, sector)
		for i := 0; i < len(data); i += blockSize {
			one := make([]byte, blockSize)
			c.Encrypt(one, data[i:i+blockSize], sector+uint64(i/blockSize))
			if !bytes.Equal(sec[i:i+blockSize], one) {
				t.Fatalf("EncryptSectors differs from Encrypt at sector %d", i/blockSize)
			}
		}
		back := make([]byte, len(data))
		c.DecryptSectors(back, sec, blockSize, sector)
		if !bytes.Equal(back, data) {
			t.Fatalf("DecryptSectors(EncryptSectors(x)) != x")
		}
	})
}
