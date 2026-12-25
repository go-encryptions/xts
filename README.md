<p align="center"><img src="https://raw.githubusercontent.com/go-encryptions/brand/main/social/go-encryptions.png" alt="go-encryptions/xts" width="720"></p>

# go-encryptions/xts

[![ci](https://github.com/go-encryptions/xts/actions/workflows/ci.yml/badge.svg)](https://github.com/go-encryptions/xts/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/go-encryptions/xts.svg)](https://pkg.go.dev/github.com/go-encryptions/xts)
[![License: BSD-3-Clause](https://img.shields.io/badge/License-BSD--3--Clause-blue.svg)](LICENSE)

Pure-Go **XTS-AES** tweakable block-cipher mode (IEEE P1619/D16, [NIST SP 800-38E](https://csrc.nist.gov/pubs/sp/800/38/e/final)), the sector-level disk-encryption mode used by LUKS, APFS FileVault 2, BitLocker and dm-crypt.

It is a **drop-in replacement for `golang.org/x/crypto/xts`**: the `Cipher` type exposes the same `NewCipher` / `Encrypt` / `Decrypt` API and produces byte-identical ciphertext. The difference is performance. `x/crypto/xts` drives the block cipher one 16-byte block at a time through the `cipher.Block` interface, which collapses a hardware AES engine to a fraction of its throughput. This package instead ships a fused AES-XTS kernel that pipelines several AES blocks at a time and folds the tweak XOR into the round pipeline:

- **amd64** (AES-NI) and **arm64** (ARMv8 AES + NEON) run the AESENC / AESE·AESMC pipeline directly in Plan 9 assembly. On arm64 the kernel takes 8 blocks at a time with every round key held in a register.
- **Measured on arm64** against OpenSSL 3.6.5 on the same machine: Apple M4 Max, one core, decryption. The reference command is `openssl speed -evp aes-*-xts -bytes N`. The figures come from 6 interleaved rounds by `abbench --max-load 8`, and each is its share of OpenSSL's throughput:

  | | `Decrypt` (one sector per call) | `DecryptSectors` (1 MiB per call) |
  |---|---|---|
  | AES-128, 512 B | 86 % | **112 %** |
  | AES-128, 4 KiB | 99 % | **102 %** |
  | AES-256, 512 B | 92 % | **117 %** |
  | AES-256, 4 KiB | **103 %** | **107 %** |

  The machine's absolute speed varies with its load, so the table gives ratios rather than GB/s; OpenSSL ran right after the rounds. With one sector per call, small sectors still pay for the tweak encryption that begins each sector. `DecryptSectors` encrypts the tweaks of 8 sectors at a time instead. `BenchmarkDecrypt` and `BenchmarkDecryptSectors` reproduce the table.
- **riscv64, loong64, ppc64le, s390x** transparently fall back to the same per-block algorithm as `x/crypto/xts`, so behaviour is identical everywhere — only the speed differs.

Built for the [`go-encryptions`](https://github.com/go-encryptions) family; the primary consumers are the full-disk-encryption backends [`go-fde/luks`](https://github.com/go-fde/luks) and [`go-fde/apfs`](https://github.com/go-fde/apfs).

## Install

```sh
go get github.com/go-encryptions/xts
```

## Usage

```go
import (
	"crypto/aes"

	"github.com/go-encryptions/xts"
)

// key is the concatenation of two AES keys (32, 48 or 64 bytes total).
c, err := xts.NewCipher(aes.NewCipher, key)
if err != nil { /* ... */ }

c.Encrypt(ciphertext, plaintext, sectorNum) // one 512/4096-byte sector
c.Decrypt(plaintext, ciphertext, sectorNum)

// Many consecutive sectors in one call: sector firstSector+i is
// ciphertext[i*512:(i+1)*512].
c.DecryptSectors(plaintext, ciphertext, 512, firstSector)
c.EncryptSectors(ciphertext, plaintext, 512, firstSector)
```

`NewCipher` refuses a key whose two halves are equal (`ErrEqualKeys`), as IEEE 1619-2018 section 5.1 and FIPS 140-3 IG C.I require; `x/crypto/xts` accepts it. `NewCipherAllowEqualKeys` is the same constructor without that check, for reading data written under such a key. It gives the same ciphertext as `x/crypto/xts`.

`Encrypt` and `Decrypt` operate on a whole disk sector at a time; `sectorNum` is the tweak (the sector index). Buffers must be a whole number of 16-byte blocks and at least one block long, matching the `x/crypto/xts` contract.

`DecryptSectors` and `EncryptSectors` give exactly what `Decrypt` and `Encrypt` give sector by sector (`TestSectorsMatchPerSector`). A disk reader that decrypts a run of sectors should use them. On arm64 they encrypt the tweaks of 8 sectors in one 8-wide AES pass. Called once per sector, each sector would instead start by waiting for its own tweak, about ten AES rounds of latency that nothing can overlap. That wait is what small sectors pay the most for.

A non-AES cipher that implements `xts.Blocks` (`EncryptBlocks` and `DecryptBlocks`, many 16-byte blocks per call, as in ECB) gets each sector in one call instead of one `cipher.Block` call per block. The tweaks are XORed in over the whole sector, the cipher runs once, and the tweaks are XORed out again. [go-encryptions/twofish](https://github.com/go-encryptions/twofish) interleaves four blocks this way, 2.4× faster than one block at a time. The output is the same either way; `TestBatchMatchesReference` checks it against `x/crypto/xts`.

None of these allocate (`TestNoAllocPerSector`). On amd64 and arm64 the tweak is encrypted in assembly and stays on the stack. The portable path takes its tweak buffer from a `sync.Pool`, as `golang.org/x/crypto/xts` does.

## Guarantees

- **Byte-identical output** to `golang.org/x/crypto/xts` on every architecture, verified in CI against `x/crypto` as a reference oracle.
- **CGO=0, no `unsafe` in the API surface, no external deps** beyond [go-encryptions/aeskeys](https://github.com/go-encryptions/aeskeys), `golang.org/x/sys/cpu` (AES-NI feature detection) and `golang.org/x/crypto` (test-only cross-check).
- **All six 64-bit Go targets** — amd64, arm64, riscv64, loong64, ppc64le and big-endian s390x — are built and tested in CI (native + QEMU), with a 100%-of-statements coverage gate.

## Limits and refusals

- A data unit (one `Encrypt`/`Decrypt` call, or one sector of `EncryptSectors`/`DecryptSectors`) is at most 2^20 blocks, 16 MiB (NIST SP 800-38E); a longer one panics. An empty unit is a no-op, as in `x/crypto/xts`.
- `dst` and `src` must overlap entirely or not at all; any other overlap panics, on every architecture (`x/crypto/xts` does the same).
- The AES key schedule, from [go-encryptions/aeskeys](https://github.com/go-encryptions/aeskeys), computes the S-box arithmetically instead of by table lookup, so key expansion has no secret-dependent memory access.
- Ciphertext stealing (partial last block) and 128-bit tweaks are not implemented.

## Verification

`FuzzEncryptDecrypt` checks the round trip and equality with `golang.org/x/crypto/xts` for AES-128/192/256 and Twofish; CI fuzzes it for 60 s on every pull request, and runs `govulncheck`.

## License

BSD-3-Clause © the go-encryptions/xts authors.
