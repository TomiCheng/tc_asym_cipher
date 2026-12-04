# Changelog

All notable changes to `tc_naccache_stern` are documented in this file.

## 0.1.0 - 2026-12-04

Initial release.

### Added

- `NaccacheSternEngine`, after Bouncy Castle's `NaccacheSternEngine`,
  implementing `AsymmetricBlockCipher` and `AsymmetricBlockCipherInit` of
  `tc_asym_cipher` for both keys, with `add_crypted_blocks` for homomorphic
  addition. Decryption raises the ciphertext to the secret φ/σ once per block
  and to the public σ/pᵢ for each small prime, and scans every lookup table
  whole.
- `NaccacheSternPublicKey` and `NaccacheSternPrivateKey`, after Bouncy
  Castle's `NaccacheSternKeyParameters` and
  `NaccacheSternPrivateKeyParameters`. They are containers, checked by the
  engine's `init`. The private key wipes φ(n) and the order of its small
  primes on drop and has no `Debug` or `PartialEq`.
- `NaccacheSternKeyPairGenerator` with `NaccacheSternKeyGenerationParams`,
  after Bouncy Castle's `NaccacheSternKeyPairGenerator` and
  `NaccacheSternKeyGenerationParameters`, implementing `KeyPairGenerator` and
  `KeyPairGeneratorInit`. The random source is given when the generator is
  constructed.
- `NaccacheSternError`, `#[non_exhaustive]`.

### Compatibility

- Decryption always gives `⌈s / 8⌉` bytes for σ of s bits, leading zeros
  kept, where Bouncy Castle gives the signed `ToByteArray`, whose length varies
  and can exceed its own output block size.
- Encryption takes at most `⌈s / 8⌉ - 1` bytes, which keeps the message below
  σ; Bouncy Castle takes one byte more. Decryption takes exactly the bit length
  of n / 8 + 1 bytes, where Bouncy Castle takes a range.
- Beyond Bouncy Castle, decryption `init` turns down small primes that are
  repeated, not odd primes, or divide both p − 1 and q − 1. In the last case
  every entry of that prime's table is 1 and Bouncy Castle silently decrypts a
  wrong digit.
- The tables are built from g^(φ/σ), which Bouncy Castle leaves as a TODO.
- Encryption is deterministic, as in Bouncy Castle; the probabilistic variant
  of the paper is not implemented.
