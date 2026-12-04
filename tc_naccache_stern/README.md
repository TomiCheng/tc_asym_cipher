# tc_naccache_stern

[![crates.io](https://img.shields.io/crates/v/tc_naccache_stern.svg)](https://crates.io/crates/tc_naccache_stern)
[![docs.rs](https://docs.rs/tc_naccache_stern/badge.svg)](https://docs.rs/tc_naccache_stern)
[![CI](https://github.com/TomiCheng/tc_asym_cipher/actions/workflows/ci.yml/badge.svg)](https://github.com/TomiCheng/tc_asym_cipher/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](#license)
![rustc](https://img.shields.io/badge/rustc-1.85+-blue.svg)

Naccache-Stern encryption after Bouncy Castle: an additively homomorphic
scheme in which multiplying two ciphertexts adds their messages modulo σ, the
product of the small primes built into the key. The engine, its keys and key
pair generation. `no_std` with `alloc`, no `unsafe`, Rust 1.85 or later.

## Types

- `NaccacheSternEngine` — encrypts to gᵐ mod n, decrypts by table lookup and the CRT, and adds ciphertexts.
- `NaccacheSternPublicKey` — g, n and the bit length of σ.
- `NaccacheSternPrivateKey` — the public key with the small primes and φ(n), wiped on drop.
- `NaccacheSternKeyGenerationParams` — the strength, certainty and number of small primes.
- `NaccacheSternKeyPairGenerator` — generates a key pair as Bouncy Castle does.
- `NaccacheSternError` — what the keys, the generator and the engine turn down.

## Traits

`NaccacheSternEngine` implements `AsymmetricBlockCipher` and
`AsymmetricBlockCipherInit` for both keys, and `NaccacheSternKeyPairGenerator`
implements `KeyPairGenerator` and `KeyPairGeneratorInit`, of
[`tc_asym_cipher`](https://crates.io/crates/tc_asym_cipher).

## Features

None; the crate always uses `alloc` for its integers.

## Usage

```rust
let mut encryptor = NaccacheSternEngine::new();
encryptor.init(CipherDirection::Encrypt, &public_key)?;
let mut ciphertext = vec![0; encryptor.output_block_size()];
encryptor.process_block(&[0, 202], &mut ciphertext)?;

let mut decryptor = NaccacheSternEngine::new();
decryptor.init(CipherDirection::Decrypt, &private_key)?;
let mut plaintext = vec![0; decryptor.output_block_size()];
let length = decryptor.process_block(&ciphertext, &mut plaintext)?;
```

## Security

Encryption is deterministic: the same message always gives the same
ciphertext, so whoever can guess a message can confirm the guess by encrypting
it, and the message space is only σ. The scheme is malleable by design.
Encryption is constant time in the message, and decryption in φ(n) and the
message; key generation and the checks of public keys are variable time.

## License

Licensed under either the [MIT license](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.
