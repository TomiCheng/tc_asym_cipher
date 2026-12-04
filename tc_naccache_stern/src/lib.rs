//! Naccache-Stern encryption, after Bouncy Castle's `NaccacheSternEngine`,
//! `NaccacheSternKeyParameters`, `NaccacheSternPrivateKeyParameters` and
//! `NaccacheSternKeyPairGenerator`.
//!
//! It is built like RSA, n = p·q, but φ(n) carries a chosen run of small primes pᵢ whose
//! product σ bounds the plaintext. Encryption is c = gᵐ mod n; decryption raises c to φ/pᵢ
//! for each pᵢ, looks the result up to get m mod pᵢ, and recombines m by the Chinese
//! remainder theorem. Multiplying two ciphertexts adds their messages mod σ: the scheme is
//! additively homomorphic.
//!
//! Encryption is deterministic, so whoever can guess a message can confirm the guess by
//! encrypting it. Encryption is constant time in the message and decryption in φ(n) and the
//! message; key generation is variable time.
//!
//! ```
//! use tc_asym_cipher::{AsymmetricBlockCipher, AsymmetricBlockCipherInit, CipherDirection};
//! use tc_bigint::PaddedBigUint;
//! use tc_naccache_stern::{NaccacheSternEngine, NaccacheSternPrivateKey, NaccacheSternPublicKey};
//!
//! // The paper's toy example: p = 2·101·3·5·7 + 1, q = 2·191·11·13·17 + 1, g = 131.
//! let (p, q) = (21_211u64, 928_643u64);
//! let n = PaddedBigUint::from(p * q);
//! let phi = PaddedBigUint::from((p - 1) * (q - 1));
//! let g = PaddedBigUint::from(131u8);
//! let sigma_bits = 18; // σ = 3·5·7·11·13·17 = 255255
//! let public_key = NaccacheSternPublicKey::new(g.clone(), n.clone(), sigma_bits);
//! let private_key =
//!     NaccacheSternPrivateKey::new(g, n, sigma_bits, vec![3, 5, 7, 11, 13, 17], phi);
//!
//! let mut encryptor = NaccacheSternEngine::new();
//! encryptor.init(CipherDirection::Encrypt, &public_key)?;
//! let mut ciphertext = vec![0; encryptor.output_block_size()];
//! encryptor.process_block(&[0, 202], &mut ciphertext)?;
//!
//! let mut decryptor = NaccacheSternEngine::new();
//! decryptor.init(CipherDirection::Decrypt, &private_key)?;
//! let mut plaintext = vec![0; decryptor.output_block_size()];
//! let length = decryptor.process_block(&ciphertext, &mut plaintext)?;
//! assert_eq!(&plaintext[..length], &[0, 0, 202]);
//! # Ok::<(), tc_naccache_stern::NaccacheSternError>(())
//! ```

#![no_std]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

extern crate alloc;

mod engine;
mod error;
mod key_pair_generator;
mod params;
mod small_primes;

pub use engine::NaccacheSternEngine;
pub use error::NaccacheSternError;
pub use key_pair_generator::NaccacheSternKeyPairGenerator;
pub use params::{
    NaccacheSternKeyGenerationParams, NaccacheSternPrivateKey, NaccacheSternPublicKey,
};
