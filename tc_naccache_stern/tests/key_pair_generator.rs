//! `NaccacheSternKeyPairGenerator` with the 768-bit, 30-small-prime key of Bouncy Castle's
//! test, and the checks of its parameters.

use tc_asym_cipher::{
    AsymmetricBlockCipher, AsymmetricBlockCipherInit, CipherDirection, KeyPairGenerator,
    KeyPairGeneratorInit,
};
use tc_bigint::BigUint;
use tc_naccache_stern::{
    NaccacheSternEngine, NaccacheSternError, NaccacheSternKeyGenerationParams,
    NaccacheSternKeyPairGenerator,
};

/// Generates a key, checks that its parts agree, and round-trips the first few bytes.
fn generate_and_round_trip(strength: u32, count: usize) {
    let mut rng = rand::rng();
    let mut generator = NaccacheSternKeyPairGenerator::new(&mut rng);
    generator
        .init(&NaccacheSternKeyGenerationParams::new(strength, 8, count))
        .unwrap();
    let (public_key, private_key) = generator.generate_key_pair().unwrap();

    assert!(BigUint::from(public_key.n().clone()).bits() >= strength);
    let mut primes = private_key.small_primes().to_vec();
    primes.sort_unstable();
    assert_eq!(primes[..3], [3, 5, 7]);
    assert_eq!(primes.len(), count);
    let sigma = primes
        .iter()
        .fold(BigUint::from(1u8), |sigma, &p| sigma * BigUint::from(p));
    assert_eq!(public_key.lower_sigma_bound(), sigma.bits());

    let message = b"Now is the time";
    let mut encryptor = NaccacheSternEngine::new();
    encryptor
        .init(CipherDirection::Encrypt, &public_key)
        .unwrap();
    let input = &message[..encryptor.input_block_size().min(message.len())];
    let mut ciphertext = vec![0; encryptor.output_block_size()];
    encryptor.process_block(input, &mut ciphertext).unwrap();

    let mut decryptor = NaccacheSternEngine::new();
    decryptor
        .init(CipherDirection::Decrypt, &private_key)
        .unwrap();
    let mut plaintext = vec![0; decryptor.output_block_size()];
    let length = decryptor
        .process_block(&ciphertext, &mut plaintext)
        .unwrap();
    assert!(plaintext[..length].ends_with(input));
}

#[test]
fn a_256_bit_key_round_trips_and_its_parts_fit_together() {
    generate_and_round_trip(256, 30);
}

/// The parameters of Bouncy Castle's `NaccacheSternTest`. About 1.5 s in release and over a
/// minute in debug, so ignored by default:
/// `cargo test --release -p tc_naccache_stern -- --ignored`.
#[test]
#[ignore = "slow in debug builds; run with --release -- --ignored"]
fn a_768_bit_key_from_the_bouncy_castle_test_round_trips() {
    generate_and_round_trip(768, 30);
}

#[test]
fn init_checks_the_generation_parameters() {
    let mut rng = rand::rng();
    for (count, error) in [
        (29, NaccacheSternError::InvalidSmallPrimeCount),
        (28, NaccacheSternError::InvalidSmallPrimeCount),
        (102, NaccacheSternError::InvalidSmallPrimeCount),
    ] {
        assert_eq!(
            NaccacheSternKeyPairGenerator::new(&mut rng)
                .init(&NaccacheSternKeyGenerationParams::new(768, 8, count)),
            Err(error),
            "{count} small primes"
        );
    }
    assert_eq!(
        NaccacheSternKeyPairGenerator::new(&mut rng)
            .init(&NaccacheSternKeyGenerationParams::new(768, 0, 30)),
        Err(NaccacheSternError::InvalidCertainty)
    );
    assert_eq!(
        NaccacheSternKeyPairGenerator::new(&mut rng)
            .init(&NaccacheSternKeyGenerationParams::new(200, 8, 30)),
        Err(NaccacheSternError::StrengthTooSmall)
    );
    assert_eq!(
        NaccacheSternKeyPairGenerator::new(rand::rng())
            .generate_key_pair()
            .err(),
        Some(NaccacheSternError::NotInitialized)
    );
}
