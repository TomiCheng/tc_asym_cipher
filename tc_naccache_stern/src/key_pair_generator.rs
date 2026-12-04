use crate::small_primes::SMALL_PRIMES;
use crate::{
    NaccacheSternError, NaccacheSternKeyGenerationParams, NaccacheSternPrivateKey,
    NaccacheSternPublicKey,
};
use alloc::vec::Vec;
use rand_core::CryptoRng;
use tc_asym_cipher::{KeyPairGenerator, KeyPairGeneratorInit};
use tc_bigint::{BigUint, PaddedBigUint};
use tc_modular::{ModPow, NonZero};
use tc_prime::Primality;

/// Bouncy Castle's `NaccacheSternKeyPairGenerator`.
///
/// Key generation is variable time: the integers are `BigUint`, and the prime search,
/// exponentiations and comparisons branch on secret values, the same trade-off `tc_rsa` makes
/// for key generation. The keys it makes do not affect the timing of encryption or
/// decryption.
pub struct NaccacheSternKeyPairGenerator<R> {
    rng: R,
    params: Option<NaccacheSternKeyGenerationParams>,
}

impl<R> NaccacheSternKeyPairGenerator<R> {
    /// A generator that draws from `rng`, not yet initialized. Constant time.
    pub fn new(rng: R) -> Self {
        Self { rng, params: None }
    }
}

impl<R> KeyPairGeneratorInit<NaccacheSternKeyGenerationParams>
    for NaccacheSternKeyPairGenerator<R>
{
    type Error = NaccacheSternError;

    /// The checks Bouncy Castle makes when it constructs the parameters: the number of small
    /// primes is even, at least 30 and within the built-in table. It also checks that the
    /// certainty is at least 1 and that the strength, less σ and 48 bits, leaves room for the
    /// large prime factors of p and q, where Bouncy Castle fails only during generation.
    /// Variable time: the parameters are public.
    fn init(
        &mut self,
        params: &NaccacheSternKeyGenerationParams,
    ) -> Result<(), NaccacheSternError> {
        self.params = None;
        let count = params.count_small_primes;
        if count % 2 == 1 || count < 30 || count > SMALL_PRIMES.len() {
            return Err(NaccacheSternError::InvalidSmallPrimeCount);
        }
        if params.certainty == 0 {
            return Err(NaccacheSternError::InvalidCertainty);
        }
        let sigma = SMALL_PRIMES[..count]
            .iter()
            .fold(BigUint::from(1u8), |sigma, &p| sigma * BigUint::from(p));
        if remaining_strength(params.strength, &sigma) / 2 + 1 < 2 {
            return Err(NaccacheSternError::StrengthTooSmall);
        }
        self.params = Some(*params);
        Ok(())
    }
}

impl<R: CryptoRng> KeyPairGenerator for NaccacheSternKeyPairGenerator<R> {
    type PublicKey = NaccacheSternPublicKey;
    type PrivateKey = NaccacheSternPrivateKey;
    type Error = NaccacheSternError;

    /// Bouncy Castle's `GenerateKeyPair`: shuffles the first k small primes, multiplies the
    /// first half into u and the second into v, σ = u·v; p = 2·a·u·p′ + 1 and q = 2·b·v·q′ + 1,
    /// with a and b large primes and p′ and q′ primes of 24 bits; then finds a g of order
    /// φ(n) / 4. Variable time, see the type.
    fn generate_key_pair(
        &mut self,
    ) -> Result<(NaccacheSternPublicKey, NaccacheSternPrivateKey), NaccacheSternError> {
        let params = self
            .params
            .as_ref()
            .ok_or(NaccacheSternError::NotInitialized)?;
        let (strength, certainty) = (params.strength, params.certainty);
        let rng = &mut self.rng;

        let primes = permute(&SMALL_PRIMES[..params.count_small_primes], rng);
        let half = primes.len() / 2;
        let product = |list: &[u32]| {
            list.iter()
                .fold(BigUint::from(1u8), |acc, &p| acc * BigUint::from(p))
        };
        let (u, v) = (product(&primes[..half]), product(&primes[half..]));
        let sigma = &u * &v;

        let remaining = remaining_strength(strength, &sigma);
        let a = random_prime(rng, (remaining / 2 + 1) as u32, certainty);
        let b = random_prime(rng, (remaining / 2 + 1) as u32, certainty);
        let two_au = (&a * &u) << 1;
        let two_bv = (&b * &v) << 1;

        let (p_prime, q_prime, p, q, n) = loop {
            let p_prime = random_prime(rng, 24, certainty);
            let p = &p_prime * &two_au + 1u32;
            if !p.is_probable_prime(rounds(certainty, p.bits()), rng) {
                continue;
            }
            let (q_prime, q) = loop {
                let q_prime = random_prime(rng, 24, certainty);
                if q_prime == p_prime {
                    continue;
                }
                let q = &q_prime * &two_bv + 1u32;
                if q.is_probable_prime(rounds(certainty, q.bits()), rng) {
                    break (q_prime, q);
                }
            };
            if (&p_prime * &q_prime).gcd(&sigma) != BigUint::from(1u8) {
                continue;
            }
            let n = &p * &q;
            if n.bits() >= strength {
                break (p_prime, q_prime, p, q, n);
            }
        };

        let phi = (&p - 1u32) * (&q - 1u32);
        let modulus = NonZero::new(n.clone()).expect("n is a product of primes");
        let one = BigUint::from(1u8);
        let order_divides =
            |g: &BigUint, divisor: &BigUint| g.mod_pow(&(&phi / divisor), &modulus) == one;
        let g = loop {
            let mut g = BigUint::from(1u8);
            for &prime in &primes {
                let small = BigUint::from(prime);
                let part = loop {
                    let part = random_prime(rng, strength, certainty);
                    if !order_divides(&part, &small) {
                        break part;
                    }
                };
                g = (g * part.mod_pow(&(&sigma / &small), &modulus)) % &n;
            }
            if primes
                .iter()
                .any(|&prime| order_divides(&g, &BigUint::from(prime)))
            {
                continue;
            }
            if order_divides(&g, &BigUint::from(4u8))
                || order_divides(&g, &p_prime)
                || order_divides(&g, &q_prime)
                || order_divides(&g, &a)
                || order_divides(&g, &b)
            {
                continue;
            }
            break g;
        };

        let sigma_bits = sigma.bits();
        let g = PaddedBigUint::from(g);
        let n = PaddedBigUint::from(n);
        Ok((
            NaccacheSternPublicKey::new(g.clone(), n.clone(), sigma_bits),
            NaccacheSternPrivateKey::new(g, n, sigma_bits, primes, PaddedBigUint::from(phi)),
        ))
    }
}

/// The strength less the bit length of σ and 48, the bits left for a and b, as in Bouncy
/// Castle. Constant time.
fn remaining_strength(strength: u32, sigma: &BigUint) -> i64 {
    i64::from(strength) - i64::from(sigma.bits()) - 48
}

/// Bouncy Castle's `PermuteList`: inserts each element in turn at a random position from 0
/// to the current length. Variable time: used only during key generation.
fn permute(list: &[u32], rng: &mut dyn CryptoRng) -> Vec<u32> {
    let mut permuted = Vec::with_capacity(list.len());
    for &element in list {
        let index = below(rng, permuted.len() as u32 + 1) as usize;
        permuted.insert(index, element);
    }
    permuted
}

/// A uniform random integer in `[0, bound)`, by rejection sampling to avoid bias, as Bouncy
/// Castle's `Next(bound)`. Variable time: used only during key generation.
fn below(rng: &mut dyn CryptoRng, bound: u32) -> u32 {
    let zone = u32::MAX - u32::MAX % bound;
    loop {
        let value = rng.next_u32();
        if value < zone {
            return value % bound;
        }
    }
}

/// Bouncy Castle's `CreateRandomPrime`: a random prime of exactly `bits` bits, tested to
/// `certainty`. Variable time: used only during key generation.
fn random_prime(rng: &mut dyn CryptoRng, bits: u32, certainty: u32) -> BigUint {
    BigUint::random_probable_prime(rng, bits, rounds(certainty, bits))
}

/// The Miller-Rabin rounds that a randomly chosen candidate of `bits` bits needs to reach
/// `certainty`, as Bouncy Castle's `RabinMillerTest` works it out when `randomlySelected`.
/// Variable time: public values only.
fn rounds(certainty: u32, bits: u32) -> u32 {
    let rounds = (certainty - 1) / 2 + 1;
    let for_certainty_100 = match bits {
        1024.. => 4,
        512.. => 8,
        256.. => 16,
        _ => 50,
    };
    if certainty < 100 {
        rounds.min(for_certainty_100)
    } else {
        rounds - 50 + for_certainty_100
    }
}
