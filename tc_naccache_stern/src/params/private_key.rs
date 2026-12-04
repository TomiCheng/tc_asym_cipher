use crate::NaccacheSternPublicKey;
use alloc::vec::Vec;
use tc_asym_cipher::AsymmetricKeyParams;
use tc_bigint::PaddedBigUint;
use tc_zeroize::Zeroize;

/// Bouncy Castle's `NaccacheSternPrivateKeyParameters`: the public g, n and bit length of
/// σ, with the small primes and φ(n). It wipes φ(n) and the order of the small primes on
/// drop, since the order tells which primes belong to p − 1. A plain container, unchecked on
/// construction; the engine's `init` checks it.
///
/// It has no `Debug` or `PartialEq`, so that φ(n) is neither printed nor compared in
/// variable time.
#[derive(Clone)]
pub struct NaccacheSternPrivateKey {
    public: NaccacheSternPublicKey,
    small_primes: Vec<u32>,
    phi_n: PaddedBigUint,
}

impl NaccacheSternPrivateKey {
    /// Wraps the values, unchecked. Constant time.
    pub fn new(
        g: PaddedBigUint,
        n: PaddedBigUint,
        lower_sigma_bound: u32,
        small_primes: Vec<u32>,
        phi_n: PaddedBigUint,
    ) -> Self {
        Self {
            public: NaccacheSternPublicKey::new(g, n, lower_sigma_bound),
            small_primes,
            phi_n,
        }
    }

    /// The matching public key. Constant time.
    pub fn public_key(&self) -> &NaccacheSternPublicKey {
        &self.public
    }

    /// The small primes, in the random order of generation. Constant time.
    pub fn small_primes(&self) -> &[u32] {
        &self.small_primes
    }

    /// φ(n) = (p − 1)(q − 1). Constant time.
    pub fn phi_n(&self) -> &PaddedBigUint {
        &self.phi_n
    }
}

impl AsymmetricKeyParams for NaccacheSternPrivateKey {
    /// A private key. Constant time.
    fn is_private_key(&self) -> bool {
        true
    }
}

impl Drop for NaccacheSternPrivateKey {
    /// Wipes φ(n) and the order of the small primes. Constant time.
    fn drop(&mut self) {
        self.phi_n.zeroize();
        self.small_primes.zeroize();
    }
}
