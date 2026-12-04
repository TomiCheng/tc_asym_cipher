use tc_asym_cipher::AsymmetricKeyParams;
use tc_bigint::PaddedBigUint;

/// Bouncy Castle's public `NaccacheSternKeyParameters`: g, n and the bit length of σ
/// (`LowerSigmaBound`). A plain container, unchecked on construction; the engine's `init`
/// checks it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NaccacheSternPublicKey {
    g: PaddedBigUint,
    n: PaddedBigUint,
    lower_sigma_bound: u32,
}

impl NaccacheSternPublicKey {
    /// Wraps g, n and the bit length of σ, unchecked. Constant time.
    pub fn new(g: PaddedBigUint, n: PaddedBigUint, lower_sigma_bound: u32) -> Self {
        Self {
            g,
            n,
            lower_sigma_bound,
        }
    }

    /// g. Constant time.
    pub fn g(&self) -> &PaddedBigUint {
        &self.g
    }

    /// The modulus n. Constant time.
    pub fn n(&self) -> &PaddedBigUint {
        &self.n
    }

    /// The bit length of σ; plaintexts must be below σ. Constant time.
    pub fn lower_sigma_bound(&self) -> u32 {
        self.lower_sigma_bound
    }
}

impl AsymmetricKeyParams for NaccacheSternPublicKey {
    /// A public key. Constant time.
    fn is_private_key(&self) -> bool {
        false
    }
}
