/// Bouncy Castle's `NaccacheSternKeyGenerationParameters` without the random source, which
/// the generator takes when it is constructed: the bit length of n (the strength), the
/// certainty of the primality tests and the number of small primes. A plain container; the
/// generator's `init` checks it, where Bouncy Castle checks the number of small primes on
/// construction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NaccacheSternKeyGenerationParams {
    pub(crate) strength: u32,
    pub(crate) certainty: u32,
    pub(crate) count_small_primes: usize,
}

impl NaccacheSternKeyGenerationParams {
    /// Wraps the values, unchecked. Constant time.
    pub fn new(strength: u32, certainty: u32, count_small_primes: usize) -> Self {
        Self {
            strength,
            certainty,
            count_small_primes,
        }
    }

    /// The bit length of n. Constant time.
    pub fn strength(&self) -> u32 {
        self.strength
    }

    /// The certainty of the primality tests. Constant time.
    pub fn certainty(&self) -> u32 {
        self.certainty
    }

    /// The number of small primes. Constant time.
    pub fn count_small_primes(&self) -> usize {
        self.count_small_primes
    }
}
