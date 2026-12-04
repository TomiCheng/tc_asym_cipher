use core::fmt;

/// An error of Naccache-Stern parameters, keys or blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NaccacheSternError {
    /// An operation or generation was requested before `init`.
    NotInitialized,
    /// Decryption takes a private key; a public key was given.
    WrongKeyForDirection,
    /// The key is invalid: n is not an odd number above 2; the small primes are empty,
    /// repeated, not odd primes or do not divide φ(n); or a small prime divides both p − 1
    /// and q − 1.
    InvalidKey,
    /// The plaintext is longer than the input block.
    InputTooLarge,
    /// The ciphertext length is not the bit length of `n` / 8 + 1.
    InvalidCiphertextLength,
    /// The ciphertext has no match in the table of some small prime, so it is not a
    /// ciphertext under this key.
    LookupFailed,
    /// The output buffer is shorter than the output block.
    OutputTooShort,
    /// The number of small primes is odd, below 30, or beyond the built-in table.
    InvalidSmallPrimeCount,
    /// The strength, less σ and 48 bits, leaves no room for the large prime factors of p
    /// and q.
    StrengthTooSmall,
    /// The certainty of the primality tests is 0.
    InvalidCertainty,
}

impl fmt::Display for NaccacheSternError {
    /// Writes the message, in Bouncy Castle's words where it has them. Constant time; the
    /// time of the output depends on the formatter.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotInitialized => "NaccacheStern engine not initialised",
            Self::WrongKeyForDirection => "NaccacheStern decryption needs a private key",
            Self::InvalidKey => "invalid NaccacheStern key",
            Self::InputTooLarge => "input too large for Naccache-Stern cipher",
            Self::InvalidCiphertextLength => {
                "BlockLength does not match modulus for Naccache-Stern cipher"
            }
            Self::LookupFailed => "Lookup failed",
            Self::OutputTooShort => "output buffer too short for Naccache-Stern cipher",
            Self::InvalidSmallPrimeCount => {
                "countSmallPrimes must be an even number from 30 up to 100"
            }
            Self::StrengthTooSmall => "strength too small for the small primes",
            Self::InvalidCertainty => "certainty must be at least 1",
        })
    }
}

impl core::error::Error for NaccacheSternError {}
