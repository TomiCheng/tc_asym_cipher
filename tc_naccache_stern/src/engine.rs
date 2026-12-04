use crate::{NaccacheSternError, NaccacheSternPrivateKey, NaccacheSternPublicKey};
use alloc::vec::Vec;
use core::fmt;
use tc_asym_cipher::{AsymmetricBlockCipher, AsymmetricBlockCipherInit, CipherDirection};
use tc_bigint::{ArrayEncoding, BigUint, PaddedBigUint};
use tc_constant_time::{Choice, ConditionallySelectable, ConstantTimeEq};
use tc_modular::{ModAdd, ModMul, NonZero, Odd, PaddedMontyForm, PaddedMontyParams};
use tc_zeroize::{Zeroize, Zeroizing};

/// Naccache-Stern encryption, Bouncy Castle's `NaccacheSternEngine`. Encryption computes
/// c = gᵐ mod n; decryption finds m mod pᵢ for each small prime pᵢ by looking c^(φ/pᵢ) up in
/// a table, then recombines m by the Chinese remainder theorem. It needs no random source:
/// encryption is deterministic.
///
/// With b the bit length of n and s that of σ, encryption takes at most `(s + 7) / 8 - 1`
/// bytes, which keeps the message below σ, and gives `b / 8 + 1`; decryption takes exactly
/// `b / 8 + 1` bytes and always gives `⌈s / 8⌉`, leading zeros kept. Bouncy Castle's
/// decryption gives the signed `ToByteArray`, of varying length.
///
/// As in Bouncy Castle, each block takes one exponentiation by the secret φ/σ, then one by the
/// public σ/pᵢ for each pᵢ, and every table is scanned whole, compared and selected in
/// constant time. The tables are built from g^(φ/σ) raised to σ/pᵢ for each pᵢ, which
/// Bouncy Castle leaves as a TODO for want of a constant-time exponentiation, blinding an
/// exponentiation per prime instead.
#[derive(Default)]
pub struct NaccacheSternEngine {
    state: Option<State>,
}

/// The state after `init`.
struct State {
    n: PaddedBigUint,
    n_bits: u32,
    sigma_bits: u32,
    g: PaddedBigUint,
    monty: PaddedMontyParams,
    decryption: Option<Decryption>,
}

/// What decryption works out in advance: the secret φ/σ, the exponent, table and CRT weight
/// of each small prime, and σ.
struct Decryption {
    phi_over_sigma: PaddedBigUint,
    primes: Vec<PrimeTable>,
    sigma: NonZero<PaddedBigUint>,
}

struct PrimeTable {
    /// σ / pᵢ, public.
    exponent: PaddedBigUint,
    /// g^(j·φ/pᵢ) mod n for j = 0, 1, …, pᵢ − 1, secret.
    table: Vec<PaddedBigUint>,
    /// The CRT weight bᵢ·(bᵢ⁻¹ mod pᵢ) mod σ, with bᵢ = σ / pᵢ, public.
    weight: PaddedBigUint,
}

impl Drop for Decryption {
    /// Wipes φ/σ and the tables. Constant time.
    fn drop(&mut self) {
        self.phi_over_sigma.zeroize();
        for prime in &mut self.primes {
            for entry in &mut prime.table {
                entry.zeroize();
            }
        }
    }
}

impl NaccacheSternEngine {
    /// An engine not yet initialized. Constant time.
    pub fn new() -> Self {
        Self { state: None }
    }

    /// Bouncy Castle's `AddCryptedBlocks`: multiplies two ciphertexts mod n, which decrypts to
    /// the sum of the two messages mod σ. Writes the result to the start of `output` and returns
    /// its length, `b / 8 + 1`. Variable time: public ciphertexts only.
    pub fn add_crypted_blocks(
        &self,
        block1: &[u8],
        block2: &[u8],
        output: &mut [u8],
    ) -> Result<usize, NaccacheSternError> {
        let state = self
            .state
            .as_ref()
            .ok_or(NaccacheSternError::NotInitialized)?;
        let length = state.n_bits as usize / 8 + 1;
        if block1.len() > length || block2.len() > length {
            return Err(NaccacheSternError::InvalidCiphertextLength);
        }
        if output.len() < length {
            return Err(NaccacheSternError::OutputTooShort);
        }
        let Ok(c1) = PaddedBigUint::from_be(block1);
        let Ok(c2) = PaddedBigUint::from_be(block2);
        let modulus = NonZero::new(state.n.clone()).expect("n is above 2");
        let product = c1.mod_mul(&c2, &modulus);
        write_be(&product, &mut output[..length]);
        Ok(length)
    }
}

impl fmt::Display for NaccacheSternEngine {
    /// Writes Bouncy Castle's algorithm name, `NaccacheStern`. Constant time; the time of the
    /// output depends on the formatter.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NaccacheStern")
    }
}

/// Checks that n is an odd number above 2 and sets up its Montgomery parameters. Variable
/// time: n is public.
fn public_state(key: &NaccacheSternPublicKey) -> Result<State, NaccacheSternError> {
    let n = key.n().clone();
    if !n.bit(0) || n <= PaddedBigUint::from(2u8) {
        return Err(NaccacheSternError::InvalidKey);
    }
    let odd = Odd::new(n.clone()).ok_or(NaccacheSternError::InvalidKey)?;
    Ok(State {
        n_bits: n.bits(),
        sigma_bits: key.lower_sigma_bound(),
        g: key.g().clone(),
        monty: PaddedMontyParams::new(odd),
        n,
        decryption: None,
    })
}

impl AsymmetricBlockCipherInit<NaccacheSternPublicKey> for NaccacheSternEngine {
    type Error = NaccacheSternError;

    /// Prepares encryption under a public key; decryption takes a private key. Variable time:
    /// the key is public.
    fn init(
        &mut self,
        direction: CipherDirection,
        key: &NaccacheSternPublicKey,
    ) -> Result<(), NaccacheSternError> {
        self.state = None;
        if direction != CipherDirection::Encrypt {
            return Err(NaccacheSternError::WrongKeyForDirection);
        }
        self.state = Some(public_state(key)?);
        Ok(())
    }
}

impl AsymmetricBlockCipherInit<NaccacheSternPrivateKey> for NaccacheSternEngine {
    type Error = NaccacheSternError;

    /// Prepares encryption or decryption under a private key, as in Bouncy Castle. For
    /// decryption it builds the tables and CRT weights, and turns down as `InvalidKey` small
    /// primes that are repeated, not odd primes, do not divide φ(n), or divide both p − 1 and
    /// q − 1. Constant time in φ(n): the divisions, exponentiations and products do not branch
    /// on it; the number and size of the small primes are public.
    fn init(
        &mut self,
        direction: CipherDirection,
        key: &NaccacheSternPrivateKey,
    ) -> Result<(), NaccacheSternError> {
        self.state = None;
        let mut state = public_state(key.public_key())?;
        if direction == CipherDirection::Decrypt {
            state.decryption = Some(decryption(&state, key)?);
        }
        self.state = Some(state);
        Ok(())
    }
}

/// The work decryption does in advance. The small primes must be distinct odd primes; φ is
/// divided by each pᵢ in turn, exactly every time, to give φ/σ. The base of each table,
/// hᵢ = g^(φ/pᵢ), is g^(φ/σ) raised to σ/pᵢ, and the table holds the powers 0 to pᵢ − 1 of
/// hᵢ; the CRT weights come from small integers. When pᵢ divides both p − 1 and q − 1,
/// hᵢ = 1 and every entry of its table is the same, so a lookup cannot tell them apart and
/// the key is turned down; Bouncy Castle does not check. Constant time in φ(n): the
/// divisions, exponentiations and products do not branch on it, and the checks of
/// divisibility and of hᵢ = 1 reveal only whether the key is valid; the small primes are
/// public.
fn decryption(
    state: &State,
    key: &NaccacheSternPrivateKey,
) -> Result<Decryption, NaccacheSternError> {
    let primes = key.small_primes();
    if primes.is_empty()
        || !primes.iter().all(|&p| is_odd_prime(p))
        || primes
            .iter()
            .enumerate()
            .any(|(i, p)| primes[..i].contains(p))
    {
        return Err(NaccacheSternError::InvalidKey);
    }
    let zero = PaddedBigUint::from(0u8);
    let mut phi_over_sigma = Zeroizing::new(key.phi_n().clone());
    let mut divides = Choice::from_lsb(1);
    for &p in primes {
        divides = divides & (&*phi_over_sigma % p).ct_eq(&zero);
        *phi_over_sigma /= p;
    }
    if divides.unwrap_u8() == 0 {
        return Err(NaccacheSternError::InvalidKey);
    }

    let sigma = primes
        .iter()
        .fold(BigUint::from(1u8), |sigma, &p| sigma * BigUint::from(p));
    let one = PaddedMontyForm::new(&PaddedBigUint::from(1u8), &state.monty);
    let g_to_phi_over_sigma =
        Zeroizing::new(PaddedMontyForm::new(&state.g, &state.monty).pow(&phi_over_sigma));
    let mut degenerate = Choice::from_lsb(0);
    let mut tables = Vec::with_capacity(primes.len());
    for &p in primes {
        let exponent = PaddedBigUint::from(&sigma / &BigUint::from(p));
        let base = Zeroizing::new(g_to_phi_over_sigma.pow(&exponent));
        let mut power = Zeroizing::new(one.clone());
        let mut table = Vec::with_capacity(p as usize);
        for _ in 0..p {
            table.push(power.retrieve());
            *power *= &*base;
        }
        degenerate = degenerate | table[1].ct_eq(&table[0]);
        tables.push(PrimeTable {
            exponent,
            table,
            weight: crt_weight(&sigma, p),
        });
    }
    let decryption = Decryption {
        phi_over_sigma: phi_over_sigma.clone(),
        primes: tables,
        sigma: NonZero::new(PaddedBigUint::from(sigma)).expect("σ is a product of primes"),
    };
    if degenerate.unwrap_u8() == 1 {
        return Err(NaccacheSternError::InvalidKey);
    }
    Ok(decryption)
}

/// Whether `p` is an odd prime, by trial division. Variable time: public small primes only.
fn is_odd_prime(p: u32) -> bool {
    p > 2
        && p % 2 == 1
        && (3..)
            .step_by(2)
            .take_while(|d| d * d <= p)
            .all(|d| p % d != 0)
}

/// The coefficient of Bouncy Castle's `ChineseRemainder`: bᵢ·(bᵢ⁻¹ mod pᵢ) mod σ, with
/// bᵢ = σ / pᵢ; pᵢ is prime, so the inverse comes from Fermat's little theorem. Variable time:
/// it depends only on the public small primes.
fn crt_weight(sigma: &BigUint, p: u32) -> PaddedBigUint {
    let b = sigma / &BigUint::from(p);
    let b_mod_p = u64::from(rem_u32(&b, p));
    let p64 = u64::from(p);
    let (mut inverse, mut base, mut exponent) = (1u64, b_mod_p, p64 - 2);
    while exponent > 0 {
        if exponent & 1 == 1 {
            inverse = inverse * base % p64;
        }
        base = base * base % p64;
        exponent >>= 1;
    }
    PaddedBigUint::from((b * BigUint::from(inverse)) % sigma)
}

/// `value mod modulus`, limb by limb from the top. Variable time: public values only.
fn rem_u32(value: &BigUint, modulus: u32) -> u32 {
    let modulus = u128::from(modulus);
    let mut r = 0u128;
    for limb in value.as_limbs().iter().rev() {
        r = ((r << tc_bigint::Word::BITS) | u128::from(limb.to_word())) % modulus;
    }
    r as u32
}

impl AsymmetricBlockCipher for NaccacheSternEngine {
    type Error = NaccacheSternError;

    /// `(s + 7) / 8 - 1` when encrypting and `b / 8 + 1` when decrypting; 0 before `init`.
    /// Constant time.
    fn input_block_size(&self) -> usize {
        match &self.state {
            None => 0,
            Some(state) if state.decryption.is_some() => state.n_bits as usize / 8 + 1,
            Some(state) => (state.sigma_bits as usize).div_ceil(8) - 1,
        }
    }

    /// `b / 8 + 1` when encrypting and `⌈s / 8⌉` when decrypting; 0 before `init`. Constant
    /// time.
    fn output_block_size(&self) -> usize {
        match &self.state {
            None => 0,
            Some(state) if state.decryption.is_some() => (state.sigma_bits as usize).div_ceil(8),
            Some(state) => state.n_bits as usize / 8 + 1,
        }
    }

    /// Encrypts or decrypts one block into the start of `output` and returns the number of bytes
    /// written. Encryption is constant time in m. Decryption is constant time in φ(n) and m: the
    /// exponentiations do not branch on values, every table is scanned whole, comparison and
    /// selection do not branch, and the CRT recombines with modular additions and
    /// multiplications; only whether the ciphertext belongs to this key shows, through the
    /// error.
    fn process_block(
        &mut self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, NaccacheSternError> {
        let state = self
            .state
            .as_ref()
            .ok_or(NaccacheSternError::NotInitialized)?;
        let input_size = self.input_block_size();
        let output_size = self.output_block_size();
        match &state.decryption {
            None => {
                if input.len() > input_size {
                    return Err(NaccacheSternError::InputTooLarge);
                }
                if output.len() < output_size {
                    return Err(NaccacheSternError::OutputTooShort);
                }
                encrypt(state, input, &mut output[..output_size]);
            }
            Some(decryption) => {
                if input.len() != input_size {
                    return Err(NaccacheSternError::InvalidCiphertextLength);
                }
                if output.len() < output_size {
                    return Err(NaccacheSternError::OutputTooShort);
                }
                decrypt(state, decryption, input, &mut output[..output_size])?;
            }
        }
        Ok(output_size)
    }
}

/// Bouncy Castle's `Encrypt`: gᵐ mod n. Constant time in m: the exponentiation squares and
/// multiplies once for every bit.
fn encrypt(state: &State, input: &[u8], output: &mut [u8]) {
    let Ok(m) = PaddedBigUint::from_be(input);
    let m = Zeroizing::new(m);
    let c = PaddedMontyForm::new(&state.g, &state.monty)
        .pow(&m)
        .retrieve();
    write_be(&c, output);
}

/// Bouncy Castle's decryption: reduces c below n and computes c^(φ/σ) once; raises it to
/// σ/pᵢ for each pᵢ to get c^(φ/pᵢ), compares that with every entry of the table in constant
/// time and selects the matching j = m mod pᵢ; finally recombines m = Σ jᵢ·wᵢ mod σ. Constant
/// time in φ(n) and m; a failed lookup returns an error, which reveals only that the
/// ciphertext is not under this key.
fn decrypt(
    state: &State,
    decryption: &Decryption,
    input: &[u8],
    output: &mut [u8],
) -> Result<(), NaccacheSternError> {
    let Ok(c) = PaddedBigUint::from_be(input);
    let c = &c % &state.n;
    let power =
        Zeroizing::new(PaddedMontyForm::new(&c, &state.monty).pow(&decryption.phi_over_sigma));
    let mut found_all = Choice::from_lsb(1);
    let mut m = Zeroizing::new(PaddedBigUint::from(0u8));
    for prime in &decryption.primes {
        let value = Zeroizing::new(power.pow(&prime.exponent).retrieve());
        let mut index = 0u32;
        let mut found = Choice::from_lsb(0);
        for (j, entry) in prime.table.iter().enumerate() {
            let equal = value.ct_eq(entry);
            index = u32::conditional_select(&index, &(j as u32), equal);
            found = found | equal;
        }
        found_all = found_all & found;
        let term = Zeroizing::new(
            prime
                .weight
                .mod_mul(&PaddedBigUint::from(index), &decryption.sigma),
        );
        *m = m.mod_add(&term, &decryption.sigma);
        index.zeroize();
    }
    if found_all.unwrap_u8() == 0 {
        return Err(NaccacheSternError::LookupFailed);
    }
    write_be(&m, output);
    Ok(())
}

/// Writes `value` big-endian across the whole of `output`, padded with leading zeros; the
/// value must fit. Constant time in the value: only the widths decide where to read and
/// write.
fn write_be(value: &PaddedBigUint, output: &mut [u8]) {
    let mut bytes = ArrayEncoding::<u8>::to_be(value);
    let length = output.len().min(bytes.len());
    output.fill(0);
    let start = output.len() - length;
    output[start..].copy_from_slice(&bytes[bytes.len() - length..]);
    bytes.zeroize();
}
