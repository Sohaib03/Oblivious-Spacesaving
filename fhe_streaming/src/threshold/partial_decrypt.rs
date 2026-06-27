//! Threshold (partial) decryption + combine, replacing `ClientKey::decrypt` at
//! readout. Operates on the final aggregated buckets only (`FheUint32` ids,
//! `FheUint16` counts).
//!
//! ## Ciphertext layout (verified against tfhe 1.5.3, `PARAM_MESSAGE_2_CARRY_2_KS_PBS`)
//! A `FheUintX` is a radix integer: a vector of `shortint` blocks, LSB first.
//! Each block is an LWE ciphertext `(a, b)` over the **native** modulus
//! `q = 2^64`, encrypting `Δ·m + e` where:
//!   * `Δ = 2^59`  (`= (1<<(64-1-1)) / (message_modulus·carry_modulus) · 2`,
//!     with `message_modulus = carry_modulus = 4` and one padding bit),
//!   * `m ∈ [0, 16)` packs 2 message bits + 2 carry bits,
//!   * the block *message* is `m mod 4` and the integer is recomposed in base 4.
//!
//! Decryption of a block is the LWE phase `b − ⟨a, s⟩ (mod q)`, decoded by
//! rounding to the nearest multiple of `Δ` (`divide_round`) and reducing mod the
//! full cleartext space (32), then mod the message modulus (4) — exactly what
//! `shortint::ClientKey::decrypt` does.
//!
//! ## n-of-n protocol
//! Because `s = Σ_i share_i (mod q)`, the phase splits across parties:
//! `b − ⟨a, s⟩ = b − Σ_i ⟨a, share_i⟩`. Each party `i` releases its partial
//! `p_i = ⟨a, share_i⟩ + E_i` (with smudging noise `E_i`); the combiner computes
//! `b − Σ_i p_i` and decodes. Dropping any party leaves an unmasked
//! `⟨a, share⟩` term, which randomizes the phase → garbage. Hence all `n` are
//! required.

use crate::threshold::sharing::SecretKeyShare;
use rand::Rng;
use rand_distr::{Distribution, Normal};
use tfhe::integer::{IntegerCiphertext, RadixCiphertext};
use tfhe::shortint::Ciphertext as ShortintBlock;
use tfhe::{FheUint16, FheUint32};

// --- Encoding constants for PARAM_MESSAGE_2_CARRY_2_KS_PBS (native modulus) ---
const MESSAGE_MODULUS: u64 = 4;
const CARRY_MODULUS: u64 = 4;
/// Encoding scale Δ = 2^59 (see module docs). Computed from the parameters so the
/// derivation is explicit rather than a magic number.
const DELTA: u64 = (1u64 << (u64::BITS - 1 - 1)) / (MESSAGE_MODULUS * CARRY_MODULUS) * 2;
/// Full cleartext space including the padding bit: message·carry·2 = 32.
const FULL_CLEARTEXT_SPACE: u64 = MESSAGE_MODULUS * CARRY_MODULUS * 2;
/// Bits carried per radix block: log2(message_modulus) = 2 (base-4 recomposition).
const BITS_PER_BLOCK: u32 = 2;

/// Round `numerator / denominator` to the nearest integer (matches tfhe-rs
/// `core_crypto::algorithms::misc::divide_round`).
fn divide_round(numerator: u64, denominator: u64) -> u64 {
    let (div, rem) = (numerator / denominator, numerator % denominator);
    div + (rem >= (denominator >> 1)) as u64
}

/// Wrapping dot product `Σ a[j]·b[j] (mod 2^64)`.
fn wrapping_dot(a: &[u64], b: &[u64]) -> u64 {
    assert_eq!(a.len(), b.len(), "LWE mask / key-share dimension mismatch");
    a.iter()
        .zip(b.iter())
        .fold(0u64, |acc, (&x, &y)| acc.wrapping_add(x.wrapping_mul(y)))
}

/// Decode a raw LWE phase to a block message in `[0, MESSAGE_MODULUS)`.
fn decode_block(phase: u64) -> u64 {
    (divide_round(phase, DELTA) % FULL_CLEARTEXT_SPACE) % MESSAGE_MODULUS
}

/// Recompose radix block messages (LSB first, base `MESSAGE_MODULUS = 4`).
fn recompose(block_msgs: &[u64]) -> u64 {
    block_msgs
        .iter()
        .enumerate()
        .fold(0u64, |acc, (i, &m)| acc.wrapping_add(m << (BITS_PER_BLOCK * i as u32)))
}

/// Sample one party's smudging (flooding) noise: discrete Gaussian with
/// `std = 2^log2_std`, mapped into `Z_{2^64}`. `log2_std == 0` disables it (used
/// to validate the no-smudging path in 5b). For absurd `log2_std` the float→int
/// cast saturates, which is fine: that case is meant to break decoding.
fn sample_smudge<R: Rng>(log2_std: u32, rng: &mut R) -> u64 {
    if log2_std == 0 {
        return 0;
    }
    let std = 2f64.powi(log2_std as i32);
    let normal = Normal::new(0.0, std).expect("valid smudging std");
    let sample = normal.sample(rng).round();
    sample as i64 as u64
}

// --- 5b/5c: n-of-n threshold decryption (production path) -------------------

/// One party's partial decryption of a single block: `⟨a, share⟩ + E`, where `E`
/// is fresh smudging noise added *before* the partial is released.
fn party_partial<R: Rng>(
    block: &ShortintBlock,
    share: &SecretKeyShare,
    smudging_log2_std: u32,
    rng: &mut R,
) -> u64 {
    let (mask, _body) = block.ct.get_mask_and_body();
    let dot = wrapping_dot(mask.as_ref(), &share.coeffs);
    dot.wrapping_add(sample_smudge(smudging_log2_std, rng))
}

/// Threshold-decrypt a radix integer: every party contributes a (smudged) partial
/// per block, the combiner sums them and decodes. Reconstructs no key.
fn decrypt_radix_threshold<R: Rng>(
    radix: &RadixCiphertext,
    parties: &[SecretKeyShare],
    smudging_log2_std: u32,
    rng: &mut R,
) -> u64 {
    // The combiner must receive each distinct party's share exactly once; in a
    // networked deployment this is where duplicate / missing partials are caught.
    debug_assert!(
        {
            let mut idx: Vec<usize> = parties.iter().map(|p| p.party_index).collect();
            idx.sort_unstable();
            idx.dedup();
            idx.len() == parties.len()
        },
        "threshold decryption requires distinct party shares"
    );

    let msgs: Vec<u64> = radix
        .blocks()
        .iter()
        .map(|block| {
            let (_mask, body) = block.ct.get_mask_and_body();
            let partial_sum = parties.iter().fold(0u64, |acc, share| {
                acc.wrapping_add(party_partial(block, share, smudging_log2_std, rng))
            });
            let phase = (*body.data).wrapping_sub(partial_sum);
            decode_block(phase)
        })
        .collect();
    recompose(&msgs)
}

/// n-of-n threshold decryption of an encrypted `u32` id.
pub fn threshold_decrypt_u32<R: Rng>(
    ct: &FheUint32,
    parties: &[SecretKeyShare],
    smudging_log2_std: u32,
    rng: &mut R,
) -> u32 {
    let (radix, ..) = ct.clone().into_raw_parts();
    decrypt_radix_threshold(&radix, parties, smudging_log2_std, rng) as u32
}

/// n-of-n threshold decryption of an encrypted `u16` count.
pub fn threshold_decrypt_u16<R: Rng>(
    ct: &FheUint16,
    parties: &[SecretKeyShare],
    smudging_log2_std: u32,
    rng: &mut R,
) -> u16 {
    let (radix, ..) = ct.clone().into_raw_parts();
    decrypt_radix_threshold(&radix, parties, smudging_log2_std, rng) as u16
}

// --- 5a: raw-LWE decryption with the FULL key (validation / scaffold only) ---
// Uses the reconstructed/whole secret key. Compiled only under cfg(test): the
// production path must never touch the full key.

#[cfg(test)]
fn decrypt_radix_full(radix: &RadixCiphertext, secret_key: &[u64]) -> u64 {
    let msgs: Vec<u64> = radix
        .blocks()
        .iter()
        .map(|block| {
            let (mask, body) = block.ct.get_mask_and_body();
            let phase = (*body.data).wrapping_sub(wrapping_dot(mask.as_ref(), secret_key));
            decode_block(phase)
        })
        .collect();
    recompose(&msgs)
}

#[cfg(test)]
pub fn full_decrypt_u32(ct: &FheUint32, secret_key: &[u64]) -> u32 {
    let (radix, ..) = ct.clone().into_raw_parts();
    decrypt_radix_full(&radix, secret_key) as u32
}

#[cfg(test)]
pub fn full_decrypt_u16(ct: &FheUint16, secret_key: &[u64]) -> u16 {
    let (radix, ..) = ct.clone().into_raw_parts();
    decrypt_radix_full(&radix, secret_key) as u16
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::threshold::keygen;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use tfhe::prelude::*;
    use tfhe::{generate_keys, set_server_key, ClientKey, ConfigBuilder, PublicKey};

    /// Build keys, encrypt under the classical public key, run one representative
    /// homomorphic op (forces a bootstrap that refreshes the public-key noise),
    /// and hand back the resulting ciphertexts. `ClientKey::decrypt` of these is
    /// the oracle every threshold path must reproduce.
    fn fixture(a: u32, b: u16) -> (ClientKey, FheUint32, FheUint16) {
        let config = ConfigBuilder::default()
            .use_custom_parameters(tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS)
            .build();
        let (ck, sk) = generate_keys(config);
        set_server_key(sk);
        let pk = PublicKey::new(&ck);

        let ea = FheUint32::try_encrypt(a, &pk).unwrap();
        let eb = FheUint16::try_encrypt(b, &pk).unwrap();
        // Representative homomorphic work (carry-propagating add ⇒ bootstrap).
        let ra = &ea + &ea; // 2a
        let rb = &eb + &eb; // 2b
        (ck, ra, rb)
    }

    /// Sanity: Δ is exactly 2^59 for this parameter set.
    #[test]
    fn delta_is_2_pow_59() {
        assert_eq!(DELTA, 1u64 << 59);
        assert_eq!(FULL_CLEARTEXT_SPACE, 32);
    }

    /// Phase 5a: manual raw-LWE decryption reproduces `ClientKey::decrypt` exactly.
    #[test]
    fn phase5a_raw_lwe_matches_clientkey() {
        let (ck, ra, rb) = fixture(0x1234_5678 % (1 << 30), 678);
        let s = keygen::extract_decryption_lwe_key(&ck);

        let id_ck: u32 = ra.decrypt(&ck);
        let cnt_ck: u16 = rb.decrypt(&ck);
        assert_eq!(full_decrypt_u32(&ra, &s), id_ck, "raw-LWE u32 must match ClientKey::decrypt");
        assert_eq!(full_decrypt_u16(&rb, &s), cnt_ck, "raw-LWE u16 must match ClientKey::decrypt");
    }

    /// Phase 5b: n-of-n threshold decryption (no smudging) matches exactly, and
    /// dropping any single party yields garbage (all n parties are required).
    #[test]
    fn phase5b_threshold_no_smudge_and_requires_all_parties() {
        let (ck, ra, rb) = fixture(48000, 271);
        let id_ck: u32 = ra.decrypt(&ck);
        let cnt_ck: u16 = rb.decrypt(&ck);

        for n in [3usize, 5, 7] {
            let mut rng = StdRng::seed_from_u64(1000 + n as u64);
            let parties = keygen::deal_shares(&ck, n, &mut rng);

            assert_eq!(threshold_decrypt_u32(&ra, &parties, 0, &mut rng), id_ck, "n={n} id");
            assert_eq!(threshold_decrypt_u16(&rb, &parties, 0, &mut rng), cnt_ck, "n={n} count");

            // Omit one party (the absorbing share) → must NOT decrypt correctly.
            let missing = &parties[..n - 1];
            assert_ne!(
                threshold_decrypt_u32(&ra, missing, 0, &mut rng),
                id_ck,
                "n={n}: {} parties must be insufficient",
                n - 1
            );
        }
    }

    /// Phase 5c: with smudging inside the correct margin, decryption still matches
    /// across several RNG seeds (the flooding cancels out under rounding).
    #[test]
    fn phase5c_smudging_within_margin_matches() {
        let (ck, ra, rb) = fixture(123456, 999);
        let id_ck: u32 = ra.decrypt(&ck);
        let cnt_ck: u16 = rb.decrypt(&ck);

        for seed in 0..5u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let parties = keygen::deal_shares(&ck, 5, &mut rng);
            assert_eq!(threshold_decrypt_u32(&ra, &parties, 40, &mut rng), id_ck, "seed {seed} id");
            assert_eq!(threshold_decrypt_u16(&rb, &parties, 40, &mut rng), cnt_ck, "seed {seed} cnt");
        }
    }

    /// Phase 5c: absurd smudging (std 2^60 ≫ Δ/2 = 2^58) destroys rounding, proving
    /// the knob is real and security-relevant.
    #[test]
    fn phase5c_excessive_smudging_breaks_decryption() {
        let (ck, ra, _rb) = fixture(123456, 999);
        let id_ck: u32 = ra.decrypt(&ck);
        let mut rng = StdRng::seed_from_u64(1);
        let parties = keygen::deal_shares(&ck, 5, &mut rng);
        assert_ne!(
            threshold_decrypt_u32(&ra, &parties, 60, &mut rng),
            id_ck,
            "smudging well past Δ/2 must break decryption"
        );
    }
}
