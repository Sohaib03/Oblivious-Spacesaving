//! Additive n-of-n secret sharing over `Z_q`.
//!
//! For this parameter set (`PARAM_MESSAGE_2_CARRY_2_KS_PBS`) the ciphertext
//! modulus `q` is the native `2^64` (`CiphertextModulus::new_native()`), so the
//! coefficient ring `Z_q` is exactly `u64` with wrapping arithmetic — modular
//! reduction is free.
//!
//! A secret coefficient `s[j]` is split as `s[j] = Σ_{i=1}^n share_i[j] (mod q)`
//! with `share_1..share_{n-1}` uniform in `Z_q` and `share_n` absorbing the
//! remainder. Recombination is the plain modular sum of all `n` shares.
//!
//! ## Future work — sub-threshold `k < n`
//! This additive scheme is inherently n-of-n: every share is required. A general
//! `k`-of-`n` threshold (decrypt with any `k < n` parties) cannot reuse classical
//! Shamir interpolation here, because Lagrange reconstruction requires inverting
//! differences of evaluation points, and those differences are not invertible
//! modulo a power of two (`q = 2^64`). It would instead need a `{0,1}`-linear
//! secret-sharing scheme (Boneh et al., *Threshold Cryptosystems from Threshold
//! FHE*, CRYPTO 2018). This is intentionally out of scope.

use rand::Rng;

/// One party's additive share of the LWE secret key over `Z_q` (q = 2^64).
///
/// `coeffs[j]` is this party's share of secret coefficient `j`; the secret is
/// recovered as the wrapping (mod 2^64) sum of all parties' `coeffs`.
#[derive(Clone, Debug)]
pub struct SecretKeyShare {
    /// Index of the party holding this share, in `0..n`.
    pub party_index: usize,
    /// Additive share, one `Z_q` element per LWE secret-key coefficient.
    pub coeffs: Vec<u64>,
}

/// Additively secret-share `secret` among `n` parties over `Z_{2^64}`.
///
/// `share_0..share_{n-2}` are uniform random; `share_{n-1}` absorbs the secret so
/// that the modular sum of all `n` shares equals `secret`.
pub fn share<R: Rng>(secret: &[u64], n: usize, rng: &mut R) -> Vec<SecretKeyShare> {
    assert!(n >= 2, "additive n-of-n sharing needs n >= 2");
    let len = secret.len();

    let mut shares: Vec<SecretKeyShare> = (0..n)
        .map(|i| SecretKeyShare { party_index: i, coeffs: vec![0u64; len] })
        .collect();

    // Index over coefficient positions: each j touches every party's coeffs[j],
    // so a range loop is the clearest expression here.
    #[allow(clippy::needless_range_loop)]
    for j in 0..len {
        let mut acc = 0u64;
        // First n-1 shares are uniform random in Z_q, independent of the secret.
        for share in shares.iter_mut().take(n - 1) {
            let r: u64 = rng.gen();
            share.coeffs[j] = r;
            acc = acc.wrapping_add(r);
        }
        // Last share carries the remainder: s[j] - Σ_{i<n-1} share_i[j] (mod q).
        shares[n - 1].coeffs[j] = secret[j].wrapping_sub(acc);
    }

    shares
}

/// Reconstruct the secret as the wrapping (mod 2^64) sum of all `n` shares.
///
/// TEST / SCAFFOLD ONLY: reconstructing the full key defeats the entire threshold
/// property, so this must never appear on the production decryption path. It is
/// compiled only under `cfg(test)`.
#[cfg(test)]
pub fn reconstruct(shares: &[SecretKeyShare]) -> Vec<u64> {
    assert!(!shares.is_empty(), "need at least one share to reconstruct");
    let len = shares[0].coeffs.len();
    let mut secret = vec![0u64; len];
    for share in shares {
        assert_eq!(share.coeffs.len(), len, "inconsistent share lengths");
        for (acc, c) in secret.iter_mut().zip(share.coeffs.iter()) {
            *acc = acc.wrapping_add(*c);
        }
    }
    secret
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    #[test]
    fn reconstruct_is_exact_over_zq() {
        let mut rng = StdRng::seed_from_u64(1);
        let secret: Vec<u64> = (0..64).map(|_| rng.gen()).collect();
        for n in [2usize, 3, 5, 7] {
            let shares = share(&secret, n, &mut rng);
            assert_eq!(shares.len(), n);
            assert_eq!(reconstruct(&shares), secret, "n={n} reconstruction must be exact");
        }
    }

    /// The first `n-1` shares are pure randomness — they never inspect the secret —
    /// so they carry no information about it. We demonstrate this by sharing two
    /// different secrets with identical RNG state: the first `n-1` shares come out
    /// byte-identical and only the absorbing share differs.
    #[test]
    fn first_n_minus_1_shares_independent_of_secret() {
        let n = 5;
        let len = 32;
        let s1: Vec<u64> = (0..len).map(|i| i as u64).collect();
        let s2: Vec<u64> = (0..len).map(|i| (i as u64).wrapping_add(0xDEAD_BEEF)).collect();

        let sh1 = share(&s1, n, &mut StdRng::seed_from_u64(42));
        let sh2 = share(&s2, n, &mut StdRng::seed_from_u64(42));

        for i in 0..n - 1 {
            assert_eq!(
                sh1[i].coeffs, sh2[i].coeffs,
                "share {i} (< n) must not depend on the secret"
            );
        }
        assert_ne!(
            sh1[n - 1].coeffs, sh2[n - 1].coeffs,
            "the absorbing share must carry the secret difference"
        );
    }

    /// Any `(n-1)`-subset's partial sum is independent of the secret. For the
    /// subset that excludes the absorbing share it is pure randomness, hence
    /// identical across two different secrets sharded with the same RNG state.
    #[test]
    fn n_minus_1_subset_sum_is_secret_independent() {
        let n = 4;
        let len = 16;
        let s1: Vec<u64> = (0..len).map(|i| (i as u64).wrapping_mul(7)).collect();
        let s2: Vec<u64> =
            (0..len).map(|i| (i as u64).wrapping_mul(7).wrapping_add(123_456_789)).collect();
        let sh1 = share(&s1, n, &mut StdRng::seed_from_u64(7));
        let sh2 = share(&s2, n, &mut StdRng::seed_from_u64(7));

        let sum1 = sum_excluding(&sh1, n - 1);
        let sum2 = sum_excluding(&sh2, n - 1);
        assert_eq!(sum1, sum2, "(n-1)-subset excluding the absorbing share is secret-independent");
    }

    fn sum_excluding(shares: &[SecretKeyShare], exclude: usize) -> Vec<u64> {
        let len = shares[0].coeffs.len();
        let mut acc = vec![0u64; len];
        for (i, sh) in shares.iter().enumerate() {
            if i == exclude {
                continue;
            }
            for (a, c) in acc.iter_mut().zip(sh.coeffs.iter()) {
                *a = a.wrapping_add(*c);
            }
        }
        acc
    }
}
