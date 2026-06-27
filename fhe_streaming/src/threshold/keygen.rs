//! Trusted-dealer key-generation ceremony (simulated).
//!
//! A real threshold deployment runs a *distributed* key generation (DKG) so that
//! no single machine ever holds the full secret key. Here we model the **output**
//! of such a ceremony with a trusted dealer:
//!
//!   1. generate a normal [`ClientKey`] (this plays the role of the *shared*
//!      secret key) and derive the `ServerKey` and the classical `PublicKey` from
//!      it with the standard TFHE-rs constructors (done in `main.rs`, per the
//!      fixed parameter requirement);
//!   2. extract the LWE secret key that `ClientKey::decrypt` actually uses for the
//!      post-evaluation radix blocks, and additively secret-share it among the
//!      `n` parties ([`deal_shares`]);
//!   3. conceptually discard the central secret key — only the `n` shares, the
//!      public key, and the server key survive.
//!
//! A genuine dealer-free DKG is out of scope for this in-process prototype
//! (future work).
//!
//! ## Which secret key is shared?
//! Under the KS-then-PBS atomic pattern of `PARAM_MESSAGE_2_CARRY_2_KS_PBS`, the
//! ciphertexts at rest (including the aggregator's final buckets) are encrypted
//! under the **"Big" LWE key** — the large LWE key obtained by flattening the
//! GLWE secret key (`encryption_key_choice = Big`, dimension
//! `glwe_dimension * polynomial_size = 1 * 2048 = 2048`). We do not hardcode that
//! choice: [`extract_decryption_lwe_key`] reads it straight from
//! `shortint::ClientKey::encryption_key()`, which is by construction the exact key
//! `ClientKey::decrypt` uses.

// Production entry points (deal_shares / extract_decryption_lwe_key) are wired
// into main.rs in Phase 4; until then they are only exercised by unit tests.
#![allow(dead_code)]

use crate::threshold::sharing::{self, SecretKeyShare};
use rand::Rng;
use tfhe::ClientKey;

/// Extract the LWE secret key used to decrypt post-evaluation radix blocks.
///
/// Path: high-level `ClientKey` → `integer::ClientKey` → `shortint::ClientKey`
/// → `encryption_key()` (the exact decryption key, the "Big" key for this
/// parameter set). Returns its binary coefficients as `Z_q` elements (`u64`),
/// length = LWE dimension (2048 here).
pub fn extract_decryption_lwe_key(client_key: &ClientKey) -> Vec<u64> {
    let (integer_ck, ..) = client_key.clone().into_raw_parts();
    let shortint_ck = integer_ck.into_raw_parts();
    shortint_ck.encryption_key().as_ref().to_vec()
}

/// Deal `n` additive shares of the shared secret key (trusted-dealer step).
///
/// Extracts the decryption LWE key from `client_key` and secret-shares it. The
/// full key vector lives only transiently inside this function (the dealer); only
/// the returned shares should be retained by the parties.
pub fn deal_shares<R: Rng>(client_key: &ClientKey, n: usize, rng: &mut R) -> Vec<SecretKeyShare> {
    let secret = extract_decryption_lwe_key(client_key);
    sharing::share(&secret, n, rng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::threshold::sharing::reconstruct;
    use rand::rngs::StdRng;
    use rand::SeedableRng;
    use tfhe::{generate_keys, ConfigBuilder};

    fn keys() -> ClientKey {
        let config = ConfigBuilder::default()
            .use_custom_parameters(tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS)
            .build();
        let (ck, _sk) = generate_keys(config);
        ck
    }

    #[test]
    fn extracted_key_has_expected_dimension() {
        let ck = keys();
        let s = extract_decryption_lwe_key(&ck);
        // Big key dimension = glwe_dimension(1) * polynomial_size(2048).
        assert_eq!(s.len(), 2048, "decryption LWE key should be the Big key (dim 2048)");
        // Binary secret key: every coefficient is 0 or 1.
        assert!(s.iter().all(|&b| b == 0 || b == 1), "LWE secret key must be binary");
    }

    #[test]
    fn shares_reconstruct_to_extracted_key() {
        let ck = keys();
        let s = extract_decryption_lwe_key(&ck);
        for n in [3usize, 5, 7] {
            let mut rng = StdRng::seed_from_u64(n as u64);
            let shares = deal_shares(&ck, n, &mut rng);
            assert_eq!(shares.len(), n);
            assert_eq!(reconstruct(&shares), s, "n={n}: shares must reconstruct the key");
        }
    }
}
