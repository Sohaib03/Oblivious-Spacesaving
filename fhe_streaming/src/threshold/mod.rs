//! n-of-n threshold FHE for the SpaceSaving pipeline.
//!
//! The governing principle: **threshold FHE changes decryption only.** The
//! homomorphic evaluation (workers + aggregator, driven by the `ServerKey`) is
//! byte-for-byte identical to the single-key build. This module therefore only
//! provides:
//!   * [`sharing`]         — additive n-of-n secret sharing of the LWE secret key
//!                           over `Z_q` (q = 2^64 for this parameter set);
//!   * [`keygen`]          — a trusted-dealer DKG *simulation* that derives the
//!                           shares from a freshly generated `ClientKey`;
//!   * [`partial_decrypt`] — per-party partial decryption + combine (+ smudging),
//!                           replacing the single `ClientKey::decrypt` at readout.
//!
//! Only **n-of-n** is implemented (every party must contribute a partial).
//! Sub-threshold `k < n` is future work — see the note in [`sharing`].

pub mod keygen;
pub mod partial_decrypt;
pub mod sharing;
