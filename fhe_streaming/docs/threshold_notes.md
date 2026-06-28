# Threshold FHE — Design & Security Notes

This crate runs the oblivious SpaceSaving heavy-hitter pipeline under **n-of-n
threshold FHE**: stream items are encrypted under a single *shared* public key,
the server computes on ciphertext exactly as before, and the final result can
only be decrypted by **all `n` parties cooperating**. The guiding invariant is:

> **Threshold FHE changes decryption only.** The homomorphic evaluation
> (`worker.rs` + `aggregator.rs`, driven by the `ServerKey`) is byte-for-byte
> identical to the single-key build — verified by an empty `git diff` on those
> files and by the hot-path benchmark (`threshold_eval.md` §1).

## Trust model

* The secret key that `ClientKey::decrypt` uses is **additively secret-shared**
  over `Z_q` (q = 2⁶⁴) into `n` shares: `s = Σ_{i=1}^n share_i (mod q)`. Each
  party holds exactly one `share_i`.
* **Decryption requires all `n` parties.** Each party `i` releases a partial
  `p_i = ⟨a, share_i⟩ + E_i` (smudged) for every ciphertext block; the combiner
  computes `b − Σ_i p_i` and decodes. Because the shares sum to `s`, this equals
  the normal LWE phase `b − ⟨a, s⟩`.
* **Any proper subset learns nothing.** With only `n−1` shares the missing
  `⟨a, share_j⟩` term is unknown and (over a random share) uniform in `Z_q`, so
  the recovered phase is uniformly random — decryption yields garbage. The unit
  test `phase5b_threshold_no_smudge_and_requires_all_parties` checks this, and
  the sharing tests check that any `n−1` shares are independent of the secret.
* **The server sees only ciphertext.** It holds the `ServerKey` (evaluation key)
  and the `PublicKey`; neither can decrypt. It never holds a share.

This is the standard threshold-FHE guarantee (Asharov–Jain–López-Alt–Tromer–
Vaikuntanathan–Wichs, EUROCRYPT 2012; Boneh–Gennaro–Goldfeder–Jain–Kim–Rasmussen–
Sahai, CRYPTO 2018).

## Trusted-dealer DKG (a simulation)

A real threshold deployment runs a **distributed key generation** so that no
single machine ever materialises the whole secret key. This prototype instead
models the *output* of such a ceremony with a **trusted dealer**
(`threshold/keygen.rs`): it generates a normal `ClientKey`, derives the
`ServerKey` and `PublicKey` with the stock TFHE-rs constructors, extracts the
underlying LWE secret key, secret-shares it among the `n` parties, and
conceptually discards the central copy. The full key vector exists only
transiently inside `deal_shares`; the production decryption path never
reconstructs it (the reconstruction routine and the full-key raw-LWE decrypt are
`#[cfg(test)]`-only).

**Future work:** a genuine dealer-free DKG (e.g. each party samples its own share
and they jointly derive the public/evaluation keys via an MPC) is out of scope.

## Only n-of-n; why k < n is future work

This build implements **n-of-n only** (`threshold_k == num_parties_n`, enforced
by `AppConfig::validate`). General `k`-of-`n` (decrypt with any `k < n` parties)
**cannot** reuse the additive sharing here: it would need Shamir-style
reconstruction, whose Lagrange coefficients require inverting differences of
evaluation points — and those differences are not invertible modulo a power of
two (`q = 2⁶⁴`). The standard fix is a `{0,1}`-**linear secret-sharing scheme**
(LSSS), where every reconstruction coefficient is 0 or 1 so no inversion is
needed (Boneh et al., CRYPTO 2018). Implementing that LSSS is the natural
extension point and is intentionally left as future work; the config keeps both
`num_parties_n` and `threshold_k` so the k-of-n structure is explicit.

## Smudging / flooding noise (SECURITY-CRITICAL, and a heuristic here)

A raw partial `⟨a, share_i⟩` leaks information about `share_i`. To make releasing
partials safe, each party adds fresh **smudging (flooding) noise** `E_i` before
releasing, so the combined phase is `Δm + e_inherent − Σ_i E_i`. Decoding stays
correct **iff** `|e_inherent − Σ_i E_i| < Δ/2`.

Concrete values for `PARAM_MESSAGE_2_CARRY_2_KS_PBS` (native modulus):

| Quantity                              | Value                       |
|---------------------------------------|-----------------------------|
| Ciphertext modulus `q`                | 2⁶⁴ (native)                |
| Encoding scale `Δ`                    | 2⁵⁹                         |
| Correctness margin `Δ/2`              | 2⁵⁸                         |
| Big-key encryption noise (TUniform)   | bound 2¹⁷ (`glwe` t-uniform)|
| Inherent post-bootstrap noise `e`     | ≈ 2¹⁷–2²⁵ (≪ Δ/2)           |
| Smudging std (config `smudging_log2_std`) | 2⁴⁰                     |
| Combined smudge `Σ_i E_i`, n=7        | std ≈ √7·2⁴⁰ ≈ 2⁴¹·⁴        |

So the flooding (~2⁴⁰) sits comfortably **above** the inherent noise (~2¹⁷–2²⁵,
hiding it) and **far below** `Δ/2 = 2⁵⁸` (preserving rounding) — a margin of
~2¹³–2¹⁴ even for n=7. Empirically (`phase5c_*` tests, and the integration gate)
`2⁴⁰` decrypts correctly across seeds and n; setting it to `2⁶⁰` (> Δ/2) breaks
decryption, confirming the knob is real.

> **Caveat.** The single fixed `smudging_log2_std` is a **prototype heuristic, not
> a proven bound.** A deployment-grade choice requires a real noise analysis tied
> to the parameter set and the number of parties — large enough that the
> statistical distance (or Rényi divergence) between "real partial" and "partial
> of a simulated/zero share" is negligible, yet `< Δ/2`. See Asharov et al.
> (EUROCRYPT 2012), Boneh et al. (CRYPTO 2018), and Rényi-divergence analyses
> that reduce the required flooding. The values above (Δ, measured inherent noise
> band, chosen flooding std) are stated so the margin can be re-derived, and the
> correctness margin is verified empirically — but no formal security bound is
> claimed.

## Parameters & security: unchanged

The parameter set is `PARAM_MESSAGE_2_CARRY_2_KS_PBS` throughout (TUniform,
p-fail ≈ 2⁻¹²⁹, 128-bit). Encryption uses the **classical** `PublicKey`, which
works with these exact parameters — **no** `CompactPublicKey`, no dedicated
compact-PK parameters, no casting keyswitch. Because the parameters are
unchanged, the homomorphic hot path and its per-item latency are identical to the
single-key build (`threshold_eval.md` §1), and 128-bit security is preserved by
construction. The cost of the classical `PublicKey` is slower *ingestion*
encryption, analysed in `threshold_eval.md` §2 — paid by the client, not the
server.

## TFHE-rs API notes (verified against the resolved version)

The `Cargo.toml` requirement is `tfhe = "1.4.3"`, but that is a caret range and
cargo resolved **1.5.3**; all of the following were verified against the 1.5.3
source actually compiled:

* **Decryption key for post-evaluation blocks.** Under the KS-then-PBS atomic
  pattern, at-rest ciphertexts are encrypted under the **"Big" LWE key**
  (`encryption_key_choice = Big`): the large LWE key obtained by flattening the
  GLWE secret key, dimension `glwe_dimension · polynomial_size = 1 · 2048 =
  2048`. We do **not** hardcode that choice — `keygen::extract_decryption_lwe_key`
  reads it from `shortint::ClientKey::encryption_key()`, which is by construction
  the exact key `ClientKey::decrypt` uses (verified: dim 2048, binary).
* **Raw ciphertext access.** `FheUintX::into_raw_parts()` → `integer::RadixCiphertext`;
  `IntegerCiphertext::blocks()` → `&[shortint::Ciphertext]`; the public field
  `shortint::Ciphertext.ct` is the `LweCiphertextOwned<u64>`; `get_mask_and_body()`
  yields `(mask: &[u64], body: &u64)`.
* **Encoding.** Native modulus `q = 2⁶⁴`; `Δ = (1<<(64-1-1)) /
  (message_modulus·carry_modulus) · 2 = 2⁵⁹`; a block decodes as
  `divide_round(phase, Δ) mod 32`, then `mod 4` for the message; the radix
  integer recomposes in base 4 (message_modulus), LSB block first.
* **Classical public key.** `tfhe::PublicKey::new(&client_key)` and
  `FheUintX::try_encrypt(item, &public_key)` compile and decrypt correctly with
  these parameters — no parameter change, as expected.
