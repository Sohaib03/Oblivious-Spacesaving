# Threshold FHE — Evaluation

All numbers from `bench::bench_threshold_vs_singlekey` (run it yourself with
`cargo test --release -- --ignored --nocapture bench_threshold_vs_singlekey`).

* Machine: 32 logical cores, Linux.
* Library: `tfhe` 1.5.3 (the `"1.4.3"` requirement in `Cargo.toml` is a caret
  range; cargo resolved 1.5.x — see `threshold_notes.md`).
* Parameters: `PARAM_MESSAGE_2_CARRY_2_KS_PBS` (TUniform, p-fail 2⁻¹²⁹, 128-bit).
* Config: `num_workers=1`, `table_size_k=8`, `stream_size=80`, `seed=42`,
  `smudging_log2_std=40`.
* One-time key setup (not part of any hot path): `generate_keys` ≈ 0.54 s,
  `PublicKey::new` ≈ 0.37 s.

---

## 1. Homomorphic hot path (workers + aggregator) — INVARIANT

The merge was measured on a **pre-encrypted** stream so encryption is excluded
and only the homomorphic evaluation is timed:

| Inputs to the hot path        | Hot-path time |
|-------------------------------|---------------|
| secret-key encrypted          | **95.32 s**   |
| public-key encrypted (shared) | **95.15 s**   |

**Reading.** The two are equal within measurement noise (0.2 %). This is the
headline claim and it holds tightly *by construction*: `worker.rs`,
`aggregator.rs`, and `types.rs` are byte-for-byte unchanged (`git diff` is
empty), the `ServerKey` and parameter set are identical, and a public-key
ciphertext is computationally equivalent to a secret-key one after its first
bootstrap (which every block undergoes on first use). Threshold FHE changes
*decryption only*; the server's per-item homomorphic latency is unaffected.

## 2. Ingestion (encryption) — the real and only overhead

| Encryption of one item (FheUint32) | Per item    | 80 items   |
|------------------------------------|-------------|------------|
| secret-key (`encrypt`)             | **1.16 ms** | 0.093 s    |
| public-key (`try_encrypt`)         | **1.94 s**  | 155.5 s    |

**Reading.** Classical public-key encryption is ~1675× more expensive per item
than secret-key encryption. This is an inherent property of the classical
`PublicKey` (each block is a fresh random combination of the public key's many
zero-encryptions), **not** a property of the homomorphic computation. It is paid
by the *client / data owner* at ingestion — which in threshold FHE is exactly
who must use the shared public key — and never by the server's merge.

### Consequence for end-to-end streaming wall-clock (NOT invariant)

In the live `run_pipeline` (encryption overlapped with worker processing) the
**total** wall-clock is *not* invariant:

| Streaming pipeline (ingestion + merge) | Wall-clock |
|----------------------------------------|------------|
| single-key                             | ~97 s      |
| threshold (public-key)                 | ~198 s     |

With one worker, secret-key ingestion (1.16 ms/item) is dwarfed by the per-item
merge (~1.2 s/item), so the single-key run is merge-bound (~97 s). Public-key
ingestion (1.94 s/item) is *slower* than the merge, so the threshold run becomes
ingestion-bound (~198 s) and the worker starves waiting for inputs. **This
contradicts a naive "total pipeline time is invariant" expectation**, and the
benchmark is designed to surface exactly why: the delta is 100 % ingestion, 0 %
merge.

Mitigations (out of scope here, noted for completeness): ingest from multiple
client threads/machines in parallel (public-key encryption is embarrassingly
parallel and clients are independent), or adopt `CompactPublicKey` — but that
requires dedicated parameters (`PARAM_…_COMPACT_PK_KS_PBS`) plus a casting
keyswitch, i.e. a parameter change we deliberately avoided to keep the hot path
and 128-bit security fixed.

## 3. Decryption overhead (n-of-n vs single-key)

Time to decrypt the **k = 8** final buckets (id + count), averaged over 50 reps:

| Decryption          | Time      | vs single-key |
|---------------------|-----------|---------------|
| single-key          | 124.6 µs  | 1.0×          |
| n-of-n, n = 3       | 376.3 µs  | 3.0×          |
| n-of-n, n = 5       | 569.1 µs  | 4.6×          |
| n-of-n, n = 7       | 749.5 µs  | 6.0×          |

**Reading.** Threshold decryption scales ~linearly in `n`: each party recomputes
one `⟨mask, share⟩` dot product (plus a smudge sample) per radix block, so `n`
parties cost ~`n`× the mask–key product, and the combiner does one extra sum.
The absolute cost is **sub-millisecond for the whole top-k** and happens **once,
at readout**, so amortised over an 80-item stream it is ~9 µs/item for n=7 — and
over a long stream it tends to 0 per item. Decryption is not on the hot path.

## 4. Parameter invariance

The parameter set is unchanged: `PARAM_MESSAGE_2_CARRY_2_KS_PBS`. No
`CompactPublicKey`, no casting keyswitch, no parameter substitution was
introduced. Therefore per-item homomorphic latency is identical to the
single-key build (confirmed in §1), and the 128-bit security level is preserved
by construction (same parameters ⇒ same security).

## Summary

* **Server hot path (merge): invariant** — 95.3 s vs 95.2 s; the contribution of
  this work is "no throughput penalty on the homomorphic evaluation," and that
  holds tightly.
* **Client ingestion: ~1675× costlier** under classical public-key encryption —
  the one real cost, borne at the client, fully explaining the ~2× end-to-end
  streaming wall-clock.
* **Readout decryption: 3–6× for n = 3–7**, sub-millisecond, one-time.
* **Parameters and security: unchanged.**
