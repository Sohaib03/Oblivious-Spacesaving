# fhe_streaming

Oblivious **SpaceSaving** heavy-hitter sketch over TFHE, as a Map/Reduce
pipeline: workers maintain 8-bit local sketches, an aggregator merges them into a
16-bit global table — all homomorphically, on encrypted stream items.

This crate additionally supports **n-of-n threshold FHE**: items are encrypted
under a single *shared public key*, the server computes on ciphertext as usual,
and the final top-k can only be decrypted by **all `n` parties cooperating** (no
party or proper subset can decrypt alone). See
[`docs/threshold_notes.md`](docs/threshold_notes.md) for the trust model and
security caveats and [`docs/threshold_eval.md`](docs/threshold_eval.md) for
benchmarks. Threshold FHE changes **decryption only** — the homomorphic hot path
(`src/worker.rs`, `src/aggregator.rs`) is unchanged.

## Run

```bash
cargo run --release        # reads ./config.toml, prints the decrypted top-k
```

The FHE pipeline is slow; the default config is sized to finish in a couple of
minutes (`stream_size = 80`). Results print as a canonical, sorted top-k.

## Configuration (`config.toml`)

```toml
[system]
num_workers = 1            # 1 = fully deterministic/reproducible (see note below)
worker_threads = 16
aggregator_threads = 16
channel_buffer_size = 10

[algorithm]
table_size_k = 8           # number of heavy-hitter buckets to keep
flush_threshold = 25       # worker flushes its local sketch every N items

[simulation]
stream_size = 80
zipf_exponent = 1.2
seed = 42                  # fixes the synthetic Zipf stream (reproducible)

[threshold]
enabled           = true   # false => original single-key path, unchanged
num_parties_n     = 5      # n — ALL n parties must take part in decryption
threshold_k       = 5      # k — MUST equal num_parties_n (n-of-n only; k<n is future work)
smudging_log2_std = 40     # per-party flooding-noise std = 2^value (SECURITY-CRITICAL)
```

* **`enabled = true`** derives a shared classical `PublicKey` and `n` additive
  secret-key shares (trusted-dealer simulation), encrypts every item under the
  public key, and decrypts the final buckets via the n-of-n partial-decryption
  protocol with smudging.
* **`enabled = false`** runs the original single-key path (encrypt + decrypt with
  the client key) unchanged.
* Validation (`AppConfig::validate`) rejects `num_parties_n < 2`, any
  `threshold_k != num_parties_n` (with a message pointing to the `{0,1}`-LSSS
  future work), and `smudging_log2_std` outside `1..=63`.

> **Determinism.** `num_workers = 1` makes the whole pipeline deterministic for a
> fixed `seed`, which the exact-match correctness gate relies on. With more than
> one worker, the shared work-stealing channel assigns items nondeterministically
> and the order-dependent merge makes the final table non-reproducible across
> runs. Threshold FHE is independent of the worker count.

## Tests & benchmarks

```bash
cargo test --release                 # fast unit/crypto tests (config, sharing, 5a/5b/5c)
cargo test --release -- --ignored \
    threshold_pipeline_matches_baseline   # heavy: full pipeline == baseline for n=3,5,7
cargo test --release -- --ignored --nocapture \
    bench_threshold_vs_singlekey          # benchmark (see docs/threshold_eval.md)
```

The fast suite proves the threshold cryptography exactly (raw-LWE decryption
reproduces `ClientKey::decrypt`; n-of-n matches and fails if any party is
dropped; smudging within margin matches while excessive smudging breaks). The
heavy gate asserts the full decrypted top-k equals
[`docs/baseline_singlekey.txt`](docs/baseline_singlekey.txt) for n = 3, 5, 7.

## Layout

| File | Role |
|------|------|
| `src/worker.rs`, `src/aggregator.rs`, `src/types.rs` | homomorphic hot path (**unchanged** by threshold work) |
| `src/main.rs` | orchestration, key setup, encryption/decryption branch, `run_pipeline` |
| `src/config.rs`, `config.toml` | configuration incl. validated `[threshold]` |
| `src/threshold/sharing.rs` | additive n-of-n secret sharing over `Z_q` |
| `src/threshold/keygen.rs` | trusted-dealer key setup (extract + share the secret key) |
| `src/threshold/partial_decrypt.rs` | raw-LWE / partial decryption + combine + smudging |
