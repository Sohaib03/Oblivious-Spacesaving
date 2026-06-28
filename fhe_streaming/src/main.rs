mod config;
mod logger;
mod types;
mod worker;
mod aggregator;
mod threshold;

use config::load_config;
use logger::init_logger;
use tfhe::prelude::*;
use tfhe::{generate_keys, ClientKey, ConfigBuilder, FheUint32, PublicKey, ServerKey};
use config::AppConfig;
use threshold::keygen::deal_shares;
use threshold::partial_decrypt::{threshold_decrypt_u16, threshold_decrypt_u32};
use rand::rngs::StdRng;
use rand::SeedableRng;
use rand_distr::{Zipf, Distribution};
use crossbeam_channel::bounded;
use std::thread;
use std::time::Instant;
use log::info;
use indicatif::{ProgressBar, ProgressStyle}; // <-- New import

fn generate_zipf_stream(len: usize, max_val: u64, exponent: f64, seed: u64) -> Vec<u32> {
    // Seeded RNG => the synthetic stream is identical across runs, which the
    // exact-match correctness gate (single-key baseline vs. threshold) requires.
    let mut rng = StdRng::seed_from_u64(seed);
    let zipf = Zipf::new(max_val, exponent).unwrap();
    (0..len).map(|_| zipf.sample(&mut rng) as u32 + 1).collect()
}

/// Run the Map/Reduce pipeline and return the final **encrypted** aggregated
/// state (the parent buckets). Encryption uses the shared `PublicKey` when
/// provided (threshold mode), otherwise the secret `client_key` (single-key
/// mode). The homomorphic computation — workers (8-bit) → aggregator (16-bit) —
/// is identical in both cases; only how the inputs are encrypted differs.
///
/// Extracted so tests and benchmarks can drive the pipeline once and then decrypt
/// the resulting ciphertexts in several ways (single-key vs. n-of-n threshold).
fn run_pipeline(
    config: &AppConfig,
    server_key: &ServerKey,
    client_key: &ClientKey,
    public_key: Option<&PublicKey>,
    stream: &[u32],
    show_progress: bool,
) -> types::ParentState {
    let (stream_tx, stream_rx) = bounded(config.system.channel_buffer_size);
    let (flush_tx, flush_rx) = bounded(config.system.channel_buffer_size);

    let sk_agg = server_key.clone();
    let cfg_agg = config.clone();
    let aggregator_handle =
        thread::spawn(move || aggregator::spawn_aggregator(cfg_agg, sk_agg, flush_rx));

    let pb = if show_progress {
        let pb = ProgressBar::new(config.simulation.stream_size as u64);
        pb.set_style(
            ProgressStyle::with_template(
                "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({per_sec}) ETA: {eta}",
            )
            .unwrap()
            .progress_chars("#>-"),
        );
        pb
    } else {
        ProgressBar::hidden()
    };

    let mut worker_handles = vec![];
    for w_id in 0..config.system.num_workers {
        let rx = stream_rx.clone();
        let tx = flush_tx.clone();
        let sk = server_key.clone();
        let cfg = config.clone();
        let pb_clone = pb.clone();
        let handle = thread::spawn(move || worker::spawn_worker(w_id, cfg, sk, rx, tx, pb_clone));
        worker_handles.push(handle);
    }
    drop(flush_tx);

    for &item in stream {
        // Encrypt under the shared classical PublicKey in threshold mode; under the
        // secret client_key in single-key mode. The ciphertext type and everything
        // downstream is identical.
        let enc_item = match public_key {
            Some(pk) => FheUint32::try_encrypt(item, pk).unwrap(),
            None => FheUint32::encrypt(item, client_key),
        };
        stream_tx.send(enc_item).unwrap();
    }
    drop(stream_tx);

    for handle in worker_handles {
        handle.join().unwrap();
    }
    pb.finish_and_clear();
    aggregator_handle.join().unwrap()
}

fn main() {
    init_logger();
    let config = load_config();
    info!("Starting Distributed FHE Stream Processor");

    info!("Generating TFHE keys...");
    let tfhe_config = ConfigBuilder::default()
        .use_custom_parameters(tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS)
        .build();
    let (client_key, server_key) = generate_keys(tfhe_config);

    // --- Threshold key setup (trusted-dealer DKG simulation) ---
    // Threshold FHE changes *decryption only*: the server_key passed to the
    // workers/aggregator below is unchanged, so the homomorphic hot path is
    // byte-for-byte identical to the single-key build. We additionally derive a
    // classical shared PublicKey for encryption and n additive shares of the
    // secret key for decryption. When disabled, the original single-key path
    // (encrypt + decrypt with the client_key) runs unchanged.
    let threshold_enabled = config.threshold.enabled;
    let public_key = if threshold_enabled {
        info!(
            "Threshold FHE ENABLED: {}-of-{} (smudging std 2^{}). Deriving shared \
             public key and secret-key shares via trusted dealer.",
            config.threshold.threshold_k,
            config.threshold.num_parties_n,
            config.threshold.smudging_log2_std
        );
        Some(PublicKey::new(&client_key))
    } else {
        info!("Threshold FHE disabled: running original single-key path.");
        None
    };
    let shares = if threshold_enabled {
        let mut keygen_rng = StdRng::seed_from_u64(config.simulation.seed);
        deal_shares(&client_key, config.threshold.num_parties_n, &mut keygen_rng)
    } else {
        Vec::new()
    };

    let stream = generate_zipf_stream(
        config.simulation.stream_size,
        50,
        config.simulation.zipf_exponent,
        config.simulation.seed,
    );

    info!("Dispatching stream items...");
    let start_time = Instant::now();
    let final_state = run_pipeline(
        &config,
        &server_key,
        &client_key,
        public_key.as_ref(),
        &stream,
        true,
    );
    let total_time = start_time.elapsed();

    info!("Pipeline complete in {:.2?}. Decrypting results...", total_time);
    
    // Decrypt every bucket. In threshold mode this goes through the n-of-n
    // partial-decryption protocol (each party contributes a smudged partial; the
    // combiner sums them) — no full key is ever reconstructed. In single-key mode
    // it uses the client_key directly. Then print in a canonical order
    // (count desc, then id) so the baseline file is stable.
    let mut results: Vec<(u32, u16)> = if threshold_enabled {
        // Smudging noise is designed to cancel under rounding, so the decoded
        // plaintext is independent of this RNG; we still seed it for reproducibility.
        let mut decrypt_rng = StdRng::seed_from_u64(config.simulation.seed ^ 0x00D3_C0DE);
        let smudge = config.threshold.smudging_log2_std;
        final_state
            .buckets
            .iter()
            .map(|bucket| {
                let id = threshold_decrypt_u32(&bucket.id, &shares, smudge, &mut decrypt_rng);
                let count = threshold_decrypt_u16(&bucket.count, &shares, smudge, &mut decrypt_rng);
                (id, count)
            })
            .filter(|(id, _)| *id != 0)
            .collect()
    } else {
        final_state
            .buckets
            .iter()
            .map(|bucket| {
                let id: u32 = bucket.id.decrypt(&client_key);
                let count: u16 = bucket.count.decrypt(&client_key);
                (id, count)
            })
            .filter(|(id, _)| *id != 0)
            .collect()
    };
    results.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

    println!("\n{:=^40}", " FINAL RESULTS ");
    for (id, count) in &results {
        println!("ID: {:<5} | Count: {}", id, count);
    }
}

#[cfg(test)]
mod integration {
    use super::*;
    use crate::threshold::keygen::deal_shares;
    use crate::threshold::partial_decrypt::{threshold_decrypt_u16, threshold_decrypt_u32};

    fn parse_topk(text: &str) -> Vec<(u32, u16)> {
        text.lines()
            .filter_map(|line| {
                let line = line.trim();
                if !line.starts_with("ID:") {
                    return None;
                }
                let (id_part, count_part) = line.split_once('|')?;
                let id: u32 = id_part.trim_start_matches("ID:").trim().parse().ok()?;
                let count: u16 =
                    count_part.trim().trim_start_matches("Count:").trim().parse().ok()?;
                Some((id, count))
            })
            .collect()
    }

    fn sort_topk(mut v: Vec<(u32, u16)>) -> Vec<(u32, u16)> {
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v
    }

    /// Heavy end-to-end correctness gate (Phase 6): run the full FHE pipeline once
    /// with public-key-encrypted inputs, then assert the decrypted top-k equals
    /// `docs/baseline_singlekey.txt` EXACTLY — both single-key and via n-of-n
    /// threshold decryption for n = 3, 5, 7. Decrypting the same ciphertexts every
    /// way keeps the heavy pipeline to a single run.
    ///
    /// Ignored by default because it runs the full pipeline (minutes). Run with:
    ///   cargo test --release -- --ignored threshold_pipeline_matches_baseline
    ///
    /// Relies on config.toml staying at the baseline-generating settings; if the
    /// simulation parameters change, regenerate the baseline file alongside.
    #[test]
    #[ignore = "runs the full FHE pipeline (~minutes); run with --ignored"]
    fn threshold_pipeline_matches_baseline() {
        let baseline = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/docs/baseline_singlekey.txt"
        ));
        let expected = sort_topk(parse_topk(baseline));
        assert!(!expected.is_empty(), "baseline parsed to an empty top-k");

        let config = load_config();
        let tfhe_config = ConfigBuilder::default()
            .use_custom_parameters(tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS)
            .build();
        let (ck, sk) = generate_keys(tfhe_config);
        let pk = PublicKey::new(&ck);

        let stream = generate_zipf_stream(
            config.simulation.stream_size,
            50,
            config.simulation.zipf_exponent,
            config.simulation.seed,
        );

        // Single heavy run; the final encrypted buckets are decrypted several ways.
        let final_state = run_pipeline(&config, &sk, &ck, Some(&pk), &stream, false);

        // (a) Single-key decryption reproduces the baseline.
        let single = sort_topk(
            final_state
                .buckets
                .iter()
                .map(|b| {
                    let id: u32 = b.id.decrypt(&ck);
                    let count: u16 = b.count.decrypt(&ck);
                    (id, count)
                })
                .filter(|(id, _)| *id != 0)
                .collect(),
        );
        assert_eq!(single, expected, "single-key pipeline must match baseline");

        // (b) n-of-n threshold decryption reproduces it too, for several n.
        let smudge = config.threshold.smudging_log2_std;
        for n in [3usize, 5, 7] {
            let mut rng = StdRng::seed_from_u64(config.simulation.seed);
            let shares = deal_shares(&ck, n, &mut rng);
            let threshold = sort_topk(
                final_state
                    .buckets
                    .iter()
                    .map(|b| {
                        let id = threshold_decrypt_u32(&b.id, &shares, smudge, &mut rng);
                        let count = threshold_decrypt_u16(&b.count, &shares, smudge, &mut rng);
                        (id, count)
                    })
                    .filter(|(id, _)| *id != 0)
                    .collect(),
            );
            assert_eq!(threshold, expected, "n={n}: threshold pipeline must match baseline");
        }
    }
}

#[cfg(test)]
mod bench {
    use super::*;
    use crate::threshold::keygen::deal_shares;
    use crate::threshold::partial_decrypt::{threshold_decrypt_u16, threshold_decrypt_u32};
    use crossbeam_channel::bounded;
    use std::thread;
    use std::time::{Duration, Instant};

    /// Run only the homomorphic hot path (workers + aggregator) on a *pre-encrypted*
    /// stream — encryption is excluded so we measure the merge in isolation. This is
    /// what must be invariant between single-key and threshold builds: the inputs
    /// are computationally equivalent (every block is bootstrapped on first use) and
    /// the code/params are identical.
    fn run_hot_path(
        config: &AppConfig,
        server_key: &ServerKey,
        items: Vec<FheUint32>,
    ) -> (types::ParentState, Duration) {
        let (stream_tx, stream_rx) = bounded::<FheUint32>(config.system.channel_buffer_size);
        let (flush_tx, flush_rx) = bounded(config.system.channel_buffer_size);

        let sk_agg = server_key.clone();
        let cfg_agg = config.clone();
        let aggregator_handle =
            thread::spawn(move || aggregator::spawn_aggregator(cfg_agg, sk_agg, flush_rx));

        let pb = ProgressBar::hidden();
        let mut worker_handles = vec![];
        for w_id in 0..config.system.num_workers {
            let rx = stream_rx.clone();
            let tx = flush_tx.clone();
            let sk = server_key.clone();
            let cfg = config.clone();
            let pb_clone = pb.clone();
            worker_handles
                .push(thread::spawn(move || worker::spawn_worker(w_id, cfg, sk, rx, tx, pb_clone)));
        }
        drop(flush_tx);

        let t = Instant::now();
        for item in items {
            stream_tx.send(item).unwrap();
        }
        drop(stream_tx);
        for h in worker_handles {
            h.join().unwrap();
        }
        let state = aggregator_handle.join().unwrap();
        (state, t.elapsed())
    }

    /// Phase 7 benchmark. Reports (1) homomorphic hot-path (merge) invariance,
    /// (2) ingestion (encryption) cost single-key vs public-key, (3) n-of-n
    /// decryption overhead, (4) parameter invariance. Ignored by default; run with:
    ///   cargo test --release -- --ignored --nocapture bench_threshold_vs_singlekey
    #[test]
    #[ignore = "benchmark (processes the stream twice, minutes); run with --ignored --nocapture"]
    fn bench_threshold_vs_singlekey() {
        let config = load_config();
        let tfhe_config = ConfigBuilder::default()
            .use_custom_parameters(tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS)
            .build();

        let key_t = Instant::now();
        let (ck, sk) = generate_keys(tfhe_config);
        let keygen_time = key_t.elapsed();
        let pk_t = Instant::now();
        let pk = PublicKey::new(&ck);
        let pubkey_time = pk_t.elapsed();

        let stream = generate_zipf_stream(
            config.simulation.stream_size,
            50,
            config.simulation.zipf_exponent,
            config.simulation.seed,
        );

        // --- Ingestion: encrypt the whole stream each way, timed separately. ---
        let t = Instant::now();
        let enc_single: Vec<FheUint32> =
            stream.iter().map(|&x| FheUint32::encrypt(x, &ck)).collect();
        let ingest_single = t.elapsed();

        let t = Instant::now();
        let enc_public: Vec<FheUint32> =
            stream.iter().map(|&x| FheUint32::try_encrypt(x, &pk).unwrap()).collect();
        let ingest_public = t.elapsed();

        // --- Hot path: process each pre-encrypted stream (encryption excluded). ---
        let (_s1, hot_single) = run_hot_path(&config, &sk, enc_single);
        let (state_thr, hot_threshold) = run_hot_path(&config, &sk, enc_public);

        // --- Decryption overhead on the final k buckets (avg over reps). ---
        let buckets = &state_thr.buckets;
        let reps = 50u32;
        let t = Instant::now();
        for _ in 0..reps {
            for b in buckets {
                let _: u32 = b.id.decrypt(&ck);
                let _: u16 = b.count.decrypt(&ck);
            }
        }
        let dec_single = t.elapsed() / reps;

        let smudge = config.threshold.smudging_log2_std;
        let mut dec_threshold = Vec::new();
        for n in [3usize, 5, 7] {
            let mut rng = StdRng::seed_from_u64(7);
            let shares = deal_shares(&ck, n, &mut rng);
            let t = Instant::now();
            for _ in 0..reps {
                for b in buckets {
                    let _ = threshold_decrypt_u32(&b.id, &shares, smudge, &mut rng);
                    let _ = threshold_decrypt_u16(&b.count, &shares, smudge, &mut rng);
                }
            }
            dec_threshold.push((n, t.elapsed() / reps));
        }

        let n_items = config.simulation.stream_size as u32;
        println!("\n==== THRESHOLD BENCHMARK ====");
        println!(
            "config: workers={}, k={}, stream={}, seed={}, smudging=2^{}",
            config.system.num_workers,
            config.algorithm.table_size_k,
            config.simulation.stream_size,
            config.simulation.seed,
            smudge
        );
        println!("one-time setup: generate_keys {keygen_time:?}, PublicKey::new {pubkey_time:?}");
        println!("[1] Homomorphic hot path (workers + aggregator), pre-encrypted:");
        println!("    single-key inputs : {hot_single:?}");
        println!("    public-key inputs : {hot_threshold:?}");
        println!("[2] Ingestion (encrypt {n_items} items):");
        println!("    secret-key : {ingest_single:?}  ({:?}/item)", ingest_single / n_items);
        println!("    public-key : {ingest_public:?}  ({:?}/item)", ingest_public / n_items);
        println!("[3] Decrypt {} final buckets (avg of {reps}):", buckets.len());
        println!("    single-key : {dec_single:?}");
        for (n, d) in &dec_threshold {
            let mult = d.as_secs_f64() / dec_single.as_secs_f64();
            println!("    n={n}        : {d:?}  ({mult:.1}x single-key)");
        }
        println!("[4] parameters : PARAM_MESSAGE_2_CARRY_2_KS_PBS (UNCHANGED)");
    }
}