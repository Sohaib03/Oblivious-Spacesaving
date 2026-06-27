mod config;
mod logger;
mod types;
mod worker;
mod aggregator;
mod threshold;

use config::load_config;
use logger::init_logger;
use tfhe::prelude::*;
use tfhe::{generate_keys, ConfigBuilder, FheUint32, PublicKey};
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

    let (stream_tx, stream_rx) = bounded(config.system.channel_buffer_size);
    let (flush_tx, flush_rx) = bounded(config.system.channel_buffer_size);

    let sk_agg = server_key.clone();
    let cfg_agg = config.clone();
    let aggregator_handle = thread::spawn(move || {
        aggregator::spawn_aggregator(cfg_agg, sk_agg, flush_rx)
    });

    // --- SETUP PROGRESS BAR ---
    let pb = ProgressBar::new(config.simulation.stream_size as u64);
    pb.set_style(ProgressStyle::with_template(
        "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({per_sec}) ETA: {eta}"
    ).unwrap().progress_chars("#>-"));
    // --------------------------

    let mut worker_handles = vec![];
    for w_id in 0..config.system.num_workers {
        let rx = stream_rx.clone();
        let tx = flush_tx.clone();
        let sk = server_key.clone();
        let cfg = config.clone();
        let pb_clone = pb.clone(); // <-- Clone the progress bar for this worker
        
        let handle = thread::spawn(move || {
            // Pass the progress bar into the worker
            worker::spawn_worker(w_id, cfg, sk, rx, tx, pb_clone); 
        });
        worker_handles.push(handle);
    }

    drop(flush_tx); 

    info!("Dispatching stream items...");
    let start_time = Instant::now();
    
    for &item in &stream {
        // Encrypt under the shared classical PublicKey in threshold mode; under
        // the secret client_key in the original single-key mode. Either way the
        // ciphertext type and everything downstream is identical.
        let enc_item = match &public_key {
            Some(pk) => FheUint32::try_encrypt(item, pk).unwrap(),
            None => FheUint32::encrypt(item, &client_key),
        };
        stream_tx.send(enc_item).unwrap();
    }
    
    drop(stream_tx);
    info!("Stream fully dispatched. Waiting for workers to finish...");

    for handle in worker_handles {
        handle.join().unwrap();
    }
    
    // Stop the progress bar visually
    pb.finish_with_message("Workers Complete");
    
    let final_state = aggregator_handle.join().unwrap();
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