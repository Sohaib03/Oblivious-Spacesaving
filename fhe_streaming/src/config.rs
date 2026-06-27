use serde::Deserialize;
use std::fs;

#[derive(Deserialize, Debug, Clone)]
pub struct SystemConfig {
    pub num_workers: usize,
    pub worker_threads: usize,
    pub aggregator_threads: usize,
    pub channel_buffer_size: usize,
}

#[derive(Deserialize, Debug, Clone)]
pub struct AlgorithmConfig {
    pub table_size_k: usize,
    pub flush_threshold: u32,
}

#[derive(Deserialize, Debug, Clone)]
pub struct SimulationConfig {
    pub stream_size: usize,
    pub zipf_exponent: f64,
    /// Fixed RNG seed so the synthetic Zipf stream is reproducible across runs.
    /// This is required for the exact-match correctness gate (single-key baseline
    /// vs. threshold decryption must be byte-for-byte identical).
    pub seed: u64,
}

/// Configuration for n-of-n threshold FHE.
///
/// The `num_parties_n` / `threshold_k` pair expresses the "k-of-n" structure
/// explicitly. This build only implements **n-of-n** (`k == n`): every party
/// must contribute a partial decryption. Sub-threshold `k < n` is future work —
/// it cannot reuse the additive sharing here (Shamir/Lagrange reconstruction
/// requires inverting differences of evaluation points, which are not invertible
/// modulo a power of two), and would need a {0,1}-LSSS (Boneh et al., CRYPTO 2018).
#[derive(Deserialize, Debug, Clone)]
pub struct ThresholdConfig {
    /// When false, the original single-key path is used unchanged.
    pub enabled: bool,
    /// n — total number of parties; all of them must participate in decryption.
    pub num_parties_n: usize,
    /// k — number of parties required to decrypt. MUST equal `num_parties_n` here.
    pub threshold_k: usize,
    /// Std dev of each party's flooding ("smudging") noise = 2^this value, in
    /// ciphertext-modulus units. SECURITY-CRITICAL: must be much larger than the
    /// inherent ciphertext noise yet small enough to preserve rounding (< Δ/2).
    pub smudging_log2_std: u32,
}

#[derive(Deserialize, Debug, Clone)]
pub struct AppConfig {
    pub system: SystemConfig,
    pub algorithm: AlgorithmConfig,
    pub simulation: SimulationConfig,
    pub threshold: ThresholdConfig,
}

impl AppConfig {
    /// Validate config invariants. Returns a human-readable error on violation.
    pub fn validate(&self) -> Result<(), String> {
        let t = &self.threshold;
        if t.enabled {
            if t.num_parties_n < 2 {
                return Err(format!(
                    "[threshold] num_parties_n must be >= 2 (got {}); \
                     threshold FHE needs at least two parties.",
                    t.num_parties_n
                ));
            }
            if t.threshold_k != t.num_parties_n {
                return Err(format!(
                    "[threshold] only n-of-n is implemented: threshold_k ({}) must equal \
                     num_parties_n ({}). Sub-threshold decryption (k < n) is future work: \
                     it cannot use the additive sharing in this build and would require a \
                     {{0,1}}-linear secret-sharing scheme (Boneh et al., CRYPTO 2018).",
                    t.threshold_k, t.num_parties_n
                ));
            }
            if !(1..=63).contains(&t.smudging_log2_std) {
                return Err(format!(
                    "[threshold] smudging_log2_std must be in 1..=63 (got {}).",
                    t.smudging_log2_std
                ));
            }
        }
        Ok(())
    }
}

pub fn load_config() -> AppConfig {
    let config_str = fs::read_to_string("config.toml")
        .expect("Failed to read config.toml");
    let config: AppConfig = toml::from_str(&config_str).expect("Failed to parse config.toml");
    if let Err(e) = config.validate() {
        panic!("Invalid configuration: {e}");
    }
    config
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(enabled: bool, n: usize, k: usize, smudge: u32) -> AppConfig {
        AppConfig {
            system: SystemConfig {
                num_workers: 1,
                worker_threads: 1,
                aggregator_threads: 1,
                channel_buffer_size: 10,
            },
            algorithm: AlgorithmConfig { table_size_k: 8, flush_threshold: 25 },
            simulation: SimulationConfig { stream_size: 80, zipf_exponent: 1.2, seed: 42 },
            threshold: ThresholdConfig {
                enabled,
                num_parties_n: n,
                threshold_k: k,
                smudging_log2_std: smudge,
            },
        }
    }

    #[test]
    fn accepts_n_of_n() {
        assert!(cfg(true, 5, 5, 40).validate().is_ok());
    }

    #[test]
    fn rejects_sub_threshold_with_readable_message() {
        let err = cfg(true, 5, 3, 40).validate().unwrap_err();
        assert!(err.contains("n-of-n"), "message should explain n-of-n: {err}");
        assert!(err.contains("future work"), "message should flag future work: {err}");
    }

    #[test]
    fn rejects_too_few_parties() {
        assert!(cfg(true, 1, 1, 40).validate().is_err());
    }

    #[test]
    fn rejects_out_of_range_smudging() {
        assert!(cfg(true, 5, 5, 0).validate().is_err());
        assert!(cfg(true, 5, 5, 64).validate().is_err());
    }

    #[test]
    fn disabled_skips_threshold_validation() {
        // When threshold is off, the (otherwise invalid) k != n is ignored.
        assert!(cfg(false, 5, 3, 40).validate().is_ok());
    }
}