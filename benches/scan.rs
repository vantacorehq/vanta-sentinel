use anyhow::{ensure, Result};
use sentinel_scan::scan_path;
use std::{
    fs,
    path::PathBuf,
    time::{Duration, Instant},
};

const FILES: usize = 512;
const TRIALS: usize = 101;
const SOURCE: &str =
    "pub fn transform(value: u64) -> u64 { value.wrapping_mul(0x9e3779b97f4a7c15) }\n";

fn percentile(samples: &mut [Duration], percentile: usize) -> Duration {
    samples.sort_unstable();
    samples[((samples.len() - 1) * percentile).div_ceil(100)]
}

fn main() -> Result<()> {
    let root: PathBuf =
        std::env::temp_dir().join(format!("vanta-sentinel-scan-bench-{}", std::process::id()));
    if root.exists() {
        fs::remove_dir_all(&root)?;
    }
    fs::create_dir_all(&root)?;
    for index in 0..FILES {
        fs::write(root.join(format!("module-{index:04}.rs")), SOURCE)?;
    }

    for _ in 0..5 {
        let report = scan_path(&root)?;
        ensure!(
            report.files_scanned == FILES && report.findings.is_empty(),
            "scanner warmup did not preserve the clean fixture contract"
        );
    }
    let mut samples = Vec::with_capacity(TRIALS);
    let started = Instant::now();
    for _ in 0..TRIALS {
        let trial = Instant::now();
        let report = scan_path(&root)?;
        ensure!(
            report.files_scanned == FILES,
            "scanner saw {} files, expected {FILES}",
            report.files_scanned
        );
        ensure!(
            report.findings.is_empty(),
            "benchmark fixture produced unexpected findings"
        );
        samples.push(trial.elapsed());
    }
    let elapsed = started.elapsed();
    let mut ordered = samples.clone();
    let p50 = percentile(&mut ordered, 50);
    let p99 = percentile(&mut ordered, 99);
    let throughput = (FILES * TRIALS) as f64 / elapsed.as_secs_f64();
    println!(
        "sentinel-scan: files={FILES} trials={TRIALS} throughput={throughput:.0} files/s p50={:.3} ms p99={:.3} ms",
        p50.as_secs_f64() * 1_000.0,
        p99.as_secs_f64() * 1_000.0,
    );
    fs::remove_dir_all(root)?;
    Ok(())
}
