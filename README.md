# Vanta Sentinel

<p align="center">
  <img src="docs/banner.svg" alt="Vanta Sentinel source analysis and runtime evidence banner" width="100%">
</p>

[![CI](https://github.com/vantacorehq/vanta-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/vantacorehq/vanta-sentinel/actions/workflows/ci.yml)
![Rust 1.79+](https://img.shields.io/badge/Rust-1.79%2B-DEA584?logo=rust&logoColor=white)
![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-2EA44F)
**Source analysis, runtime monitoring, verifiable evidence, and incident reconstruction.**

Vanta Sentinel is a Rust workspace designed to connect source analysis, runtime observations, policy decisions, and forensic artifacts through a shared evidence model.

## Workspace

- `sentinel-core` — event schema, policy parsing, and the versioned VSnap container.
- `sentinel-scan` — parallel source traversal with narrow detectors for unfinished markers, disabled TLS verification, dynamic process-command construction, possible hardcoded secrets, pass-through wrappers, assertion-free Rust/Python tests, and repeated template comments.
- `sentinel-watch` — child-process supervision, sensitive-path change notifications, deadline enforcement, and integrity-protected runtime evidence.
- `sentinel-replay` — process-output observation snapshots and integrity-checked inspection.

## Scanner benchmark

Run `cargo bench --bench scan` to measure scanner throughput and per-trial p50/p99 latency over a deterministic 512-file fixture with 5 warmups and 101 measured scans. CI runs the benchmark on Linux and uploads the raw output; figures are machine-specific and are not presented as universal performance claims.

## Scanner benchmark reference run

A GitHub-hosted Ubuntu release run on 2026-12-30 used 5 warmups and 101 measured scans over 512 clean Rust source fixtures.

| Metric | Result |
|---|---:|
| Throughput | 151,413 files/s |
| p50 full-scan latency | 3.328 ms |
| p99 full-scan latency | 4.069 ms |

This is a single-run clean-fixture measurement, not an adversarial workload or a cross-runner performance guarantee. CI retains the raw benchmark artifact for 30 days.

## Build

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## CLI

```bash
cargo run -- scan .
cargo run -- scan . --json
cargo run -- scan . --fail-above 5
cargo run -- scan . --policy sentinel.toml
cargo run -- record --output incident.vsnap --policy sentinel.toml -- command arg1
cargo run -- inspect incident.vsnap
cargo run -- verify incident.vsnap
cargo run -- replay incident.vsnap
cargo run -- watch --kill-on-leak --events-output process-events.vsnap --timeout-ms 30000 --policy sentinel.toml -- command arg1
```

## Supply-chain and release verification

The Rust workspace commits `Cargo.lock` and CI uses `--locked` so dependency resolution cannot silently drift. `scripts/generate_sbom.py` emits a deterministic CycloneDX 1.5 dependency inventory from Cargo metadata and lockfile checksums.

Pushing a version tag (`v*`) starts the release workflow. It builds the workspace twice with the same pinned dependency graph and compares the resulting Sentinel binaries byte-for-byte. A successful release publishes the binary, CycloneDX SBOM, and `SHA256SUMS` file.

## Portfolio self-audit

The repository includes a reproducible dogfooding gate for the complete 29-repository VantaCoreHQ portfolio:

```bash
cargo build --release -p vanta-sentinel
bash scripts/portfolio-dogfood.sh
```

The runner checks out every repository at its current default-branch head, scans supported source files with the same Sentinel binary, writes one JSON report per repository, and fails unless every report contains zero findings and a 0.00% heuristic Slop Score. GitHub Actions runs this gate on relevant Sentinel changes and on a daily schedule; reports are retained as an artifact.

The score is a source-pattern triage metric, not proof that a repository is free of defects. Language-specific analysis coverage and detector limitations remain explicit; a clean score does not replace compilation, tests, fuzzing, formal verification, or manual review.

## Security and implementation status

The VSnap v1 container writes evidence through a temporary file and rename, then validates its magic, version, exact payload length, CRC32C, and SHA-256 digest on read. CRC32C detects accidental corruption; SHA-256 identifies payload content but does not authenticate its origin. Signed attestations and key management are separate implementation work.

The scanner benchmark creates 512 clean Rust source fixtures, runs 101 full scans, and reports files/second plus p50/p99 latency. CI archives the release measurements from Ubuntu; values are specific to that runner.

The scanner applies configured directory/file-name exclusions from `sentinel.toml` and implements narrow source-pattern detectors for unfinished markers, disabled TLS verification, potentially dynamic process-command construction, possible hardcoded secrets, pass-through wrappers, assertion-free Rust/Python tests, and repeated template comments (including inline comments while ignoring comment-like text inside quoted strings). Rust `unwrap()`/`expect()` calls alone do not count as test assertions; a test must contain an explicit assertion or recognized property-check operation. These are triage signals, not proof of exploitability or a substitute for language-aware analysis. The score is a source-pattern heuristic, not a calibrated measure of software quality. Wrapper and test detection is intentionally limited to supported syntactic forms; it is not a full parser. Python pass-through detection is applied to production modules, while test modules are excluded because capture sinks and fake-socket adapters are intentional fixtures. Qualified module calls and receiver-method delegation are treated as API/trait adapters rather than empty free-function wrappers.

The `replay` command reconstructs both process-output observations and runtime event timelines from verified VSnap evidence. The `record` command drains stdout and stderr concurrently, caps retained output per stream, records total byte counts and truncation flags, redacts common secret-bearing command-line arguments, and applies `capture.max_snapshot_bytes` from policy. It redacts the parent process environment by default, including when the policy omits the capture section; setting `capture.redact_environment = false` opts into a bounded environment snapshot. The watch backend can enforce a wall-clock child-process deadline and observe create/modify/remove notifications under configured sensitive paths. Event paths are canonicalized through their nearest existing parent before target matching, keeping symlinked and platform-specific path aliases consistent. It records process lifecycle and filesystem-change events, including timeout and notification-gap evidence, in a VSnap file. Existing sensitive directories are watched recursively; configured files and absent paths are observed through their parent directory. These notifications do not reveal file reads and cannot block a read before it occurs. Project-relative paths are resolved from the supervisor's current working directory, and `~/` expands through `HOME` or `USERPROFILE`. The default policy includes project `.env`/key paths plus home SSH, Solana CLI, and Ethereum keystore locations. This portable backend does not intercept network connections or DNS requests. `--kill-on-leak` is therefore reactive containment for sensitive-path changes or monitoring gaps, not an access-control boundary; the filesystem operation may already have completed before the notification arrives. A true read-denial backend requires privileged platform-specific enforcement (for example, Linux fanotify permission events) and is not claimed here.

These boundaries are explicit by design: Sentinel must not claim security guarantees that its active backend cannot provide.

## License

Apache-2.0
