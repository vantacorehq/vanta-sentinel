# Vanta Sentinel

**Source-to-runtime security, software provenance, verifiable evidence, and incident reconstruction.**

Vanta Sentinel is a Rust workspace designed to connect source analysis, runtime observations, policy decisions, and forensic artifacts through a shared evidence model.

## Workspace

- `sentinel-core` — event schema, policy parsing, and the versioned VSnap container.
- `sentinel-scan` — parallel source traversal and initial unfinished-implementation detection.
- `sentinel-watch` — child-process supervision boundary. Platform enforcement is deliberately fail-closed when requested but unavailable.
- `sentinel-replay` — process-output observation snapshots and integrity-checked inspection.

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
cargo run -- record --output incident.vsnap -- command arg1
cargo run -- inspect incident.vsnap
cargo run -- verify incident.vsnap
cargo run -- replay incident.vsnap
cargo run -- watch -- command arg1
```

## Security and implementation status

The initial VSnap v1 container validates its magic, version, exact payload length, CRC32C, and SHA-256 digest. CRC32C detects accidental corruption; SHA-256 identifies payload content but does not authenticate its origin. Signed attestations and key management are separate implementation work.

The initial scanner implements a conservative unfinished-marker detector. The wrapper, fake-test, and duplicate-comment detectors are not yet implemented. Its score is an initial heuristic, not a calibrated measure of software quality.

The initial `record` command captures process output and exit status. It does **not** capture kernel nondeterminism or provide deterministic re-execution. The initial watch backend supervises a child process but does not intercept filesystem or network operations. `--kill-on-leak` fails closed until a platform enforcement backend exists.

These boundaries are explicit by design: Sentinel must not claim security guarantees that its active backend cannot provide.

## License

Apache-2.0
