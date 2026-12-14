# Vectra 1.0.0

Linux runtime integrity engine. GPL-3.0-or-later. Rust 2024 (Rust 1.85+).

Build: `cargo build --release` (requires access to crates.io or cached dependencies). Run `cargo test` and `cargo fmt` locally. The source has not been compiled in the authoring environment because Rust/Cargo are unavailable.

```
./target/release/vectra dashboard
./target/release/vectra audit --format json
./target/release/vectra processes
./target/release/vectra namespaces
./target/release/vectra watch --interval 5 --count 10
./target/release/vectra snapshot baseline.json
./target/release/vectra diff baseline.json
./target/release/vectra self-test
```

Collectors are sequential and read-only; snapshot is the only explicit file-writing command. Process scans cap at 4096 PIDs by default (`--limit`), descriptor scans at 65537 entries per process, individual file reads at 4 MiB. Observations are not atomic and process races or permission restrictions can affect counts. Namespace and TCP observations are scoped to visible interfaces. Unknown findings are excluded from the heuristic score; coverage is reported separately. A pass for visibility is not proof of system integrity. Thresholds are advisory, not universal policy. Snapshot SHA-256 detects accidental modification, not authentication. Diff reports raw values, not counter rates, and does not infer deletion from missing metrics. JSON watch emits consecutive pretty-printed JSON objects, not JSONL. Focused text commands still collect all engines; JSON returns full report. Watch stops on Ctrl-C using default OS signal handling. Exit 2 indicates execution error; findings do not change exit status.

This initial implementation does not include systemd, filesystem capacity/inodes, socket ownership, per-workload cgroup traversal, concurrent collection, or a full-screen dashboard. Live validation and compiler verification are pending.
