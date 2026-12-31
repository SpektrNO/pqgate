# pqgate

pqgate is a command-line tool and a GitHub Action that scans repositories for cryptographic constructions which would block a later move to post-quantum cryptography. Source files are parsed with Tree-sitter, so comments and documentation strings are ignored and a same-file constant passed into a call is matched at the call.

The gate fails when a pull request introduces a configuration the active policy blocks: disallowed algorithms, deprecated curves shorter than 384 bits (`P-256`, `Ed25519`, and related), pinned cipher lists, and TLS versions that cannot negotiate a hybrid group. RSA-2048 and `P-384` stay inventory until their catalog dates say otherwise. Hybrid ML-KEM and the approved PQC signatures stay allowed.

Detection rules and NIST transition dates live in a versioned policy, not in the binary's control flow. When NIST publishes a new catalog, `pqgate sync` refreshes the local policy. `--as-of` evaluates the same catalog on another date, so a 2028 disallowance can be tested before that day arrives.

## Rust on this machine

Rust is already installed with rustup. The binaries live in `~/.cargo/bin`. A new shell needs:

```bash
. "$HOME/.cargo/env"
rustc --version
```

## Commands

```bash
cargo test
cargo fmt
cargo clippy --all-targets -- -D warnings

cargo run -- scan fixtures/sample --shelf-years 15
cargo run -- scan fixtures/sample --format sarif
cargo run -- baseline fixtures/sample -o pqgate-baseline.json
cargo run -- gate fixtures/sample --baseline pqgate-baseline.json
cargo run -- policy
cargo run -- sync
cargo run -- scan fixtures/sample --as-of 2028-01-01
```

`sync` downloads the NIST `crypto-status.json` catalog and writes `.pqgate/policy.json`. Pass `--from` with a local catalog or another URL. `--policy` selects a policy file, a NIST catalog, or the bundled id `nist-2026-12-30`.

To add a detector after a new recommendation, edit the `rules` list in the policy file and keep the `nist` mapping pointed at the catalog record. The next `sync` keeps those detectors and refreshes the dates.

## Already in the tree

`action.yml` is the composite GitHub Action, and `.github/workflows/ci.yml` runs fmt, clippy, and tests. `pqgate-baseline.json` and `.pqgate/` are gitignored local outputs. The product brief is `pqgate_product_go_to_market_brief.md`.
