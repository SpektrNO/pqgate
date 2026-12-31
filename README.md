# pqgate

`pqgate` is a command-line tool and a GitHub Action that finds cryptographic constructions which make a later move to post-quantum cryptography harder. It inventories those constructions, records a baseline, and fails a check when a change introduces a configuration the active transition policy blocks.

Detection patterns and NIST transition dates live in a versioned policy. The scanner applies that policy to source and configuration files. Programming languages are parsed with Tree-sitter, so comments and Python documentation strings are ignored, and a same-file string constant passed into a call is matched at the call. Configuration files keep comment-stripped line matching.

The bundled policy follows NIST’s 2026-12-30 catalog. The gate currently blocks disallowed algorithms, deprecated curves shorter than 384 bits (`P-256`, `Ed25519`, and related), pinned cipher lists, and TLS versions that cannot negotiate a hybrid group. RSA-2048 and `P-384` stay inventory until their catalog dates say otherwise. Hybrid ML-KEM and the approved PQC signatures stay allowed.

## Supported languages

The scanner only opens files with these suffixes. Files larger than 1 MB, non-UTF-8 files, and symlinks are skipped. Directories named `.git`, `node_modules`, `target`, `dist`, `build`, `.venv`, and similar dependency or build folders are skipped as well.

| Language or format | Files | How it is read |
| --- | --- | --- |
| Python | `.py` | Tree-sitter AST |
| Go | `.go` | Tree-sitter AST |
| Rust | `.rs` | Tree-sitter AST |
| JavaScript | `.js`, `.jsx` | Tree-sitter AST |
| TypeScript | `.ts`, `.tsx` | Tree-sitter AST |
| Java | `.java` | Tree-sitter AST |
| C | `.c`, `.h` | Tree-sitter AST |
| C++ | `.cc`, `.cpp` | Tree-sitter AST |
| JSON | `.json` | Tree-sitter AST |
| Shell | `.sh` | Tree-sitter AST |
| Kotlin | `.kt` | Comment-stripped text |
| C# | `.cs` | Comment-stripped text |
| Ruby | `.rb` | Comment-stripped text |
| PHP | `.php` | Comment-stripped text |
| Swift | `.swift` | Comment-stripped text |
| Terraform | `.tf` | Comment-stripped text |
| YAML | `.yml`, `.yaml` | Comment-stripped text |
| TOML | `.toml` | Comment-stripped text |
| Config | `.conf`, `.cnf`, `.ini`, `.properties`, `.gradle`, `.xml` | Comment-stripped text |

AST scanning is what makes a note such as `// Do not use RSA-2048` stay out of the inventory, and what lets `const k = "P-256"; ecdsa.New(k)` be reported at the call.

## Install and run locally

Clone the public repository and build with a current stable Rust toolchain:

```bash
git clone https://github.com/SpektrNO/pqgate.git
cd pqgate
cargo build --release --locked
./target/release/pqgate --help
```

Tagged GitHub releases also publish platform binaries. Download the asset for your OS and architecture, then check it against `SHA256SUMS`.

From a checkout you can also run the CLI through Cargo:

```bash
cargo run --locked -- --help
cargo run --locked -- scan fixtures/sample --shelf-years 15
```

## Commands

```bash
# Inventory every finding
pqgate scan .
pqgate scan . --format sarif
pqgate scan . --format cbom
pqgate scan . --json

# Snapshot currently blocked fingerprints, then fail only on new ones
pqgate baseline . -o pqgate-baseline.json
pqgate gate . --baseline pqgate-baseline.json

# Inspect or refresh the policy
pqgate policy
pqgate sync
pqgate scan . --as-of 2028-01-01
```

`--shelf-years` is the years the protected data must stay secret. Unknown shelf life is treated as a long-lived secret when ranking harvest-now-decrypt-later risk. `--strict-hndl` also fails new high harvest-now-decrypt-later findings.

`--policy` selects a policy file, a NIST catalog, or the bundled id `nist-2026-12-30`. Without `--policy`, `pqgate` loads `.pqgate/policy.json` when that file exists, then the bundled policy. `--as-of YYYY-MM-DD` evaluates the same catalog on another date, so a later disallowance can be tested before that day arrives.

`sync` downloads the NIST `crypto-status.json` catalog and writes `.pqgate/policy.json`. Pass `--from` with a local catalog or another URL. To add a detector after a new recommendation, edit the `rules` list in the policy file and keep the `nist` mapping pointed at the catalog record. The next `sync` keeps those detectors and refreshes the dates.

Exit status is `0` for a successful scan or a clean gate, `1` when `gate` finds a new blocked configuration, and `2` for a usage or policy error.

## GitHub Action

Any repository can call this Action. Pin a `v*` tag. The Action downloads that tag’s platform binary and checks it against `SHA256SUMS`. If no matching asset exists, it builds from source.

Commit `pqgate-baseline.json` in the scanned repository, then run the default `gate` command on pull requests:

```yaml
name: pqgate

on:
  pull_request:

jobs:
  gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: SpektrNO/pqgate@v0.2.1
        with:
          command: gate
          paths: .
          baseline: pqgate-baseline.json
```

Useful inputs: `command` (`scan`, `baseline`, `gate`, `policy`, or `sync`), `paths`, `baseline`, `shelf-years`, `strict-hndl`, `json`, `policy`, and `as-of`.

A `v*` tag runs `.github/workflows/release.yml`, which builds Linux, macOS, and Windows binaries for x86_64 and ARM64, attaches them to a draft GitHub release with `SHA256SUMS`, and then publishes that draft. `.github/workflows/ci.yml` runs fmt, clippy, and tests on this repository.

## Development

```bash
cargo fmt --all
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked --all-targets
```

`pqgate-baseline.json` and `.pqgate/` are gitignored local outputs. The product brief is `pqgate_product_go_to_market_brief.md`.
