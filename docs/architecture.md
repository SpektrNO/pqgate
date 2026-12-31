# pqgate architecture

`pqgate` is a Rust CLI and a composite GitHub Action that inventories cryptographic constructions in a repository and fails a check when a change introduces a configuration the active transition policy blocks.

Detection patterns live in a versioned policy. NIST transition dates live in a catalog. The binary evaluates that policy on a chosen date, ranks each finding, and compares blocked fingerprints against a committed baseline.

## Purpose

A later move to post-quantum cryptography is harder when algorithm names, curves, cipher suites, or TLS versions are pinned in source or configuration. `pqgate` records those constructions, keeps existing blocked findings in a baseline, and fails CI only when a new blocked fingerprint appears.

The bundled policy follows NIST’s 2026-12-30 catalog. Hybrid ML-KEM and the approved PQC signatures stay allowed. RSA-2048 and `P-384` stay inventory until their catalog dates say otherwise. Deprecated curves shorter than 384 bits, disallowed algorithms, pinned cipher lists, and TLS versions that cannot negotiate a hybrid group are blocking under the current gate.

## Runtime shape

```
CLI / Action
    │
    ├─ load policy ──► detectors + NIST catalog + evaluation date
    │
    ├─ scan trees ──► AST or comment-stripped text ──► findings
    │                      │
    │                      └─ rank, policy status, blocked flag
    │
    ├─ scan          print table / JSON / SARIF / CBOM
    ├─ baseline      write blocked fingerprints
    ├─ gate          fail on new blocked fingerprints
    ├─ policy        print active policy summary
    └─ sync          refresh .pqgate/ from a NIST catalog
```

The crate is both a library (`src/lib.rs`) and a binary (`src/main.rs`). The Action installs that binary and invokes the same commands.

## Modules

| Module | Role |
| --- | --- |
| `main.rs` | CLI: `scan`, `baseline`, `gate`, `policy`, `sync`. Global `--policy` and `--as-of`. Exit `0`, `1` (gate failed), or `2` (usage or policy error). |
| `scan.rs` | Walk trees, skip dependency directories, open source suffixes, apply compiled rules. |
| `ast.rs` | Tree-sitter parse, blank comments and Python docstrings, resolve same-file string constants at call sites. |
| `extract.rs` | Comment-stripped fallback for files without a grammar. |
| `rules.rs` | Compile policy patterns with `fancy-regex`. Longer matches win, so `X25519MLKEM768` is hybrid ML-KEM and not also bare `X25519`. |
| `policy.rs` | Load policy and catalog, map a rule to a NIST status on `--as-of`, decide whether the gate blocks it. |
| `rank.rs` | Assign urgency from status, agility, harvest class, and shelf life. |
| `gate.rs` | Write and load `pqgate-baseline.json`, report blocked fingerprints that are new. |
| `report.rs` | Table, JSON, SARIF 2.1.0, and CycloneDX 1.6 CBOM. |
| `sync.rs` | Download or copy a NIST `crypto-status` catalog and write `.pqgate/policy.json`. |
| `model.rs` | Finding fields: role, harvest class, agility, rank, policy status, fingerprint. |

## Scan pipeline

The walker accepts files and directories. It skips symlinks, files larger than 1 MB, non-UTF-8 files, known baseline and policy filenames, and directories such as `.git`, `node_modules`, `target`, `dist`, `build`, and `.venv`.

Programming languages with a Tree-sitter grammar are parsed: Python, Go, Rust, JavaScript, TypeScript, Java, C, C++, JSON, and shell. Comments are blanked. Python module, function, and class docstrings are blanked as well. Same-file string bindings are collected, and a later call that passes one of those names is rewritten so the detector can match the resolved value at the call. A note such as `// Do not use RSA-2048` therefore stays out of the inventory, while `const k = "P-256"; ecdsa.New(k)` is reported at the call.

Kotlin, C#, Ruby, PHP, Swift, Terraform, YAML, TOML, and common config files keep comment-stripped line matching. Strings stay, because algorithm names usually sit in literals.

Each remaining line is matched against the compiled rules. A match that sits entirely inside a longer match is dropped. Repeated rule-id and match-text pairs in one file are numbered from 0 so the baseline fingerprint stays stable when the same construction appears more than once.

## Policy and catalog

A policy file contains:

- an id and source string
- gate rules: blocked statuses, the deprecated-curve bit threshold, and blocked agility values
- detectors: pattern, algorithm, role, harvest class, agility, summary, optional curve bits, optional hybrid flag, and an optional NIST record mapping

The bundled files are `policy/pqgate.json` (`nist-2026-12-30`) and `policy/nist/crypto-status.json`.

Load order without `--policy`:

1. `.pqgate/policy.json` if present
2. the bundled policy

`--policy` accepts `nist-2026-12-30`, `bundled`, a policy file, or a NIST catalog. A catalog loaded by path reuses the bundled detectors and replaces only the dates.

`--as-of YYYY-MM-DD` evaluates catalog timelines on that date. Hybrid rules are treated as acceptable. Rules without a NIST mapping, or with no matching catalog row, have unknown status.

The current gate blocks a finding when any of these hold:

- agility is `hardcoded` or `legacy`
- catalog status is `disallowed`
- catalog status is `deprecated` and the curve is shorter than 384 bits

Hybrid and post-quantum agility never block. `--strict-hndl` also blocks a new high harvest-now-decrypt-later candidate.

`pqgate sync` downloads `https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.json` unless `--from` names another URL or local file. It writes `.pqgate/crypto-status.json` and `.pqgate/policy.json`. Existing local detectors are kept; dates and catalog version are refreshed. A later recommendation can add a pattern by editing the `rules` list and pointing `nist` at the catalog record.

## Findings, ranking, and the gate

Each finding records path, line, rule, algorithm, role, harvest class, agility, rank, matched text, occurrence, policy status, and whether the policy blocks it.

Roles are key establishment, signature, bulk cipher, and configuration. Harvest-now-decrypt-later applies to key establishment. A signature is a later forgery problem. A bulk cipher inherits the key establishment that produced its key.

Ranking, most urgent first:

1. Disallowed status or legacy agility
2. Blocked, hardcoded, or deprecated
3. Harvest candidate with unknown or long shelf life (5 years or more)
4. Other remaining classes, with hybrid and post-quantum at the bottom

`--shelf-years` is the years the protected data must stay secret. Unknown shelf life is treated as long-lived when ranking harvest risk. A short shelf life can lower a classical key establishment that the gate does not yet block.

The fingerprint is `path|rule_id|matched|occurrence`. `baseline` writes the blocked fingerprints. `gate` loads that file and fails when a blocked fingerprint is absent from it. The baseline is meant to be committed in the scanned repository so CI ratchets: existing debt stays visible in `scan`, and only newly introduced blocked configurations fail the job.

## Outputs

`scan` can print a table, JSON findings, SARIF 2.1.0, or a CycloneDX 1.6 CBOM. SARIF marks blocked findings as errors and the rest as warnings. The CBOM lists each finding as a `cryptographic-asset` with path, status, and blocked flag.

## GitHub Action

`action.yml` is a composite Action. The default command is `gate`. On a `v*` tag it downloads the matching platform binary from that GitHub release and verifies `SHA256SUMS`. If the ref is not a tag, the platform is unknown, or the asset cannot be downloaded, it builds from source with `cargo install`.

Release assets:

| Platform | Asset |
| --- | --- |
| Linux x86_64 | `pqgate-x86_64-unknown-linux-gnu` |
| Linux ARM64 | `pqgate-aarch64-unknown-linux-gnu` |
| macOS Intel | `pqgate-x86_64-apple-darwin` |
| macOS Apple Silicon | `pqgate-aarch64-apple-darwin` |
| Windows x86_64 | `pqgate-x86_64-pc-windows-msvc.exe` |
| Windows ARM64 | `pqgate-aarch64-pc-windows-msvc.exe` |

`.github/workflows/release.yml` runs on `v*` tags, builds those six binaries, writes `SHA256SUMS`, attaches the files to a draft release, and then publishes the draft. Publishing after the upload keeps the assets on an immutable GitHub release.

`.github/workflows/ci.yml` runs fmt, clippy, and tests on this repository.

## Boundaries

The current system inventories and gates. It does not rewrite source, verify package imports as a separate analysis pass, or ship GitLab, container, or package-manager installers. SARIF is written to stdout for a later upload step. Policy updates are explicit: an operator runs `sync` or passes `--policy`.
