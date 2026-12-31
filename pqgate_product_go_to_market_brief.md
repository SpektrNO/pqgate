# PQGate — Product & Go-To-Market Brief

**Date:** December 31, 2026  
**Product Name:** PQGate (`pqgate`)  
**Positioning:** Post-Quantum & Crypto-Agility CI/CD Gatekeeper  
**Business Model:** Open-Core (Apache-2.0 / MIT CLI + Enterprise SaaS Control Plane)

---

## 1. Executive Summary

**PQGate** is a fast, statically compiled CLI and GitHub/GitLab CI/CD integration that scans repositories using Abstract Syntax Tree (AST) analysis to block developers from introducing hardcoded legacy cryptographic lock-ins.

Following the **December 30, 2026** U.S. joint agency statement (ODNI, ONCD, NSA, CISA, NIST) and NIST's accelerated cryptographic transition timelines, PQGate shifts from a long-term "2030 hygiene tool" into an urgent **2027 compliance gate**—helping engineering teams halt new Post-Quantum Cryptography (PQC) migration debt ahead of the **December 31, 2027** sub-384-bit ECC cutoff.

---

## 2. Regulatory Context: December 2026 Accelerated Timeline

On December 30, 2026, NIST overhauled its *Cryptographic Algorithm Transitions* portal, superseding SP 800-131A and NIST IR 8547 (October 2026) and publishing machine-readable **JSON and CSV** policy files.

| Algorithm Group | Previous (IR 8547, Oct 2026) | New Status (Effective Dec 30, 2026) | Hard Cutoff / Planned Disallowance |
| :--- | :--- | :--- | :--- |
| **DSA, FIPS 186-type FF DH/MQV, weak DH (e.g., IKE 22–24), pairing-based ECC** | Legacy / phased out | **Disallowed / Immediate mitigation** | Immediate |
| **ECC < 384 bits** (`P-224`, `P-256`, `Ed25519`, `K-233`, `B-233`, `K-283`, `B-283`) | Deprecated after 2030 | **Deprecated now** | **After Dec 31, 2027** (legacy verification / key recomputation only) |
| **RSA (≥ 2048-bit), safe-prime DH/MQV (≥ 2048-bit), ECC ≥ 384 bits** (`P-384`, `P-521`) | Deprecated after 2030 | Acceptable for now; **deprecated after Dec 31, 2028** | **After Dec 31, 2032** (planned) |

### Key Policy Milestones
* **Dec 2, 2026:** ODNI, ONCD, NSA, and CISA issue joint warning and NSA advisory `PP-26-4956` (*Immediate Actions to Push Toward Post-Quantum*), establishing a 6-step plan beginning with cryptographic inventorying.
* **Dec 31, 2026:** EU PQC roadmap milestone for cryptographic planning and inventorying arrives.
* **Jan 1, 2027:** NSA **CNSA 2.0** becomes required for new U.S. National Security System acquisitions under CNSSP 15.
* **Approved PQC Standards:** NIST reaffirmed **ML-KEM (FIPS 203)**, **ML-DSA (FIPS 204)**, and **SLH-DSA (FIPS 205)**.

---

## 3. Core Architecture: Why AST Over Regex

PQGate uses multi-language AST parsing (e.g., Tree-sitter) packaged as a single statically compiled binary (Rust or Go) with zero runtime dependencies.

| Capability | Regex / Text Search | AST-Based Scanning (PQGate) |
| :--- | :--- | :--- |
| **Comments & Docs** | Flags `// Do not use RSA-2048` as false positive | Ignores comment nodes; inspects only executable call expressions |
| **Indirect Hardcoding** | Misses `const k = "P-256"; ecdsa.New(k)` | Resolves local identifiers and constants passed into crypto APIs |
| **Import Context** | Confuses custom wrappers with standard crypto | Verifies exact package imports (`crypto/rsa`, `javax.crypto.Cipher`) |
| **Hybrid Detection** | Flags hybrid implementations indiscriminately | Detects surrounding context to allow `ML-KEM` / dual-signature hybrids |
| **Auto-Remediation** | Fragile find-and-replace risks corrupting syntax | Maps exact byte offsets so `pqgate unpin` safely refactors calls |

### Product Adaptations for the Dec 2026 Ruleset
1. **Promote Sub-384-Bit Curves to Blocking Severity:** Flag standalone `P-256`, `Ed25519`, `ES256`, `EdDSA`, DSA, IKE groups 22–24, and pairing-based libraries as default CI failures—ahead of `RSA-2048` and `P-384`.
2. **Dynamic Policy Feed (`pqgate sync`):** Do not hardcode deprecation dates in the binary. Ingest NIST's official JSON/CSV policy files via versioned flags (e.g., `--policy nist-2026-12-30`).
3. **Avoid Naive Auto-Fixes in `pqgate unpin`:** Do not blindly rewrite `P-256` to `P-384` (since `P-384` deprecates after Dec 31, 2028). Refactor hardcoded calls into crypto-agile provider interfaces pointing toward `ML-KEM` and `ML-DSA`.

---

## 4. Packaging & Supply-Chain Trust

* **Cross-Platform Static Binaries:** Use **GoReleaser** or **cargo-dist** for Linux, macOS, and Windows (`amd64` / `arm64`) with zero runtime overhead.
* **Verifiable Provenance:** Attach SHA-256 checksums, keyless **Sigstore Cosign** signatures, **Syft** SBOMs, and GitHub build attestations (`gh attestation verify`).
* **Native SARIF Output (`--format sarif`):** Surface findings directly as inline PR annotations in GitHub Code Scanning.
* **CycloneDX CBOM Export (`--format cbom`):** Output machine-readable Cryptography Bills of Materials for compliance and PQC inventory tracking.
* **Baseline / Ratchet Mode (`--baseline`):** Snapshot existing legacy crypto into a committed lockfile so CI fails *only* on newly introduced hardcoded lock-ins.

---

## 5. Distribution Channels

| Channel | Target Workflow | Implementation Details |
| :--- | :--- | :--- |
| **GitHub Marketplace** | PR Checks & Code Scanning | Composite `action.yml` downloading the precompiled binary and piping `.sarif` output to `github/codeql-action/upload-sarif`. |
| **GitLab CI/CD Catalog** | Merge Request Widgets | Reusable CI/CD component (`include: component:`) exporting GitLab SAST JSON (`artifacts: reports: sast:`). |
| **Pre-Commit & Package Managers** | Local Developer Loop | Official `.pre-commit-hooks.yaml`, Homebrew (`brew tap`), `cargo`/`go install`, Winget, and Scoop. |
| **Minimal Container Images** | Air-Gapped & Self-Hosted CI | Multi-arch `scratch` or `distroless` images on `ghcr.io` and Docker Hub. |

---

## 6. Branding & GitHub Marketplace Listing

### Namespace Reservation
* **GitHub Org & Action:** `pqgate/pqgate` and `pqgate/action` (`uses: pqgate/action@v1`)
* **CLI Subcommand:** Keep `unpin` as the auto-remediation verb (`pqgate unpin <file>`)
* **Domains & Registries:** `pqgate.dev` (or `.io`), `ghcr.io/pqgate`, `pqgate/homebrew-tap`, `crates.io` / `pkg.go.dev`

### Marketplace Copy
* **Title:** `PQGate — Post-Quantum & Crypto-Agility Gate`
* **Short Description:** *Stop hardcoded P-256, Ed25519, DSA, weak DH, and legacy ciphers in PRs. Syncs with NIST's Dec 2026 accelerated timelines (Dec 2027 sub-384-bit ECC cutoff), exports SARIF & CycloneDX CBOMs, and aligns with NSA PP-26-4956 inventory mandates.*

---

## 7. Open-Core Business Model & Launch Playbook

### Open-Core Split
* **Open-Source Core (Bottom-Up Adoption):** CLI scanner, AST ruleset, baseline lockfile, pre-commit hook, and single-repo GitHub/GitLab integrations (Apache-2.0 or MIT).
* **Commercial Layer (Top-Down Monetization):** Multi-repo CBOM aggregation, automatic policy-date drift tracking when NIST updates timelines, centralized policy-as-code, SSO/RBAC, audit logs, and automated PR remediation.

### Launch Tactics
1. **Top 500 Open-Source Repo Benchmark (*Show HN*):** Scan the top 500 GitHub repos for standalone `P-256`, `Ed25519`, `ES256`, and `EdDSA` lock-ins and publish a pragmatic report alongside sub-100ms monorepo scan benchmarks.
2. **Stack-Specific Migration Playbooks:** Publish guides targeting high-intent searches (e.g., replacing hardcoded RSA/ECC key generation with crypto-agile provider interfaces in Go, Java, Python, and TypeScript).
3. **Avoid Naming Traps:** Stay clear of `CryptoLock`/`CipherLock` (reads like ransomware), `PQScan` (fragmented), and vague `Crypto*` prefixes (competes with Web3/blockchain tools).