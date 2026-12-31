// Spec for the policy-driven scanner, gate, and CLI.

use pqgate::{
    load_baseline, new_blocked, scan_paths, write_baseline, Agility, Hndl, Policy, PolicyStatus,
    RankLabel, Role,
};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Scratch {
    path: PathBuf,
}

impl Scratch {
    fn new(label: &str) -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("pqgate-{label}-{n}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn write(root: &Path, name: &str, text: &str) {
    let path = root.join(name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, text).unwrap();
}

fn scan(root: &Path, shelf_years: Option<i64>) -> Vec<pqgate::Finding> {
    scan_paths(&[root.to_path_buf()], shelf_years, &[]).unwrap()
}

#[test]
fn hybrid_kem_is_not_also_classical_x25519() {
    let dir = Scratch::new("hybrid");
    write(&dir.path, "tls.go", "group := \"X25519MLKEM768\"\n");
    let findings = scan(&dir.path, None);
    assert_eq!(
        findings
            .iter()
            .map(|item| item.rule_id.as_str())
            .collect::<Vec<_>>(),
        ["hybrid-kem"]
    );
    assert_eq!(findings[0].hndl, Hndl::Resistant);
    assert_eq!(findings[0].rank_label, RankLabel::Ok);
    assert!(!findings[0].blocked);
}

#[test]
fn ed25519_is_deprecated_and_blocked() {
    let dir = Scratch::new("sign");
    write(
        &dir.path,
        "sign.py",
        "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n",
    );
    let findings = scan(&dir.path, None);
    assert_eq!(findings[0].role, Role::Signature);
    assert_eq!(findings[0].hndl, Hndl::None);
    assert_eq!(findings[0].policy_status, PolicyStatus::Deprecated);
    assert!(findings[0].blocked);
    assert_eq!(findings[0].rank_label, RankLabel::High);
}

#[test]
fn comments_are_not_findings() {
    let dir = Scratch::new("comment");
    write(
        &dir.path,
        "note.py",
        "# Do not use Ed25519 or RSA-2048 here\nprint('ok')\n",
    );
    assert!(scan(&dir.path, None).is_empty());
}

#[test]
fn python_docstring_is_not_a_finding() {
    let dir = Scratch::new("doc");
    write(
        &dir.path,
        "docs.py",
        "\"\"\"Use Ed25519 and RSA-2048 only in this note.\"\"\"\nprint('ok')\n",
    );
    assert!(scan(&dir.path, None).is_empty());
}

#[test]
fn go_block_comment_is_not_a_finding() {
    let dir = Scratch::new("gocomment");
    write(
        &dir.path,
        "note.go",
        "package note\n\n/* Do not use Ed25519 here */\nfunc ok() {}\n",
    );
    assert!(scan(&dir.path, None).is_empty());
}

#[test]
fn constant_passed_into_a_call_is_found_at_the_call() {
    let dir = Scratch::new("const");
    write(
        &dir.path,
        "sign.go",
        "package sign\n\nconst k = \"P-256\"\n\nfunc use() {\n\tecdsa.New(k)\n}\n",
    );
    let findings = scan(&dir.path, None);
    assert!(findings.iter().any(|item| item.rule_id == "ecdsa-p256"));
    assert!(findings.iter().any(|item| item.rule_id == "ecdsa-p256"
        && item.line == 6
        && item.matched.contains("P-256")));
}

#[test]
fn pinned_rsa_suite_is_critical() {
    let dir = Scratch::new("rsa");
    write(
        &dir.path,
        "nginx.conf",
        "ssl_ciphers TLS_RSA_WITH_AES_128_CBC_SHA;\n",
    );
    let findings = scan(&dir.path, None);
    assert_eq!(findings[0].rule_id, "tls-rsa-key-transport");
    assert_eq!(findings[0].rank_label, RankLabel::Critical);
    assert_eq!(findings[0].agility, Agility::Legacy);
}

#[test]
fn gate_blocks_only_new_policy_failures() {
    let dir = Scratch::new("gate");
    let repo = dir.path.join("repo");
    write(
        &repo,
        "old.py",
        "ctx.set_ciphers(\"ECDHE-RSA-AES128-GCM-SHA256\")\n",
    );
    let baseline = dir.path.join("baseline.json");
    let existing = scan(&repo, None);
    write_baseline(&baseline, &existing, false).unwrap();
    let known = load_baseline(&baseline).unwrap();
    assert!(new_blocked(&existing, &known, false).is_empty());

    write(&repo, "new.py", "cipher = 'TLS_RSA_WITH_AES_128_CBC_SHA'\n");
    let scanned = scan(&repo, None);
    let fresh = new_blocked(&scanned, &known, false);
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh[0].path, "new.py");
}

#[test]
fn strict_mode_also_blocks_new_high_harvest_findings() {
    let dir = Scratch::new("strict");
    write(
        &dir.path,
        "relay.py",
        "ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n",
    );
    let findings = scan(&dir.path, Some(15));
    let baseline = dir.path.join("baseline.json");
    write_baseline(&baseline, &[], false).unwrap();
    let known = load_baseline(&baseline).unwrap();
    assert!(new_blocked(&findings, &known, false).is_empty());
    assert_eq!(new_blocked(&findings, &known, true).len(), 1);
}

#[test]
fn aes_gcm_does_not_count_as_its_own_harvest_risk() {
    let dir = Scratch::new("gcm");
    write(&dir.path, "box.py", "AES-256-GCM\n");
    let findings = scan(&dir.path, Some(20));
    assert_eq!(findings[0].hndl, Hndl::FollowsKeyEstablishment);
    assert_eq!(findings[0].rank_label, RankLabel::Info);
}

#[test]
fn unnamed_tls_is_a_harvest_candidate() {
    let dir = Scratch::new("tls");
    write(
        &dir.path,
        "relay.py",
        "ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n\
         schemes = {\"ws\", \"wss\"}\n\
         url = \"wss://prod.example/ws\"\n",
    );
    let findings = scan(&dir.path, Some(15));
    assert_eq!(
        findings
            .iter()
            .map(|item| item.rule_id.as_str())
            .collect::<Vec<_>>(),
        ["default-tls", "default-tls", "default-tls"]
    );
    let matches: std::collections::HashSet<_> =
        findings.iter().map(|item| item.matched.as_str()).collect();
    assert_eq!(
        matches,
        [
            "ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)",
            "\"wss\"",
            "wss://"
        ]
        .into_iter()
        .collect()
    );
    assert!(findings
        .iter()
        .all(|item| item.rank_label == RankLabel::High));
    assert!(findings
        .iter()
        .all(|item| item.agility == Agility::Negotiated));
}

#[test]
fn nginx_tls13_is_unnamed_and_older_protocols_are_a_pin() {
    let dir = Scratch::new("nginx");
    write(
        &dir.path,
        "open.conf",
        "ssl_protocols TLSv1.2 TLSv1.3;\n# ssl_certificate /app/server.pem;\n",
    );
    write(
        &dir.path,
        "closed.conf",
        "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n",
    );
    let findings = scan(&dir.path, None);
    let open: Vec<_> = findings
        .iter()
        .filter(|item| item.path == "open.conf")
        .collect();
    let closed: Vec<_> = findings
        .iter()
        .filter(|item| item.path == "closed.conf")
        .collect();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].rule_id, "default-tls");
    assert_eq!(open[0].agility, Agility::Negotiated);
    assert_eq!(closed.len(), 1);
    assert_eq!(closed[0].rule_id, "tls-version-pin");
    assert_eq!(closed[0].agility, Agility::Hardcoded);
}

#[test]
fn skips_virtualenv_and_rust_target() {
    let dir = Scratch::new("skip");
    write(&dir.path, ".venv/lib/thing.py", "Ed25519\n");
    write(&dir.path, "target/debug/build/thing.rs", "RC4\n");
    write(&dir.path, "app.py", "ML-DSA-65\n");
    let findings = scan(&dir.path, None);
    assert_eq!(
        findings
            .iter()
            .map(|item| item.path.as_str())
            .collect::<Vec<_>>(),
        ["app.py"]
    );
}

#[test]
fn sample_fixture_reports_a_pin_and_a_hybrid() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/sample");
    let findings = scan(&root, Some(15));
    let ids: Vec<_> = findings.iter().map(|item| item.rule_id.as_str()).collect();
    assert!(ids.contains(&"hybrid-kem"));
    assert!(ids.contains(&"set-ciphers-literal"));
    assert!(ids.contains(&"ed25519"));
}

#[test]
fn later_as_of_disallows_ed25519() {
    let dir = Scratch::new("asof");
    write(&dir.path, "sign.py", "Ed25519\n");
    let policy = Policy::bundled("2028-01-01").unwrap();
    let findings =
        pqgate::scan_with_policy(std::slice::from_ref(&dir.path), None, &[], &policy).unwrap();
    assert_eq!(findings[0].policy_status, PolicyStatus::Disallowed);
    assert_eq!(findings[0].rank_label, RankLabel::Critical);
}

#[test]
fn gate_cli_accepts_inventory_and_rejects_a_new_legacy_cipher() {
    let dir = Scratch::new("cli");
    write(&dir.path, "old.py", "agree = 'ML-KEM-768'\n");
    let baseline = dir.path.join("baseline.json");
    let bin = env!("CARGO_BIN_EXE_pqgate");
    let recorded = Command::new(bin)
        .arg("baseline")
        .arg(&dir.path)
        .arg("-o")
        .arg(&baseline)
        .output()
        .unwrap();
    assert!(
        recorded.status.success(),
        "{}",
        String::from_utf8_lossy(&recorded.stderr)
    );
    let recorded_text = String::from_utf8_lossy(&recorded.stdout);
    assert!(recorded_text.contains("wrote 0 blocked fingerprints"));

    let clean = Command::new(bin)
        .arg("gate")
        .arg(&dir.path)
        .arg("--baseline")
        .arg(&baseline)
        .output()
        .unwrap();
    assert!(
        clean.status.success(),
        "{}",
        String::from_utf8_lossy(&clean.stderr)
    );
    assert!(String::from_utf8_lossy(&clean.stdout).contains("gate ok"));

    write(&dir.path, "new.py", "cipher = 'RC4'\n");
    let blocked = Command::new(bin)
        .arg("gate")
        .arg(&dir.path)
        .arg("--baseline")
        .arg(&baseline)
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(1));
    let blocked_text = String::from_utf8_lossy(&blocked.stdout);
    assert!(blocked_text.contains("gate failed: 1 new blocked configuration(s)"));
    assert!(blocked_text.contains("new.py:1 RC4"));
}

#[test]
fn sync_from_local_catalog_writes_policy() {
    let dir = Scratch::new("sync");
    let catalog = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("policy/nist/crypto-status.json");
    let output = dir.path.join("policy-out");
    let message = pqgate::sync_policy(Some(catalog.to_str().unwrap()), &output).unwrap();
    assert!(message.contains("synced"));
    assert!(output.join("policy.json").is_file());
    assert!(output.join("crypto-status.json").is_file());
}
