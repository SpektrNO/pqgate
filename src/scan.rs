//! Walk source trees and record cryptographic findings.
//!
//! Skip missing paths, directories named in [`SKIP_DIRS`], symlinks, the
//! baseline and policy filenames, files that are not a source suffix, and
//! files larger than [`MAX_BYTES`]. Unreadable and non-UTF-8 files produce no
//! findings. Programming languages are parsed with Tree-sitter so comments and
//! documentation strings are ignored, and a constant passed into a call is
//! matched at the call. Config files keep comment-stripped line matching. On a
//! line, drop a match that sits entirely inside a longer match. Count repeated
//! rule-id and match-text pairs in one file from 0. Rank each finding. Sort by
//! rank, then root, path, and line.

use crate::ast::scan_text;
use crate::model::Finding;
use crate::policy::Policy;
use crate::rank::rank;
use crate::rules::{compile_rules, rule_status, Rule};
use std::fs;
use std::path::{Path, PathBuf};

const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".run",
    "dist",
    "build",
    ".tox",
    "site-packages",
    "target",
    ".pqgate",
];

const SOURCE_SUFFIXES: &[&str] = &[
    "py",
    "go",
    "java",
    "kt",
    "js",
    "jsx",
    "ts",
    "tsx",
    "rs",
    "c",
    "h",
    "cc",
    "cpp",
    "cs",
    "rb",
    "php",
    "swift",
    "tf",
    "yml",
    "yaml",
    "json",
    "toml",
    "conf",
    "cnf",
    "ini",
    "properties",
    "gradle",
    "xml",
    "sh",
];

const MAX_BYTES: u64 = 1_000_000;

const SKIP_FILES: &[&str] = &[
    "pqgate-baseline.json",
    "crypto-shelf-baseline.json",
    "pqgate-policy.json",
];

pub fn scan_paths(
    paths: &[PathBuf],
    shelf_years: Option<i64>,
    skip: &[PathBuf],
) -> Result<Vec<Finding>, crate::error::Error> {
    let policy = Policy::load(None, &crate::policy::today())?;
    scan_with_policy(paths, shelf_years, skip, &policy)
}

pub fn scan_with_policy(
    paths: &[PathBuf],
    shelf_years: Option<i64>,
    skip: &[PathBuf],
    policy: &Policy,
) -> Result<Vec<Finding>, crate::error::Error> {
    let rules = compile_rules(policy)?;
    let skipped: Vec<PathBuf> = skip
        .iter()
        .filter_map(|path| path.canonicalize().ok())
        .collect();
    let mut findings = Vec::new();
    for raw in paths {
        let Ok(root) = raw.canonicalize() else {
            continue;
        };
        if root.is_file() {
            if skipped.iter().any(|item| item == &root) {
                continue;
            }
            if is_source(&root) && file_small_enough(&root) {
                let parent = root.parent().unwrap_or(Path::new("."));
                findings.extend(scan_file(&root, parent, shelf_years, policy, &rules));
            }
            continue;
        }
        if !root.is_dir() {
            continue;
        }
        walk(
            &root,
            &root,
            shelf_years,
            policy,
            &rules,
            &skipped,
            &mut findings,
        );
    }
    findings.sort_by(|left, right| {
        left.rank
            .cmp(&right.rank)
            .then(left.root.cmp(&right.root))
            .then(left.path.cmp(&right.path))
            .then(left.line.cmp(&right.line))
    });
    Ok(findings)
}

fn walk(
    dir: &Path,
    root: &Path,
    shelf_years: Option<i64>,
    policy: &Policy,
    rules: &[Rule],
    skipped: &[PathBuf],
    findings: &mut Vec<Finding>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| SKIP_DIRS.contains(&name))
            {
                continue;
            }
            walk(&path, root, shelf_years, policy, rules, skipped, findings);
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| SKIP_FILES.contains(&name))
        {
            continue;
        }
        if path
            .canonicalize()
            .ok()
            .is_some_and(|resolved| skipped.iter().any(|item| item == &resolved))
        {
            continue;
        }
        if !is_source(&path) || meta.len() > MAX_BYTES {
            continue;
        }
        findings.extend(scan_file(&path, root, shelf_years, policy, rules));
    }
}

fn scan_file(
    path: &Path,
    root: &Path,
    shelf_years: Option<i64>,
    policy: &Policy,
    rules: &[Rule],
) -> Vec<Finding> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let rel = rel(path, root);
    let ctx = FileScan {
        root,
        rel: &rel,
        shelf_years,
        policy,
    };
    let mut findings = Vec::new();
    let mut seen: Vec<(String, String, usize)> = Vec::new();
    let scanned = scan_text(&path.to_string_lossy(), &text);
    let mut already: Vec<(usize, String, String)> = Vec::new();
    for (lineno, line) in scanned.lines {
        for (_, _, rule, matched) in matches_on_line(&line, rules) {
            already.push((lineno, rule.id.clone(), matched.clone()));
            findings.push(make_finding(&ctx, lineno, rule, matched, &mut seen));
        }
    }
    for (lineno, call) in scanned.resolved_calls {
        for (_, _, rule, matched) in matches_on_line(&call, rules) {
            if already
                .iter()
                .any(|(line, id, text)| *line == lineno && id == &rule.id && text == &matched)
            {
                continue;
            }
            already.push((lineno, rule.id.clone(), matched.clone()));
            findings.push(make_finding(&ctx, lineno, rule, matched, &mut seen));
        }
    }
    findings
}

struct FileScan<'a> {
    root: &'a Path,
    rel: &'a str,
    shelf_years: Option<i64>,
    policy: &'a Policy,
}

fn make_finding(
    ctx: &FileScan<'_>,
    lineno: usize,
    rule: &Rule,
    matched: String,
    seen: &mut Vec<(String, String, usize)>,
) -> Finding {
    let nth = seen
        .iter()
        .find(|(id, text, _)| id == &rule.id && text == &matched)
        .map(|(_, _, count)| *count)
        .unwrap_or(0);
    if let Some(entry) = seen
        .iter_mut()
        .find(|(id, text, _)| id == &rule.id && text == &matched)
    {
        entry.2 += 1;
    } else {
        seen.push((rule.id.clone(), matched.clone(), 1));
    }
    let status = rule_status(ctx.policy, rule);
    let blocked = ctx.policy.blocks(&rule.spec, status, rule.agility);
    let (sort_key, label) = rank(rule, ctx.shelf_years, status, blocked);
    Finding {
        root: ctx.root.to_string_lossy().into_owned(),
        path: ctx.rel.to_string(),
        line: lineno,
        rule_id: rule.id.clone(),
        algorithm: rule.algorithm.clone(),
        role: rule.role,
        hndl: rule.hndl,
        agility: rule.agility,
        rank: sort_key,
        rank_label: label,
        summary: rule.summary.clone(),
        matched,
        occurrence: nth,
        policy_status: status,
        blocked,
    }
}

fn matches_on_line<'a>(line: &str, rules: &'a [Rule]) -> Vec<(usize, usize, &'a Rule, String)> {
    let mut found = Vec::new();
    for rule in rules {
        for matched in rule.pattern.find_iter(line).flatten() {
            found.push((
                matched.start(),
                matched.end(),
                rule,
                matched.as_str().to_string(),
            ));
        }
    }
    found.sort_by(|left, right| {
        left.0
            .cmp(&right.0)
            .then((right.1 - right.0).cmp(&(left.1 - left.0)))
    });
    let mut kept = Vec::new();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for (start, end, rule, text) in found {
        if spans
            .iter()
            .any(|(left, right)| start >= *left && end <= *right)
        {
            continue;
        }
        spans.push((start, end));
        kept.push((start, end, rule, text));
    }
    kept
}

fn is_source(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| SOURCE_SUFFIXES.contains(&ext.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

fn file_small_enough(path: &Path) -> bool {
    fs::metadata(path)
        .map(|meta| meta.len() <= MAX_BYTES)
        .unwrap_or(false)
}

fn rel(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}
