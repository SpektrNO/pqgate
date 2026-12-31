//! Parse source into a syntax tree and keep only executable text.
//!
//! Comments and documentation strings are blanked so a note such as
//! `// Do not use RSA-2048` is not a finding. Same-file string constants are
//! collected so a later call like `ecdsa.New(k)` can be matched against the
//! resolved value. Languages without a grammar fall back to comment stripping.

use crate::extract;
use tree_sitter::{Language, Node, Parser, Tree};

/// Executable lines, plus resolved call sites that only become visible after
/// substituting a constant.
pub struct ScanText {
    pub lines: Vec<(usize, String)>,
    pub resolved_calls: Vec<(usize, String)>,
}

pub fn scan_text(path: &str, text: &str) -> ScanText {
    match parse(path, text) {
        Some((language, tree)) => {
            let ignored = ignored_ranges(language, tree.root_node(), text);
            let blanked = blank_ranges(text, &ignored);
            let lines = blanked
                .lines()
                .enumerate()
                .map(|(index, line)| (index + 1, line.to_string()))
                .collect();
            let resolved_calls = resolved_calls(tree.root_node(), text.as_bytes(), &ignored);
            ScanText {
                lines,
                resolved_calls,
            }
        }
        None => ScanText {
            lines: extract::code_lines(path, text),
            resolved_calls: Vec::new(),
        },
    }
}

#[derive(Clone, Copy)]
enum Grammar {
    Python,
    Go,
    Rust,
    JavaScript,
    TypeScript,
    Tsx,
    Java,
    C,
    Cpp,
    Json,
    Bash,
}

fn grammar_for(path: &str) -> Option<Grammar> {
    let lower = path.to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map(|(_, ext)| ext)?;
    Some(match ext {
        "py" => Grammar::Python,
        "go" => Grammar::Go,
        "rs" => Grammar::Rust,
        "js" | "jsx" => Grammar::JavaScript,
        "ts" => Grammar::TypeScript,
        "tsx" => Grammar::Tsx,
        "java" => Grammar::Java,
        "c" | "h" => Grammar::C,
        "cc" | "cpp" | "hpp" | "hh" => Grammar::Cpp,
        "json" => Grammar::Json,
        "sh" => Grammar::Bash,
        _ => return None,
    })
}

fn language(grammar: Grammar) -> Language {
    match grammar {
        Grammar::Python => tree_sitter_python::LANGUAGE.into(),
        Grammar::Go => tree_sitter_go::LANGUAGE.into(),
        Grammar::Rust => tree_sitter_rust::LANGUAGE.into(),
        Grammar::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        Grammar::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        Grammar::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Grammar::Java => tree_sitter_java::LANGUAGE.into(),
        Grammar::C => tree_sitter_c::LANGUAGE.into(),
        Grammar::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        Grammar::Json => tree_sitter_json::LANGUAGE.into(),
        Grammar::Bash => tree_sitter_bash::LANGUAGE.into(),
    }
}

fn parse(path: &str, text: &str) -> Option<(Grammar, Tree)> {
    let grammar = grammar_for(path)?;
    let mut parser = Parser::new();
    parser.set_language(&language(grammar)).ok()?;
    let tree = parser.parse(text, None)?;
    Some((grammar, tree))
}

fn ignored_ranges(grammar: Grammar, root: Node, text: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    collect_comments(root, &mut ranges);
    if matches!(grammar, Grammar::Python) {
        collect_python_docs(root, text.as_bytes(), &mut ranges);
    }
    ranges.sort_unstable();
    ranges
}

fn collect_comments(node: Node, ranges: &mut Vec<(usize, usize)>) {
    if is_comment(node.kind()) {
        ranges.push((node.start_byte(), node.end_byte()));
        return;
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_comments(child, ranges);
    }
}

fn is_comment(kind: &str) -> bool {
    kind == "comment"
        || kind == "line_comment"
        || kind == "block_comment"
        || kind.ends_with("_comment")
}

fn collect_python_docs(node: Node, source: &[u8], ranges: &mut Vec<(usize, usize)>) {
    if matches!(
        node.kind(),
        "module" | "function_definition" | "async_function_definition" | "class_definition"
    ) {
        if let Some(doc) = python_docstring(node, source) {
            ranges.push((doc.start_byte(), doc.end_byte()));
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_python_docs(child, source, ranges);
    }
}

fn python_docstring<'tree>(node: Node<'tree>, _source: &[u8]) -> Option<Node<'tree>> {
    let body = if node.kind() == "module" {
        node
    } else {
        node.child_by_field_name("body")?
    };
    let mut cursor = body.walk();
    for child in body.named_children(&mut cursor) {
        if is_comment(child.kind()) {
            continue;
        }
        if child.kind() != "expression_statement" {
            return None;
        }
        let mut inner = child.walk();
        for part in child.named_children(&mut inner) {
            if part.kind() == "string" || part.kind() == "concatenated_string" {
                return Some(part);
            }
        }
        return None;
    }
    None
}

fn blank_ranges(text: &str, ranges: &[(usize, usize)]) -> String {
    let mut bytes = text.as_bytes().to_vec();
    for &(start, end) in ranges {
        let end = end.min(bytes.len());
        let start = start.min(end);
        for byte in &mut bytes[start..end] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| text.to_string())
}

fn resolved_calls(root: Node, source: &[u8], ignored: &[(usize, usize)]) -> Vec<(usize, String)> {
    let mut bindings = Vec::new();
    collect_bindings(root, source, ignored, &mut bindings);
    bindings.sort_by_key(|binding| binding.at);
    let mut calls = Vec::new();
    collect_calls(root, source, ignored, &bindings, &mut calls);
    calls
}

struct Binding {
    at: usize,
    name: String,
    value: String,
}

fn collect_bindings(node: Node, source: &[u8], ignored: &[(usize, usize)], out: &mut Vec<Binding>) {
    if covered(node.start_byte(), node.end_byte(), ignored) {
        return;
    }
    if is_binding(node.kind()) {
        if let Some(binding) = binding_from(node, source) {
            out.push(binding);
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_bindings(child, source, ignored, out);
    }
}

fn is_binding(kind: &str) -> bool {
    matches!(
        kind,
        "assignment"
            | "assignment_expression"
            | "assignment_statement"
            | "short_var_declaration"
            | "const_spec"
            | "var_spec"
            | "variable_declarator"
            | "const_item"
            | "static_item"
            | "let_declaration"
            | "init_declarator"
    )
}

fn binding_from(node: Node, source: &[u8]) -> Option<Binding> {
    let name_node = node
        .child_by_field_name("left")
        .or_else(|| node.child_by_field_name("name"))
        .or_else(|| node.child_by_field_name("pattern"))
        .or_else(|| first_identifier(node))?;
    let name = identifier_name(name_node, source)?;
    let value_node = node
        .child_by_field_name("right")
        .or_else(|| node.child_by_field_name("value"))
        .or_else(|| last_named_child(node))?;
    let value = string_value(value_node, source)?;
    Some(Binding {
        at: node.start_byte(),
        name,
        value,
    })
}

fn first_identifier(node: Node) -> Option<Node> {
    if is_identifier(node.kind()) {
        return Some(node);
    }
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if let Some(found) = first_identifier(child) {
            return Some(found);
        }
    }
    None
}

fn last_named_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    if !cursor.goto_last_child() {
        return None;
    }
    loop {
        let child = cursor.node();
        if child.is_named() {
            return Some(child);
        }
        if !cursor.goto_previous_sibling() {
            return None;
        }
    }
}

fn is_identifier(kind: &str) -> bool {
    matches!(
        kind,
        "identifier" | "type_identifier" | "field_identifier" | "property_identifier"
    )
}

fn identifier_name(node: Node, source: &[u8]) -> Option<String> {
    if is_identifier(node.kind()) {
        return node.utf8_text(source).ok().map(str::to_string);
    }
    first_identifier(node).and_then(|found| found.utf8_text(source).ok().map(str::to_string))
}

fn string_value(node: Node, source: &[u8]) -> Option<String> {
    if is_string(node.kind()) {
        let raw = node.utf8_text(source).ok()?;
        return Some(unquote(raw));
    }
    let mut cursor = node.walk();
    let mut parts = Vec::new();
    for child in node.named_children(&mut cursor) {
        if let Some(part) = string_value(child, source) {
            parts.push(part);
        }
    }
    if parts.is_empty() {
        None
    } else if parts.len() == 1 {
        Some(parts.remove(0))
    } else {
        Some(parts.concat())
    }
}

fn is_string(kind: &str) -> bool {
    kind == "string"
        || kind == "interpreted_string_literal"
        || kind == "raw_string_literal"
        || kind == "string_literal"
        || kind == "raw_string"
        || kind.ends_with("string_literal")
        || kind == "encapsed_string"
}

fn unquote(raw: &str) -> String {
    let trimmed = raw.trim();
    let trimmed = trimmed
        .strip_prefix('r')
        .or_else(|| trimmed.strip_prefix('b'))
        .or_else(|| trimmed.strip_prefix('f'))
        .unwrap_or(trimmed);
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 6
        && ((trimmed.starts_with("\"\"\"") && trimmed.ends_with("\"\"\""))
            || (trimmed.starts_with("'''") && trimmed.ends_with("'''")))
    {
        return trimmed[3..trimmed.len() - 3].to_string();
    }
    if trimmed.len() >= 2 {
        let start = trimmed.chars().next().unwrap();
        let end = trimmed.chars().last().unwrap();
        if (start == '"' && end == '"')
            || (start == '\'' && end == '\'')
            || (start == '`' && end == '`')
        {
            return trimmed[1..trimmed.len() - 1].to_string();
        }
    }
    trimmed.to_string()
}

fn collect_calls(
    node: Node,
    source: &[u8],
    ignored: &[(usize, usize)],
    bindings: &[Binding],
    out: &mut Vec<(usize, String)>,
) {
    if covered(node.start_byte(), node.end_byte(), ignored) {
        return;
    }
    if is_call(node.kind()) {
        if let Some(resolved) = substitute_call(node, source, bindings) {
            out.push((node.start_position().row + 1, resolved));
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_calls(child, source, ignored, bindings, out);
    }
}

fn is_call(kind: &str) -> bool {
    matches!(
        kind,
        "call"
            | "call_expression"
            | "method_invocation"
            | "new_expression"
            | "invocation_expression"
    )
}

fn substitute_call(node: Node, source: &[u8], bindings: &[Binding]) -> Option<String> {
    let start = node.start_byte();
    let end = node.end_byte();
    let original = node.utf8_text(source).ok()?;
    let mut replacements = Vec::new();
    collect_replacements(node, source, bindings, node.start_byte(), &mut replacements);
    if replacements.is_empty() {
        return None;
    }
    replacements.sort_by_key(|item| item.0);
    let mut out = String::new();
    let mut cursor = start;
    for (from, to, value) in replacements {
        if from < cursor || to > end {
            continue;
        }
        out.push_str(std::str::from_utf8(&source[cursor..from]).ok()?);
        out.push('"');
        out.push_str(&value);
        out.push('"');
        cursor = to;
    }
    out.push_str(std::str::from_utf8(&source[cursor..end]).ok()?);
    if out == original {
        None
    } else {
        Some(out)
    }
}

fn collect_replacements(
    node: Node,
    source: &[u8],
    bindings: &[Binding],
    call_start: usize,
    out: &mut Vec<(usize, usize, String)>,
) {
    if is_identifier(node.kind()) && node.start_byte() != call_start {
        if let Ok(name) = node.utf8_text(source) {
            if let Some(value) = resolve(name, node.start_byte(), bindings) {
                out.push((node.start_byte(), node.end_byte(), value));
                return;
            }
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_replacements(child, source, bindings, call_start, out);
    }
}

fn resolve(name: &str, at: usize, bindings: &[Binding]) -> Option<String> {
    bindings
        .iter()
        .rev()
        .find(|binding| binding.name == name && binding.at < at)
        .map(|binding| binding.value.clone())
}

fn covered(start: usize, end: usize, ranges: &[(usize, usize)]) -> bool {
    ranges
        .iter()
        .any(|&(left, right)| start >= left && end <= right)
}
