//! Keep source text that can execute, and drop comments so a note such as
//! `// Do not use RSA-2048` is not a finding. Strings stay, because algorithm
//! names usually sit in literals. Languages with a Tree-sitter grammar use
//! [`crate::ast`] instead; this remains the fallback for config files.

pub fn code_lines(path: &str, text: &str) -> Vec<(usize, String)> {
    let kind = language(path);
    let stripped = strip_comments(text, kind);
    stripped
        .lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.to_string()))
        .collect()
}

#[derive(Clone, Copy)]
enum Language {
    Hash,
    Slash,
    Xml,
    Mixed,
}

fn language(path: &str) -> Language {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".py")
        || lower.ends_with(".sh")
        || lower.ends_with(".rb")
        || lower.ends_with(".yml")
        || lower.ends_with(".yaml")
        || lower.ends_with(".toml")
        || lower.ends_with(".conf")
        || lower.ends_with(".cnf")
        || lower.ends_with(".ini")
        || lower.ends_with(".properties")
        || lower.ends_with(".tf")
    {
        Language::Hash
    } else if lower.ends_with(".xml") {
        Language::Xml
    } else if lower.ends_with(".json") {
        Language::Mixed
    } else {
        Language::Slash
    }
}

fn strip_comments(text: &str, language: Language) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let mut quote: Option<char> = None;
    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = quote {
            out.push(ch);
            if ch == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if ch == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if ch == '"' || ch == '\'' || (ch == '`' && matches!(language, Language::Slash)) {
            quote = Some(ch);
            out.push(ch);
            i += 1;
            continue;
        }
        match language {
            Language::Hash if ch == '#' => {
                i = skip_line(&chars, i, &mut out);
            }
            Language::Slash if ch == '/' && chars.get(i + 1) == Some(&'/') => {
                i = skip_line(&chars, i, &mut out);
            }
            Language::Slash if ch == '/' && chars.get(i + 1) == Some(&'*') => {
                i = skip_block(&chars, i + 2, &mut out);
            }
            Language::Xml if starts_with(&chars, i, "<!--") => {
                i = skip_until(&chars, i + 4, "-->", &mut out);
            }
            Language::Mixed if ch == '/' && chars.get(i + 1) == Some(&'/') => {
                i = skip_line(&chars, i, &mut out);
            }
            _ => {
                out.push(ch);
                i += 1;
            }
        }
    }
    out
}

fn skip_line(chars: &[char], mut i: usize, out: &mut String) -> usize {
    while i < chars.len() && chars[i] != '\n' {
        i += 1;
    }
    if i < chars.len() {
        out.push('\n');
        i += 1;
    }
    i
}

fn skip_block(chars: &[char], mut i: usize, out: &mut String) -> usize {
    while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
        if chars[i] == '\n' {
            out.push('\n');
        }
        i += 1;
    }
    if i + 1 < chars.len() {
        i + 2
    } else {
        chars.len()
    }
}

fn skip_until(chars: &[char], mut i: usize, end: &str, out: &mut String) -> usize {
    let end: Vec<char> = end.chars().collect();
    while i < chars.len() {
        if chars[i] == '\n' {
            out.push('\n');
        }
        if starts_with(chars, i, &end.iter().collect::<String>()) {
            return i + end.len();
        }
        i += 1;
    }
    chars.len()
}

fn starts_with(chars: &[char], i: usize, needle: &str) -> bool {
    needle
        .chars()
        .enumerate()
        .all(|(offset, ch)| chars.get(i + offset) == Some(&ch))
}
