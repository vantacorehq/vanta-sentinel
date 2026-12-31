use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use serde::Serialize;
use std::{
    collections::HashMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
};
use walkdir::{DirEntry, WalkDir};

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub path: String,
    pub line: usize,
    pub detector: &'static str,
    pub message: String,
    pub weight: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub files_scanned: usize,
    pub lines_scanned: usize,
    pub bytes_scanned: u64,
    pub findings: Vec<Finding>,
    pub score: f64,
}

const EXTENSIONS: &[&str] = &[
    "rs", "py", "c", "h", "cc", "cpp", "cxx", "hh", "hpp", "hxx", "zig", "ts", "tsx", "mts", "cts",
    "js", "jsx", "mjs", "cjs", "go", "hs", "lhs", "java", "kt", "kts", "swift", "cs", "rb", "php",
    "sh", "bash", "lua", "scala", "asm", "s", "S", "cu", "cuh",
];
const EXCLUDED_DIRS: &[&str] = &[".git", "target", "node_modules", "vendor", "build", "dist"];
const MAX_SOURCE_BYTES: u64 = 8 * 1024 * 1024;

fn should_descend(entry: &DirEntry, configured_excludes: &[String]) -> bool {
    if !entry.file_type().is_dir() {
        return true;
    }
    entry.file_name().to_str().is_some_and(|name| {
        !EXCLUDED_DIRS.contains(&name)
            && !configured_excludes.iter().any(|excluded| excluded == name)
    })
}

pub fn scan_path(root: &Path) -> Result<ScanReport> {
    scan_path_with_excludes(root, &[])
}

pub fn scan_path_with_excludes(root: &Path, configured_excludes: &[String]) -> Result<ScanReport> {
    let mut paths = Vec::<PathBuf>::new();
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| should_descend(entry, configured_excludes))
    {
        let entry = entry.with_context(|| format!("walking source tree {}", root.display()))?;
        if !entry.file_type().is_file() {
            continue;
        }
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| configured_excludes.iter().any(|excluded| excluded == name))
        {
            continue;
        }
        if entry
            .path()
            .extension()
            .and_then(|value| value.to_str())
            .is_some_and(|extension| EXTENSIONS.contains(&extension))
        {
            let metadata = entry
                .metadata()
                .with_context(|| format!("stat {}", entry.path().display()))?;
            if metadata.len() > MAX_SOURCE_BYTES {
                bail!(
                    "source file {} exceeds {} byte scan limit",
                    entry.path().display(),
                    MAX_SOURCE_BYTES
                );
            }
            paths.push(entry.into_path());
        }
    }
    paths.sort();

    let results: Result<Vec<(usize, u64, Vec<Finding>)>> = paths
        .par_iter()
        .map(|path| {
            let file = fs::File::open(path)
                .with_context(|| format!("opening source file {}", path.display()))?;
            let mut source = String::new();
            file.take(MAX_SOURCE_BYTES + 1)
                .read_to_string(&mut source)
                .with_context(|| format!("reading source file {}", path.display()))?;
            if source.len() as u64 > MAX_SOURCE_BYTES {
                bail!(
                    "source file {} exceeds {} byte scan limit",
                    path.display(),
                    MAX_SOURCE_BYTES
                );
            }
            let bytes = source.len() as u64;
            Ok((source.lines().count(), bytes, scan_source(path, &source)))
        })
        .collect();

    let results = results?;
    let files_scanned = results.len();
    let total_lines: usize = results.iter().map(|(lines, _, _)| *lines).sum();
    let bytes_scanned = results.iter().map(|(_, bytes, _)| *bytes).sum();
    let mut findings: Vec<Finding> = results
        .into_iter()
        .flat_map(|(_, _, file_findings)| file_findings)
        .collect();
    findings.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then(left.line.cmp(&right.line))
            .then(left.detector.cmp(right.detector))
    });

    let weighted: f64 = findings.iter().map(|finding| finding.weight).sum();
    let denominator = (total_lines.max(1) as f64 / 100.0).max(1.0);
    let score = if findings.is_empty() {
        0.0
    } else {
        (weighted / denominator).clamp(0.0, 100.0)
    };
    Ok(ScanReport {
        files_scanned,
        lines_scanned: total_lines,
        bytes_scanned,
        findings,
        score,
    })
}

fn code_only(source: &str, extension: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut output = String::with_capacity(source.len());
    let mut index = 0;
    let mut quote: Option<char> = None;
    let mut triple = false;
    let mut raw_hashes: Option<usize> = None;
    let mut block_comment = false;
    let hash_comments = matches!(
        extension,
        "py" | "rb" | "sh" | "bash" | "yaml" | "yml" | "asm" | "s" | "S"
    );
    let haskell_comments = matches!(extension, "hs" | "lhs");
    while index < chars.len() {
        let current = chars[index];
        let next = chars.get(index + 1).copied();
        if let Some(hashes) = raw_hashes {
            let closes = current == '"'
                && (0..hashes).all(|offset| chars.get(index + 1 + offset) == Some(&'#'));
            if closes {
                for _ in 0..=hashes {
                    output.push(' ');
                }
                index += hashes + 1;
                raw_hashes = None;
            } else {
                output.push(if current == '\n' { '\n' } else { ' ' });
                index += 1;
            }
            continue;
        }
        if block_comment {
            if current == '*' && next == Some('/') {
                output.push(' ');
                output.push(' ');
                index += 2;
                block_comment = false;
            } else {
                output.push(if current == '\n' { '\n' } else { ' ' });
                index += 1;
            }
            continue;
        }
        if let Some(delimiter) = quote {
            if triple
                && current == delimiter
                && chars.get(index + 1) == Some(&delimiter)
                && chars.get(index + 2) == Some(&delimiter)
            {
                output.push_str("   ");
                index += 3;
                quote = None;
                triple = false;
            } else if !triple && current == '\\' {
                output.push(' ');
                if index + 1 < chars.len() {
                    output.push(if chars[index + 1] == '\n' { '\n' } else { ' ' });
                }
                index += 2;
            } else if !triple && current == delimiter {
                output.push(' ');
                index += 1;
                quote = None;
            } else {
                output.push(if current == '\n' { '\n' } else { ' ' });
                index += 1;
            }
            continue;
        }
        if current == '/' && next == Some('*') {
            output.push_str("  ");
            index += 2;
            block_comment = true;
            continue;
        }
        if (current == '/' && next == Some('/'))
            || (hash_comments && current == '#')
            || (haskell_comments && current == '-' && next == Some('-'))
        {
            while index < chars.len() && chars[index] != '\n' {
                output.push(' ');
                index += 1;
            }
            continue;
        }
        if extension == "rs" && current == 'r' {
            let mut cursor = index + 1;
            while chars.get(cursor) == Some(&'#') {
                cursor += 1;
            }
            if chars.get(cursor) == Some(&'"') {
                for _ in index..=cursor {
                    output.push(' ');
                }
                raw_hashes = Some(cursor - index - 1);
                index = cursor + 1;
                continue;
            }
        }
        if extension == "rs" && current == '\'' {
            let has_char_closer = if next == Some('\\') {
                let search_end = chars[index + 2..]
                    .iter()
                    .position(|character| *character == '\n')
                    .map(|offset| index + 2 + offset)
                    .unwrap_or(chars.len());
                chars[index + 2..search_end].contains(&'\'')
            } else {
                chars.get(index + 2) == Some(&'\'')
            };
            if !has_char_closer {
                output.push(current);
                index += 1;
                continue;
            }
        }
        if current == '"' || current == '\'' || current == '`' {
            let is_triple = current != '`'
                && chars.get(index + 1) == Some(&current)
                && chars.get(index + 2) == Some(&current);
            quote = Some(current);
            triple = is_triple;
            if is_triple {
                output.push_str("   ");
                index += 3;
            } else {
                output.push(' ');
                index += 1;
            }
            continue;
        }
        output.push(current);
        index += 1;
    }
    output
}

fn python_pass_is_stub(code_lines: &[&str], index: usize) -> bool {
    let current = code_lines[index];
    let current_indent = current.len() - current.trim_start().len();
    for previous in (0..index).rev() {
        let line = code_lines[previous];
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if indent >= current_indent {
            continue;
        }
        return trimmed.starts_with("def ") || trimmed.starts_with("async def ");
    }
    false
}

fn call_is_parameter_passthrough(signature: &str, body: &str) -> bool {
    let Some(open) = signature.find('(') else {
        return false;
    };
    let Some(close) = signature[open + 1..].find(')') else {
        return false;
    };
    let params = signature[open + 1..open + 1 + close]
        .split(',')
        .filter_map(|parameter| {
            let name = parameter
                .split(':')
                .next()?
                .trim()
                .trim_start_matches('&')
                .trim_start_matches("mut ")
                .trim();
            (!name.is_empty() && name != "self").then_some(name.to_string())
        })
        .collect::<Vec<_>>();
    let expression = body.trim().trim_end_matches(';').trim();
    let expression = expression
        .strip_prefix("return ")
        .unwrap_or(expression)
        .trim();
    let Some(open_call) = expression.find('(') else {
        return false;
    };
    let Some(close_call) = expression.rfind(')') else {
        return false;
    };
    if close_call < open_call || !expression[close_call + 1..].trim().is_empty() {
        return false;
    }
    let callee = expression[..open_call].trim();
    if callee.is_empty()
        || callee.chars().any(char::is_whitespace)
        // Qualified module calls and receiver methods are intentional API,
        // trait, or adapter delegation rather than empty free-function wrappers.
        || callee.contains("::")
        || callee.contains('.')
    {
        return false;
    }
    let args = expression[open_call + 1..close_call]
        .split(',')
        .map(str::trim)
        .filter(|argument| !argument.is_empty())
        .map(|argument| {
            argument
                .trim_start_matches('&')
                .trim_start_matches("mut ")
                .trim()
        })
        .collect::<Vec<_>>();
    !params.is_empty()
        && args.len() == params.len()
        && args.iter().all(|argument| {
            argument
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
                && params.iter().any(|parameter| parameter == argument)
        })
}

fn detect_python_pass_through_wrappers(path: &Path, code_lines: &[&str]) -> Vec<Finding> {
    if path.extension().and_then(|value| value.to_str()) != Some("py") {
        return Vec::new();
    }
    // Test modules routinely define tiny capture adapters and fake sockets;
    // these are fixtures, not production pass-through wrappers.
    let is_test_module = path
        .file_name()
        .and_then(|value| value.to_str())
        .is_some_and(|name| name.starts_with("test_"))
        || path
            .components()
            .any(|component| component.as_os_str().to_str() == Some("tests"));
    if is_test_module {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for (index, line) in code_lines.iter().enumerate() {
        let trimmed = line.trim();
        if !(trimmed.starts_with("def ") || trimmed.starts_with("async def ")) {
            continue;
        }
        let base_indent = line.len() - line.trim_start().len();
        let mut header = String::new();
        let mut depth = 0isize;
        let mut opened = false;
        let mut header_end = None;
        for (offset, part) in code_lines[index..].iter().enumerate() {
            header.push_str(part.trim());
            header.push(' ');
            for character in part.chars() {
                if character == '(' {
                    depth += 1;
                    opened = true;
                } else if character == ')' {
                    depth -= 1;
                }
            }
            if opened && depth == 0 && part.trim_end().ends_with(':') {
                header_end = Some(index + offset);
                break;
            }
        }
        let Some(header_end) = header_end else {
            continue;
        };
        let Some(open) = header.find('(') else {
            continue;
        };
        let Some(close_relative) = header[open + 1..].find(')') else {
            continue;
        };
        let raw_parameters = &header[open + 1..open + 1 + close_relative];
        let mut parameters = Vec::new();
        let mut unsupported = false;
        for parameter in raw_parameters
            .split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
        {
            if parameter.starts_with('*') {
                unsupported = true;
                break;
            }
            let name = parameter
                .split(':')
                .next()
                .unwrap_or("")
                .split('=')
                .next()
                .unwrap_or("")
                .trim();
            if name.is_empty()
                || !name
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || character == '_')
            {
                unsupported = true;
                break;
            }
            if name != "self" && name != "cls" {
                parameters.push(name.to_string());
            }
        }
        if unsupported || parameters.is_empty() {
            continue;
        }
        let mut body = String::new();
        for part in code_lines.iter().skip(header_end + 1) {
            let indentation = part.len() - part.trim_start().len();
            if !part.trim().is_empty() && indentation <= base_indent {
                break;
            }
            body.push_str(part.trim());
            body.push(' ');
        }
        let signature = format!("fn({})", parameters.join(","));
        let normalized_body = body.replace("return await ", "return ");
        if call_is_parameter_passthrough(&signature, &normalized_body) {
            findings.push(Finding {
                path: path.display().to_string(),
                line: index + 1,
                detector: "pass-through-wrapper",
                message: "Python function body only forwards its parameters to another call".into(),
                weight: 1.0,
            });
        }
    }
    findings
}

fn detect_pass_through_wrappers(path: &Path, code_lines: &[&str]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (index, line) in code_lines.iter().enumerate() {
        let trimmed = line.trim();
        if !(trimmed.starts_with("fn ")
            || trimmed.starts_with("pub fn ")
            || trimmed.starts_with("pub(crate) fn ")
            || trimmed.starts_with("async fn ")
            || trimmed.starts_with("pub async fn ")
            || trimmed.starts_with("func "))
        {
            continue;
        }
        let mut signature = String::new();
        let mut body_start = None;
        for (offset, part) in code_lines[index..].iter().enumerate() {
            if let Some(open) = part.find('{') {
                signature.push_str(&part[..open]);
                body_start = Some((offset, open + 1));
                break;
            }
            signature.push_str(part);
            signature.push(' ');
        }
        let Some((offset, start_column)) = body_start else {
            continue;
        };
        let mut body = String::new();
        let mut depth = 1isize;
        let mut entered = true;
        let mut closed = false;
        for (body_offset, part) in code_lines[index + offset..].iter().enumerate() {
            let segment = if body_offset == 0 {
                &part[start_column..]
            } else {
                *part
            };
            let mut end_column = segment.len();
            for (column, character) in segment.char_indices() {
                if character == '{' {
                    depth += 1;
                    entered = true;
                } else if character == '}' {
                    depth -= 1;
                    if entered && depth == 0 {
                        end_column = column;
                        closed = true;
                        break;
                    }
                }
            }
            body.push_str(&segment[..end_column]);
            body.push(' ');
            if closed {
                break;
            }
        }
        if closed && call_is_parameter_passthrough(&signature, &body) {
            findings.push(Finding {
                path: path.display().to_string(),
                line: index + 1,
                detector: "pass-through-wrapper",
                message: "Function body only forwards its parameters to another call".into(),
                weight: 1.0,
            });
        }
    }
    findings
}

fn is_test_attribute(attribute: &str) -> bool {
    attribute == "#[test]"
        || attribute.starts_with("#[tokio::test")
        || attribute.starts_with("#[async_std::test")
        || attribute == "#[rstest]"
}

fn detect_assertion_free_tests(path: &Path, code_lines: &[&str]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let assertions = [
        "assert!",
        "assert_eq!",
        "assert_ne!",
        "assert_matches!",
        "assert_ok!",
        "assert_err!",
        "debug_assert!",
        "prop_assert!",
        "prop_assert_eq!",
        "kani::assert",
        "assert.",
        "check(",
        "validate_result_references(",
    ];
    let mut index = 0;
    while index < code_lines.len() {
        if is_test_attribute(code_lines[index].trim()) {
            let mut function_index = index + 1;
            let mut ignored = false;
            while function_index < code_lines.len() {
                let attribute = code_lines[function_index].trim();
                if attribute == "#[ignore]"
                    || attribute.starts_with("#[ignore =")
                    || attribute == "#[should_panic]"
                    || attribute.starts_with("#[should_panic(")
                {
                    ignored = true;
                }
                if attribute.starts_with("fn ")
                    || attribute.starts_with("pub fn ")
                    || attribute.starts_with("async fn ")
                    || attribute.starts_with("pub async fn ")
                    || attribute.starts_with("pub(crate) fn ")
                    || attribute.starts_with("pub(crate) async fn ")
                {
                    break;
                }
                if !attribute.starts_with("#[") && !attribute.is_empty() {
                    break;
                }
                function_index += 1;
            }
            if function_index < code_lines.len() && !ignored {
                let mut body = String::new();
                let mut depth = 0isize;
                let mut entered = false;
                for part in &code_lines[function_index..] {
                    for character in part.chars() {
                        if character == '{' {
                            depth += 1;
                            entered = true;
                        } else if character == '}' {
                            depth -= 1;
                        }
                    }
                    body.push_str(part);
                    body.push(' ');
                    if entered && depth == 0 {
                        break;
                    }
                }
                let child_process_helper =
                    body.contains("std::process::exit(") && body.contains("std::env::var(");
                if !child_process_helper && !assertions.iter().any(|needle| body.contains(needle)) {
                    findings.push(Finding {
                        path: path.display().to_string(),
                        line: function_index + 1,
                        detector: "assertion-free-test",
                        message: "Test body contains no recognized assertion or expectation".into(),
                        weight: 4.0,
                    });
                }
            }
        } else if (code_lines[index].trim().starts_with("def test_")
            || code_lines[index].trim().starts_with("async def test_"))
            && path.extension().and_then(|value| value.to_str()) == Some("py")
        {
            let indent = code_lines[index].len() - code_lines[index].trim_start().len();
            let body = code_lines
                .iter()
                .skip(index + 1)
                .take_while(|line| {
                    line.trim().is_empty() || line.len() - line.trim_start().len() > indent
                })
                .copied()
                .collect::<Vec<_>>()
                .join(" ");
            if !body.contains("assert ")
                && !body.contains("pytest.raises")
                && !body.contains(".assert")
                && !body.contains("validate_result_references(")
                && !body.contains("verify_")
                && !body.contains("check_")
            {
                findings.push(Finding {
                    path: path.display().to_string(),
                    line: index + 1,
                    detector: "assertion-free-test",
                    message: "Python test body contains no recognized assertion".into(),
                    weight: 4.0,
                });
            }
        }
        index += 1;
    }
    findings
}

fn line_comment(line: &str, hash_comments: bool) -> Option<&str> {
    let mut quote = None;
    let mut escaped = false;
    let mut characters = line.char_indices().peekable();
    while let Some((index, character)) = characters.next() {
        if let Some(delimiter) = quote {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == delimiter {
                quote = None;
            }
            continue;
        }
        if matches!(character, '"' | '\'' | '`') {
            // Rust lifetimes are not string literals; only enter single-quote
            // mode when a closing quote exists on this same line.
            if character != '\'' || line[index + character.len_utf8()..].contains('\'') {
                quote = Some(character);
            }
            continue;
        }
        if character == '/' {
            if let Some((_, next)) = characters.peek() {
                if *next == '/' {
                    let comment = &line[index + 2..];
                    if comment.starts_with('/') || comment.starts_with('!') {
                        return None;
                    }
                    return Some(comment.trim());
                }
                if *next == '*' {
                    let comment_start = index + 2;
                    let comment = &line[comment_start..];
                    let comment = comment.split("*/").next().unwrap_or(comment);
                    if comment.starts_with('*') {
                        return None;
                    }
                    return Some(comment.trim());
                }
            }
        }
        if hash_comments && character == '#' {
            if index == 0 && line.starts_with("#!") {
                return None;
            }
            return Some(line[index + 1..].trim());
        }
    }
    None
}

fn detect_repeated_comments(path: &Path, source: &str) -> Vec<Finding> {
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    let hash_comments = matches!(
        extension,
        "py" | "rb" | "sh" | "bash" | "yaml" | "yml" | "toml" | "ini"
    );
    let mut seen = HashMap::<String, usize>::new();
    let mut findings = Vec::new();
    for (index, line) in source.lines().enumerate() {
        let Some(comment) = line_comment(line, hash_comments) else {
            continue;
        };
        if comment.len() < 20 || !comment.chars().any(char::is_alphanumeric) {
            continue;
        }
        let normalized = comment
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        let count = seen.entry(normalized).or_default();
        *count += 1;
        if *count == 3 {
            findings.push(Finding {
                path: path.display().to_string(),
                line: index + 1,
                detector: "repeated-template-comment",
                message: "Identical non-trivial comment is repeated at least three times".into(),
                weight: 1.0,
            });
        }
    }
    findings
}

fn scan_source(path: &Path, source: &str) -> Vec<Finding> {
    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("");
    let mut findings = Vec::new();
    let code = code_only(source, extension);
    let code_lines: Vec<&str> = code.lines().collect();

    for (index, (line, code_line)) in source.lines().zip(code_lines.iter().copied()).enumerate() {
        let trimmed = line.trim();
        let code_trimmed = code_line.trim();
        let lower = trimmed.to_ascii_lowercase();
        let lower_code = code_trimmed.to_ascii_lowercase();
        let mut push = |detector: &'static str, message: &'static str, weight: f64| {
            findings.push(Finding {
                path: path.display().to_string(),
                line: index + 1,
                detector,
                message: message.into(),
                weight,
            });
        };

        let is_stub = match extension {
            "rs" => ["todo!()", "todo!(", "unimplemented!("]
                .iter()
                .any(|needle| code_trimmed.contains(needle)),
            "py" => {
                (code_trimmed == "pass" && python_pass_is_stub(&code_lines, index))
                    || code_trimmed.starts_with("raise NotImplementedError")
            }
            "hs" | "lhs" => {
                code_trimmed
                    .split('=')
                    .any(|part| part.trim() == "undefined")
                    || (code_trimmed.contains("error") && lower.contains("\"not implemented\""))
            }
            "go" => code_trimmed.contains("panic(") && lower.contains("\"not implemented\""),
            "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" => {
                code_trimmed.contains("throw new Error(") && lower.contains("\"not implemented\"")
            }
            _ => {
                code_trimmed.contains("TODO_IMPLEMENT_ME")
                    || code_trimmed.contains("NOT_IMPLEMENTED")
            }
        };
        if is_stub {
            push("stub", "Potential unfinished implementation marker", 3.0);
        }

        // These are deliberately narrow source-pattern checks, not proof of exploitability.
        let compact = lower_code
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect::<String>();
        if compact.contains("danger_accept_invalid_certs(true)")
            || compact.contains("verify=false")
            || compact.contains("cert_none")
        {
            push(
                "tls-verification-disabled",
                "TLS certificate verification appears disabled",
                8.0,
            );
        }

        if (lower_code.contains("command::new")
            || lower_code.contains("popen(")
            || lower_code.contains("os.system("))
            && (lower_code.contains("format!(")
                || lower_code.contains("format(")
                || lower_code.contains("+ user"))
        {
            push(
                "shell-command-construction",
                "Shell/process command may be built from dynamic input",
                6.0,
            );
        }

        let assignment = lower.split_once('=').map(|(_, value)| value.trim());
        let sensitive_name = [
            "password",
            "passwd",
            "secret",
            "api_key",
            "apikey",
            "access_token",
        ]
        .iter()
        .any(|name| {
            lower_code
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .any(|part| part == *name)
        });
        if sensitive_name {
            if let Some(value) = assignment {
                let quoted = (value.starts_with('"') && value[1..].contains('"'))
                    || (value.starts_with('\'') && value[1..].contains('\''));
                let placeholder = ["changeme", "your_", "example", "placeholder", "xxx"]
                    .iter()
                    .any(|marker| value.to_ascii_lowercase().contains(marker));
                let nonempty_literal = (value.starts_with('"')
                    && value
                        .get(1..)
                        .and_then(|tail| tail.find('"'))
                        .is_some_and(|end| end > 0))
                    || (value.starts_with('\'')
                        && value
                            .get(1..)
                            .and_then(|tail| tail.find('\''))
                            .is_some_and(|end| end > 0));
                if quoted && nonempty_literal && !placeholder {
                    push(
                        "possible-hardcoded-secret",
                        "Sensitive variable appears assigned a string literal",
                        9.0,
                    );
                }
            }
        }
    }

    findings.extend(detect_pass_through_wrappers(path, &code_lines));
    findings.extend(detect_python_pass_through_wrappers(path, &code_lines));
    findings.extend(detect_assertion_free_tests(path, &code_lines));
    findings.extend(detect_repeated_comments(path, source));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_pass_in_exception_handlers_is_not_a_function_stub() {
        let source =
            "def parse():\n    try:\n        parse_value()\n    except ValueError:\n        pass\n";
        assert!(scan_source(Path::new("sample.py"), source).is_empty());
    }

    #[test]
    fn rust_lifetime_syntax_does_not_hide_later_stub_code() {
        let source = "pub fn process<'a, 'b>(value: &'a str) { todo!() }";
        let findings = scan_source(Path::new("sample.rs"), source);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn python_empty_function_body_is_reported() {
        let source = "def unfinished():\n    pass\n";
        let findings = scan_source(Path::new("sample.py"), source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 2);
    }

    #[test]
    fn ignores_empty_secret_configuration_values() {
        let findings = scan_source(Path::new("config.js"), "let apiKey = \"\";");
        assert!(findings.is_empty());
    }

    #[test]
    fn code_filter_preserves_rust_code_after_lifetimes() {
        let source = "pub fn process<'a>(value: &'a str) { todo!() }";
        let findings = scan_source(Path::new("sample.rs"), source);
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn ignores_stub_markers_inside_strings_and_comments() {
        let rust = r#"
            // todo!() is only a comment
            const EXAMPLE: &str = "unimplemented!()";
            fn implemented() {}
        "#;
        assert!(scan_source(Path::new("sample.rs"), rust).is_empty());
    }

    #[test]
    fn still_detects_real_stub_after_ignoring_examples() {
        let rust = r#"
            const EXAMPLE: &str = "todo!()";
            fn unfinished() { todo!() }
        "#;
        let findings = scan_source(Path::new("sample.rs"), rust);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 3);
    }

    #[test]
    fn scans_go_and_haskell_sources() {
        let go = scan_source(
            Path::new("sample.go"),
            "func unfinished() { panic(\"not implemented\") }",
        );
        let haskell = scan_source(Path::new("sample.hs"), "unfinished = undefined");
        assert_eq!(go.len(), 1);
        assert_eq!(haskell.len(), 1);
    }

    #[test]
    fn detects_rust_pass_through_wrapper() {
        let findings = scan_source(
            Path::new("wrapper.rs"),
            "fn forward(value: i32) -> i32 { inner(value) }",
        );
        assert!(findings
            .iter()
            .any(|finding| finding.detector == "pass-through-wrapper"));
    }

    #[test]
    fn detects_multiline_pass_through_wrapper() {
        let source =
            "fn forward(\n    value: i32,\n) -> i32 {\n    inner(\n        value,\n    )\n}";
        let findings = scan_source(Path::new("wrapper.rs"), source);
        assert!(findings
            .iter()
            .any(|finding| finding.detector == "pass-through-wrapper"));
    }

    #[test]
    fn qualified_module_and_receiver_delegation_are_not_slop_wrappers() {
        for source in [
            "fn module_facade(value: i32) -> i32 { codec::decode(value) }",
            "fn receiver_adapter(&self, value: i32) -> i32 { self.inner.decode(value) }",
        ] {
            let findings = scan_source(Path::new("adapter.rs"), source);
            assert!(!findings
                .iter()
                .any(|finding| finding.detector == "pass-through-wrapper"));
        }
    }

    #[test]
    fn does_not_flag_wrapper_that_transforms_input() {
        let findings = scan_source(
            Path::new("wrapper.rs"),
            "fn convert(value: i32) -> i32 { inner(value + 1) }",
        );
        assert!(!findings
            .iter()
            .any(|finding| finding.detector == "pass-through-wrapper"));
    }

    #[test]
    fn detects_python_pass_through_wrappers_with_annotated_parameters() {
        let source = "def forward(value: int, count=1):\n    return inner(value, count)\n";
        let findings = scan_source(Path::new("wrapper.py"), source);
        assert!(findings
            .iter()
            .any(|finding| finding.detector == "pass-through-wrapper"));
    }

    #[test]
    fn does_not_flag_python_wrapper_that_transforms_input() {
        let source = "def convert(value):\n    return inner(value + 1)\n";
        let findings = scan_source(Path::new("wrapper.py"), source);
        assert!(!findings
            .iter()
            .any(|finding| finding.detector == "pass-through-wrapper"));
    }

    #[test]
    fn assertion_detector_tracks_nested_blocks_until_function_end() {
        let source = "#[test]\nfn nested() {\n    if true {\n        let value = 1;\n    }\n    assert_eq!(value, 1);\n}";
        let findings = scan_source(Path::new("nested.rs"), source);
        assert!(!findings
            .iter()
            .any(|finding| finding.detector == "assertion-free-test"));
    }

    #[test]
    fn detects_rust_test_without_assertions() {
        let source = "#[test]\nfn test_placeholder() { let _value = compute(); }";
        let findings = scan_source(Path::new("tests.rs"), source);
        assert!(findings
            .iter()
            .any(|finding| finding.detector == "assertion-free-test"));
    }

    #[test]
    fn detects_async_rust_test_without_assertions() {
        let source = "#[tokio::test]\nasync fn placeholder() {\n    perform_work().await;\n}";
        let findings = scan_source(Path::new("tests.rs"), source);
        assert!(findings
            .iter()
            .any(|finding| finding.detector == "assertion-free-test"));
    }

    #[test]
    fn bare_call_without_an_assertion_is_reported() {
        let source = "#[test]\nfn weak_test() {\n    compute();\n}";
        let findings = scan_source(Path::new("tests.rs"), source);
        assert!(findings
            .iter()
            .any(|finding| finding.detector == "assertion-free-test"));
    }

    #[test]
    fn unwrap_without_a_value_assertion_is_reported_as_a_weak_test() {
        let source = "#[test]\nfn success_test() {\n    compute().unwrap();\n}";
        let findings = scan_source(Path::new("tests.rs"), source);
        assert!(findings
            .iter()
            .any(|finding| finding.detector == "assertion-free-test"));
    }

    #[test]
    fn subprocess_test_helpers_are_not_misclassified_as_fake_tests() {
        let source = "#[test]\nfn child_process_writer() {\n    if std::env::var(\"CHILD\").is_err() { return; }\n    std::process::exit(0);\n}";
        let findings = scan_source(Path::new("tests.rs"), source);
        assert!(!findings
            .iter()
            .any(|finding| finding.detector == "assertion-free-test"));
    }

    #[test]
    fn detects_repeated_template_comments() {
        let source = "// This function handles the operation\n// This function handles the operation\n// This function handles the operation\n";
        let findings = scan_source(Path::new("comments.rs"), source);
        assert!(findings
            .iter()
            .any(|finding| finding.detector == "repeated-template-comment"));
    }

    #[test]
    fn detects_repeated_inline_comments_without_matching_comment_text_in_strings() {
        let source = concat!(
            "let first = \"https:",
            "/",
            "/example.invalid/path\";\n",
            "let a = 1; /",
            "/ generated operation follows the shared template\n",
            "let b = 2; /",
            "/ generated operation follows the shared template\n",
            "let c = 3; /",
            "/ generated operation follows the shared template\n",
        );
        let findings = scan_source(Path::new("comments.rs"), source);
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.detector == "repeated-template-comment")
                .count(),
            1
        );
    }

    #[test]
    fn detects_repeated_hash_comments_and_ignores_shebang() {
        let source = "#!/usr/bin/env python3\n# generated operation follows the shared template\n# generated operation follows the shared template\n# generated operation follows the shared template\n";
        let findings = scan_source(Path::new("comments.py"), source);
        assert!(findings
            .iter()
            .any(|finding| finding.detector == "repeated-template-comment"));
    }

    #[test]
    fn detects_haskell_undefined_rhs() {
        let findings = scan_source(Path::new("sample.hs"), "unfinished = undefined");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector, "stub");
    }

    #[test]
    fn detects_rust_todo_macro() {
        let findings = scan_source(Path::new("sample.rs"), "fn sample() { todo!() }");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector, "stub");
        assert_eq!(findings[0].line, 1);
    }

    #[test]
    fn detects_python_empty_pass_marker() {
        let findings = scan_source(Path::new("sample.py"), "def unfinished():\n    pass");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 2);
    }

    #[test]
    fn clean_source_has_no_stub_findings() {
        let findings = scan_source(
            Path::new("sample.rs"),
            "fn add(a: i32, b: i32) -> i32 { a + b }",
        );
        assert!(findings.is_empty());
    }
    #[test]
    fn ignores_security_examples_inside_string_literals() {
        let source = r#"
            const tls = "session.verify = False";
            const command = "Command::new(format!(\"{}\", user))";
            const key = "api_key = \"example-secret\"";
        "#;
        assert!(scan_source(Path::new("example.rs"), source).is_empty());
    }

    #[test]
    fn detects_disabled_tls_verification() {
        let findings = scan_source(Path::new("client.py"), "session.verify = False");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector, "tls-verification-disabled");
    }

    #[test]
    fn detects_possible_hardcoded_secret() {
        let findings = scan_source(Path::new("config.py"), "api_key = \"live-secret-value\"");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector, "possible-hardcoded-secret");
    }

    #[test]
    fn ignores_secret_placeholders() {
        let findings = scan_source(Path::new("config.py"), "api_key = \"YOUR_API_KEY\"");
        assert!(findings.is_empty());
    }

    #[test]
    fn detects_dynamic_process_command_construction() {
        let findings = scan_source(
            Path::new("runner.rs"),
            "let child = Command::new(format!(\"{}\", input));",
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].detector, "shell-command-construction");
    }

    #[test]
    fn deterministic_adversarial_source_sweep_never_panics_or_escapes_line_bounds() {
        let alphabet = [
            'a', 'Z', '0', '_', ' ', '\n', '\r', '{', '}', '(', ')', '[', ']', '/', '*', '#', '\\',
            '"', '\'', '`', ':', ';', ',', '雪', 'é',
        ];
        let mut state = 0x8f31_7a29_d4c6_b5e1u64;
        for case in 0..2_048 {
            let length = (case * 37) % 257;
            let mut source = String::with_capacity(length * 4);
            for _ in 0..length {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                source.push(alphabet[(state as usize) % alphabet.len()]);
            }
            for extension in ["rs", "py", "js", "go"] {
                let path = Path::new("adversarial").with_extension(extension);
                let findings = scan_source(&path, &source);
                assert!(findings.iter().all(|finding| {
                    finding.line <= source.lines().count().max(1)
                        && finding.path == path.display().to_string()
                }));
            }
        }
    }

    #[test]
    fn scan_skips_generated_directories() {
        let root = std::env::temp_dir().join(format!("sentinel-scan-{}", std::process::id()));
        let generated = root.join("target");
        fs::create_dir_all(&generated).unwrap();
        fs::write(generated.join("generated.rs"), "fn generated() { todo!() }").unwrap();
        fs::write(root.join("clean.rs"), "fn clean() {}").unwrap();
        let report = scan_path(&root).unwrap();
        assert_eq!(report.files_scanned, 1);
        assert!(report.findings.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scan_honors_configured_directory_exclusions() {
        let root = std::env::temp_dir().join(format!("sentinel-exclude-{}", std::process::id()));
        let ignored = root.join("private-generated");
        fs::create_dir_all(&ignored).unwrap();
        fs::write(ignored.join("ignored.rs"), "fn ignored() { todo!() }").unwrap();
        fs::write(root.join("visible.rs"), "fn visible() {}").unwrap();
        let report = scan_path_with_excludes(&root, &["private-generated".to_string()]).unwrap();
        assert_eq!(report.files_scanned, 1);
        assert!(report.findings.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_oversized_source_before_reading() {
        let root = std::env::temp_dir().join(format!("sentinel-large-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("large.rs");
        let file = fs::File::create(&path).unwrap();
        file.set_len(MAX_SOURCE_BYTES + 1).unwrap();
        assert!(scan_path(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn detects_python_test_without_assertions() {
        let source = "def test_placeholder():\\n    perform_work()\\n";
        let findings = scan_source(Path::new("test_sample.py"), source);
        assert!(findings
            .iter()
            .any(|finding| finding.detector == "assertion-free-test"));
    }

    #[test]
    fn recognizes_python_pytest_exception_expectations() {
        let source =
            "def test_invalid_input():\\n    with pytest.raises(ValueError):\\n        parse_input()\\n";
        let findings = scan_source(Path::new("test_sample.py"), source);
        assert!(!findings
            .iter()
            .any(|finding| finding.detector == "assertion-free-test"));
    }

}
