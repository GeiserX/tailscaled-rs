//! The Rust code under `src/` as text, for the few tests that have to read it.
//!
//! A test that names one file stops checking as soon as the code moves to another file. These
//! functions search the whole tree, and they panic when they find nothing to check.

// Each test that includes this file uses a part of it.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// One file of `src/`.
pub(crate) struct Source {
    /// Path from the repository root.
    pub(crate) path: String,
    /// The whole text.
    pub(crate) text: String,
    /// The text without comment lines and without `#[cfg(test)]` items.
    pub(crate) code: String,
}

/// Every file of `src/` that is not only for tests.
pub(crate) fn sources() -> Vec<Source> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    let mut dirs = vec![root.join("src")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("read a source folder") {
            let path = entry.expect("read a source folder").path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                files.push(path);
            }
        }
    }
    files.sort();

    let mut found = Vec::new();
    let mut test_only: Vec<PathBuf> = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path).expect("read a source file");
        let (code, test_modules) = without_tests(&text);
        let stem = path.file_stem().expect("a file name").to_string_lossy();
        let folder = path.parent().expect("a folder");
        // `foo.rs` has its modules in `foo/`, a root file has them beside it.
        let below = if ["mod", "lib", "main"].contains(&&*stem) || folder.ends_with("src/bin") {
            folder.to_owned()
        } else {
            folder.join(&*stem)
        };
        for module in test_modules {
            test_only.push(below.join(format!("{module}.rs")));
            test_only.push(below.join(module));
        }
        found.push((path, text, code));
    }
    let sources: Vec<Source> = found
        .into_iter()
        .filter(|(path, ..)| !test_only.iter().any(|t| path.starts_with(t)))
        .map(|(path, text, code)| {
            let path = path.strip_prefix(root).expect("below the root");
            let path = path.to_string_lossy().into_owned();
            assert!(
                !code.lines().any(|l| l.trim() == "#[test]"),
                "{path}: a test is left in what should be the code without tests"
            );
            Source { path, text, code }
        })
        .collect();
    assert!(!sources.is_empty(), "no Rust files under src/");
    sources
}

/// `text` with a space for each character of a string, a character literal or a comment, so that a
/// brace that is left is a brace of the code. The lines stay the same.
pub(crate) fn masked(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let at = |i: usize| chars.get(i).copied().unwrap_or(' ');
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let from = i;
        let word_before = i > 0 && is_word(at(i - 1));
        if at(i) == '/' && at(i + 1) == '/' {
            while i < chars.len() && at(i) != '\n' {
                i += 1;
            }
        } else if at(i) == '/' && at(i + 1) == '*' {
            let mut depth = 0;
            loop {
                match (at(i), at(i + 1)) {
                    ('/', '*') => (depth, i) = (depth + 1, i + 2),
                    ('*', '/') => (depth, i) = (depth - 1, i + 2),
                    _ => i += 1,
                }
                if depth == 0 || i >= chars.len() {
                    break;
                }
            }
        } else if at(i) == 'r' && !word_before && {
            let hashes = (i + 1..).take_while(|j| at(*j) == '#').count();
            at(i + 1 + hashes) == '"'
        } {
            let hashes = (i + 1..).take_while(|j| at(*j) == '#').count();
            i += 2 + hashes;
            while i < chars.len() && !(at(i) == '"' && (1..=hashes).all(|h| at(i + h) == '#')) {
                i += 1;
            }
            i += 1 + hashes;
        } else if at(i) == '"' {
            i += 1;
            while i < chars.len() && at(i) != '"' {
                i += if at(i) == '\\' { 2 } else { 1 };
            }
            i += 1;
        } else if at(i) == '\'' && (at(i + 1) == '\\' || at(i + 2) == '\'') {
            // A lifetime has no second quote.
            i += 2;
            while i < chars.len() && at(i) != '\'' {
                i += 1;
            }
            i += 1;
        } else {
            out.push(at(i));
            i += 1;
            continue;
        }
        let end = i.min(chars.len());
        out.extend(
            chars[from..end]
                .iter()
                .map(|c| if *c == '\n' { '\n' } else { ' ' }),
        );
    }
    out
}

/// `text` without comment lines and `#[cfg(test)]` items, and the names of its `#[cfg(test)] mod x;`.
/// It relies on rustfmt: an item ends at the first closing line with the indent of its first line.
fn without_tests(text: &str) -> (String, Vec<String>) {
    let mask = masked(text);
    let mut code = String::new();
    let mut modules = Vec::new();
    let mut lines = text.lines().zip(mask.lines());
    while let Some((line, mask)) = lines.next() {
        if mask.trim().is_empty() && line.trim_start().starts_with("//") {
            continue;
        }
        let trimmed = mask.trim_start();
        if trimmed.trim_end() != "#[cfg(test)]" {
            code += line;
            code.push('\n');
            continue;
        }
        let indent = &mask[..mask.len() - trimmed.len()];
        let (_, item) = lines
            .by_ref()
            .find(|(_, l)| !l.trim().is_empty() && !l.trim_start().starts_with("#["))
            .expect("an item after #[cfg(test)]");
        let item = item.trim_end();
        if let Some((_, module)) = item.split_once("mod ")
            && let Some(module) = module.strip_suffix(';')
        {
            modules.push(module.to_owned());
        }
        if !item.ends_with([';', ',', '}']) {
            lines.by_ref().find(|(_, l)| {
                l.strip_prefix(indent).is_some_and(|rest| {
                    rest.starts_with(['}', ']', ')']) && !rest.trim_end().ends_with('{')
                })
            });
        }
    }
    (code, modules)
}

/// `line` without a leading `pub`, `pub(crate)` or similar.
fn without_visibility(line: &str) -> &str {
    let line = line.trim_start();
    match line.strip_prefix("pub") {
        Some(rest) if rest.starts_with('(') => rest.split_once(") ").map_or(line, |(_, item)| item),
        Some(rest) => rest.trim_start(),
        None => line,
    }
}

/// The value of `const <name>: &str = "…";`, wherever it is. If several files have it, they must agree.
pub(crate) fn str_const(name: &str) -> String {
    let start = format!("const {name}: &str = \"");
    let sources = sources();
    let mut values: Vec<&str> = sources
        .iter()
        .flat_map(|s| s.code.lines())
        .filter_map(|l| {
            without_visibility(l)
                .strip_prefix(&start)?
                .split('"')
                .next()
        })
        .collect();
    values.dedup();
    assert_eq!(
        values.len(),
        1,
        "values of `const {name}` in src/: {values:?}"
    );
    values[0].to_owned()
}

/// The lines between `<start> {` and its closing brace, from the one file that has it.
pub(crate) fn body_of(start: &str) -> String {
    let open = format!("{start} {{");
    let mut bodies: Vec<String> = Vec::new();
    for source in sources() {
        let mask = masked(&source.text);
        let mut lines = source.text.lines().zip(mask.lines());
        while lines.any(|(_, mask)| without_visibility(mask) == open) {
            let body = lines
                .by_ref()
                .take_while(|(_, mask)| !mask.starts_with('}'));
            bodies.push(body.map(|(l, _)| format!("{l}\n")).collect());
        }
    }
    assert_eq!(bodies.len(), 1, "src/ should have one `{open}`");
    bodies.remove(0)
}

/// The text of each function outside an `impl`, by name, with the file it is in. A function in a
/// `mod x { … }` counts. It relies on rustfmt for the indents.
pub(crate) fn functions() -> BTreeMap<String, Vec<(String, String)>> {
    let mut functions: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for source in sources() {
        let mask = masked(&source.code);
        let mut lines = source.code.lines().zip(mask.lines());
        // The indent of what is directly in the file or in the open `mod x { … }`.
        let mut indent = String::new();
        while let Some((line, mask)) = lines.next() {
            let here = mask.strip_prefix(&indent);
            if !here.is_some_and(|l| l.starts_with(|c: char| c != ' ')) {
                // The end of the module, or something inside another item.
                if indent
                    .strip_suffix("    ")
                    .is_some_and(|out| mask.trim_end() == format!("{out}}}"))
                {
                    indent.truncate(indent.len() - 4);
                }
                continue;
            }
            let mut item = without_visibility(mask);
            if item.starts_with("mod ") && item.trim_end().ends_with('{') {
                indent += "    ";
                continue;
            }
            for word in ["const ", "async ", "unsafe "] {
                item = item.strip_prefix(word).unwrap_or(item);
            }
            let Some(rest) = item.strip_prefix("fn ") else {
                continue;
            };
            let name: String = rest.chars().take_while(|c| is_word(*c)).collect();
            let mut body = format!("{line}\n");
            let close = format!("{indent}}}");
            if !mask.trim_end().ends_with('}') {
                for (l, _) in lines
                    .by_ref()
                    .take_while(|(_, mask)| mask.trim_end() != close)
                {
                    body += l;
                    body.push('\n');
                }
            }
            let found = functions.entry(name).or_default();
            found.push((source.path.clone(), body));
        }
    }
    assert!(!functions.is_empty(), "no functions under src/");
    functions
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Whether `code` has `word`, not as a part of a longer name.
pub(crate) fn has_word(code: &str, word: &str) -> bool {
    code.match_indices(word).any(|(start, _)| {
        !code[..start].ends_with(is_word)
            && !(word.ends_with(is_word) && code[start + word.len()..].starts_with(is_word))
    })
}

/// Each `use` of the file `path`, on one line.
fn uses(sources: &[Source], path: &str) -> Vec<String> {
    let source = sources.iter().find(|s| s.path == path);
    let code = masked(&source.expect("a file of src/").code);
    let mut uses = Vec::new();
    let mut lines = code.lines();
    while let Some(line) = lines.next() {
        if without_visibility(line).starts_with("use ") {
            let mut item = line.to_owned();
            while !item.contains(';') {
                item += lines.next().expect("the end of a `use`");
            }
            uses.push(item);
        }
    }
    uses
}

/// The names in each `use` of the file `path` that takes something from a module `fs`, such as `disk`
/// in `use std::fs as disk;`. A `use` that also takes other things gives their names too.
pub(crate) fn imported_from_fs(sources: &[Source], path: &str) -> Vec<String> {
    let uses = uses(sources, path);
    let from_fs = uses.iter().filter(|item| has_word(item, "fs"));
    // What is before a `::` is only the way to the name.
    let parts = from_fs.flat_map(|item| item.split([',', '{', '}', ';']));
    let names = parts.flat_map(|part| {
        let last = part.rsplit("::").next().unwrap_or_default();
        last.split(|c| !is_word(c) && c != '*')
    });
    let no_name = ["", "pub", "crate", "use", "self", "as"];
    names
        .filter(|n| !no_name.contains(n))
        .map(str::to_owned)
        .collect()
}

/// The functions that `body`, from the file `path`, can call: each one that it names, from the same file or
/// through an import or a path such as `routes::name`. A method and `Type::name` are not followed.
pub(crate) fn called_in(
    sources: &[Source],
    functions: &BTreeMap<String, Vec<(String, String)>>,
    path: &str,
    body: &str,
) -> Vec<(String, String)> {
    let uses = uses(sources, path);
    let imports = |name: &str| {
        let mut words = uses
            .iter()
            .flat_map(|u| u.split(|c| !is_word(c) && c != '*'));
        words.any(|w| w == name || w == "*")
    };

    let body = masked(body);
    let mut called = Vec::new();
    let mut end = 0;
    while let Some(start) = body[end..].find(is_word).map(|i| end + i) {
        end = body[start..]
            .find(|c| !is_word(c))
            .map_or(body.len(), |i| start + i);
        let name = &body[start..end];
        let (before, after) = (&body[..start], &body[end..]);
        let gets_value = after.starts_with(" = ");
        if before.ends_with('.') || gets_value {
            continue;
        }
        let parent = before
            .strip_suffix("::")
            .map(|b| b.rsplit(|c| !is_word(c)).next().unwrap_or_default());
        if parent.is_some_and(|p| p.starts_with(|c: char| c.is_ascii_uppercase())) {
            continue;
        }
        for (file, _) in functions.get(name).into_iter().flatten() {
            if file == path || parent.is_some() || imports(name) {
                called.push((file.clone(), name.to_owned()));
            }
        }
    }
    called
}
