//! Golden files: text files in `tests/golden/` that hold what users, scripts and other versions see.
//!
//! A test makes the text from today's code and [`check`]s it against the file. When a change is
//! meant, update the files and read the diff before you commit it:
//!
//! ```sh
//! UPDATE_GOLDEN=1 cargo test --no-fail-fast golden
//! git diff tests/golden
//! ```
//!
//! A test that writes a file fails, so that a forgotten `UPDATE_GOLDEN` cannot hide a change. Each test that calls [`check`] has `golden` in its name.

use std::path::Path;

/// Compare `got` with `tests/golden/<name>`, or write it there and fail if `UPDATE_GOLDEN` is `1`.
#[track_caller]
pub(crate) fn check(name: &str, got: &str) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    let want = std::fs::read_to_string(&path);
    if want.as_ref().is_ok_and(|want| want == got) {
        return;
    }
    if std::env::var_os("UPDATE_GOLDEN").is_some_and(|v| v == "1") {
        assert!(
            std::env::var_os("CI").is_none(),
            "UPDATE_GOLDEN accepts every change, so CI must not set it"
        );
        std::fs::write(&path, got).expect("write the golden file");
        panic!("updated tests/golden/{name}, run again without UPDATE_GOLDEN");
    }
    let want =
        want.unwrap_or_else(|e| panic!("tests/golden/{name}: {e}. UPDATE_GOLDEN=1 creates it"));
    let only_in = |sign: char, a: &str, b: &str| -> String {
        let b: Vec<&str> = b.lines().collect();
        a.lines()
            .filter(|line| !b.contains(line))
            .map(|line| format!("{sign} {line}\n"))
            .collect()
    };
    let mut diff = only_in('-', &want, got) + &only_in('+', got, &want);
    if diff.is_empty() {
        diff = "(the same lines, in another order or number)\n".into();
    }
    panic!(
        "tests/golden/{name} no longer matches (- golden, + now):\n{diff}\n\
         Somebody outside this repository can depend on each `-` line. If the change is meant, run \
         `UPDATE_GOLDEN=1 cargo test --no-fail-fast golden` and commit the diff.\n"
    );
}
