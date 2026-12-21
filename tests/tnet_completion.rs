//! Go v1.106.0 parity tests for `tnet completion {bash,zsh,fish,powershell}`
//! (`cmd/tailscale/cli/ffcomplete/complete.go:35-40,98-131` and `scripts.go:31-85`).

use std::io::Write;
use std::process::{Command, Stdio};

fn run_completion(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .arg("completion")
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "tnet completion {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Help text of `tnet licenses`, used to tell whether descriptions made it into a script.
const LICENSES_DESC: &str = "Print open-source license information";

#[test]
fn completion_generates_scripts_for_all_four_go_shells() {
    let bash = run_completion(&["bash"]);
    assert!(bash.contains("complete -F _tnet"), "{bash}");
    // Depth: a third-level flag (`lock log --limit`) is offered, not only top-level words.
    assert!(bash.contains("--limit"), "{bash}");

    let zsh = run_completion(&["zsh"]);
    assert!(zsh.starts_with("#compdef tnet"), "{zsh}");
    assert!(zsh.contains(LICENSES_DESC), "{zsh}");
    assert!(zsh.contains("--limit"), "{zsh}");

    let fish = run_completion(&["fish"]);
    assert!(fish.contains("complete -c tnet"), "{fish}");
    assert!(fish.contains(LICENSES_DESC), "{fish}");
    assert!(fish.contains("-l limit"), "{fish}");

    let pwsh = run_completion(&["powershell"]);
    assert!(
        pwsh.contains("Register-ArgumentCompleter -Native -CommandName 'tnet'"),
        "{pwsh}"
    );
    assert!(pwsh.contains("'licenses'"), "{pwsh}");
    assert!(pwsh.contains("--limit"), "{pwsh}");
}

/// Go's `--flags` and `--descs` are booleans that default to true (`complete.go:37-38`).
#[test]
fn completion_honors_flags_and_descs_booleans() {
    for shell in ["bash", "zsh", "fish", "powershell"] {
        // `--descs=false` too, so a flag named inside some help text cannot mask the check.
        let no_flags = run_completion(&[shell, "--flags=false", "--descs=false"]);
        assert!(no_flags.contains("licenses"), "{shell}: {no_flags}");
        for flag in [
            "--limit",
            "-l limit",
            "--socket",
            "-l socket",
            "--help",
            "-l help",
        ] {
            assert!(
                !no_flags.contains(flag),
                "{shell} --flags=false still offers {flag}: {no_flags}"
            );
        }
        let flags = run_completion(&[shell, "--flags"]);
        assert!(flags.contains("socket"), "{shell}: {flags}");
    }

    const SOCKET_DESC: &str = "LocalAPI socket";
    const UP_DESC: &str = "Bring the node up";

    for shell in ["zsh", "fish", "powershell"] {
        let no_descs = run_completion(&[shell, "--descs=false"]);
        assert!(no_descs.contains("licenses"), "{shell}: {no_descs}");
        for desc in [LICENSES_DESC, SOCKET_DESC, UP_DESC, "Print help"] {
            assert!(
                !no_descs.contains(desc),
                "{shell} --descs=false still carries description {desc:?}"
            );
        }
        if shell == "fish" {
            assert!(
                !no_descs.contains(" -d '"),
                "fish --descs=false still emits -d descriptions"
            );
        }
        let with_descs = run_completion(&[shell, "--descs=true"]);
        assert!(with_descs.contains(LICENSES_DESC));
        assert!(with_descs.contains(SOCKET_DESC));
    }

    // Hidden flags must not be suggested by bash completion (clap_complete's Bash generator
    // ignores `hide`, so `tnet` filters hidden args before generating).
    let bash = run_completion(&["bash"]);
    for hidden in ["--no-remote-config", "--no-sync", "--host-routes"] {
        assert!(
            !bash.contains(hidden),
            "bash completion must not suggest hidden flag {hidden}"
        );
    }

    // Go boolean grammar: anything else is a parse error before any output.
    let out = Command::new(env!("CARGO_BIN_EXE_tnet"))
        .args(["completion", "bash", "--flags=maybe"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
}

/// Pipe `script` into `<shell> <args>`; `None` when the shell is not installed.
fn shell_run(shell: &str, args: &[&str], script: &str) -> Option<std::process::Output> {
    let mut child = Command::new(shell)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    Some(child.wait_with_output().unwrap())
}

#[test]
fn completion_scripts_pass_shell_syntax_checks() {
    for (shell, gen_args) in [
        ("bash", &["bash"][..]),
        ("bash", &["bash", "--flags=false"][..]),
        ("zsh", &["zsh"][..]),
        ("zsh", &["zsh", "--descs=false", "--flags=false"][..]),
        ("fish", &["fish"][..]),
        ("fish", &["fish", "--descs=false"][..]),
    ] {
        let script = run_completion(gen_args);
        let Some(out) = shell_run(shell, &["-n"], &script) else {
            continue;
        };
        assert!(
            out.status.success(),
            "{shell} -n rejected `tnet completion {gen_args:?}`: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

/// The bash script really completes: a nested subcommand after a global flag, and a flag three
/// levels down. Runs the completion function the way bash's `complete -F` would.
#[test]
fn bash_completion_completes_nested_commands_after_a_global_flag() {
    let script = run_completion(&["bash"]);
    let driver = format!(
        "{script}\n\
         run() {{ COMP_WORDS=(\"$@\"); COMP_CWORD=$(( $# - 1 )); \
         COMP_LINE=\"$*\"; COMP_POINT=${{#COMP_LINE}}; COMPREPLY=(); \
         _tnet tnet \"${{COMP_WORDS[COMP_CWORD]}}\" \"${{COMP_WORDS[COMP_CWORD-1]}}\" 2>/dev/null; \
         printf '%s\\n' \"${{COMPREPLY[@]}}\"; echo ---; }}\n\
         run tnet --socket /tmp/x lock st\n\
         run tnet lock log --li\n\
         run tnet --socket lock lo\n\
         run tnet --socket status lock st\n"
    );
    let Some(out) = shell_run("bash", &[], &driver) else {
        return;
    };
    let stdout = String::from_utf8(out.stdout).unwrap();
    let parts: Vec<&str> = stdout.split("---\n").collect();
    assert!(
        parts[0].lines().any(|l| l == "status"),
        "`tnet --socket /tmp/x lock st<TAB>` should offer status: {stdout:?} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        parts[1].lines().any(|l| l == "--limit"),
        "`tnet lock log --li<TAB>` should offer --limit: {stdout:?}"
    );
    // `--socket lock` must skip `lock` as `--socket`'s value instead of treating it as the `lock`
    // subcommand, so `lo<TAB>` offers top-level `login`/`logout`/`lock`, not `lock`'s `log`.
    assert!(
        parts[2].lines().any(|l| l == "login") && !parts[2].lines().any(|l| l == "log"),
        "`tnet --socket lock lo<TAB>` must skip --socket value and offer top-level commands: {stdout:?}"
    );
    assert!(
        parts[3].lines().any(|l| l == "status"),
        "`tnet --socket status lock st<TAB>` must skip --socket value and complete `lock status`: {stdout:?}"
    );
}
