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

#[test]
fn completion_generates_scripts_for_all_four_go_shells() {
    let bash = run_completion(&["bash"]);
    assert!(bash.contains("complete -F _tnet_completions tnet"));
    assert!(bash.contains("status"));
    assert!(bash.contains("--json"));

    let zsh = run_completion(&["zsh"]);
    assert!(zsh.contains("#compdef tnet"));
    assert!(zsh.contains("compdef _tnet tnet"));
    assert!(zsh.contains("status:"));

    let fish = run_completion(&["fish"]);
    assert!(fish.contains("complete -c tnet"));
    assert!(fish.contains("__fish_use_subcommand"));
    assert!(fish.contains("-a 'status'"));

    let pwsh = run_completion(&["powershell"]);
    assert!(pwsh.contains("Register-ArgumentCompleter -Native -CommandName 'tnet'"));
    assert!(pwsh.contains("'status'"));
}

#[test]
fn completion_honors_flags_and_descs_booleans() {
    let bash_no_flags = run_completion(&["bash", "--flags=false"]);
    assert!(bash_no_flags.contains("status"));
    assert!(
        !bash_no_flags.contains("--json"),
        "flags=false should omit flag completions"
    );

    let zsh_no_descs = run_completion(&["zsh", "--descs=false"]);
    assert!(zsh_no_descs.contains("'status'"));
    assert!(
        !zsh_no_descs.contains("'status:"),
        "descs=false should omit descriptions"
    );

    let fish_no_descs = run_completion(&["fish", "--descs=false", "--flags=false"]);
    assert!(fish_no_descs.contains("-a 'status'"));
    assert!(!fish_no_descs.contains(" -d "));
    assert!(!fish_no_descs.contains(" -l "));
}

#[test]
fn completion_bash_and_zsh_scripts_pass_shell_syntax_check() {
    for (shell, args) in [("bash", &["bash"][..]), ("zsh", &["zsh"][..])] {
        let script = run_completion(args);
        let Ok(mut child) = Command::new(shell)
            .arg("-n")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        else {
            continue;
        };
        child
            .stdin
            .take()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{shell} -n rejected generated completion script: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
