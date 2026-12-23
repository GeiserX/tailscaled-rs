//! `tnet lock init` must mean what `tailscale lock init` means, and the other lock commands send
//! what Go sends, in Go's order.
//!
//! Upstream's command is `tailscale lock init [--gen-disablement-for-support] --gen-disablements N
//! <trusted-key>...` (`cmd/tailscale/cli/tailnet-lock.go` @
//! `53a0d659afa51835dd7a9283873cca44261454f8`): the positionals are the tailnet lock **public keys**
//! initially trusted to sign nodes, the command **mints** the disablement secrets itself and prints
//! them once, and `--confirm` gates the whole thing. This fork took a single `<DISABLEMENT-SECRET>`
//! positional and forwarded it as the lock's disablement secret — the same command name with an
//! incompatible argument meaning, so `tnet lock init tlpub:…` did not fail: it gated the tailnet's
//! lock with a value that is, by construction, public.
//!
//! The unit tests next to `plan_lock_init` (src/bin/tnet.rs) pin the decision function itself. What
//! they cannot see is the surface an operator hits: whether clap accepts Go's flags at all, and —
//! the point of this file — **what actually goes on the wire**. Each test runs the built `tnet`
//! against a stub daemon on a Unix socket and inspects the requests it received, so "a trusted key
//! is never sent as a secret" and "the secret printed is the secret sent" are checked end to end
//! rather than argued.

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tailscaled_rs::localapi::{LockReport, LockTrustedKey, Request, Response};

/// Per-process-unique counter so tests running in parallel never share a socket path.
static UNIQUE: AtomicU64 = AtomicU64::new(0);

/// A stub daemon: it answers a fixed queue of replies, one per connection (the CLI opens a fresh
/// connection per request), and records every request it was sent.
struct StubDaemon {
    socket: PathBuf,
    seen: Arc<Mutex<Vec<Request>>>,
}

impl StubDaemon {
    /// Start the stub, serving `replies` in order on a socket of its own.
    fn start(replies: Vec<Response>) -> StubDaemon {
        let n = UNIQUE.fetch_add(1, Ordering::Relaxed);
        let socket =
            std::env::temp_dir().join(format!("tnet-lockinit-{}-{n}.sock", std::process::id()));
        let _ = std::fs::remove_file(&socket);
        let listener = UnixListener::bind(&socket).expect("bind the stub daemon socket");
        let seen = Arc::new(Mutex::new(Vec::new()));

        let thread_seen = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut replies = replies.into_iter();
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut line = String::new();
                if BufReader::new(stream.try_clone().expect("clone the accepted stub stream"))
                    .read_line(&mut line)
                    .is_err()
                {
                    break;
                }
                if let Ok(req) = serde_json::from_str::<Request>(line.trim()) {
                    thread_seen.lock().expect("stub request log").push(req);
                }
                let reply = replies.next().unwrap_or(Response::Error {
                    message: "stub daemon: no reply queued for this request".into(),
                });
                let mut body = serde_json::to_vec(&reply).expect("serialize the stub reply");
                body.push(b'\n');
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        StubDaemon { socket, seen }
    }

    /// Run the built `tnet` against this stub.
    fn tnet(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_tnet"))
            .arg("--socket")
            .arg(&self.socket)
            .args(args)
            .output()
            .expect("the `tnet` binary built for this test should run")
    }

    /// The requests the stub was sent, in order.
    fn requests(&self) -> Vec<Request> {
        self.seen.lock().expect("stub request log").clone()
    }
}

impl Drop for StubDaemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket);
    }
}

/// A lock status reply saying the lock is off — the state `lock init` is for.
fn lock_off() -> Response {
    Response::Lock(LockReport {
        public_key: TRUSTED_KEY.into(),
        ..Default::default()
    })
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A 64-hex tailnet lock public key. Not a real key; nothing here verifies one.
const TRUSTED_KEY: &str = "tlpub:0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
const OTHER_KEY: &str = "tlpub:2222222222222222222222222222222222222222222222222222222222222222";

/// Go's flags have to exist on this surface, or a command line copied from upstream dies at
/// argument parsing with clap's wording instead of reaching the command.
#[test]
fn lock_init_help_carries_gos_argument_grammar() {
    let daemon = StubDaemon::start(vec![]);
    let out = daemon.tnet(&["lock", "init", "--help"]);
    assert!(out.status.success(), "--help should exit 0");
    let help = stdout(&out);
    for expected in [
        "--gen-disablements",
        "--gen-disablement-for-support",
        "--confirm",
        "TRUSTED-KEY",
    ] {
        assert!(
            help.contains(expected),
            "`tnet lock init --help` should mention {expected}; got:\n{help}"
        );
    }
}

/// This node's own key must be trusted, or it could not sign the other nodes. Nothing may be
/// initialized without it.
#[test]
fn an_init_without_the_key_of_this_node_is_refused() {
    for args in [
        &["lock", "init", "--confirm"][..],
        &["lock", "init", "--confirm", OTHER_KEY],
    ] {
        let daemon = StubDaemon::start(vec![lock_off()]);
        let out = daemon.tnet(args);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            stderr(&out).contains(
                "the tailnet lock key of the current node must be one of the trusted keys during \
                 initialization"
            ),
            "{}",
            stderr(&out)
        );
        assert!(
            matches!(daemon.requests().as_slice(), [Request::LockStatus]),
            "{:?}",
            daemon.requests()
        );
    }
}

/// The fork's old positional — a bare hex secret — now parses as what Go would parse it as: a
/// malformed key. It must not silently keep its old meaning.
#[test]
fn the_old_bare_secret_positional_is_read_as_a_malformed_key() {
    let daemon = StubDaemon::start(vec![lock_off()]);
    let out = daemon.tnet(&[
        "lock",
        "init",
        "--confirm",
        "00112233445566778899aabbccddeeff",
    ]);
    assert!(
        !out.status.success(),
        "the old grammar must not silently work"
    );
    let err = stderr(&out);
    assert!(
        err.contains("parsing key 1") && err.contains("tlpub:"),
        "expected Go's key parse error: {err}"
    );
    assert!(
        matches!(daemon.requests().as_slice(), [Request::LockStatus]),
        "{:?}",
        daemon.requests()
    );
}

/// Without `--confirm`, Go prints what it would do and the exact command to re-run, and changes
/// nothing. The re-run line has to be runnable as printed.
#[test]
fn without_confirm_the_command_only_prints_how_to_re_run_it() {
    let daemon = StubDaemon::start(vec![lock_off()]);
    let out = daemon.tnet(&["lock", "init", TRUSTED_KEY]);
    assert!(
        out.status.success(),
        "the two-step preview should exit 0: {}",
        stderr(&out)
    );
    let text = stdout(&out);
    assert!(
        text.contains("If this is correct, please re-run this command with the --confirm flag:"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "lock init --confirm --gen-disablements 1 {TRUSTED_KEY}\n"
        )),
        "{text}"
    );
    assert!(
        !text.contains("disablement-secret:"),
        "no secret may be minted before the operator confirms: {text}"
    );
    assert!(
        matches!(daemon.requests().as_slice(), [Request::LockStatus]),
        "{:?}",
        daemon.requests()
    );
}

/// An already-enabled lock is refused in one line, before any init is attempted.
#[test]
fn an_enabled_lock_is_refused() {
    let daemon = StubDaemon::start(vec![Response::Lock(LockReport {
        enabled: true,
        head: "AAAA".into(),
        ..Default::default()
    })]);
    let out = daemon.tnet(&["lock", "init", "--confirm"]);
    assert!(!out.status.success());
    assert!(
        stderr(&out).contains("tailnet lock is already enabled"),
        "{}",
        stderr(&out)
    );
    assert!(
        matches!(daemon.requests().as_slice(), [Request::LockStatus]),
        "{:?}",
        daemon.requests()
    );
}

fn init_request(daemon: &StubDaemon) -> (Vec<LockTrustedKey>, Vec<String>, Option<String>) {
    match daemon.requests().as_slice() {
        [
            Request::LockStatus,
            Request::LockInit {
                trusted_keys,
                disablement_values,
                support_disablement,
            },
        ] => (
            trusted_keys.clone(),
            disablement_values.clone(),
            support_disablement.clone(),
        ),
        other => panic!("expected a status query and then an init: {other:?}"),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The values of the secrets that `text` prints.
fn printed_values(text: &str) -> Vec<String> {
    let secrets = text
        .lines()
        .filter_map(|line| line.strip_prefix("\tdisablement-secret:"));
    secrets
        .map(|secret| {
            assert_eq!(secret.len(), 64, "a secret has 32 bytes: {secret}");
            let bytes: Vec<u8> = (0..64)
                .step_by(2)
                .map(|i| u8::from_str_radix(&secret[i..i + 2], 16).unwrap())
                .collect();
            hex(&ts_tka::disablement_value(&bytes))
        })
        .collect()
}

/// The values that the daemon gets belong to the secrets that the command prints. The secrets
/// themselves are not sent, except the one for support.
#[test]
fn the_printed_secrets_can_disable_the_lock() {
    let done = Response::Ok {
        message: String::new(),
    };
    let daemon = StubDaemon::start(vec![lock_off(), done]);
    let weighted = format!("{OTHER_KEY}?3");
    let out = daemon.tnet(&[
        "lock",
        "init",
        "--confirm",
        "--gen-disablements=2",
        "--gen-disablement-for-support",
        TRUSTED_KEY,
        &weighted,
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.ends_with("Initialization complete.\n"), "{text}");
    let (keys, values, support) = init_request(&daemon);
    let keys: Vec<_> = keys.iter().map(|k| (k.key.as_str(), k.votes)).collect();
    assert_eq!(keys, [(TRUSTED_KEY, 1), (OTHER_KEY, 3)]);
    let printed = printed_values(&text);
    assert_eq!((printed.len(), values.len()), (2, 3));
    assert_eq!(printed, values[..2]);
    assert_ne!(values[0], values[1]);
    let support = support.expect("a secret for support");
    assert!(!text.to_lowercase().contains(&support), "{text}");
}

/// Control can have turned the lock on although its answer did not arrive. The secrets of such a lock
/// must not be lost.
#[test]
fn a_failed_init_does_not_lose_the_secrets() {
    let refused = Response::Error {
        message: "initialization failed: network error".into(),
    };
    let daemon = StubDaemon::start(vec![lock_off(), refused]);
    let out = daemon.tnet(&["lock", "init", "--confirm", TRUSTED_KEY]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(
        err.starts_with("error: initialization failed: network error\n"),
        "{err}"
    );
    assert_eq!(printed_values(&err), init_request(&daemon).1);
    assert!(!stdout(&out).contains("disablement-secret:"));

    let denied = Response::Error {
        message: "lock init access denied".into(),
    };
    let daemon = StubDaemon::start(vec![lock_off(), denied]);
    let out = daemon.tnet(&["lock", "init", "--confirm", TRUSTED_KEY]);
    assert_eq!(out.status.code(), Some(1));
    let root = std::process::Command::new("id").arg("-u").output().unwrap();
    if root.stdout != b"0\n" {
        assert!(printed_values(&stderr(&out)).is_empty(), "{}", stderr(&out));
    }
}

fn done() -> Response {
    Response::Ok {
        message: String::new(),
    }
}

/// The status of a node whose lock trusts it and `others`.
fn lock_on(others: &[&str]) -> Response {
    let keys = [&[TRUSTED_KEY], others].concat();
    let keys = keys.iter().map(|key| LockTrustedKey {
        key: key.to_string(),
        votes: 1,
        ..Default::default()
    });
    Response::Lock(LockReport {
        enabled: true,
        head: "AAAA".into(),
        public_key: TRUSTED_KEY.into(),
        trusted_keys: keys.collect(),
        ..Default::default()
    })
}

/// Run `args` against `replies`: the exit code, stdout, stderr and the requests.
fn run(replies: Vec<Response>, args: &[&str]) -> (i32, String, String, Vec<Request>) {
    let daemon = StubDaemon::start(replies);
    let out = daemon.tnet(args);
    let code = out.status.code().expect("an exit code");
    (code, stdout(&out), stderr(&out), daemon.requests())
}

/// The command fails with `error`, and only the first `sent` requests went out.
fn fails(replies: Vec<Response>, args: &[&str], error: &str, sent: usize) {
    let (code, out, err, requests) = run(replies, args);
    assert_eq!(code, 1, "{args:?}: {out}{err}");
    assert!(err.contains(error), "{args:?}: {err}");
    assert_eq!(requests.len(), sent, "{args:?}: {requests:?}");
}

#[test]
fn lock_without_a_subcommand_is_status() {
    let (code, out, err, requests) = run(vec![lock_on(&[])], &["lock"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("Tailnet Lock is ENABLED.\n"), "{out}");
    assert!(
        out.contains(&format!("\t{TRUSTED_KEY}\t1\t(self)\n")),
        "{out}"
    );
    assert!(matches!(requests.as_slice(), [Request::LockStatus]));
}

/// Go `runTailnetLockAdd` (`cmd/tailscale/cli/tailnet-lock.go:456-480`): nothing is printed.
#[test]
fn add_sends_the_keys_and_votes() {
    let weighted = format!("{OTHER_KEY}?3");
    let (code, out, err, requests) = run(vec![lock_on(&[]), done()], &["lock", "add", &weighted]);
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    match requests.as_slice() {
        [Request::LockStatus, Request::LockModify { add, remove }] => {
            assert_eq!((add[0].key.as_str(), add[0].votes), (OTHER_KEY, 3));
            assert!(add.len() == 1 && remove.is_empty());
        }
        other => panic!("{other:?}"),
    }
    let missing = "missing argument, expected one or more tailnet lock keys";
    fails(vec![], &["lock", "add"], missing, 0);
    fails(
        vec![],
        &["lock", "add", "disablement:00"],
        "parsing key 1: ",
        0,
    );
    let off = "tailnet lock is not enabled";
    fails(vec![lock_off()], &["lock", "add", OTHER_KEY], off, 1);
}

fn lock_key() -> tailscale::keys::NetworkLockPrivateKey {
    tailscale::keys::NetworkLockPrivateKey::random()
}

/// Go `runTailnetLockRemove` (`cmd/tailscale/cli/tailnet-lock.go:334-402`): each node that the key
/// signed is signed again before the key goes, with the rotation key it had.
#[test]
fn remove_signs_the_nodes_again_first() {
    let (node, rotation) = ([5; 32], [6; 32]);
    let signature = ts_tka::NodeKeySignature::sign_direct_with_rotation(
        &node,
        &rotation,
        &lock_key().signing_key(),
    );
    let signatures = || Response::LockSigs {
        signatures: vec![hex(&signature.serialize())],
    };
    let args = ["lock", "remove", OTHER_KEY];
    let replies = vec![lock_on(&[OTHER_KEY]), signatures(), done(), done()];
    let (code, out, err, requests) = run(replies, &args);
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    match requests.as_slice() {
        [
            Request::LockStatus,
            Request::LockAffectedSigs { key },
            Request::LockSign {
                node_key,
                rotation_key,
            },
            Request::LockModify { add, remove },
        ] => {
            assert_eq!(key, OTHER_KEY);
            assert_eq!(*node_key, format!("nodekey:{}", hex(&node)));
            assert_eq!(*rotation_key, Some(format!("tlpub:{}", hex(&rotation))));
            assert!(add.is_empty());
            assert_eq!(remove, &[OTHER_KEY]);
        }
        other => panic!("{other:?}"),
    }

    // The key stays when a node cannot be signed: that node would be locked out.
    let refused = || Response::Error {
        message: "signing failed: network error".into(),
    };
    let replies = vec![lock_on(&[OTHER_KEY]), signatures(), refused(), done()];
    let error = format!("failed to sign nodekey:{}: signing failed", hex(&node));
    fails(replies, &args, &error, 3);
    let replies = vec![lock_on(&[OTHER_KEY]), refused(), done()];
    fails(replies, &args, "affected sigs for key ", 2);
}

#[test]
fn remove_refuses_what_would_lock_nodes_out() {
    let last = "cannot remove the last trusted signing key; use 'tnet lock disable'";
    fails(
        vec![lock_on(&[])],
        &["lock", "remove", TRUSTED_KEY],
        last,
        1,
    );
    let own = "cannot remove local trusted signing key while resigning";
    let args = ["lock", "remove", OTHER_KEY, TRUSTED_KEY];
    fails(vec![lock_on(&[OTHER_KEY])], &args, own, 1);
    let off = "tailnet lock is not enabled";
    fails(vec![lock_off()], &["lock", "remove", OTHER_KEY], off, 1);
    fails(vec![], &["lock", "remove"], "missing argument", 0);

    // As in Go, a script that gives the flag is not asked.
    let args = ["lock", "remove", "--re-sign=false", TRUSTED_KEY];
    let (code, out, err, requests) = run(vec![lock_on(&[OTHER_KEY]), done()], &args);
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    let sent = matches!(
        requests.as_slice(),
        [Request::LockStatus, Request::LockModify { remove, .. }] if remove == &[TRUSTED_KEY]
    );
    assert!(sent, "{requests:?}");
}

/// Go `runTailnetLockSign` (`cmd/tailscale/cli/tailnet-lock.go:494-542`).
#[test]
fn sign_takes_a_node_key_or_an_auth_key() {
    let node_key = format!("nodekey:{}", "05".repeat(32));
    let (code, out, err, requests) = run(vec![done()], &["lock", "sign", &node_key, OTHER_KEY]);
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    match requests.as_slice() {
        [
            Request::LockSign {
                node_key: sent,
                rotation_key,
            },
        ] => {
            assert_eq!(*sent, node_key);
            assert_eq!(rotation_key.as_deref(), Some(OTHER_KEY));
        }
        other => panic!("{other:?}"),
    }
    fails(vec![], &["lock", "sign"], "usage: tnet lock sign", 0);
    fails(vec![], &["lock", "sign", "junk"], "decoding node-key: ", 0);
    let args = ["lock", "sign", &node_key, "junk"];
    fails(vec![], &args, "decoding rotation-key: ", 0);
    let not_trusted = Response::Error {
        message: format!(
            "signing failed: {}",
            tailscaled_rs::localapi::LOCK_NOT_TRUSTED
        ),
    };
    let hint = "Try again on a signing device instead.";
    fails(vec![not_trusted], &["lock", "sign", &node_key], hint, 1);

    // The auth key can come from a file, and only the signed key is printed.
    let file = std::env::temp_dir().join(format!("tnet-lock-key-{}", std::process::id()));
    std::fs::write(&file, "tskey-auth-kXCNTRL-secret\n").unwrap();
    let from_file = format!("file:{}", file.display());
    let signed = Response::LockAuthKey {
        auth_key: "tskey-auth-kXCNTRL-secret--TLsigned".into(),
    };
    for args in [
        ["lock", "sign", &from_file],
        ["lock", "sign", "tskey-auth-kXCNTRL-secret"],
        ["lock", "tskey-wrap", "tskey-auth-kXCNTRL-secret"],
    ] {
        let (code, out, err, requests) = run(vec![signed.clone()], &args);
        assert_eq!(code, 0, "{err}");
        assert_eq!(out, "tskey-auth-kXCNTRL-secret--TLsigned\n");
        let sent = matches!(
            requests.as_slice(),
            [Request::LockSignAuthKey { auth_key }] if auth_key == "tskey-auth-kXCNTRL-secret"
        );
        assert!(sent, "{requests:?}");
    }
    std::fs::remove_file(&file).unwrap();
    let args = ["lock", "sign", "tskey-auth-kXCNTRL-secret--TLsigned"];
    fails(vec![], &args, "provided key was already wrapped", 0);
}

/// Go `runTailnetLockRevokeKeys` (`cmd/tailscale/cli/tailnet-lock.go:831-932`).
#[test]
fn revoke_keys_goes_from_node_to_node() {
    let recovery = |signers: usize| {
        let key = ts_tka::AumKey {
            kind: ts_tka::KeyKind::Ed25519,
            votes: 1,
            public: vec![1; 32],
            meta: Vec::new(),
        };
        let aum = ts_tka::Aum::new_genesis_checkpoint(vec![key], vec![vec![2; 32]]);
        let mut aum = aum.unwrap();
        for _ in 0..signers {
            aum.sign(&lock_key().signing_key());
        }
        hex(&aum.serialize())
    };
    let answer = |recovery: &str| Response::LockRecovery {
        recovery: recovery.to_string(),
    };
    let (one, two) = (recovery(1), recovery(2));

    let (code, out, err, requests) = run(vec![answer(&one)], &["lock", "revoke-keys", OTHER_KEY]);
    assert_eq!(code, 0, "{err}");
    let first = "Run the following command on another machine with a trusted tailnet lock key:\n\t";
    assert!(out.starts_with(first), "{out}");
    let next = format!(" lock revoke-keys --cosign {}\n", one.to_uppercase());
    assert!(out.ends_with(&next), "{out}");
    let sent = matches!(
        requests.as_slice(),
        [Request::LockRecoveryStart { remove, fork_from: None }] if remove == &[OTHER_KEY]
    );
    assert!(sent, "{requests:?}");

    // The printed text works as the next argument.
    let args = ["lock", "revoke-keys", "--cosign", &one.to_uppercase()];
    let (code, out, err, requests) = run(vec![answer(&two)], &args);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.starts_with("Co-signing completed successfully.\n"),
        "{out}"
    );
    let last = format!(" lock revoke-keys --finish {}\n", two.to_uppercase());
    assert!(out.ends_with(&last), "{out}");
    let sent = matches!(
        requests.as_slice(),
        [Request::LockRecoveryCosign { recovery }] if *recovery == one
    );
    assert!(sent, "{requests:?}");

    let args = ["lock", "revoke-keys", "--finish", &two];
    let (code, out, err, _) = run(vec![done()], &args);
    assert_eq!((code, out.as_str()), (0, "Recovery completed.\n"), "{err}");

    // With both flags the co-signed recovery is the one that counts.
    let args = ["lock", "revoke-keys", "--cosign", "--finish", &one];
    let (code, _, err, requests) = run(vec![answer(&two), done()], &args);
    assert_eq!(code, 0, "{err}");
    match requests.as_slice() {
        [
            Request::LockRecoveryCosign { recovery: cosigned },
            Request::LockRecoveryFinish { recovery: finished },
        ] => {
            assert_eq!(*cosigned, one);
            assert_eq!(finished.to_lowercase(), two);
        }
        other => panic!("{other:?}"),
    }

    fails(vec![], &["lock", "revoke-keys"], "missing argument", 0);
    let args = ["lock", "revoke-keys", "--fork-from", "junk", OTHER_KEY];
    fails(vec![], &args, "invalid fork-from hash", 0);
    fails(vec![], &["lock", "revoke-keys", "--finish"], "usage: ", 0);
    fails(
        vec![],
        &["lock", "revoke-keys", "--finish", "zz"],
        "parsing hex: ",
        0,
    );
    let args = ["lock", "revoke-keys", "--finish", "00"];
    fails(vec![], &args, "decoding recovery AUM: ", 0);
    let refused = Response::Error {
        message: "network error".into(),
    };
    let args = ["lock", "revoke-keys", "--finish", &two];
    fails(vec![refused], &args, "submitting recovery AUM failed: ", 1);
}

#[test]
fn disable_and_local_disable() {
    let secret = "0A".repeat(32);
    let printed = format!("disablement-secret:{secret}");
    let (code, out, err, requests) = run(vec![done()], &["lock", "disable", &printed]);
    assert_eq!((code, out.as_str()), (0, ""), "{err}");
    let sent = matches!(
        requests.as_slice(),
        [Request::LockDisable { secret_hex }] if *secret_hex == secret
    );
    assert!(sent, "{requests:?}");
    let (code, _, err, requests) = run(vec![done()], &["lock", "local-disable"]);
    assert_eq!(code, 0, "{err}");
    assert!(matches!(requests.as_slice(), [Request::LockLocalDisable]));
}
