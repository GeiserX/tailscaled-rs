//! Tailnet Lock: the engine calls behind the `tnet lock` commands (Go `ipn/localapi/tailnetlock.go` and
//! `ipn/ipnlocal/tailnet-lock.go`). The engine signs and verifies. This module translates the text
//! forms of the LocalAPI, and gives Go's wording to errors.
//!
//! A change reaches control only. This node picks it up like every other node, when control sends the
//! next network map and the engine has verified the change.

use tailscale::TkaWriteError;

use super::diag::{base32_nopad, decode_hex, encode_hex};
use crate::localapi::{
    LOCK_NOT_TRUSTED, LockLogEntry, LockLogReport, LockReport, LockTrustedKey, Request, Response,
};

type Key = tailscale::keys::NetworkLockPublicKey;

/// Answer one of the `Lock...` requests.
pub(super) async fn command(dev: &tailscale::Device, request: Request) -> Response {
    let done = match request {
        Request::LockStatus => return status(dev).await,
        Request::LockLog { limit } => return log(dev, limit).await,
        Request::LockLocalDisable => return local_disable(dev).await,
        Request::LockDisable { secret_hex } => return disable(dev, &secret_hex).await,
        Request::LockInit {
            trusted_keys,
            disablement_values,
            support_disablement,
        } => init(dev, &trusted_keys, &disablement_values, support_disablement).await,
        Request::LockModify { add, remove } => modify(dev, &add, &remove).await,
        Request::LockAffectedSigs { key } => affected_sigs(dev, &key).await,
        Request::LockSign {
            node_key,
            rotation_key,
        } => sign(dev, &node_key, rotation_key.as_deref()).await,
        Request::LockSignAuthKey { auth_key } => sign_auth_key(dev, &auth_key).await,
        Request::LockRecoveryStart { remove, fork_from } => {
            recovery_start(dev, &remove, fork_from.as_deref()).await
        }
        Request::LockRecoveryCosign { recovery } => recovery_cosign(dev, &recovery).await,
        Request::LockRecoveryFinish { recovery } => recovery_finish(dev, &recovery).await,
        _ => Err("not a tailnet lock request".to_string()),
    };
    done.unwrap_or_else(|message| Response::Error { message })
}

fn done() -> Response {
    Response::Ok {
        message: String::new(),
    }
}

/// The engine's error with Go's text where Go has one (`errTailnetLockNotActive`,
/// `ipn/ipnlocal/tailnet-lock.go:51`).
fn go_error(e: TkaWriteError) -> String {
    match e {
        TkaWriteError::NotActive => "tailnet-lock is not active".to_string(),
        e => e.to_string(),
    }
}

fn parse_key(key: &str) -> Result<Key, String> {
    key.parse()
        .map_err(|_| format!("invalid tailnet lock key {key:?}: expected `tlpub:<hex>`"))
}

fn key_ids(keys: &[String]) -> Result<Vec<Vec<u8>>, String> {
    keys.iter()
        .map(|key| Ok(parse_key(key)?.to_bytes().to_vec()))
        .collect()
}

fn aum_keys(keys: &[LockTrustedKey]) -> Result<Vec<ts_tka::AumKey>, String> {
    keys.iter()
        .map(|key| {
            Ok(ts_tka::AumKey {
                kind: ts_tka::KeyKind::Ed25519,
                votes: key.votes,
                public: parse_key(&key.key)?.to_bytes().to_vec(),
                meta: Vec::new(),
            })
        })
        .collect()
}

/// Go `TailnetLockInit` (`ipn/ipnlocal/tailnet-lock.go:696-768`). The engine signs every node that
/// control names, so no node loses its connection when the lock starts.
async fn init(
    dev: &tailscale::Device,
    trusted_keys: &[LockTrustedKey],
    disablement_values: &[String],
    support_disablement: Option<String>,
) -> Result<Response, String> {
    let failed = |e: String| format!("initialization failed: {e}");
    let bytes = |hex: &str| decode_hex(hex).ok_or("a disablement is not hex-encoded".to_string());
    let keys = aum_keys(trusted_keys).map_err(failed)?;
    let values: Result<Vec<_>, _> = disablement_values.iter().map(|v| bytes(v)).collect();
    let support = support_disablement.as_deref().map_or(Ok(Vec::new()), bytes);
    dev.tka_init_with_keys(keys, values.map_err(failed)?, support.map_err(failed)?)
        .await
        .map_err(|e| failed(go_error(e)))?;
    Ok(done())
}

/// Go `TailnetLockModify` (`ipn/ipnlocal/tailnet-lock.go:898-975`), with the prefix of its LocalAPI
/// handler.
fn modify_failed(e: TkaWriteError) -> String {
    let e = go_error(e);
    format!("tailnet-lock modify failed: modify tailnet-lock keys: {e}")
}

async fn modify(
    dev: &tailscale::Device,
    add: &[LockTrustedKey],
    remove: &[String],
) -> Result<Response, String> {
    dev.tka_modify(aum_keys(add)?, key_ids(remove)?)
        .await
        .map_err(modify_failed)?;
    Ok(done())
}

/// Go `TailnetLockAffectedSigs` (`ipn/ipnlocal/tailnet-lock.go:1063-1117`). The engine verifies each
/// signature that control returns.
async fn affected_sigs(dev: &tailscale::Device, key: &str) -> Result<Response, String> {
    let key = parse_key(key)?.to_bytes().to_vec();
    let signatures = dev.tka_affected_sigs(key).await.map_err(go_error)?;
    Ok(Response::LockSigs {
        signatures: signatures.iter().map(|sig| encode_hex(sig)).collect(),
    })
}

/// Go `TailnetLockSign` (`ipn/ipnlocal/tailnet-lock.go:844-890`).
async fn sign(
    dev: &tailscale::Device,
    node_key: &str,
    rotation_key: Option<&str>,
) -> Result<Response, String> {
    let node: tailscale::keys::NodePublicKey = node_key
        .parse()
        .map_err(|_| format!("invalid node key {node_key:?}: expected `nodekey:<hex>`"))?;
    let rotation = rotation_key.map(parse_key).transpose()?;
    let rotation = rotation.map(|key| key.to_bytes());
    dev.tka_sign_with_rotation(&node, rotation.as_ref().map(<[u8; 32]>::as_slice))
        .await
        .map_err(|e| match e {
            TkaWriteError::NotTrusted => format!("signing failed: {}", LOCK_NOT_TRUSTED),
            e => format!("signing failed: {}", go_error(e)),
        })?;
    Ok(done())
}

/// Go `wrapAuthKey` (`cmd/tailscale/cli/tailnet-lock.go:756-798`): the engine makes a key for this
/// auth key only, signs with it, and adds it to the trusted keys.
async fn sign_auth_key(dev: &tailscale::Device, auth_key: &str) -> Result<Response, String> {
    match dev.tka_sign_auth_key(auth_key).await {
        Ok(auth_key) => Ok(Response::LockAuthKey { auth_key }),
        Err(e @ TkaWriteError::AlreadyWrapped) => Err(e.to_string()),
        Err(e @ TkaWriteError::NotActive) => Err(format!("wrapping failed: {}", go_error(e))),
        Err(e) => Err(format!("add key failed: {}", modify_failed(e))),
    }
}

/// Go `TailnetLockGenerateRecoveryAUM` (`ipn/ipnlocal/tailnet-lock.go:1129-1155`).
async fn recovery_start(
    dev: &tailscale::Device,
    remove: &[String],
    fork_from: Option<&str>,
) -> Result<Response, String> {
    let fork_from = match fork_from {
        Some(hash) => {
            Some(ts_tka::AumHash::from_base32(hash).ok_or("decoding fork-from: not a hash")?)
        }
        None => None,
    };
    let recovery = dev
        .tka_generate_recovery_aum(key_ids(remove)?, fork_from)
        .await
        .map_err(go_error)?;
    Ok(Response::LockRecovery {
        recovery: encode_hex(&recovery),
    })
}

fn recovery_bytes(recovery: &str) -> Result<Vec<u8>, String> {
    decode_hex(recovery).ok_or("decoding AUM".to_string())
}

/// Go `TailnetLockCosignRecoveryAUM` (`ipn/ipnlocal/tailnet-lock.go:1167-1194`).
async fn recovery_cosign(dev: &tailscale::Device, recovery: &str) -> Result<Response, String> {
    let recovery = dev
        .tka_cosign_recovery_aum(&recovery_bytes(recovery)?)
        .await
        .map_err(go_error)?;
    Ok(Response::LockRecovery {
        recovery: encode_hex(&recovery),
    })
}

/// Go `TailnetLockSubmitRecoveryAUM` (`ipn/ipnlocal/tailnet-lock.go:1201-1219`).
async fn recovery_finish(dev: &tailscale::Device, recovery: &str) -> Result<Response, String> {
    dev.tka_submit_recovery_aum(&recovery_bytes(recovery)?)
        .await
        .map_err(go_error)?;
    Ok(done())
}

/// Disable Tailnet Lock for the tailnet (Go `tailscale lock disable`). The secret is never logged, and
/// no error repeats it.
async fn disable(dev: &tailscale::Device, secret_hex: &str) -> Response {
    let Some(secret) = decode_hex(secret_hex) else {
        return Response::Error {
            message: "invalid disablement secret: expected a hex-encoded value".to_string(),
        };
    };
    match dev.tka_disable(secret).await {
        Ok(()) => done(),
        Err(e) => Response::Error {
            message: format!("tailnet-lock disable failed: {e}"),
        },
    }
}

/// This node's verified copy of the lock (Go `b.tka.authority`), or `None` without one. The engine
/// gives out the chain of changes that it verified, and the state is what that chain adds up to.
async fn authority(dev: &tailscale::Device) -> Result<Option<ts_tka::Authority>, String> {
    let log = dev
        .tka_log(usize::MAX)
        .await
        .map_err(|e| format!("tailnet lock log query failed: {e}"))?;
    if log.is_empty() {
        return Ok(None);
    }
    log.iter()
        .rev()
        .map(|change| ts_tka::Aum::from_cbor(&change.raw))
        .collect::<Result<Vec<_>, _>>()
        .and_then(|chain| ts_tka::Authority::from_chain(&chain))
        .map(Some)
        .map_err(|e| format!("reading the tailnet lock state: {e}"))
}

/// Report Tailnet Lock (TKA) status (Go `TailnetLockStatus`, `ipn/ipnlocal/tailnet-lock.go:588-675`).
/// As in Go, the lock counts as enabled while this node holds a verified copy of it. What control
/// announces is not enough: after `lock local-disable` control still announces the lock, and this node
/// no longer enforces it.
async fn status(dev: &tailscale::Device) -> Response {
    let (public_key, node_key) = {
        let keys = dev.watch_key_state();
        let keys = keys.borrow();
        (
            keys.network_lock_key.public_key().cli_string(),
            keys.node_key.public_key(),
        )
    };
    let mut report = LockReport {
        public_key,
        node_key: node_key.to_string(),
        ..Default::default()
    };
    let authority = match authority(dev).await {
        Ok(Some(authority)) => authority,
        Ok(None) => return Response::Lock(report),
        Err(message) => return Response::Error { message },
    };
    report.enabled = true;
    report.head = authority.head().to_base32();
    report.state_id = authority.state_ids().0;
    report.trusted_keys = authority
        .aum_keys()
        .into_iter()
        .map(|key| LockTrustedKey {
            key: format!("tlpub:{}", encode_hex(&key.public)),
            votes: key.votes,
            metadata: key.meta.into_iter().collect(),
        })
        .collect();
    match dev.tka_status().await {
        Ok(status) => report.disabled = status.is_some_and(|s| s.disabled),
        Err(e) => {
            return Response::Error {
                message: format!("tailnet lock status query failed: {e}"),
            };
        }
    }
    // Without a network map there is no signature to look at yet.
    if let Ok(Ok(node)) = tokio::time::timeout(super::STATUS_QUERY_TIMEOUT, dev.self_node()).await {
        report.node_key_signed = authority
            .node_key_authorized(&node.node_key.to_bytes(), &node.key_signature)
            .is_ok();
        report.node_key_signature = encode_hex(&node.key_signature);
    }
    Response::Lock(report)
}

/// Read the Tailnet Lock update-chain history (Go `tailscale lock log`): up to `limit` changes that
/// this node holds and verified, newest first. A pure local read, with no request to control.
///
/// Hashes are sent as base32 without padding (Go `AUMHash`'s text form), signer key ids as
/// `tlpub:<hex>`, and the raw CBOR as hex, so the wire [`LockLogEntry`](LockLogEntry)
/// is plain text.
async fn log(dev: &tailscale::Device, limit: usize) -> Response {
    // One entry more than nothing tells "the lock is off" from "no entries were asked for".
    let mut entries = match dev.tka_log(limit.max(1)).await {
        Ok(entries) => entries,
        Err(e) => {
            return Response::Error {
                message: format!("tailnet lock log query failed: {e}"),
            };
        }
    };
    let enabled = !entries.is_empty();
    entries.truncate(limit);
    Response::LockLog(LockLogReport {
        enabled,
        entries: entries
            .into_iter()
            .map(|e| LockLogEntry {
                hash: base32_nopad(&e.aum_hash),
                change: e.change,
                signer_key_ids: e
                    .signer_key_ids
                    .iter()
                    .map(|id| format!("tlpub:{}", encode_hex(id)))
                    .collect(),
                raw: encode_hex(&e.raw),
            })
            .collect(),
    })
}

/// Disable Tailnet Lock on this node only (the `tnet lock local-disable` / Go `tailscale lock
/// local-disable` path). Calls [`Device::tka_force_local_disable`](tailscale::Device::tka_force_local_disable),
/// the engine's port of Go `TailnetLockForceLocalDisable` (`ipn/ipnlocal/tailnet-lock.go:813-835`): it
/// records the current authority's `"{id1}:{id2}"` state id in the persisted
/// `DisallowedTKAStateIDs`, removes the stored chain and stops enforcing. Nothing goes to control.
///
/// The denylist reaches disk through the engine's key-state feed, which the daemon's node-key writer
/// already saves (`Backend::start_key_writer`); Go writes it with the prefs before it replies.
async fn local_disable(dev: &tailscale::Device) -> Response {
    match dev.tka_force_local_disable().await {
        Ok(()) => Response::Ok {
            message: "Tailnet Lock disabled on this node".to_string(),
        },
        Err(e) => Response::Error {
            message: local_disable_error(&e),
        },
    }
}

/// Go's wording for a failed local disable: `serveTKALocalDisable` prefixes the backend error with
/// `tailnet-lock local disable failed: ` (`ipn/localapi/tailnetlock.go:254-256`), and the backend says
/// `tailnet-lock is not active` when there is no lock (`errTailnetLockNotActive`,
/// `ipn/ipnlocal/tailnet-lock.go:51,816-818`). The engine reports that case as
/// [`std::io::ErrorKind::NotFound`] with its own text, so it is mapped back to Go's.
fn local_disable_error(e: &std::io::Error) -> String {
    if e.kind() == std::io::ErrorKind::NotFound {
        "tailnet-lock local disable failed: tailnet-lock is not active".to_string()
    } else {
        format!("tailnet-lock local disable failed: {e}")
    }
}

#[cfg(test)]
mod tests {
    /// Go `serveTKALocalDisable` answers `tailnet-lock local disable failed: <err>`
    /// (`ipn/localapi/tailnetlock.go:254-256`), and with no lock the backend error is
    /// `tailnet-lock is not active` (`ipn/ipnlocal/tailnet-lock.go:51,816-818`). The engine's
    /// `NotFound` maps to Go's text; any other error keeps its own.
    #[test]
    fn lock_local_disable_errors_use_gos_wording() {
        let not_active =
            std::io::Error::new(std::io::ErrorKind::NotFound, "tailnet lock is not active");
        assert_eq!(
            super::local_disable_error(&not_active),
            "tailnet-lock local disable failed: tailnet-lock is not active"
        );
        let other = std::io::Error::other("removing the stored chain: permission denied");
        assert_eq!(
            super::local_disable_error(&other),
            "tailnet-lock local disable failed: removing the stored chain: permission denied"
        );
    }
}
