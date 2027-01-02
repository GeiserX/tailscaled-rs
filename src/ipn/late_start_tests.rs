//! The TCP forwards of `serve` and the SSH server start on a real engine whose node comes up late,
//! against a control server on 127.0.0.1. The web and Funnel lanes need a real certificate, so
//! their test runs on a fake engine.

use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    net::SocketAddr,
    pin::Pin,
    sync::Mutex,
    task::{Context, Poll},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::BodyExt as _;
use hyper::{
    Request, Response,
    body::{Body, Bytes, Frame, Incoming},
};
use noise_protocol::{CipherState, DH, HandshakeStateBuilder, U8Array as _, patterns::noise_ik};
use noise_rust_crypto::{Blake2s, X25519};
use serde_json::{Value, json};
use tailscale::DeviceState;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
};
use ts_control_noise::ChaCha20Poly1305BigEndian;

use super::{
    Backend, UpOptions, build_device,
    restart_tests::{Daemon, LONG},
    serve,
};

/// What control answers a registration.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Answer {
    /// Control drops every connection.
    Down,
    /// Control takes the connection, and answers no registration until there is another answer.
    Hold,
    /// A login URL with this number for a node key that was not accepted before. The follow-up
    /// request then waits for another answer.
    LoginUrl(u8),
    Refusal,
    /// An error of the server itself, as an HTTP status.
    Status(u16),
    /// Success, but an admin must approve the node first.
    Approval,
    /// Success, and the network map.
    Accept,
    /// The same, for a tailnet with Tailnet Lock.
    AcceptLocked,
}

impl Answer {
    fn accepts(self) -> bool {
        matches!(self, Self::Accept | Self::AcceptLocked)
    }
}

/// What control knows.
#[derive(Default)]
pub(super) struct Tailnet {
    /// The nodes that asked for a network map, in that order, each as its last map request.
    nodes: Vec<Value>,
    /// The tailnet lock key of each node key that control has accepted.
    accepted: HashMap<String, String>,
    /// The node keys of [`Tailnet::expire`].
    expired: HashSet<String>,
    pub(super) lock: super::lock_tests::Lock,
    /// Fields that replace those of every network map.
    pub(super) map: Value,
    /// What nodes answered to control's own requests (c2n), by the path of the ping.
    c2n: HashMap<String, String>,
    /// The audit records that control took.
    pub(super) audit: Vec<Value>,
    /// The HTTP status for audit records, in place of success.
    pub(super) audit_status: Option<u16>,
    /// The time that control needs for an audit record.
    pub(super) audit_takes: Duration,
    /// Control answers about an audit record only when this is over.
    pub(super) hold_audit: bool,
    /// How many audit records control was asked to take.
    pub(super) audit_asked: usize,
    /// Control sends no network map to a node that asks for its first one.
    pub(super) hold_maps: bool,
    /// Control answers a request for a network map as it does for a node that an admin removed.
    pub(super) no_map: bool,
    /// Control takes requests and does not answer them.
    pub(super) silent: bool,
    /// The next login is that of another account, so it gets another node.
    pub(super) other_account: bool,
}

impl Tailnet {
    /// How many node keys control has accepted.
    pub(super) fn accepted(&self) -> usize {
        self.accepted.len()
    }

    /// End the login of every node.
    pub(super) fn expire(&mut self) {
        self.expired = self.accepted.keys().cloned().collect();
    }

    /// An admin removes every node.
    pub(super) fn remove(&mut self) {
        for (i, node) in self.nodes.iter_mut().enumerate() {
            node["NodeKey"] = format!("nodekey:{}", format!("{:02x}", 0xa0 + i).repeat(32)).into();
        }
        self.accepted.clear();
    }
}

/// A response body that ends when its sender is gone.
struct Reply(mpsc::UnboundedReceiver<Bytes>);

impl Body for Reply {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0
            .poll_recv(cx)
            .map(|data| data.map(|data| Ok(Frame::data(data))))
    }
}

/// Start a control server and return its URL.
pub(crate) async fn control(answer: watch::Receiver<Answer>) -> String {
    control_for(answer, watch::Sender::default()).await
}

/// The same, with the fields of `map` in place of those of the network map, and the fields of its
/// objects, such as `Node`, in place of those of the same object.
pub(crate) async fn control_with_map(answer: watch::Receiver<Answer>, map: Value) -> String {
    let tailnet = Tailnet {
        map,
        ..Tailnet::default()
    };
    control_for(answer, watch::Sender::new(tailnet)).await
}

/// The same, for a tailnet that the test can look at.
pub(super) async fn control_for(
    answer: watch::Receiver<Answer>,
    tailnet: watch::Sender<Tailnet>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let key = *X25519::genkey();
    tokio::spawn(async move {
        while let Ok((conn, _)) = listener.accept().await {
            if *answer.borrow() == Answer::Down {
                continue;
            }
            tokio::spawn(connection(conn, key, answer.clone(), tailnet.clone()));
        }
    });
    url
}

/// One connection: a request for control's key, or the upgrade to HTTP/2 over Noise.
async fn connection(
    mut conn: TcpStream,
    key: [u8; 32],
    answer: watch::Receiver<Answer>,
    tailnet: watch::Sender<Tailnet>,
) {
    let key = <X25519 as DH>::Key::from_slice(&key);
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let Ok(byte) = conn.read_u8().await else {
            return;
        };
        head.push(byte);
    }
    let head = String::from_utf8(head).unwrap();
    if head.starts_with("GET ") {
        let hex: String = X25519::pubkey(&key)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let key = format!("mkey:{hex}");
        let body = json!({"legacyPublicKey": key, "publicKey": key}).to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        conn.write_all(response.as_bytes()).await.ok();
        return;
    }

    // The capability version, a header of three bytes and the first Noise message.
    let init = head
        .lines()
        .filter_map(|line| line.split_once(": "))
        .find(|(name, _)| name.eq_ignore_ascii_case("x-tailscale-handshake"))
        .map(|(_, value)| STANDARD.decode(value).unwrap())
        .expect("a handshake");
    let version = u16::from_be_bytes([init[0], init[1]]);
    let prologue = format!("Tailscale Control Protocol v{version}");
    let mut noise = HandshakeStateBuilder::<X25519>::new();
    noise.set_pattern(noise_ik());
    noise.set_is_initiator(false);
    noise.set_prologue(prologue.as_bytes());
    noise.set_s(key);
    let mut noise = noise.build_handshake_state::<ChaCha20Poly1305BigEndian, Blake2s>();
    noise.read_message_vec(&init[5..]).unwrap();
    let message = noise.write_message_vec(&[]).unwrap();
    let mut response = b"HTTP/1.1 101 Switching Protocols\r\n\
        Upgrade: tailscale-control-protocol\r\nConnection: Upgrade\r\n\r\n"
        .to_vec();
    response.extend([2, 0, message.len() as u8]);
    response.extend(message);
    conn.write_all(&response).await.unwrap();

    let (from_client, to_client) = noise.get_ciphers();
    let (plain, http) = tokio::io::duplex(1 << 16);
    tokio::spawn(records(conn, plain, from_client, to_client));
    let service = hyper::service::service_fn(move |request| {
        respond(request, answer.clone(), tailnet.clone())
    });
    hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
        .serve_connection(hyper_util::rt::TokioIo::new(http), service)
        .await
        .ok();
}

/// Carry `plain` over `conn` in Noise records until either side closes.
async fn records(
    conn: TcpStream,
    plain: tokio::io::DuplexStream,
    mut from_client: CipherState<ChaCha20Poly1305BigEndian>,
    mut to_client: CipherState<ChaCha20Poly1305BigEndian>,
) {
    let (mut conn_rx, mut conn_tx) = conn.into_split();
    let (mut plain_rx, mut plain_tx) = tokio::io::split(plain);
    let receive = async {
        loop {
            let mut header = [0; 3];
            conn_rx.read_exact(&mut header).await?;
            let mut record = vec![0; u16::from_be_bytes([header[1], header[2]]).into()];
            conn_rx.read_exact(&mut record).await?;
            let data = from_client.decrypt_vec(&record).expect("a valid record");
            plain_tx.write_all(&data).await?;
        }
    };
    let send = async {
        let mut data = [0; 4000];
        loop {
            let n = plain_rx.read(&mut data).await?;
            if n == 0 {
                return Ok(());
            }
            let record = to_client.encrypt_vec(&data[..n]);
            conn_tx.write_u8(4).await?;
            conn_tx.write_u16(record.len() as u16).await?;
            conn_tx.write_all(&record).await?;
        }
    };
    let _ended: std::io::Result<()> = tokio::select! {
        end = receive => end,
        end = send => end,
    };
}

/// The network map for the node with `key`. The nodes have the addresses 100.64.0.1, 100.64.0.2 and
/// so on, and may connect to each other.
fn network_map(tailnet: &Tailnet, key: &Value, locked: bool) -> Value {
    let (me, peers): (Vec<Value>, Vec<Value>) = tailnet
        .nodes
        .iter()
        .enumerate()
        .map(|(i, node)| {
            let id = i + 1;
            json!({
                "ID": id, "StableID": format!("node{id}"), "Name": format!("node{id}.tail.ts.net."),
                "Key": node["NodeKey"], "DiscoKey": node["DiscoKey"], "Endpoints": node["Endpoints"],
                "Addresses": [format!("100.64.0.{id}/32")],
                "AllowedIPs": [format!("100.64.0.{id}/32")],
                "Cap": node["Version"], "MachineAuthorized": true, "Online": true,
                "KeyExpiry": if tailnet.expired.contains(node["NodeKey"].as_str().unwrap()) {
                    "2020-01-01T00:00:00Z"
                } else {
                    "0001-01-01T00:00:00Z"
                },
                "HomeDERP": 1, "KeySignature": tailnet.lock.signature(&node["NodeKey"]),
            })
        })
        .partition(|node| node["Key"] == *key);
    let lock = json!({"Head": "A".repeat(52), "Disabled": false});
    let mut map = json!({
        "TKAInfo": if locked { lock } else { tailnet.lock.info() },
        "Node": me[0],
        "Peers": peers,
        // The engine gives a peer without a relay region no route. Nothing answers at this relay.
        "DERPMap": {"Regions": {"1": {
            "RegionID": 1, "RegionCode": "none", "RegionName": "none",
            "Nodes": [{
                "Name": "1a", "RegionID": 1, "HostName": "127.0.0.1", "IPv4": "127.0.0.1",
                "STUNPort": -1, "DERPPort": 1,
            }],
        }}},
        "DNSConfig": {"CertDomains": [me[0]["Name"].as_str().unwrap().trim_end_matches('.')]},
        "PacketFilter": [{
            "SrcIPs": ["*"], "DstPorts": [{"IP": "*", "Ports": {"First": 0, "Last": 65535}}],
        }],
    });
    for (name, value) in tailnet.map.as_object().into_iter().flatten() {
        match (map[name].as_object_mut(), value.as_object()) {
            (Some(known), Some(more)) => known.extend(more.clone()),
            _ => map[name] = value.clone(),
        }
    }
    map
}

pub(super) fn login_url(n: u8) -> String {
    format!("https://login.example/a/{n}")
}

async fn respond(
    request: Request<Incoming>,
    mut answer: watch::Receiver<Answer>,
    tailnet: watch::Sender<Tailnet>,
) -> Result<Response<Reply>, hyper::Error> {
    let path = request.uri().path().to_owned();
    let body = request.into_body().collect().await?.to_bytes();
    if tailnet.borrow().silent {
        std::future::pending::<()>().await;
    }
    if path.starts_with("/c2n/") {
        let answer = String::from_utf8(body.to_vec()).unwrap();
        tailnet.send_modify(|tailnet| drop(tailnet.c2n.insert(path, answer)));
        let (_, empty) = mpsc::unbounded_channel();
        return Ok(Response::new(Reply(empty)));
    }
    let body: Value = serde_json::from_slice(&body).unwrap_or_default();
    let (reply, reply_body) = mpsc::unbounded_channel();
    if path == "/machine/register" {
        let offered = body["Followup"].as_str().unwrap_or_default().to_owned();
        let key = body["NodeKey"].as_str().unwrap_or_default().to_owned();
        // A logout is a registration that ends in the past (Go `controlclient.Direct.TryLogout`).
        let ends = body["Expiry"]
            .as_str()
            .and_then(|at| at.parse::<chrono::DateTime<chrono::Utc>>().ok());
        // The year 1 is Go's zero time: no end.
        if ends.is_some_and(|at| at.timestamp() > 0 && at < chrono::Utc::now()) {
            tailnet.send_if_modified(|tailnet| {
                tailnet.expired.insert(key.clone());
                false
            });
        }
        let expired = tailnet.borrow().expired.contains(&key);
        let known = !expired && tailnet.borrow().accepted.contains_key(&key);
        let ready = |answer: &Answer| match answer {
            Answer::Down | Answer::Hold => false,
            _ if expired => true,
            Answer::LoginUrl(_) if known => true,
            Answer::LoginUrl(n) => offered != login_url(*n),
            Answer::Refusal | Answer::Approval | Answer::Accept | Answer::AcceptLocked => true,
            Answer::Status(_) => true,
        };
        let answer = answer.wait_for(ready).await.map(|answer| *answer).ok();
        let answer = match answer {
            Some(Answer::LoginUrl(_)) if known => Some(Answer::Accept),
            answer => answer,
        };
        if let Some(Answer::Status(status)) = answer {
            reply.send("no".into()).ok();
            let response = Response::builder().status(status);
            return Ok(response.body(Reply(reply_body)).unwrap());
        }
        let answer = answer.filter(|_| !expired);
        if answer.is_some_and(Answer::accepts) {
            let lock_key = body["NLKey"].as_str().unwrap_or_default().to_owned();
            let old = body["OldNodeKey"].as_str().unwrap_or_default().to_owned();
            tailnet.send_if_modified(|tailnet| {
                // A node that sends its old key stays the same node, for the same account.
                let mut nodes = tailnet.nodes.iter_mut();
                if !tailnet.other_account
                    && let Some(node) = nodes.find(|node| node["NodeKey"] == *old)
                {
                    node["NodeKey"] = key.clone().into();
                }
                tailnet.accepted.insert(key, lock_key);
                false
            });
        }
        let mut response = json!({
            "User": {"ID": 1},
            "Login": {"ID": 2, "Provider": "", "LoginName": ""},
            "NodeKeyExpired": expired,
            "MachineAuthorized": answer.is_some_and(Answer::accepts),
            "AuthURL": "",
            "Error": "",
        });
        match answer {
            Some(Answer::LoginUrl(n)) => response["AuthURL"] = login_url(n).into(),
            Some(Answer::Refusal) => response["Error"] = "no such key".into(),
            _ => {}
        }
        reply.send(response.to_string().into()).ok();
    } else if path == "/machine/map" {
        let key = body["NodeKey"].clone();
        if tailnet.borrow().no_map {
            let response = Response::builder().status(404);
            return Ok(response.body(Reply(reply_body)).unwrap());
        }
        let stream = body["Stream"] == true;
        tailnet.send_modify(|tailnet| {
            let mut nodes = tailnet.nodes.iter_mut();
            match nodes.find(|node| node["NodeKey"] == key) {
                Some(node) => *node = body,
                None => tailnet.nodes.push(body),
            }
        });
        if stream {
            let known = tailnet
                .borrow()
                .accepted
                .contains_key(key.as_str().unwrap());
            let sent = |answer: &Answer| known || answer.accepts();
            let sent = answer.wait_for(sent).await.map(|answer| *answer);
            let locked = sent.ok() == Some(Answer::AcceptLocked);
            tokio::spawn(async move {
                let mut tailnet = tailnet.subscribe();
                if tailnet
                    .wait_for(|tailnet| !tailnet.hold_maps)
                    .await
                    .is_err()
                {
                    return;
                }
                let mut first = true;
                loop {
                    let mut map = {
                        let tailnet = tailnet.borrow_and_update();
                        // The node has a new key and asks for its map with that one.
                        if tailnet.no_map
                            || !tailnet.nodes.iter().any(|node| node["NodeKey"] == key)
                        {
                            return;
                        }
                        network_map(&tailnet, &key, locked)
                    };
                    // A map without these fields changes nothing about them (Go `tailcfg.MapResponse`).
                    // The node measures its relays again for every relay map it gets.
                    if !std::mem::take(&mut first) {
                        let map = map.as_object_mut().unwrap();
                        map.remove("ClientVersion");
                        map.remove("DERPMap");
                    }
                    let map = map.to_string();
                    let mut frame = (map.len() as u32).to_le_bytes().to_vec();
                    frame.extend(map.as_bytes());
                    if reply.send(frame.into()).is_err() || tailnet.changed().await.is_err() {
                        return;
                    }
                }
            });
        }
    } else if path == "/machine/audit-log" {
        tailnet.send_modify(|tailnet| tailnet.audit_asked += 1);
        let takes = tailnet.borrow().audit_takes;
        tokio::time::sleep(takes).await;
        let mut control = tailnet.subscribe();
        let over = control.wait_for(|tailnet| !tailnet.hold_audit).await;
        drop(over);
        let key = body["NodeKey"].as_str().unwrap();
        let known = {
            let tailnet = tailnet.borrow();
            !tailnet.no_map && tailnet.accepted.contains_key(key) && !tailnet.expired.contains(key)
        };
        let status = if known { 200 } else { 401 };
        let status = tailnet.borrow().audit_status.unwrap_or(status);
        if status == 200 {
            tailnet.send_modify(|tailnet| tailnet.audit.push(body));
        }
        let response = Response::builder().status(status);
        return Ok(response.body(Reply(reply_body)).unwrap());
    } else if let Some(path) = path.strip_prefix("/machine/tka/") {
        let mut answer = Err(String::new());
        tailnet.send_modify(|tailnet| {
            let lock_key = |node: &Value| {
                let key = node["NodeKey"].as_str().unwrap().to_owned();
                let lock_key = tailnet.accepted[&key].clone();
                (key, lock_key)
            };
            let nodes: Vec<_> = tailnet.nodes.iter().map(lock_key).collect();
            answer = tailnet.lock.answer(path, &body, &nodes);
        });
        let (status, body) = match answer {
            Ok(answer) => (200, answer.to_string()),
            Err(message) => (400, message),
        };
        reply.send(body.into()).ok();
        let response = Response::builder().status(status);
        return Ok(response.body(Reply(reply_body)).unwrap());
    }
    Ok(Response::new(Reply(reply_body)))
}

/// The state a task asked in when the engine refused it, and the task.
type Refusal = (DeviceState, Option<tokio::task::Id>);

/// Who wants to hear of the refusals that [`super::once_up`] gets, by the state channel it watches.
static REFUSALS: Mutex<Vec<(watch::Receiver<DeviceState>, mpsc::UnboundedSender<Refusal>)>> =
    Mutex::new(Vec::new());

/// Called by [`super::once_up`] for each refusal.
pub(super) fn refused(state: &watch::Receiver<DeviceState>, asked_in: DeviceState) {
    let refusal = (asked_in, tokio::task::try_id());
    for (_, listener) in REFUSALS
        .lock()
        .unwrap()
        .iter()
        .filter(|(watched, _)| watched.same_channel(state))
    {
        listener.send(refusal.clone()).ok();
    }
}

/// The refusals of the tasks that watch `state`, from now on.
fn refusals(state: watch::Receiver<DeviceState>) -> mpsc::UnboundedReceiver<Refusal> {
    let (tx, rx) = mpsc::unbounded_channel();
    REFUSALS.lock().unwrap().push((state, tx));
    rx
}

/// The first bytes that `port` of the first node sends to a connection from the node `from`.
async fn greeting(from: &tailscale::Device, port: u16) -> Result<[u8; 4], String> {
    let addr = SocketAddr::from(([100, 64, 0, 1], port));
    let read = async {
        let mut stream = from
            .tcp_connect(addr)
            .await
            .map_err(|e| format!("connect: {e}"))?;
        let mut greeting = [0; 4];
        stream
            .read_exact(&mut greeting)
            .await
            .map_err(|e| format!("read: {e}"))?;
        Ok(greeting)
    };
    tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .unwrap_or_else(|_| Err("no answer".into()))
}

pub(super) async fn everything_starts_when_the_node_comes_up_late(mut be: Backend) {
    let answer = watch::Sender::new(Answer::Down);
    be.prefs.control_url = Some(control(answer.subscribe()).await);
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let forward = target.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = target.accept().await {
            conn.write_all(b"data").await.ok();
        }
    });
    let cfg: serve::ServeConfig = serde_json::from_value(json!({
        "TCP": {"5432": {"TCPForward": forward}},
    }))
    .unwrap();
    serve::save(&cfg, &be.state_dir, &be.current_profile)
        .await
        .unwrap();
    be.prefs.ssh_enabled = cfg!(feature = "ssh");
    // The listener itself needs no root, only its sessions do.
    be.change_user = || Ok(());
    let pending = be.begin_up(UpOptions::default(), None).await.unwrap();
    let built = build_device(&pending, None).await.unwrap();
    let mut state = built.watch_state();
    let mut refusals = refusals(state.clone());
    assert!(be.finish_up(pending, Ok(built)).await.unwrap().is_none());
    let device = be.device.clone().unwrap();
    let long = Duration::from_secs(40);
    let mut served = vec![(5432, b"data")];
    if cfg!(feature = "ssh") {
        served.push((22, b"SSH-"));
    }

    // The network is not there yet, then control refuses the login, then it wants another one.
    for (next, name) in [
        (Answer::Down, "Failed(NetworkUnreachable"),
        (Answer::Refusal, "Failed(AuthRejected"),
        (Answer::LoginUrl(1), "NeedsLogin"),
    ] {
        answer.send_replace(next);
        let mut asked = HashSet::new();
        let all_refused = async {
            while asked.len() < served.len() {
                let (state, task) = refusals.recv().await.unwrap();
                if format!("{state:?}").starts_with(name) {
                    asked.insert(task);
                }
            }
        };
        let refused = tokio::time::timeout(long, all_refused).await;
        refused.unwrap_or_else(|_| panic!("not every task asked in {name}: {asked:?}"));
    }
    answer.send_replace(Answer::Accept);
    let running = state.wait_for(|s| *s == DeviceState::Running);
    drop(
        tokio::time::timeout(long, running)
            .await
            .expect("Running")
            .unwrap(),
    );
    device.self_node().await.unwrap();

    // A second node connects through the tunnel.
    let config = tailscale::Config {
        control_server_url: be.prefs.control_url.as_ref().unwrap().parse().unwrap(),
        allow_http_key_fetch: true,
        ..Default::default()
    };
    let client = tailscale::Device::new(&config, None).await.unwrap();
    direct(&client, &device, 2).await;
    for (port, expected) in served {
        let answered = async {
            loop {
                match greeting(&client, port).await {
                    Ok(greeting) => return greeting,
                    // The first map without the other node, or a port that its task binds in a moment.
                    Err(e) => println!("port {port}: {e}"),
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let greeting = tokio::time::timeout(long, answered)
            .await
            .unwrap_or_else(|_| panic!("port {port} is not served"));
        assert_eq!(&greeting, expected, "port {port}");
    }
    let unserved = greeting(&client, 9).await;
    assert!(unserved.is_err(), "the check can fail: {unserved:?}");
    client.shutdown(Some(Duration::from_secs(5))).await;
    drop((state, device));
    be.stop_device().await;
}

/// Wait until the first node, `server`, and `client`, which is node `n`, have a direct path. The engine
/// does not look for one until data flows, and no relay carries the handshake before that.
async fn direct(client: &tailscale::Device, server: &tailscale::Device, n: u8) {
    for (from, to) in [(client, 1), (server, n)] {
        let direct = async {
            let to = [100, 64, 0, to].into();
            while !matches!(
                from.ping_disco(to, Duration::from_secs(2)).await,
                Ok(Some(_))
            ) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let direct = tokio::time::timeout(Duration::from_secs(40), direct).await;
        assert!(direct.is_ok(), "no direct path to node {to}");
    }
}

/// One node cannot take a whole port of `serve` from the others, and a change of the config closes the
/// connections of the ports that changed only.
pub(super) async fn serve_shares_a_port_between_the_nodes(mut be: Backend) {
    use super::connections::{MAX_PER_SOURCE, Source};
    let answer = watch::Sender::new(Answer::Accept);
    let url = control(answer.subscribe()).await;
    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let forward = target.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        // Greet, then answer each byte.
        while let Ok((mut conn, _)) = target.accept().await {
            tokio::spawn(async move {
                conn.write_all(b"data").await.ok();
                let (mut read, mut write) = conn.split();
                tokio::io::copy(&mut read, &mut write).await.ok();
            });
        }
    });
    let config = |ports: &[&str]| -> serve::ServeConfig {
        let tcp = ports
            .iter()
            .map(|port| (port.to_string(), json!({"TCPForward": forward})));
        serde_json::from_value(json!({"TCP": tcp.collect::<serde_json::Map<_, _>>()})).unwrap()
    };
    let device = be.install_device_for_test(url.clone()).await;
    device.self_node().await.unwrap();
    be.set_serve_config(&config(&["5432", "5433"]))
        .await
        .unwrap();
    let mut clients = Vec::new();
    for n in [2, 3] {
        let config = tailscale::Config {
            control_server_url: url.parse().unwrap(),
            allow_http_key_fetch: true,
            ..Default::default()
        };
        let client = tailscale::Device::new(&config, None).await.unwrap();
        client.self_node().await.unwrap();
        direct(&client, &device, n).await;
        let source = Source::peer(&device, [100, 64, 0, n].into()).await;
        assert_eq!(source, Source::Node(format!("node{n}")));
        clients.push(client);
    }
    let open = async |from: &tailscale::Device, port: u16| {
        let connect = async {
            let mut stream = from
                .tcp_connect(([100, 64, 0, 1], port).into())
                .await
                .ok()?;
            let mut greeting = [0; 4];
            stream.read_exact(&mut greeting).await.ok()?;
            Some(stream)
        };
        let connected = tokio::time::timeout(Duration::from_secs(5), connect).await;
        connected.ok().flatten()
    };
    let echoes = async |stream: &mut tailscale::netstack::TcpStream| {
        let echo = async {
            stream.write_all(b"x").await.ok()?;
            stream.read_u8().await.ok()
        };
        let echo = tokio::time::timeout(Duration::from_secs(5), echo).await;
        echo.ok().flatten() == Some(b'x')
    };
    // The port is bound in a moment.
    let mut held = Vec::new();
    let all = async {
        while held.len() < MAX_PER_SOURCE {
            held.extend(open(&clients[0], 5432).await);
        }
    };
    let all = tokio::time::timeout(Duration::from_secs(40), all).await;
    assert!(all.is_ok(), "{} connections", held.len());
    assert!(
        open(&clients[0], 5432).await.is_none(),
        "the share of node 2"
    );
    assert!(open(&clients[1], 5432).await.is_some(), "node 3 gets in");
    let mut other = open(&clients[0], 5433).await.expect("another port");

    // A change of another port, with the accept loops started again.
    be.set_serve_config(&config(&["5432", "5433", "5434"]))
        .await
        .unwrap();
    for stream in &mut held {
        assert!(echoes(stream).await, "it runs on");
    }
    be.set_serve_config(&config(&["5433"])).await.unwrap();
    assert!(!echoes(&mut held[0]).await, "its port is gone");
    assert!(echoes(&mut other).await, "the other port stays");

    drop((held, other));
    for client in clients {
        client.shutdown(Some(Duration::from_secs(5))).await;
    }
    drop(device);
    be.stop_device().await;
}

/// A peer counts as one source with all its addresses and with the hosts that it routes.
#[tokio::test(flavor = "multi_thread")]
async fn a_tailnet_source_is_a_node() {
    use super::connections::Source;
    let peer = |id: u8, more: &[&str]| {
        let own = [
            format!("100.64.0.{id}/32"),
            format!("fd7a:115c:a1e0::{id}/128"),
        ];
        let allowed: Vec<_> = own
            .iter()
            .map(String::as_str)
            .chain(more.iter().copied())
            .collect();
        json!({
            "ID": id, "StableID": format!("node{id}"), "Name": format!("node{id}.tail.ts.net."),
            "Key": format!("nodekey:{}", format!("{id:02x}").repeat(32)),
            "DiscoKey": format!("discokey:{}", format!("{id:02x}").repeat(32)),
            "Addresses": own, "AllowedIPs": allowed, "PrimaryRoutes": more,
            "Cap": 130, "MachineAuthorized": true, "Online": true, "HomeDERP": 1,
        })
    };
    let map = json!({"Peers": [
        peer(7, &[]), peer(8, &[]), peer(9, &["192.168.1.0/24", "fd00:1::/64"]),
    ]});
    let answer = watch::Sender::new(Answer::Accept);
    let config = tailscale::Config {
        control_server_url: control_with_map(answer.subscribe(), map)
            .await
            .parse()
            .unwrap(),
        allow_http_key_fetch: true,
        ..Default::default()
    };
    let device = tailscale::Device::new(&config, None).await.unwrap();
    device.self_node().await.unwrap();
    for (ip, node) in [
        // Two nodes in one /64.
        ("100.64.0.7", Some("node7")),
        ("fd7a:115c:a1e0::7", Some("node7")),
        ("fd7a:115c:a1e0::8", Some("node8")),
        // Hosts behind a subnet router.
        ("192.168.1.5", Some("node9")),
        ("192.168.1.6", Some("node9")),
        ("fd00:1::5", Some("node9")),
        ("203.0.113.1", None),
    ] {
        let ip = ip.parse().unwrap();
        let want = node.map_or(Source::address(Some(ip)), |id| Source::Node(id.into()));
        assert_eq!(Source::peer(&device, ip).await, want, "{ip}");
    }
    device.shutdown(Some(Duration::from_secs(5))).await;
}

/// A backend hears the name of a user only for a node of that user.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_knows_the_user_of_a_node() {
    let peer = |id: u8, user: u8, more: Value| {
        let mut node = json!({
            "ID": id, "StableID": format!("node{id}"), "Name": format!("node{id}.tail.ts.net."),
            "Key": format!("nodekey:{}", format!("{id:02x}").repeat(32)),
            "DiscoKey": format!("discokey:{}", format!("{id:02x}").repeat(32)),
            "Addresses": [format!("100.64.0.{id}/32")], "AllowedIPs": [format!("100.64.0.{id}/32")],
            "User": user, "Cap": 130, "MachineAuthorized": true, "Online": true, "HomeDERP": 1,
        });
        let fields = node.as_object_mut().unwrap();
        fields.extend(more.as_object().unwrap().clone());
        node
    };
    let router = json!({
        "AllowedIPs": ["100.64.0.9/32", "192.168.1.0/24"], "PrimaryRoutes": ["192.168.1.0/24"],
    });
    let map = json!({
        "Peers": [
            peer(7, 40, json!({})), peer(8, 40, json!({"Tags": ["tag:server"]})), peer(9, 40, router),
            peer(10, 41, json!({})),
        ],
        "UserProfiles": [{"ID": 40, "LoginName": "zoe@example.com", "DisplayName": "Zoe"}],
    });
    let answer = watch::Sender::new(Answer::Accept);
    let server = control_with_map(answer.subscribe(), map).await;
    let config = tailscale::Config {
        control_server_url: server.parse().unwrap(),
        allow_http_key_fetch: true,
        ..Default::default()
    };
    let device = std::sync::Arc::new(tailscale::Device::new(&config, None).await.unwrap());
    device.self_node().await.unwrap();
    for (ip, login) in [
        ("100.64.0.7", Some("zoe@example.com")),
        ("100.64.0.8", None),
        ("100.64.0.9", Some("zoe@example.com")),
        // Behind a subnet router, without a profile, and not in the tailnet.
        ("192.168.1.5", None),
        ("100.64.0.10", None),
        ("203.0.113.1", None),
    ] {
        let weak = std::sync::Arc::downgrade(&device);
        let client = super::serve::Client::new(ip.parse().unwrap(), weak);
        let user = (client.user)().await.map(|user| user.login_name);
        assert_eq!(user.as_deref(), login, "{ip}");
    }
    device.stop();
}

/// The tasks end when the device stops while they wait, also without an abort from the backend.
pub(super) async fn a_stopped_device_ends_the_wait(mut be: Backend) {
    let answer = watch::Sender::new(Answer::LoginUrl(1));
    be.prefs.control_url = Some(control(answer.subscribe()).await);
    let pending = be.begin_up(UpOptions::default(), None).await.unwrap();
    let device = std::sync::Arc::new(build_device(&pending, None).await.unwrap());
    let mut refusals = refusals(device.watch_state());
    let waiting = super::once_up(device.watch_state(), || device.ipv4_addr());
    let mut waiting = std::pin::pin!(waiting);
    let refused =
        async { while !matches!(refusals.recv().await.unwrap().0, DeviceState::NeedsLogin(_)) {} };
    tokio::select! {
        early = &mut waiting => panic!("the wait ended early: {early:?}"),
        refused = tokio::time::timeout(Duration::from_secs(20), refused) => refused.expect("a refusal"),
    }
    device.stop();
    let end = tokio::time::timeout(Duration::from_secs(10), waiting).await;
    assert_eq!(end.expect("the wait ends"), None);
}

/// Send `request` to the node from control and return the whole HTTP answer. `n` makes the ping new.
async fn c2n(tailnet: &watch::Sender<Tailnet>, n: usize, request: &str) -> String {
    let path = format!("/c2n/{n}");
    let ping = json!({
        "URL": format!("https://unused.example{path}"), "URLIsNoise": true, "Types": "c2n",
        "Payload": STANDARD.encode(format!("{request} HTTP/1.1\r\nHost: c2n\r\n\r\n")),
    });
    let mut answers = tailnet.subscribe();
    tailnet.send_modify(|tailnet| tailnet.map["PingRequest"] = ping);
    let answered = answers.wait_for(|tailnet| tailnet.c2n.contains_key(&path));
    let answered = tokio::time::timeout(Duration::from_secs(20), answered).await;
    answered.expect("an answer in time").unwrap().c2n[&path].clone()
}

/// The c2n paths that `text` names: code spans with a path, after an optional method.
fn c2n_paths(text: &str) -> std::collections::BTreeSet<&str> {
    let spans = text.split('`').skip(1).step_by(2);
    spans
        .map(|span| span.split_once(' ').map_or(span, |(_, path)| path))
        .filter(|path| path.starts_with('/') && !path.ends_with('*'))
        .collect()
}

/// Control can ask a node for its state (Go `ipn/ipnlocal/c2n.go:40-70`). The engine decides which paths
/// it answers, so a new engine can open one: each has to be in the documents. No answer holds a secret of
/// the node.
#[tokio::test(flavor = "multi_thread")]
async fn control_can_read_only_what_the_documents_say() {
    let asks = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/docs/ENGINE_ASKS.md"));
    let (_, ask) = asks.split_once("\n## 43.").unwrap();
    let ask = ask.split("\n## ").next().unwrap();
    let heading = "### The handlers the engine answers itself";
    let (_, answered) = ask.split_once(heading).unwrap();
    let documented = c2n_paths(answered.split("\n### ").next().unwrap());

    let dir = std::env::temp_dir().join(format!("tailnetd-c2n-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let answer = watch::Sender::new(Answer::Accept);
    let token = "log-upload-token";
    let caps = json!({"https://tailscale.com/cap/funnel": [], "log-upload-auth": [token]});
    let tailnet = watch::Sender::new(Tailnet {
        map: json!({"Node": {"CapMap": caps}}),
        ..Tailnet::default()
    });
    let mut be = Backend::load(&dir).await.unwrap();
    be.prefs.control_url = Some(control_for(answer.subscribe(), tailnet.clone()).await);
    be.prefs.operator_user = Some("the-operator".into());
    let key_path = be.key_path.clone();
    let be = std::sync::Arc::new(tokio::sync::Mutex::new(be));
    let auth_key = "tskey-auth-kTEST-0123456789abcdef";
    let options = UpOptions::default();
    super::drive_up(&be, Some(auth_key.to_owned().into()), None, options)
        .await
        .unwrap();
    // The node, Tailnet Lock and machine keys, without the prefix that names their kind.
    let saved: Value = serde_json::from_slice(&std::fs::read(key_path).unwrap()).unwrap();
    let keys = saved["key_state"].as_object().unwrap().values();
    let mut secrets: Vec<String> = keys
        .filter_map(|key| Some(key.as_str()?.split_once(':')?.1.to_owned()))
        .collect();
    assert_eq!(secrets.len(), 3, "the machine, node and Tailnet Lock keys");
    secrets.extend([auth_key.to_owned(), token.to_owned()]);

    let paths = c2n_paths(ask);
    let mut opened = std::collections::BTreeSet::new();
    let mut answers = HashMap::new();
    for (n, path) in paths.iter().copied().enumerate() {
        let answer = c2n(&tailnet, n, &format!("GET {path}")).await;
        if !answer.contains("unknown c2n path") {
            opened.insert(path);
        }
        for secret in &secrets {
            assert!(!answer.contains(secret), "{path} gives a secret away");
        }
        answers.insert(path, answer);
    }
    assert_eq!(opened, documented, "docs/ENGINE_ASKS.md, ask 43");
    // The node answered from its real state.
    assert!(answers["/debug/prefs"].contains("the-operator"));
    assert!(answers["/debug/netmap"].contains("cap/funnel"));
    let switch = "GET /debug/component-logging?component=magicsock&secs=5";
    let refused = c2n(&tailnet, paths.len(), switch).await;
    assert!(refused.contains("unknown component"), "{refused}");
    be.lock().await.stop_device().await;
    let _ = std::fs::remove_dir_all(dir);
}

/// Nothing here can update the daemon when control asks. The node must say so, and not report a success, also
/// with `--auto-update`. It tells control that it allows updates only where `tnet update` works.
#[tokio::test(flavor = "multi_thread")]
async fn control_hears_that_the_node_did_not_update() {
    let dir = std::env::temp_dir().join(format!("tailnetd-c2n-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let answer = watch::Sender::new(Answer::Accept);
    let tailnet = watch::Sender::new(Tailnet::default());
    let mut be = Backend::load(&dir).await.unwrap();
    be.prefs.auto_update_apply = Some(true);
    let config = tailscale::Config {
        control_server_url: control_for(answer.subscribe(), tailnet.clone())
            .await
            .parse()
            .unwrap(),
        allow_http_key_fetch: true,
        ..be.build_config().await.unwrap()
    };
    let device = tailscale::Device::new(&config, None).await.unwrap();
    device.self_node().await.unwrap();
    for (n, method) in ["GET", "POST"].into_iter().enumerate() {
        let answer = c2n(&tailnet, n, &format!("{method} /update")).await;
        assert!(answer.starts_with("HTTP/1.1 400 "), "{method}: {answer}");
        assert!(answer.contains("unknown c2n path"), "{method}: {answer}");
    }

    let host = tailnet.borrow().nodes[0]["Hostinfo"].clone();
    let can_update = super::selfupdate::auto_update_refusal().is_none();
    assert_eq!(host["AllowsUpdate"] == true, can_update, "{host}");
    let package = if cfg!(target_os = "macos") {
        "tailnetd"
    } else {
        ""
    };
    assert_eq!(host["Package"].as_str().unwrap_or(""), package, "{host}");
    assert_eq!(host["StateEncrypted"], false, "{host}");
    device.stop();
    let _ = std::fs::remove_dir_all(dir);
}

/// The two default routes among `--advertise-routes` offer an exit node, as the flag does: in saved prefs, in
/// the config file, and when they come or go on a node that runs. The engine gets them only as the flag.
#[tokio::test]
async fn the_two_default_routes_offer_an_exit_node() {
    use super::{LiveSetOp, SetAction, SetOptions};
    let answer = watch::Sender::new(Answer::Accept);
    let tailnet = watch::Sender::<Tailnet>::default();
    let server = control_for(answer.subscribe(), tailnet.clone()).await;
    let node = Daemon::on_server("default-routes", server.clone(), LONG).await;
    let offered = async |what: &str, wanted: &[&str]| {
        let mut control = tailnet.subscribe();
        let seen = control.wait_for(|tailnet| {
            let node = tailnet.nodes.last();
            let routes = node.and_then(|node| node["Hostinfo"]["RoutableIPs"].as_array());
            let mut routes: Vec<_> = routes.into_iter().flatten().collect();
            routes.sort_by_key(|route| route.to_string());
            node.is_some() && routes == wanted
        });
        let seen = tokio::time::timeout(Duration::from_secs(20), seen).await;
        assert!(seen.is_ok(), "{what}: {}", tailnet.borrow().nodes[0]);
    };
    let all = ["0.0.0.0/0", "10.0.0.0/8", "::/0"];
    let subnet = "10.0.0.0/8".parse::<ipnet::IpNet>().unwrap();

    // Prefs that an older version saved.
    {
        let mut be = node.be.lock().await;
        be.prefs.advertise_routes = all.map(String::from).to_vec();
        let config = be.build_config().await.unwrap();
        assert_eq!(config.advertise_routes, [subnet]);
        assert!(config.advertise_exit_node);
    }
    node.up(Some("tskey-auth-KEY")).await;
    offered("start", &all).await;

    // (the routes, the flag, what the engine gets, what control gets)
    for (routes, flag, exit_node, wanted) in [
        (Some(&all[1..2]), None, false, &all[1..2]),
        (Some(&all[..]), None, true, &all[..]),
        (Some(&all[1..2]), None, false, &all[1..2]),
        (None, Some(true), true, &all[..]),
        // The flag is still set.
        (Some(&all[..]), None, true, &all[..]),
        // The routes still offer it.
        (None, Some(false), true, &all[..]),
        (Some(&[][..]), None, false, &[][..]),
    ] {
        let name = format!("{routes:?}, {flag:?}");
        let opts = SetOptions {
            advertise_routes: routes.map(|routes| routes.iter().map(|r| r.to_string()).collect()),
            advertise_exit_node: flag,
            ..SetOptions::default()
        };
        let done = node.be.lock().await.begin_set(opts).await.unwrap();
        let SetAction::Live(ops) = done.action else {
            panic!("{name}: not live");
        };
        assert!(
            ops.contains(&LiveSetOp::AdvertiseExitNode(exit_node)),
            "{name}: {ops:?}"
        );
        let given = ops.iter().find_map(|op| match op {
            LiveSetOp::AdvertiseRoutes(routes) => Some(routes.clone()),
            _ => None,
        });
        let subnets = routes.map(|routes| vec![subnet; usize::from(routes.contains(&all[1]))]);
        assert_eq!(given, subnets, "{name}");
        offered(&name, wanted).await;
    }

    let file = json!({
        "version": "alpha0", "ServerURL": server, "Locked": false, "AdvertiseRoutes": all,
    });
    super::tests::use_config(&mut *node.be.lock().await, &node.dir, &file.to_string());
    super::drive_reload_config(&node.be).await.unwrap();
    offered("the config file", &all).await;
    let config = node.be.lock().await.build_config().await.unwrap();
    assert!(config.advertise_exit_node && config.advertise_routes == [subnet]);
    node.end().await;
}
