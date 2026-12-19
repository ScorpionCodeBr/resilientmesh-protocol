//! Interop harness: one Rust MeshNode driven over stdin/stdout as
//! JSON lines, so the Python test suite (tests/test_rs_interop.py)
//! can put this node in a simulated mesh with Python reference
//! nodes and exchange real frames with it. Frames travel as hex
//! strings; every response carries the node's
//! inbox/neighbors/pending snapshot plus the frames its transmit
//! callback emitted while handling the command ("outbox"), which
//! the driver delivers to the other nodes. This mirrors
//! impl-js/interop-harness.mjs command for command.
//!
//! Commands (one JSON object per line):
//!   {"cmd":"info"}
//!   {"cmd":"beacon"}
//!   {"cmd":"advertise_routes"}
//!   {"cmd":"receive","frame":"<hex>","from":"<node_id, optional>"}
//!   {"cmd":"send_text","destination":"<node_id>","text":"...",
//!    "recipient_enc_key":"<hex, optional>"}
//!   {"cmd":"send_text_reliable","destination":"<node_id>",
//!    "text":"...","recipient_enc_key":"<hex, optional>",
//!    "max_attempts":3,"ack_wait_ms":0}
//!   {"cmd":"poll_reliable","packet_id":"<hex>"}
//!   {"cmd":"send_sos","text":"..."}
//!   {"cmd":"send_payment","destination":"<node_id>","amount":1500,
//!    "currency":"BRL","memo":"...","valid_days":7}
//!    (currency/memo/valid_days optional; a signed promise, not money)
//!   {"cmd":"set_transmit","reached":0}  (nobody in range: sends queue)
//!   {"cmd":"retry_pending"}  (retry the store-and-forward queue)
//!   {"cmd":"rotate_identity"}
//!   {"cmd":"revoke_self","reason":"compromised"}
//!   {"cmd":"revoke_other","pubkey":"<hex>","reason":"abuse"}
//!   {"cmd":"revoke_local","node_id":"<node_id>","reason":"blocked"}
//!   {"cmd":"trust_official","pubkey":"<hex>"}
//!   {"cmd":"resolve","node_id":"<node_id>"}
//!   {"cmd":"tcp_listen"}  (real loopback TCP; replaces the outbox
//!    callbacks, answers with "tcp_port")
//!   {"cmd":"tcp_add_peer","port":1234,"node_id":"<optional>"}
//!   {"cmd":"tcp_poll","wait_ms":2000}  (feed received TCP frames
//!    into the node, answers with "tcp_statuses")
//!   {"cmd":"quit"}
//!
//! Every response also carries the node's route table ("routes":
//! destination/next_hop/metric/seqno) and the frames its directed
//! transmit callback emitted ("directed_outbox": target + frame),
//! so the driver can prove a routed unicast went to its next hop
//! instead of flooding. The reliable send is non-blocking (the
//! transmit callback cannot re-enter the node): send_text_reliable
//! transmits the first round of fragments and reports a pending
//! result, the driver delivers fragments and ACKs, and
//! poll_reliable drives retransmission rounds and reports the
//! final outcome; both carry delivered/attempts/fragments_sent/
//! missing/stored/note. The rotation/revocation commands carry
//! the old/new node_ids (or the revoked node_id and reason) and
//! the announcement leaves through the outbox like any flooded
//! frame; every snapshot also carries the retired addresses
//! ("old_node_ids"), whether this identity was revoked
//! ("revoked_self") and the trusted official keys, and its
//! node_id/signing/encryption keys always name the CURRENT
//! identity, so the driver follows a rotation from the response
//! alone. "resolve" answers the rotation-chain resolution and
//! whether the id is revoked here. The receive command's optional "from"
//! names the delivering neighbor, which is what lets ACKs travel
//! back along the fragments' return path. The transmit callback reports one neighbor
//! reached (the driver is the medium), so originated packets are
//! handed to the driver instead of being queued, and the directed
//! callback always hands its frame to the driver. set_transmit
//! with reached 0 simulates nobody in range: originated packets
//! queue in store-and-forward instead of landing in the outbox.
//! Usage: interop-harness [name] [identityPath] [storePath] — the
//! optional paths wire persistence (identity.rs/store.rs); "-"
//! skips one. That is how the Python suite proves a store or
//! identity file written by one implementation loads in the
//! other. This is
//! simulation plumbing for tests, not a transport. JSON parsing/serialization reuse the wire
//! layer's strict parser and canonical encoder, so the harness
//! needs no dependency of its own.

use std::cell::{Cell, RefCell};
use std::io::{BufRead, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::rc::Rc;
use std::time::Duration;

use rmp_wire::node::{DeliveryResult, Encryption, MeshNode, NodeOptions, ReliableOptions};
use rmp_wire::transport::TcpNodeLink;
use rmp_wire::{bounded_error_token, canonical_json, from_hex, parse_json_strict, to_hex, Value};

fn text_map(pairs: Vec<(&str, Value)>) -> Value {
    Value::Map(
        pairs
            .into_iter()
            .map(|(k, v)| (Value::Text(k.to_string()), v))
            .collect(),
    )
}

fn snapshot(
    node: &mut MeshNode,
    outbox: Vec<String>,
    directed_outbox: Vec<(String, String)>,
    extra: Vec<(&str, Value)>,
) -> String {
    let mut pairs = vec![
        ("node_id", Value::Text(node.node_id.clone())),
        (
            "signing_pubkey",
            Value::Text(to_hex(&node.signing_pubkey())),
        ),
        (
            "encryption_pubkey",
            Value::Text(to_hex(&node.encryption_pubkey())),
        ),
        (
            "neighbors",
            Value::Array(
                node.neighbors()
                    .iter()
                    .map(|n| Value::Text(n.node_id.clone()))
                    .collect(),
            ),
        ),
        (
            "inbox",
            Value::Array(
                node.inbox()
                    .iter()
                    .map(|entry| {
                        text_map(vec![
                            ("packet_id", Value::Text(entry.packet.packet_id.clone())),
                            ("type", Value::Text(entry.packet.packet_type.clone())),
                            ("origin", Value::Text(entry.packet.origin.clone())),
                            ("destination", Value::Text(entry.packet.destination.clone())),
                            (
                                "text",
                                match &entry.text {
                                    Some(text) => Value::Text(text.clone()),
                                    None => Value::Null,
                                },
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("pending", Value::Int(node.pending().len() as i128)),
        (
            "payment_dropped",
            Value::Int(node.payment_dropped() as i128),
        ),
        (
            "old_node_ids",
            Value::Array(
                node.old_node_ids()
                    .iter()
                    .map(|id| Value::Text(id.clone()))
                    .collect(),
            ),
        ),
        ("revoked_self", Value::Bool(node.is_revoked_self())),
        (
            "trusted_official_keys",
            Value::Array(
                node.trusted_official_keys()
                    .iter()
                    .map(|key| Value::Text(to_hex(key)))
                    .collect(),
            ),
        ),
        (
            "routes",
            Value::Array(
                node.routes()
                    .iter()
                    .map(|route| {
                        text_map(vec![
                            ("destination", Value::Text(route.destination.clone())),
                            ("next_hop", Value::Text(route.next_hop.clone())),
                            ("metric", Value::Int(route.metric as i128)),
                            ("seqno", Value::Int(route.seqno as i128)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "outbox",
            Value::Array(outbox.into_iter().map(Value::Text).collect()),
        ),
        (
            "directed_outbox",
            Value::Array(
                directed_outbox
                    .into_iter()
                    .map(|(target, frame)| {
                        text_map(vec![
                            ("target", Value::Text(target)),
                            ("frame", Value::Text(frame)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ];
    pairs.extend(extra);
    canonical_json(&text_map(pairs), false).unwrap_or_else(|_| "{}".to_string())
}

fn required_text<'a>(command: &'a Value, key: &str) -> Result<&'a str, String> {
    command
        .get_text_key(key)
        .and_then(Value::as_text)
        .ok_or_else(|| format!("command is missing text field {key}"))
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let name = args.next().unwrap_or_else(|| "rs-node".to_string());
    let path_arg = |value: Option<String>| match value {
        Some(value) if value != "-" => Some(PathBuf::from(value)),
        _ => None,
    };
    let options = NodeOptions {
        identity_path: path_arg(args.next()),
        store_path: path_arg(args.next()),
        ..NodeOptions::named(name)
    };
    let mut node = match MeshNode::generate(options) {
        Ok(node) => node,
        Err(error) => {
            eprintln!("cannot create node: {error}");
            return ExitCode::FAILURE;
        }
    };
    let outbox: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let transmit_reached: Rc<Cell<usize>> = Rc::new(Cell::new(1));
    let captured = outbox.clone();
    let reached = transmit_reached.clone();
    node.transmit = Some(Box::new(move |frame| {
        if reached.get() > 0 {
            captured.borrow_mut().push(to_hex(frame));
        }
        reached.get()
    }));
    let directed_outbox: Rc<RefCell<Vec<(String, String)>>> = Rc::new(RefCell::new(Vec::new()));
    let captured = directed_outbox.clone();
    let reached = transmit_reached.clone();
    node.transmit_to = Some(Box::new(move |target, frame| {
        if reached.get() > 0 {
            captured
                .borrow_mut()
                .push((target.to_string(), to_hex(frame)));
            true
        } else {
            false
        }
    }));

    let mut tcp_link: Option<TcpNodeLink> = None;
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        outbox.borrow_mut().clear();
        directed_outbox.borrow_mut().clear();
        let mut quit = false;
        let extra: Vec<(&str, Value)> = match handle(
            &mut node,
            &mut tcp_link,
            &transmit_reached,
            &line,
            &mut quit,
        ) {
            Ok(extra) => extra,
            Err(error) => vec![("error", Value::Text(error))],
        };
        let response = snapshot(
            &mut node,
            outbox.borrow().clone(),
            directed_outbox.borrow().clone(),
            extra,
        );
        if writeln!(stdout, "{response}").is_err() || stdout.flush().is_err() {
            break;
        }
        if quit {
            break;
        }
    }
    ExitCode::SUCCESS
}

fn optional_text<'a>(command: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    match command.get_text_key(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(text)) => Ok(Some(text)),
        Some(_) => Err(format!("field {key} must be text")),
    }
}

fn optional_int(command: &Value, key: &str) -> Result<Option<i128>, String> {
    match command.get_text_key(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Int(value)) => Ok(Some(*value)),
        Some(_) => Err(format!("field {key} must be an integer")),
    }
}

fn optional_number(command: &Value, key: &str) -> Result<Option<f64>, String> {
    match command.get_text_key(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Int(value)) => Ok(Some(*value as f64)),
        Some(Value::Float(value)) => Ok(Some(*value)),
        Some(_) => Err(format!("field {key} must be a number")),
    }
}

fn explicit_key(command: &Value) -> Result<Option<[u8; 32]>, String> {
    match optional_text(&command, "recipient_enc_key")? {
        None => Ok(None),
        Some(hex) => {
            let bytes = from_hex(hex, "recipient_enc_key").map_err(|e| e.to_string())?;
            let key: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "recipient_enc_key must be a 32-byte X25519 public key".to_string())?;
            Ok(Some(key))
        }
    }
}

fn required_pubkey(command: &Value, key: &str) -> Result<[u8; 32], String> {
    let hex = required_text(&command, key)?;
    let bytes = from_hex(hex, key).map_err(|e| e.to_string())?;
    bytes
        .try_into()
        .map_err(|_| format!("{key} must be a 32-byte Ed25519 public key"))
}

fn delivery_fields(result: &DeliveryResult) -> Vec<(&'static str, Value)> {
    vec![
        ("delivered", Value::Bool(result.delivered)),
        ("attempts", Value::Int(result.attempts as i128)),
        ("fragments_sent", Value::Int(result.fragments_sent as i128)),
        (
            "missing",
            Value::Array(
                result
                    .missing
                    .iter()
                    .map(|index| Value::Int(*index as i128))
                    .collect(),
            ),
        ),
        ("stored", Value::Bool(result.stored)),
        ("note", Value::Text(result.note.clone())),
    ]
}

fn handle(
    node: &mut MeshNode,
    tcp_link: &mut Option<TcpNodeLink>,
    transmit_reached: &Rc<Cell<usize>>,
    line: &str,
    quit: &mut bool,
) -> Result<Vec<(&'static str, Value)>, String> {
    let command = parse_json_strict(line).map_err(|e| e.to_string())?;
    let cmd = required_text(&command, "cmd")?;
    match cmd {
        "info" => Ok(vec![]),
        "beacon" => {
            node.send_beacon().map_err(|e| e.to_string())?;
            Ok(vec![("status", Value::Text("sent".to_string()))])
        }
        "advertise_routes" => {
            let frames = node.advertise_routes().map_err(|e| e.to_string())?;
            Ok(vec![
                ("status", Value::Text("sent".to_string())),
                ("frames", Value::Int(frames as i128)),
            ])
        }
        "receive" => {
            let frame_hex = required_text(&command, "frame")?;
            let frame = from_hex(frame_hex, "frame").map_err(|e| e.to_string())?;
            let from = optional_text(&command, "from")?;
            let status = node.receive_from(&frame, from);
            Ok(vec![("status", Value::Text(status.as_str().to_string()))])
        }
        "send_text" => {
            let destination = required_text(&command, "destination")?.to_string();
            let text = required_text(&command, "text")?.to_string();
            let explicit_key = explicit_key(&command)?;
            let encryption = match &explicit_key {
                Some(key) => Encryption::To(key),
                None => Encryption::Auto,
            };
            let packet = node
                .send_text(&destination, &text, encryption)
                .map_err(|e| e.to_string())?;
            let encrypted = packet.payload.get_text_key("encrypted") == Some(&Value::Bool(true));
            Ok(vec![
                ("status", Value::Text("sent".to_string())),
                ("packet_id", Value::Text(packet.packet_id)),
                ("encrypted", Value::Bool(encrypted)),
            ])
        }
        "send_text_reliable" => {
            let destination = required_text(&command, "destination")?.to_string();
            let text = required_text(&command, "text")?.to_string();
            let explicit_key = explicit_key(&command)?;
            let encryption = match &explicit_key {
                Some(key) => Encryption::To(key),
                None => Encryption::Auto,
            };
            let mut options = ReliableOptions::default();
            if let Some(max_attempts) = optional_int(&command, "max_attempts")? {
                options.max_attempts = usize::try_from(max_attempts)
                    .map_err(|_| "max_attempts must be a positive integer".to_string())?;
            }
            if let Some(ack_wait_ms) = optional_int(&command, "ack_wait_ms")? {
                options.ack_wait_ms = i64::try_from(ack_wait_ms)
                    .map_err(|_| "ack_wait_ms must be an integer".to_string())?;
            }
            let (packet, result) = node
                .send_text_reliable(&destination, &text, encryption, options)
                .map_err(|e| e.to_string())?;
            let encrypted = packet.payload.get_text_key("encrypted") == Some(&Value::Bool(true));
            let mut extra = vec![
                ("status", Value::Text("sent".to_string())),
                ("packet_id", Value::Text(packet.packet_id)),
                ("encrypted", Value::Bool(encrypted)),
            ];
            extra.extend(delivery_fields(&result));
            Ok(extra)
        }
        "poll_reliable" => {
            let packet_id = required_text(&command, "packet_id")?.to_string();
            match node.poll_reliable(&packet_id) {
                Some(result) => {
                    let mut extra = vec![
                        ("status", Value::Text("polled".to_string())),
                        ("packet_id", Value::Text(result.packet_id.clone())),
                    ];
                    extra.extend(delivery_fields(&result));
                    Ok(extra)
                }
                None => Ok(vec![
                    ("status", Value::Text("unknown".to_string())),
                    ("packet_id", Value::Text(packet_id)),
                    ("delivered", Value::Bool(false)),
                ]),
            }
        }
        "send_sos" => {
            let text = required_text(&command, "text")?.to_string();
            let packet = node.send_sos(&text).map_err(|e| e.to_string())?;
            Ok(vec![
                ("status", Value::Text("sent".to_string())),
                ("packet_id", Value::Text(packet.packet_id)),
            ])
        }
        "send_payment" => {
            let destination = required_text(&command, "destination")?.to_string();
            let amount = optional_int(&command, "amount")?
                .ok_or_else(|| "command is missing integer field amount".to_string())?;
            let amount =
                i64::try_from(amount).map_err(|_| "amount must be an integer".to_string())?;
            let currency = optional_text(&command, "currency")?.unwrap_or("BRL");
            let memo = optional_text(&command, "memo")?.unwrap_or("");
            let valid_days = optional_number(&command, "valid_days")?.unwrap_or(7.0);
            let packet = node
                .send_payment_intent(&destination, amount, currency, memo, valid_days)
                .map_err(|e| e.to_string())?;
            Ok(vec![
                ("status", Value::Text("sent".to_string())),
                ("packet_id", Value::Text(packet.packet_id)),
            ])
        }
        "set_transmit" => {
            let reached = optional_int(&command, "reached")?
                .ok_or_else(|| "command is missing integer field reached".to_string())?;
            let reached = usize::try_from(reached)
                .map_err(|_| "reached must be a non-negative integer".to_string())?;
            transmit_reached.set(reached);
            Ok(vec![("status", Value::Text("set".to_string()))])
        }
        "retry_pending" => {
            let sent = node.retry_pending();
            Ok(vec![
                ("status", Value::Text("retried".to_string())),
                (
                    "sent",
                    Value::Array(sent.into_iter().map(Value::Text).collect()),
                ),
            ])
        }
        "rotate_identity" => {
            let announcement = node.rotate_identity().map_err(|e| e.to_string())?;
            Ok(vec![
                ("status", Value::Text("rotated".to_string())),
                ("old_node_id", Value::Text(announcement.old_node_id)),
                ("new_node_id", Value::Text(announcement.new_node_id)),
            ])
        }
        "revoke_self" => {
            let reason = optional_text(&command, "reason")?.unwrap_or("compromised");
            let revocation = node.revoke_self(reason).map_err(|e| e.to_string())?;
            Ok(vec![
                ("status", Value::Text("revoked".to_string())),
                ("revoked_node_id", Value::Text(revocation.node_id)),
                ("reason", Value::Text(revocation.reason)),
            ])
        }
        "revoke_other" => {
            let pubkey = required_pubkey(&command, "pubkey")?;
            let reason = optional_text(&command, "reason")?.unwrap_or("compromised");
            let revocation = node
                .revoke_other(pubkey, reason)
                .map_err(|e| e.to_string())?;
            Ok(vec![
                ("status", Value::Text("revoked".to_string())),
                ("revoked_node_id", Value::Text(revocation.node_id)),
                ("reason", Value::Text(revocation.reason)),
            ])
        }
        "revoke_local" => {
            let node_id = required_text(&command, "node_id")?.to_string();
            let reason = optional_text(&command, "reason")?.unwrap_or("blocked");
            let blocked = node.revoke_local(&node_id, reason);
            Ok(vec![
                ("status", Value::Text("blocked".to_string())),
                ("blocked", Value::Bool(blocked)),
            ])
        }
        "trust_official" => {
            let pubkey = required_pubkey(&command, "pubkey")?;
            node.trust_official_key(pubkey);
            Ok(vec![("status", Value::Text("trusted".to_string()))])
        }
        "resolve" => {
            let node_id = required_text(&command, "node_id")?;
            Ok(vec![
                ("status", Value::Text("resolved".to_string())),
                ("resolved", Value::Text(node.resolve(node_id))),
                ("revoked", Value::Bool(node.is_revoked(node_id))),
            ])
        }
        "tcp_listen" => {
            if tcp_link.is_some() {
                return Err("tcp transport already listening".to_string());
            }
            let link =
                TcpNodeLink::bind(0).map_err(|e| format!("cannot bind loopback TCP: {e}"))?;
            let port = link.actual_port();
            link.attach(node);
            *tcp_link = Some(link);
            Ok(vec![
                ("status", Value::Text("listening".to_string())),
                ("tcp_port", Value::Int(port as i128)),
            ])
        }
        "tcp_add_peer" => {
            let link = tcp_link
                .as_ref()
                .ok_or_else(|| "tcp_listen first".to_string())?;
            let port = optional_int(&command, "port")?
                .ok_or_else(|| "command is missing integer field port".to_string())?;
            let port =
                u16::try_from(port).map_err(|_| "port must be between 0 and 65535".to_string())?;
            let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            match optional_text(&command, "node_id")? {
                Some(node_id) => link.add_peer_node(node_id, peer),
                None => link.add_peer(peer),
            }
            Ok(vec![("status", Value::Text("peer_added".to_string()))])
        }
        "tcp_poll" => {
            let link = tcp_link
                .as_ref()
                .ok_or_else(|| "tcp_listen first".to_string())?;
            let wait_ms = optional_int(&command, "wait_ms")?.unwrap_or(2000);
            let wait_ms = u64::try_from(wait_ms)
                .map_err(|_| "wait_ms must be a non-negative integer".to_string())?;
            let statuses = link.poll(node, Duration::from_millis(wait_ms.min(30_000)));
            Ok(vec![
                ("status", Value::Text("polled".to_string())),
                (
                    "tcp_statuses",
                    Value::Array(
                        statuses
                            .iter()
                            .map(|status| Value::Text(status.as_str().to_string()))
                            .collect(),
                    ),
                ),
            ])
        }
        "quit" => {
            *quit = true;
            Ok(vec![("status", Value::Text("bye".to_string()))])
        }
        other => Err(format!("unknown cmd: {}", bounded_error_token(other))),
    }
}
