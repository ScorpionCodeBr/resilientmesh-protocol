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
//!   {"cmd":"receive","frame":"<hex>"}
//!   {"cmd":"send_text","destination":"<node_id>","text":"...",
//!    "recipient_enc_key":"<hex, optional>"}
//!   {"cmd":"send_sos","text":"..."}
//!   {"cmd":"quit"}
//!
//! Every response also carries the node's route table ("routes":
//! destination/next_hop/metric/seqno) and the frames its directed
//! transmit callback emitted ("directed_outbox": target + frame),
//! so the driver can prove a routed unicast went to its next hop
//! instead of flooding. The transmit callback reports one neighbor
//! reached (the driver is the medium), so originated packets are
//! handed to the driver instead of being queued, and the directed
//! callback always hands its frame to the driver. This is
//! simulation plumbing for tests, not a transport. JSON parsing/serialization reuse the wire
//! layer's strict parser and canonical encoder, so the harness
//! needs no dependency of its own.

use std::cell::RefCell;
use std::io::{BufRead, Write};
use std::process::ExitCode;
use std::rc::Rc;

use rmp_wire::node::{Encryption, MeshNode, NodeOptions};
use rmp_wire::{canonical_json, from_hex, parse_json_strict, to_hex, Value};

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
    let name = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "rs-node".to_string());
    let mut node = match MeshNode::generate(NodeOptions::named(name)) {
        Ok(node) => node,
        Err(error) => {
            eprintln!("cannot create node: {error}");
            return ExitCode::FAILURE;
        }
    };
    let outbox: Rc<RefCell<Vec<String>>> = Rc::new(RefCell::new(Vec::new()));
    let captured = outbox.clone();
    node.transmit = Some(Box::new(move |frame| {
        captured.borrow_mut().push(to_hex(frame));
        1
    }));
    let directed_outbox: Rc<RefCell<Vec<(String, String)>>> = Rc::new(RefCell::new(Vec::new()));
    let captured = directed_outbox.clone();
    node.transmit_to = Some(Box::new(move |target, frame| {
        captured
            .borrow_mut()
            .push((target.to_string(), to_hex(frame)));
        true
    }));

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
        let extra: Vec<(&str, Value)> = match handle(&mut node, &line, &mut quit) {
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

fn handle(
    node: &mut MeshNode,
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
            let status = node.receive(&frame);
            Ok(vec![("status", Value::Text(status.as_str().to_string()))])
        }
        "send_text" => {
            let destination = required_text(&command, "destination")?.to_string();
            let text = required_text(&command, "text")?.to_string();
            let explicit_key = match command.get_text_key("recipient_enc_key") {
                None | Some(Value::Null) => None,
                Some(Value::Text(hex)) => {
                    let bytes = from_hex(hex, "recipient_enc_key").map_err(|e| e.to_string())?;
                    let key: [u8; 32] = bytes.try_into().map_err(|_| {
                        "recipient_enc_key must be a 32-byte X25519 public key".to_string()
                    })?;
                    Some(key)
                }
                Some(_) => {
                    return Err("recipient_enc_key must be a 32-byte X25519 public key".to_string())
                }
            };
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
        "send_sos" => {
            let text = required_text(&command, "text")?.to_string();
            let packet = node.send_sos(&text).map_err(|e| e.to_string())?;
            Ok(vec![
                ("status", Value::Text("sent".to_string())),
                ("packet_id", Value::Text(packet.packet_id)),
            ])
        }
        "quit" => {
            *quit = true;
            Ok(vec![("status", Value::Text("bye".to_string()))])
        }
        other => Err(format!("unknown cmd: {other}")),
    }
}
