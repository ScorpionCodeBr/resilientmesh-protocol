//! Quickstart: two Rust nodes exchange beacons and an end-to-end
//! encrypted text over an in-memory wire. This is simulation —
//! frames are handed between the nodes by this program; no radio
//! is involved. Run with:
//!
//! ```sh
//! cd impl-rs
//! cargo run --example quickstart
//! ```

use std::cell::RefCell;
use std::rc::Rc;

use rmp_wire::node::{Encryption, MeshNode, NodeOptions};

fn main() {
    // Each node's transmit callback appends frames to its outbox;
    // the program then delivers them to the other node, standing
    // in for a radio medium.
    let alice_out: Rc<RefCell<Vec<Vec<u8>>>> = Rc::new(RefCell::new(Vec::new()));
    let bob_out: Rc<RefCell<Vec<Vec<u8>>>> = Rc::new(RefCell::new(Vec::new()));

    let mut alice = MeshNode::generate(NodeOptions::named("alice")).expect("alice node");
    let mut bob = MeshNode::generate(NodeOptions::named("bob")).expect("bob node");
    {
        let out = Rc::clone(&alice_out);
        alice.transmit = Some(Box::new(move |frame| {
            out.borrow_mut().push(frame.to_vec());
            1 // reached one neighbor
        }));
        let out = Rc::clone(&bob_out);
        bob.transmit = Some(Box::new(move |frame| {
            out.borrow_mut().push(frame.to_vec());
            1
        }));
    }

    // Signed presence beacons teach each node the other's X25519
    // key, so the text below is encrypted end to end.
    alice.send_beacon().expect("alice beacon");
    bob.send_beacon().expect("bob beacon");
    for frame in alice_out.borrow_mut().drain(..) {
        bob.receive(&frame);
    }
    for frame in bob_out.borrow_mut().drain(..) {
        alice.receive(&frame);
    }
    assert_eq!(alice.neighbors().len(), 1);
    assert_eq!(bob.neighbors().len(), 1);

    alice
        .send_text(&bob.node_id.clone(), "hello from alice", Encryption::Auto)
        .expect("send text");
    for frame in alice_out.borrow_mut().drain(..) {
        bob.receive(&frame);
    }

    let entry = bob.inbox().back().expect("bob received a message");
    assert_eq!(entry.text.as_deref(), Some("hello from alice"));
    println!("bob received (decrypted): {}", entry.text.as_deref().unwrap());
    println!("quickstart OK — simulation only, no radio involved");
}
