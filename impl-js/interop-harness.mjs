// Interop harness: one JavaScript MeshNode driven over stdin/stdout
// as JSON lines, so the Python test suite (tests/test_js_interop.py)
// can put this node in a simulated mesh with Python reference nodes
// and exchange real frames with it. Frames travel as hex strings;
// every response carries the node's inbox/neighbors/pending snapshot
// plus the frames its transmit callback emitted while handling the
// command ("outbox"), which the driver delivers to the other nodes.
//
// Commands (one JSON object per line):
//   {"cmd":"info"}
//   {"cmd":"beacon"}
//   {"cmd":"receive","frame":"<hex>"}
//   {"cmd":"send_text","destination":"<node_id>","text":"...",
//    "recipient_enc_key":"<hex, optional>"}
//   {"cmd":"send_sos","text":"..."}
//   {"cmd":"set_max_frame","bytes":200}  (fragment oversized packets)
//   {"cmd":"rotate"} / {"cmd":"revoke_self"} / {"cmd":"revoke_local","node_id":"..."}
//   {"cmd":"trust_official","signing_pubkey":"<hex>"}
//   {"cmd":"quit"}
//
// The transmit callback reports one neighbor reached (the driver is
// the medium), so originated packets are handed to the driver
// instead of being queued. This is simulation plumbing for tests,
// not a transport.

import { createInterface } from "node:readline";

import { MeshNode } from "./node.mjs";

const node = new MeshNode({ name: process.argv[2] ?? "js-node" });
let outbox = [];
node.transmit = (frame) => {
  outbox.push(Buffer.from(frame).toString("hex"));
  return 1;
};

function snapshot(extra = {}) {
  return {
    node_id: node.nodeId,
    signing_pubkey: node.signingPubkey.toString("hex"),
    encryption_pubkey: node.encryptionPubkey.toString("hex"),
    neighbors: [...node.neighbors.keys()],
    inbox: node.inbox.map((entry) => ({
      packet_id: entry.packet.packet_id,
      type: entry.packet.type,
      origin: entry.packet.origin,
      destination: entry.packet.destination,
      text: entry.text,
    })),
    pending: node.pending.length,
    outbox,
    ...extra,
  };
}

const lines = createInterface({ input: process.stdin });
for await (const line of lines) {
  if (!line.trim()) continue;
  outbox = [];
  let response;
  try {
    const command = JSON.parse(line);
    switch (command.cmd) {
      case "info":
        response = snapshot();
        break;
      case "beacon":
        node.sendBeacon();
        response = snapshot({ status: "sent" });
        break;
      case "receive":
        response = snapshot({
          status: node.receive(Buffer.from(command.frame, "hex")),
        });
        break;
      case "send_text": {
        const packet = node.sendText(command.destination, command.text, {
          recipientEncKey: command.recipient_enc_key ?? null,
        });
        response = snapshot({
          status: "sent",
          packet_id: packet.packet_id,
          encrypted: packet.payload.encrypted === true,
        });
        break;
      }
      case "set_max_frame":
        node.maxFrameBytes = command.bytes;
        response = snapshot({ status: "set" });
        break;
      case "send_sos": {
        const packet = node.sendSos(command.text);
        response = snapshot({ status: "sent", packet_id: packet.packet_id });
        break;
      }
      case "rotate":
        node.rotateIdentity();
        response = snapshot({ status: "rotated" });
        break;
      case "revoke_self":
        node.revokeSelf(command.reason ?? "compromised");
        response = snapshot({ status: "revoked" });
        break;
      case "revoke_local":
        response = snapshot({ status: node.revokeLocal(command.node_id) ? "blocked" : "already" });
        break;
      case "trust_official":
        node.trustedOfficialKeys.add(command.signing_pubkey);
        response = snapshot({ status: "trusted" });
        break;
      case "quit":
        process.stdout.write(JSON.stringify(snapshot({ status: "bye" })) + "\n");
        process.exit(0);
        break;
      default:
        response = snapshot({ error: `unknown cmd: ${command.cmd}` });
    }
  } catch (error) {
    response = snapshot({ error: String(error?.message ?? error) });
  }
  process.stdout.write(JSON.stringify(response) + "\n");
}
