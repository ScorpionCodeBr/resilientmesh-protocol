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
//   {"cmd":"receive","frame":"<hex>","from_node":"<node_id, optional>"}
//     (from_node names the delivering neighbor, when the driver
//     knows it, so ACKs can route back along breadcrumbs)
//   {"cmd":"send_text","destination":"<node_id>","text":"...",
//    "recipient_enc_key":"<hex, optional>"}
//   {"cmd":"send_sos","text":"..."}
//   {"cmd":"send_payment","destination":"<node_id>","amount":1500,
//    "currency":"BRL","memo":"..."}  (currency/memo optional)
//   {"cmd":"set_max_frame","bytes":200}  (fragment oversized packets)
//   {"cmd":"set_transmit","reached":0}  (nobody in range: sends queue)
//   {"cmd":"retry_pending"}  (retry the store-and-forward queue)
//   {"cmd":"advertise_routes"}  (full route-table advertisement)
//   {"cmd":"prune_neighbors"}  (expire silent neighbors, retract routes)
//   {"cmd":"rotate"} / {"cmd":"revoke_self"} / {"cmd":"revoke_local","node_id":"..."}
//   {"cmd":"trust_official","signing_pubkey":"<hex>"}
//   {"cmd":"tcp_listen"} / {"cmd":"tcp_add_peer","port":N,"node_id":"..."}
//   {"cmd":"tcp_poll","wait_ms":N}  (wait, then snapshot + tcp_statuses)
//   {"cmd":"quit"}
//
// The transmit callback reports one neighbor reached (the driver is
// the medium), so originated packets are handed to the driver
// instead of being queued — simulation plumbing for tests. A
// directed send (routed unicast, SPEC section 4.7) lands in
// "directed_outbox" as {target, frame} instead of "outbox", so the
// driver can tell a routed send from a flood and deliver it to the
// named next hop only; every snapshot also carries the route table
// ("routes"). The tcp_* commands instead attach the real
// loopback-TCP transport (transport.mjs), and frames then cross
// over sockets. set_transmit with reached 0 simulates nobody in
// range: originated packets queue in store-and-forward instead of
// landing in the outbox.
//
// Usage: node interop-harness.mjs [name] [identityPath] [storePath]
// The optional paths wire persistence (identity.mjs/store.mjs);
// "-" skips one. That is how the Python suite proves a store or
// identity file written by one implementation loads in the other.

import { createInterface } from "node:readline";

import { MeshNode } from "./node.mjs";
import { boundedErrorToken } from "./rmp.mjs";
import { TcpNodeLink } from "./transport.mjs";

const pathArg = (value) => (value && value !== "-" ? value : null);
const node = new MeshNode({
  name: process.argv[2] ?? "js-node",
  identityPath: pathArg(process.argv[3]),
  storePath: pathArg(process.argv[4]),
});
let tcpLink = null; // set by tcp_listen; replaces the outbox transmit
let outbox = [];
let directedOutbox = [];
let transmitReached = 1;
node.transmit = (frame) => {
  if (transmitReached > 0) outbox.push(Buffer.from(frame).toString("hex"));
  return transmitReached;
};
node.transmitTo = (frame, targetNodeId) => {
  if (transmitReached > 0)
    directedOutbox.push({
      target: targetNodeId,
      frame: Buffer.from(frame).toString("hex"),
    });
  return transmitReached;
};

function snapshot(extra = {}) {
  return {
    node_id: node.nodeId,
    signing_pubkey: node.signingPubkey.toString("hex"),
    encryption_pubkey: node.encryptionPubkey.toString("hex"),
    neighbors: [...node.neighbors.keys()],
    routes: node.routes.allRoutes().map((route) => ({
      destination: route.destination,
      next_hop: route.nextHop,
      metric: route.metric,
      seqno: route.seqno,
    })),
    inbox: node.inbox.map((entry) => ({
      packet_id: entry.packet.packet_id,
      type: entry.packet.type,
      origin: entry.packet.origin,
      destination: entry.packet.destination,
      text: entry.text,
    })),
    pending: node.pending.length,
    payment_dropped: node.paymentDropped,
    tcp_port: tcpLink ? tcpLink.port : null,
    outbox,
    directed_outbox: directedOutbox,
    ...extra,
  };
}

const lines = createInterface({ input: process.stdin });
for await (const line of lines) {
  if (!line.trim()) continue;
  outbox = [];
  directedOutbox = [];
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
          status: node.receive(
            Buffer.from(command.frame, "hex"),
            command.from_node ?? null,
          ),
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
      case "advertise_routes":
        response = snapshot({ status: "advertised", frames: node.advertiseRoutes() });
        break;
      case "prune_neighbors":
        response = snapshot({ status: "pruned", removed: node.pruneNeighbors() });
        break;
      case "set_max_frame":
        node.maxFrameBytes = command.bytes;
        response = snapshot({ status: "set" });
        break;
      case "set_transmit":
        transmitReached = command.reached;
        response = snapshot({ status: "set" });
        break;
      case "retry_pending":
        response = snapshot({
          status: "retried",
          sent: node.retryPending(),
        });
        break;
      case "send_sos": {
        const packet = node.sendSos(command.text);
        response = snapshot({ status: "sent", packet_id: packet.packet_id });
        break;
      }
      case "send_payment": {
        const packet = node.sendPaymentIntent(
          command.destination,
          command.amount,
          command.currency ?? "BRL",
          command.memo ?? "",
          command.valid_days ?? 7,
        );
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
      case "tcp_listen": {
        if (!tcpLink) tcpLink = new TcpNodeLink(node);
        await tcpLink.listen(0);
        response = snapshot({ status: "listening" });
        break;
      }
      case "tcp_add_peer":
        if (!tcpLink) throw new Error("tcp_listen first");
        tcpLink.addPeer(command.port, command.node_id ?? null);
        response = snapshot({ status: "peer-added" });
        break;
      case "tcp_poll": {
        // TCP delivery is asynchronous: wait, let in-flight sends
        // settle, then report what arrived since the last poll.
        if (!tcpLink) throw new Error("tcp_listen first");
        await new Promise((resolve) =>
          setTimeout(resolve, command.wait_ms ?? 0));
        await tcpLink.settled();
        response = snapshot({ tcp_statuses: tcpLink.drainStatuses() });
        break;
      }
      case "quit":
        if (tcpLink) await tcpLink.stop();
        process.stdout.write(JSON.stringify(snapshot({ status: "bye" })) + "\n");
        process.exit(0);
        break;
      default:
        response = snapshot({
          error: `unknown cmd: ${boundedErrorToken(command.cmd)}`,
        });
    }
  } catch (error) {
    response = snapshot({ error: String(error?.message ?? error) });
  }
  process.stdout.write(JSON.stringify(response) + "\n");
}
