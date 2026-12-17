# Security Policy — ResilientMesh Protocol (RMP) v0.5

## Threat model (what the protocol protects against)

RMP v0.1 protects against these attacks — and the tests prove it:

| Threat | Protection | Where |
|---|---|---|
| Forging a message (claiming to be another node) | Ed25519 signature + `node_id` = hash of the public key | `rmp/packet.py`, `rmp/router.py` |
| Altering a message in transit | Signature covers all content; the TTL is authenticated by a hash chain against the signed `packet_id` commitment (SPEC section 2), so a captured copy cannot be re-inflated to a higher TTL | `rmp/packet.py` |
| Forging an official announcement (e.g. Civil Defense) | Signature by the official key + trust list | `rmp/broadcast.py` |
| Altering the value of a payment intent | Intent signature covers value, payer, and payee | `rmp/payment.py` |
| Reading an encrypted message in transit | E2EE X25519 + ChaCha20-Poly1305 (only the recipient decrypts) | `rmp/crypto.py` |
| Replaying a packet to flood the network | Deduplication by (`packet_id`, `origin`) + authenticated TTL (replay is bounded to the captured radius; verbatim full-TTL replay remains, SPEC section 10) | `rmp/router.py` |
| Forging a presence beacon (claiming to be another node) | Ed25519 signature + counter (must strictly increase) | `rmp/presence.py` |
| Replaying a beacon to fake presence | Counter check + rate limiting (0.5 s per node) | `rmp/presence.py` |

## What the protocol does NOT protect against (honest limits)

Read carefully — this is as important as the table above:

1. **Global observer / metadata.** Origin, destination, time, and size
   travel in the clear. Anyone observing the network knows who talks to
   whom, even with the content encrypted. There is no anonymity or
   padding in v0.1.
2. **Malicious node that drops packets.** An intermediary can silently
   swallow messages. Flooding mitigates this (there are other paths),
   but there is no detection or punishment of nodes that drop packets.
   Since v0.4 this includes **forged ACKs**: ACK frames are unsigned
   by design (a signed ACK would not fit a 200-byte LoRa frame), so
   an attacker can send a fake "complete" ACK and make the sender
   stop retransmitting early. That is the same damage as dropping
   fragments, and no worse: a forged ACK can never forge, alter, or
   deliver a message — the message itself stays signed end to end.
   Authenticating ACKs (lightweight per-link key) is on the roadmap
   (v0.7).
3. **Denial of service (DoS).** No rate limiting, proof of work,
   or reputation. An attacker with a radio can flood the mesh with
   valid packets and congest the network.
4. **Offline double-spending.** A signed payment intent proves who
   promised what — but it does **not prevent** promising the same money
   twice while offline, nor does it verify balance. Only the online
   settlement system verifies. Never treat an intent as money received.
5. **Key theft = identity theft.** Anyone with a node's `.pem` file
   can impersonate it. Guard it like a password. There is no
   automatic revocation in v0.1: revoking an official key is
   manual (update the nodes' trust list).
6. **Clocks.** The `timestamp` is informational. There is no clock
   synchronization or strong protection against replay of old packets
   (deduplication covers recent replays — the last 10,000 ids).
7. **Official channel availability.** The announcement's authenticity is
   guaranteed, but an attacker may try to drown it out by flooding the
   network (see item 3).
8. **Physical device security.** Nothing here protects against someone
   with physical access to the device.
9. **Beacons prove a signature, not proximity or identity.** A beacon
   can be re-broadcast by a third node, making distant nodes believe
   the sender is nearby; the readable name is self-declared (anyone
   can call themselves "Civil Defense"); and fake identities are free,
   so an attacker can announce many fake neighbors (the table is
   bounded at 256, which limits the damage but does not prevent it).
   Never treat a beacon name as an authenticated identity, and never
   treat presence as a location proof. The beacon counter also
   restarts at 1 when a node restarts — neighbors accept the new
   incarnation at once when its signed timestamp is newer than the
   last accepted beacon's (a replay carries an older timestamp and
   is still rejected); a restart whose clock also went backwards
   waits for the old entry to expire (at most 90 s).

## How to report a vulnerability

**Do not open a public Issue with vulnerability details.** Send a
private report to the maintainer via an Issue marked `security` without
technical details, or through the repository's contact channel, stating:

* what you found and what the impact is;
* how to reproduce it (minimal steps);
* whether there is a suggested fix.

We will respond and fix it before disclosing. Allow a reasonable
deadline (90 days) before disclosing publicly.

## Practices for those who use or implement RMP

* Never put private keys in the repository, in issues, or in
  messages. `.pem` files are in `.gitignore` by default.
* Treat the list of trusted official keys as critical configuration:
  only include keys of authorities verified through another channel.
* In a real emergency, confirm critical information (escape routes,
  shelters) from more than one source — an authenticated announcement
  proves the origin, not that the information is still current.
* Do not use v0.5 as the only line of communication in a life-threatening
  situation: it is a proof of concept, without field tests on real radio.
