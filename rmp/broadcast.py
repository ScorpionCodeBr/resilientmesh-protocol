"""Authenticated official channel (SPEC, section 9).

In an emergency, a fake announcement ("the bridge collapsed, flee via
street X") can kill. That is why the RMP has an official BROADCAST
channel separate from ordinary messages:

* An authority (Civil Defense, city hall, an official agency) generates
  an Ed25519 key pair ONLY for announcements — the "official key".
* Each node keeps a list of official keys it trusts
  (`trusted_official_keys`). That list is configured out of band
  (when installing the app, for example) — the protocol does not decide
  on its own whom to trust.
* An official announcement is a BROADCAST packet signed with the
  official key. The node only delivers/displays the announcement if
  the signature matches a key on the trust list. A forged announcement
  (signed by any other key) is discarded — and the `test_broadcast.py`
  test proves it.

This protects AUTHENTICITY ("Civil Defense really said it"), not
availability: an attacker can still try to flood the network to drown
out the announcement (see SECURITY.md).
"""

from __future__ import annotations

from rmp import crypto
from rmp.identity import Identity
from rmp.packet import BROADCAST_DESTINATION, Packet, PacketType


class OfficialChannel:
    """The key of an authority that can issue official announcements."""

    def __init__(self, identity: Identity):
        self.identity = identity

    @classmethod
    def generate(cls, name: str = "Official authority") -> "OfficialChannel":
        """Generate a new official channel (the key must be guarded with
        the same care as a node key — whoever holds it can issue
        announcements in the authority's name)."""
        return cls(Identity.generate(name=name))

    @property
    def public_key_bytes(self) -> bytes:
        return self.identity.public_key_bytes

    def sign_announcement(self, text: str, category: str = "alert") -> Packet:
        """Create a signed official BROADCAST packet.

        `category` helps the app display the announcement (e.g. "alert",
        "shelter", "escape route", "all clear"). The packet is signed
        with the official key — and the packet's ORIGIN is the node_id of
        that key, so any node can verify it without knowing the channel
        beforehand.
        """
        # Construction draws the TTL hash-chain seed and sets the
        # signed commitment (packet_id) and proof before signing.
        packet = Packet(
            type=PacketType.BROADCAST,
            origin=self.identity.node_id,
            origin_pubkey=self.identity.public_key_bytes,
            destination=BROADCAST_DESTINATION,
            payload={"text": text, "category": category, "official": True},
        )
        packet.sign(self.identity.sign)
        return packet


def is_authentic_official_broadcast(
    packet: Packet, trusted_keys: set[bytes]
) -> bool:
    """Check whether a BROADCAST packet is an authentic official announcement.

    Requires ALL of these:
    1. BROADCAST type and marked as official in the payload;
    2. valid packet signature (not altered in transit);
    3. origin public key present on the trust list.
    """
    if packet.type != PacketType.BROADCAST:
        return False
    if not packet.payload.get("official"):
        return False
    if packet.origin_pubkey not in trusted_keys:
        return False
    if crypto.node_id_from_public_key(packet.origin_pubkey) != packet.origin:
        return False
    return packet.verify(crypto.verify_signature)
