"""ResilientMesh Protocol (RMP) — reference implementation v0.5.

The RMP is an open hybrid mesh messaging protocol (Wi-Fi / Bluetooth /
LoRa) for emergencies. This is the proof of concept: the protocol core
(packets, identity, routing, cryptography, store-and-forward, presence
beacons and automatic E2EE key exchange, per-origin rate limiting,
key rotation and revocation, Babel-inspired distance-vector routing)
works for real, but the radio transports (BLE and LoRa) are SIMULATED — there is no real radio in
this version. See docs/SPEC.md for what is implemented and what is
not yet.
"""

__version__ = "1.0.0rc1"

from rmp.identity import Identity
from rmp.limits import RateLimiter
from rmp.packet import Packet, PacketType
from rmp.presence import Beacon, NeighborTable
from rmp.rotation import KeyRegistry, Revocation, RotationAnnouncement
from rmp.routing import RouteTable, RouteUpdate

__all__ = ["__version__", "Beacon", "Identity", "KeyRegistry", "NeighborTable", "Packet", "PacketType", "RateLimiter", "Revocation", "RotationAnnouncement", "RouteTable", "RouteUpdate"]
