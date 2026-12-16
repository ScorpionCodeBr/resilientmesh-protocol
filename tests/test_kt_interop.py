"""Live cross-implementation exchange: Python nodes <-> Kotlin node.

The conformance vectors (tests/test_vectors.py, the :core
VectorsTest) prove the Kotlin implementation reads and writes the
same frame bytes. This suite proves the next step: a Kotlin node
(android/core, driven through the interop harness in
android/core/src/interop over stdin/stdout JSON lines with hex
frames) joins a simulated mesh with Python reference nodes —
beacons are exchanged and learned, an encrypted text crosses
Python -> Kotlin relay -> Python and is decrypted at the far end,
a Kotlin-originated encrypted text is decrypted by Python, a
Kotlin SOS is delivered to Python nodes, rotation/revocation and
distance-vector route advertisements converge both ways so
unicast then goes directed to the next hop instead of flooding, a
signed payment intent crosses both ways, and identity/store files
written by Python load in the Kotlin node. It mirrors
tests/test_js_interop.py scenario for scenario.

Simulation only: frames are handed between processes by this test,
no radio is involved, and the Kotlin side's capture transport is
not a radio either.

Running the Kotlin side needs a JDK 17 and the compiled harness.
This suite locates both deterministically and builds the harness
once per session when the classes are missing or older than the
Kotlin sources:

- java: $RMP_JAVA, then PATH, then $JAVA_HOME/bin/java, then a
  JDK under ~/workspace/.toolchain/jdk-*/bin/java.
- build (only when stale): ~/workspace/.toolchain/build-rmp.sh
  :core:compileInteropKotlin when that script exists, else
  android/gradlew :core:compileInteropKotlin. A build that runs
  and fails fails the suite with its output — it is not skipped
  over, because a broken harness must not read as "unavailable".
- kotlin-stdlib: $RMP_KOTLIN_STDLIB, else the newest
  kotlin-stdlib jar in the Gradle cache ($GRADLE_USER_HOME,
  ~/.gradle, ~/workspace/.toolchain/gradle-home).

The launch is then:

    java -cp android/core/build/classes/kotlin/interop:\
android/core/build/classes/kotlin/main:<kotlin-stdlib.jar> \
        br.dev.scorpioncode.rmp.InteropHarnessKt [name] [identity] [store]

Skipped cleanly when no java, no build route, or no
kotlin-stdlib can be found.
"""

from __future__ import annotations

import json
import os
import re
import select
import shutil
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

from rmp.identity import Identity
from rmp.node import Node
from rmp.packet import Packet, PacketType
from rmp.routing import decode_route_update
from rmp.store import PacketStore
from rmp.transports import SimulatedMedium, TransportProfile

# Lossless Wi-Fi, as in tests/conftest.py, so the Python nodes'
# advertisements and directed sends are deterministic.
WIFI_LOSSLESS = TransportProfile(
    name="wifi-direct", range_meters=100.0,
    latency_min_s=0.0, latency_max_s=0.0,
    loss_rate=0.0, max_payload_bytes=1_000_000,
)

REPO = Path(__file__).resolve().parent.parent
CORE = REPO / "android" / "core"
INTEROP_CLASSES = CORE / "build" / "classes" / "kotlin" / "interop"
MAIN_CLASSES = CORE / "build" / "classes" / "kotlin" / "main"
HARNESS_CLASS = (
    INTEROP_CLASSES / "br" / "dev" / "scorpioncode" / "rmp"
    / "InteropHarnessKt.class"
)
TOOLCHAIN = Path.home() / "workspace" / ".toolchain"


def _find_java() -> str | None:
    override = os.environ.get("RMP_JAVA")
    if override:
        return override if Path(override).exists() else None
    found = shutil.which("java")
    if found:
        return found
    java_home = os.environ.get("JAVA_HOME")
    if java_home and (Path(java_home) / "bin" / "java").exists():
        return str(Path(java_home) / "bin" / "java")
    for candidate in sorted(TOOLCHAIN.glob("jdk-*/bin/java"), reverse=True):
        return str(candidate)
    return None


def _stdlib_version(path: Path) -> tuple[int, ...]:
    match = re.search(r"kotlin-stdlib-(\d+(?:\.\d+)*)\.jar$", path.name)
    if not match:
        return ()
    return tuple(int(part) for part in match.group(1).split("."))


def _find_kotlin_stdlib() -> Path | None:
    override = os.environ.get("RMP_KOTLIN_STDLIB")
    if override:
        path = Path(override)
        return path if path.exists() else None
    candidates: list[Path] = []
    gradle_homes = [
        Path(os.environ["GRADLE_USER_HOME"])
        if os.environ.get("GRADLE_USER_HOME") else None,
        Path.home() / ".gradle",
        TOOLCHAIN / "gradle-home",
    ]
    for home in gradle_homes:
        if home is None:
            continue
        candidates += home.glob(
            "caches/modules-2/files-2.1/org.jetbrains.kotlin/"
            "kotlin-stdlib/*/*/kotlin-stdlib-*.jar"
        )
    candidates += TOOLCHAIN.glob("gradle-*/lib/kotlin-stdlib-*.jar")
    if not candidates:
        return None
    return max(candidates, key=_stdlib_version)


def _harness_is_stale() -> bool:
    if not HARNESS_CLASS.exists():
        return True
    built_at = HARNESS_CLASS.stat().st_mtime
    sources = list((CORE / "src" / "main").rglob("*.kt"))
    sources += list((CORE / "src" / "interop").rglob("*.kt"))
    sources.append(CORE / "build.gradle.kts")
    return any(source.stat().st_mtime > built_at for source in sources)


_BUILD_ERROR: str | None = None


def _build_harness() -> None:
    global _BUILD_ERROR
    if _BUILD_ERROR is not None:
        raise AssertionError(_BUILD_ERROR)
    build_script = TOOLCHAIN / "build-rmp.sh"
    gradlew = REPO / "android" / "gradlew"
    # build-rmp.sh hardcodes the main checkout
    # (~/workspace/mensageiro-mesh/android); running it from a fresh
    # clone builds that other tree and then fails here, ten times.
    # Outside the main checkout it is not a build route at all.
    if build_script.exists() and REPO == Path.home() / "workspace" / "mensageiro-mesh":
        command = [str(build_script), ":core:compileInteropKotlin"]
        cwd = REPO
    elif gradlew.exists():
        command = [str(gradlew), ":core:compileInteropKotlin"]
        cwd = REPO / "android"
    else:
        pytest.skip(
            "Kotlin harness classes are missing/stale and neither "
            "~/workspace/.toolchain/build-rmp.sh nor android/gradlew "
            "exists to build them"
        )
    result = subprocess.run(
        command, cwd=cwd, capture_output=True, text=True, timeout=900,
    )
    if result.returncode != 0 or not HARNESS_CLASS.exists():
        tail = (result.stdout + result.stderr)[-4000:]
        _BUILD_ERROR = (
            f"Kotlin harness build failed ({' '.join(command)}):\n{tail}"
        )
        raise AssertionError(_BUILD_ERROR)


def kt_launch_command() -> list[str]:
    """The harness launch command, building it first when stale.

    A plain function (not only a fixture) so other suites that
    drive the Kotlin node — tests/test_kt_js_rs_interop.py — can
    define their own session fixture around the same launch and
    skip logic instead of duplicating it."""
    java = _find_java()
    if java is None:
        pytest.skip(
            "no java found (set RMP_JAVA, JAVA_HOME, or install a JDK 17)"
        )
    if _harness_is_stale():
        _build_harness()
    stdlib = _find_kotlin_stdlib()
    if stdlib is None:
        pytest.skip(
            "kotlin-stdlib jar not found in the Gradle cache "
            "(set RMP_KOTLIN_STDLIB)"
        )
    classpath = os.pathsep.join(
        [str(INTEROP_CLASSES), str(MAIN_CLASSES), str(stdlib)]
    )
    return [java, "-cp", classpath,
            "br.dev.scorpioncode.rmp.InteropHarnessKt"]


@pytest.fixture(scope="session")
def kt_launch() -> list[str]:
    return kt_launch_command()


class KtNode:
    """The Kotlin node in its harness process, one JSON line per
    command. Every response carries the node's snapshot and the
    frames it transmitted while handling the command."""

    def __init__(self, launch: list[str], name: str = "B",
                 identity_path=None, store_path=None):
        # stderr goes to a file, not a pipe: a stack trace can
        # never deadlock the JSON-lines stdout, and it is read
        # back into the failure message when a command errors.
        self._stderr = tempfile.TemporaryFile(mode="w+")
        self._proc = subprocess.Popen(
            [*launch, name,
             str(identity_path) if identity_path else "-",
             str(store_path) if store_path else "-"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self._stderr,
        )
        self._buffer = b""
        info = self.command({"cmd": "info"})
        self.node_id = info["node_id"]
        self.encryption_pubkey = bytes.fromhex(info["encryption_pubkey"])

    def _read_line(self, timeout: float = 30.0) -> bytes:
        assert self._proc.stdout is not None
        deadline = time.time() + timeout
        while b"\n" not in self._buffer:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise AssertionError(
                    "Kotlin harness did not answer in time; stderr:\n"
                    + self._stderr_tail()
                )
            ready, _, _ = select.select(
                [self._proc.stdout], [], [], remaining
            )
            if not ready:
                continue
            chunk = os.read(self._proc.stdout.fileno(), 65536)
            if not chunk:
                raise AssertionError(
                    "Kotlin harness closed stdout unexpectedly; stderr:\n"
                    + self._stderr_tail()
                )
            self._buffer += chunk
        line, self._buffer = self._buffer.split(b"\n", 1)
        return line

    def _stderr_tail(self) -> str:
        self._stderr.flush()
        self._stderr.seek(0)
        return self._stderr.read()[-4000:]

    def command(self, payload: dict) -> dict:
        assert self._proc.stdin is not None
        self._proc.stdin.write((json.dumps(payload) + "\n").encode())
        self._proc.stdin.flush()
        response = json.loads(self._read_line())
        assert "error" not in response, (
            f"{response}\nstderr:\n{self._stderr_tail()}"
        )
        return response

    def receive(self, frame: bytes, from_node: str | None = None) -> dict:
        payload = {"cmd": "receive", "frame": frame.hex()}
        if from_node is not None:
            payload["from_node"] = from_node
        return self.command(payload)

    def close(self) -> None:
        try:
            self.command({"cmd": "quit"})
            self._proc.wait(timeout=5)
        except Exception:
            self._proc.kill()
            self._proc.wait(timeout=5)
        finally:
            self._stderr.close()


@contextmanager
def kt_node(launch: list[str], name: str = "B",
            identity_path=None, store_path=None):
    node = KtNode(launch, name, identity_path=identity_path,
                  store_path=store_path)
    try:
        yield node
    finally:
        node.close()


def exchange_beacons(kt: KtNode, *python_nodes: Node) -> None:
    """Each Python node beacons to the Kotlin node (which learns it
    and its X25519 key), and the Kotlin node's beacon is delivered
    to each Python node (which learns the Kotlin node the same
    way)."""
    for node in python_nodes:
        response = kt.receive(node.send_beacon().to_bytes())
        assert response["status"] == "beacon"
        assert node.node_id in response["neighbors"]
    kt_beacon = bytes.fromhex(kt.command({"cmd": "beacon"})["outbox"][0])
    for node in python_nodes:
        assert node.receive(kt_beacon) == "beacon"
        assert node.known_encryption_key(kt.node_id) == kt.encryption_pubkey


def test_kt_node_relays_encrypted_text_between_python_nodes(kt_launch):
    """A (Python) -> B (Kotlin relay) -> C (Python): B floods the
    packet onward without being able to read it, C decrypts it."""
    a = Node(Identity.generate("A"))
    c = Node(Identity.generate("C"))
    with kt_node(kt_launch, "B") as b:
        exchange_beacons(b, a, c)

        # A beacon replayed to the Kotlin node changes nothing:
        # the fresh frame (counter advanced) is accepted once, the
        # identical frame again is a replay and is not relearned
        # (the presence table's replay rejection itself is unit
        # tested in PresenceTest). Wait past the Kotlin node's
        # 0.5 s minimum accepted-beacon gap (SPEC 4.4) since A's
        # beacon in exchange_beacons, or the fresh frame would be
        # rate-limited instead of accepted. Note the status
        # vocabulary: like the Python reference, Kotlin's receive
        # reports "beacon" for a beacon frame whether it was
        # accepted or rejected, where the JavaScript and Rust
        # nodes report "invalid"/"dropped" for a rejected one —
        # a known cross-implementation divergence, not a
        # difference in what is learned.
        time.sleep(0.55)
        fresh_beacon = a.send_beacon().to_bytes()
        accepted = b.receive(fresh_beacon)
        assert accepted["status"] == "beacon"
        replayed = b.receive(fresh_beacon)
        assert replayed["status"] == "beacon"
        assert replayed["neighbors"] == accepted["neighbors"]
        assert replayed["outbox"] == []
        # A and C are not neighbors — B sits between them and
        # beacons are never relayed — so A cannot have learned C's
        # key from a beacon. The explicit out-of-band key encrypts
        # the text, as the Python API allows; B only ever sees the
        # envelope.
        packet = a.send_text(
            c.node_id,
            "secret across implementations",
            encrypt_to=c.identity.encryption_public_key_bytes,
        )
        assert packet.payload["encrypted"] is True

        relayed = b.receive(packet.to_cbor())
        assert relayed["status"] == "relayed"
        assert relayed["inbox"] == []  # not for B, and unreadable to B
        assert len(relayed["outbox"]) == 1
        relay_frame = bytes.fromhex(relayed["outbox"][0])
        assert Packet.from_bytes(relay_frame).ttl == packet.ttl - 1

        assert c.receive(relay_frame) == "delivered"
        received = next(p for p in c.inbox if p.packet_id == packet.packet_id)
        assert c.decrypt_text(received) == "secret across implementations"


def test_kt_node_originates_encrypted_text_and_sos_for_python(kt_launch):
    """B (Kotlin) encrypts to A (Python) with the key from A's
    beacon — no explicit key — and A decrypts; B's SOS broadcast is
    delivered to Python nodes; A's auto-encrypted reply is read
    by B."""
    a = Node(Identity.generate("A"))
    c = Node(Identity.generate("C"))
    with kt_node(kt_launch, "B") as b:
        exchange_beacons(b, a, c)

        sent = b.command(
            {"cmd": "send_text", "destination": a.node_id,
             "text": "hi from Kotlin"}
        )
        assert sent["encrypted"] is True  # learned A's key from its beacon
        frame = bytes.fromhex(sent["outbox"][0])
        assert Packet.from_bytes(frame).payload["encrypted"] is True
        assert a.receive(frame) == "delivered"
        received = next(
            p for p in a.inbox if p.packet_id == sent["packet_id"]
        )
        assert a.decrypt_text(received) == "hi from Kotlin"

        # Python -> Kotlin direct, auto-encrypted from the Kotlin
        # beacon.
        reply = a.send_text(b.node_id, "hi from Python")
        assert reply.payload["encrypted"] is True
        delivered = b.receive(reply.to_cbor())
        assert delivered["status"] == "delivered"
        assert delivered["inbox"][-1]["text"] == "hi from Python"

        # Kotlin SOS broadcast: delivered (and relay attempted) at
        # both Python nodes, readable text in their inboxes.
        sos = b.command({"cmd": "send_sos", "text": "SOS from the Kotlin node"})
        sos_frame = bytes.fromhex(sos["outbox"][0])
        for node in (a, c):
            assert node.receive(sos_frame) == "relayed"
            entry = next(
                p for p in node.inbox if p.packet_id == sos["packet_id"]
            )
            assert entry.type == PacketType.SOS
            assert entry.payload["text"] == "SOS from the Kotlin node"


def test_kt_and_python_follow_each_others_rotation_and_revocation(kt_launch):
    """Key rotation/revocation (SPEC 4.6) across implementations:
    the Kotlin node rotates and Python follows it to the new
    address and key; Python rotates and the Kotlin node follows
    back; then each side's revocation makes the other drop the
    dead origin. Simulation only, like the rest of this suite."""
    a = Node(Identity.generate("A"))
    with kt_node(kt_launch, "B") as b:
        exchange_beacons(b, a)
        old_kt_id = b.node_id

        # Kotlin rotates: Python applies the announcement, resolves
        # the old address to the new one, and encrypts to the new
        # key carried by the announcement — no new beacon needed.
        rotated = b.command({"cmd": "rotate"})
        assert rotated["status"] == "rotated"
        assert rotated["node_id"] != old_kt_id
        assert a.receive(bytes.fromhex(rotated["outbox"][0])) == "rotation"
        assert a.resolve(old_kt_id) == rotated["node_id"]
        packet = a.send_text(old_kt_id, "after your rotation")
        assert packet.destination == rotated["node_id"]
        assert packet.payload["encrypted"] is True
        delivered = b.receive(packet.to_cbor())
        assert delivered["status"] == "delivered"
        assert delivered["inbox"][-1]["text"] == "after your rotation"
        b.node_id = rotated["node_id"]
        b.encryption_pubkey = bytes.fromhex(rotated["encryption_pubkey"])

        # Python rotates: the Kotlin node follows and its next
        # text, addressed to the retired Python address, arrives
        # encrypted at the new one.
        old_a_id = a.node_id
        announcement = a.rotate_identity()
        assert b.receive(announcement.to_bytes())["status"] == "rotation"
        sent = b.command(
            {"cmd": "send_text", "destination": old_a_id,
             "text": "after your rotation"}
        )
        assert sent["encrypted"] is True
        frame = Packet.from_bytes(bytes.fromhex(sent["outbox"][0]))
        assert frame.destination == a.node_id
        assert a.receive(frame.to_cbor()) == "delivered"
        received = next(p for p in a.inbox if p.packet_id == sent["packet_id"])
        assert a.decrypt_text(received) == "after your rotation"

        # Kotlin revokes itself: Python drops a packet the Kotlin
        # node sent before revoking, once the revocation has
        # arrived.
        sent = b.command(
            {"cmd": "send_text", "destination": a.node_id, "text": "last words"}
        )
        last_frame = bytes.fromhex(sent["outbox"][0])
        revoked = b.command({"cmd": "revoke_self"})
        assert a.receive(bytes.fromhex(revoked["outbox"][0])) == "revocation"
        assert a.receive(last_frame) == "revoked"

        # Python revokes itself: the Kotlin node drops its earlier
        # packet the same way.
        last_packet = a.send_text(b.node_id, "last words from Python")
        revocation = a.revoke_self()
        assert b.receive(revocation.to_bytes())["status"] == "revocation"
        assert b.receive(last_packet.to_cbor())["status"] == "revoked"


class CaptureStub:
    """A stand-in on a Python node's simulated medium that records
    every frame delivered to it. Registered under the Kotlin
    node's id, it captures what the Python node broadcasts and what
    it sends directed to the Kotlin next hop; registered under
    another id, it proves a flood would have reached a bystander
    that a directed send does not."""

    def __init__(self, node_id: str):
        self.node_id = node_id
        self.frames: list[bytes] = []

    def receive(self, raw: bytes, via: str = "", from_node: str | None = None):
        self.frames.append(raw)
        return "captured"

    def drain(self) -> list[bytes]:
        frames, self.frames = self.frames, []
        return frames


def test_kt_and_python_route_tables_converge_and_unicast_routes(kt_launch):
    """A (Python) — B (Kotlin) — C (Python): distance-vector route
    advertisements (SPEC section 4.7) converge both ways and
    unicast then goes directed to the next hop, in simulation.

    Each Python node sits on its own simulated medium with a
    capture stub standing in for B (and, on A's medium, a
    bystander D), so A and C never hear each other directly —
    every route they learn to each other comes through B's
    advertisements, and a directed send from A is distinguishable
    from a flood by D hearing nothing."""
    medium_a = SimulatedMedium(seed=1)
    medium_c = SimulatedMedium(seed=2)
    a = Node(Identity.generate("A"), medium=medium_a, profiles=[WIFI_LOSSLESS])
    c = Node(Identity.generate("C"), medium=medium_c, profiles=[WIFI_LOSSLESS])
    with kt_node(kt_launch, "B") as b:
        stub_b_on_a = CaptureStub(b.node_id)
        stub_d_on_a = CaptureStub("dd" * 32)
        stub_b_on_c = CaptureStub(b.node_id)
        medium_a.register(stub_b_on_a, 0.0, 0.0)
        medium_a.register(stub_d_on_a, 0.0, 0.0)
        medium_c.register(stub_b_on_c, 0.0, 0.0)
        exchange_beacons(b, a, c)
        stub_b_on_a.drain()
        stub_d_on_a.drain()
        stub_b_on_c.drain()

        def deliver_to_kt(frames: list[bytes]) -> dict:
            response = {}
            for frame in frames:
                response = b.receive(frame)
                assert response["status"] == "route-update"
            return response

        # C advertises its own route; the Kotlin node learns it
        # direct and triggered-advertises the new route at once.
        assert c.advertise_routes() == 1
        response = deliver_to_kt(stub_b_on_c.drain())
        routes = {r["destination"]: r for r in response["routes"]}
        assert routes[c.node_id]["next_hop"] == c.node_id
        assert routes[c.node_id]["metric"] == 256
        assert len(response["outbox"]) == 1  # triggered update
        triggered = bytes.fromhex(response["outbox"][0])
        assert decode_route_update(triggered).entries == ((c.node_id, 256, 1),)
        # A learns C via B from that triggered update alone.
        assert a.receive(triggered) == "route-update"
        route = a.routes.lookup(c.node_id)
        assert route is not None
        assert (route.next_hop, route.metric) == (b.node_id, 512)
        stub_b_on_a.drain()  # A's own triggered update, not delivered
        stub_d_on_a.drain()

        # Symmetric: A advertises, Kotlin learns A, C learns A via
        # B from the Kotlin node's triggered update.
        assert a.advertise_routes() == 1
        response = deliver_to_kt(stub_b_on_a.drain())
        routes = {r["destination"]: r for r in response["routes"]}
        assert routes[a.node_id]["next_hop"] == a.node_id
        assert routes[a.node_id]["metric"] == 256
        assert len(response["outbox"]) == 1
        triggered = bytes.fromhex(response["outbox"][0])
        assert c.receive(triggered) == "route-update"
        route = c.routes.lookup(a.node_id)
        assert route is not None
        assert (route.next_hop, route.metric) == (b.node_id, 512)
        stub_b_on_c.drain()

        # The Kotlin node's full advertisement (own route plus A
        # and C: three entries, two LoRa-sized frames) teaches both
        # Python nodes the direct route to B.
        advertised = b.command({"cmd": "advertise_routes"})
        assert advertised["frames"] == 2
        for frame_hex in advertised["outbox"]:
            frame = bytes.fromhex(frame_hex)
            assert len(frame) <= 200
            assert len(decode_route_update(frame).entries) <= 2
            assert a.receive(frame) == "route-update"
            assert c.receive(frame) == "route-update"
        for node, other in ((a, c), (c, a)):
            direct = node.routes.lookup(b.node_id)
            assert direct is not None
            assert (direct.next_hop, direct.metric) == (b.node_id, 256)
            indirect = node.routes.lookup(other.node_id)
            assert indirect is not None
            assert (indirect.next_hop, indirect.metric) == (b.node_id, 512)
        stub_b_on_a.drain()
        stub_d_on_a.drain()
        stub_b_on_c.drain()

        # Kotlin-originated unicast to C goes directed to the next
        # hop (C itself), not flooded; C decrypts it.
        sent = b.command(
            {"cmd": "send_text", "destination": c.node_id,
             "text": "routed from Kotlin"}
        )
        assert sent["outbox"] == []
        assert len(sent["directed_outbox"]) == 1
        assert sent["directed_outbox"][0]["target"] == c.node_id
        frame = bytes.fromhex(sent["directed_outbox"][0]["frame"])
        assert c.receive(frame) == "delivered"
        received = next(p for p in c.inbox if p.packet_id == sent["packet_id"])
        assert c.decrypt_text(received) == "routed from Kotlin"

        # A -> C unicast is directed to B only: the bystander D on
        # A's medium hears nothing, where a flood would reach it.
        packet = a.send_text(
            c.node_id,
            "routed across implementations",
            encrypt_to=c.identity.encryption_public_key_bytes,
        )
        captured = stub_b_on_a.drain()
        assert len(captured) == 1
        assert stub_d_on_a.drain() == []
        # The Kotlin relay forwards it directed to C, not flooded.
        relayed = b.receive(captured[0])
        assert relayed["status"] == "relayed"
        assert relayed["outbox"] == []
        assert len(relayed["directed_outbox"]) == 1
        assert relayed["directed_outbox"][0]["target"] == c.node_id
        frame = bytes.fromhex(relayed["directed_outbox"][0]["frame"])
        assert Packet.from_bytes(frame).ttl == packet.ttl - 1
        assert c.receive(frame) == "delivered"
        received = next(p for p in c.inbox if p.packet_id == packet.packet_id)
        assert c.decrypt_text(received) == "routed across implementations"


def test_payment_intent_crosses_between_kt_and_python(kt_launch):
    """Signed payment intent (SPEC section 8) both ways: the
    Kotlin node's intent is delivered at Python only because its
    own signature verifies there, Python's intent likewise at
    Kotlin, and a forged intent claiming the Kotlin node promised
    to pay is dropped and counted at Kotlin, never shown.
    Simulation only."""
    from rmp.payment import PaymentIntent

    a = Node(Identity.generate("A"))
    mallory = Node(Identity.generate("Mallory"))
    with kt_node(kt_launch, "B") as b:
        exchange_beacons(b, a)

        sent = b.command(
            {"cmd": "send_payment", "destination": a.node_id,
             "amount": 1500, "currency": "BRL", "memo": "bread and milk"}
        )
        frame = bytes.fromhex(sent["outbox"][0])
        assert a.receive(frame) == "delivered"
        received = next(
            p for p in a.inbox if p.packet_id == sent["packet_id"]
        )
        intent = PaymentIntent.from_packet(received)
        assert intent.payer == b.node_id
        assert intent.payee == a.node_id
        assert intent.amount == 1500
        assert intent.verify(received.origin_pubkey) is True
        assert a.payment_dropped == 0

        reply = a.send_payment_intent(b.node_id, 2500, "BRL", "help")
        delivered = b.receive(reply.to_cbor())
        assert delivered["status"] == "delivered"
        assert delivered["inbox"][-1]["type"] == "PAYMENT_INTENT"
        assert delivered["payment_dropped"] == 0

        forged_intent = dict(reply.payload["intent"])
        forged_intent["payer"] = b.node_id
        forged_intent["payee"] = b.node_id
        forged_intent["amount"] = 999999
        forged = Packet(
            type=PacketType.PAYMENT_INTENT,
            origin=mallory.node_id,
            origin_pubkey=mallory.identity.public_key_bytes,
            destination=b.node_id,
            payload={"intent": forged_intent},
        )
        forged.sign(mallory.identity.sign)
        dropped = b.receive(forged.to_cbor())
        assert dropped["payment_dropped"] == 1
        assert all(
            entry["packet_id"] != forged.packet_id
            for entry in dropped["inbox"]
        )


def test_kt_node_loads_python_identity_and_store_files(kt_launch, tmp_path):
    """Persistence files cross implementations: an identity PEM
    and a store JSON written by Python load in the Kotlin node —
    same node_id, same X25519 key, and the queued packet goes out
    (one hop spent) when its destination beacons in, is decrypted
    by that Python destination, and leaves the store file empty."""
    a = Node(Identity.generate("A"))
    c = Node(Identity.generate("C"))
    b_identity = Identity.generate("B")
    identity_path = tmp_path / "identity.pem"
    store_path = tmp_path / "store.json"
    b_identity.save(identity_path)
    packet = a.send_text(c.node_id, "stored by Python, delivered by Kotlin")
    PacketStore(path=store_path).add(packet)
    with kt_node(kt_launch, "B", identity_path=identity_path,
                 store_path=store_path) as b:
        assert b.node_id == b_identity.node_id
        assert b.encryption_pubkey == b_identity.encryption_public_key_bytes
        assert b.command({"cmd": "info"})["pending"] == 1
        # C beacons in: the new neighbor triggers the queued retry,
        # so the forwarded copy leaves in this response's outbox
        # and the queue empties without an explicit retry command.
        response = b.receive(c.send_beacon().to_bytes())
        assert response["status"] == "beacon"
        assert response["pending"] == 0
        assert len(response["outbox"]) == 1
        frame = bytes.fromhex(response["outbox"][0])
        # A relay copy: one hop spent on the retry.
        assert Packet.from_bytes(frame).ttl == packet.ttl - 1
        assert c.receive(frame) == "delivered"
        received = next(p for p in c.inbox if p.packet_id == packet.packet_id)
        assert c.decrypt_text(received) == (
            "stored by Python, delivered by Kotlin"
        )
    assert PacketStore(path=store_path).all_pending() == []
    assert json.loads(store_path.read_text(encoding="utf-8")) == {}
