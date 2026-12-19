//! Transports for the Rust node (SPEC section 6), mirroring
//! `rmp/transports.py`.
//!
//! Two kinds, kept honestly apart:
//!
//! * [`SimulatedMedium`] is an **emulation** of a radio medium —
//!   positions, range, latency, loss and online/offline state drawn
//!   from the same profiles as the Python reference. It never
//!   touches a radio. Unlike the Python medium it does not deliver
//!   into nodes itself (Rust's ownership rules make the synchronous
//!   re-entrant delivery a poor fit, the same reason the node takes
//!   transmit callbacks): [`SimulatedMedium::transmit`] returns the
//!   deliveries for the caller to feed to each node's `receive`,
//!   and records every delivery and loss exactly as Python does.
//!   The random draw is a seeded xorshift, deterministic per seed
//!   like Python's, but the sequence is not Python's sequence —
//!   the same seed reproduces a Rust run, not a Python one.
//! * [`LoopbackTcpTransport`] is **real**: a TCP server on
//!   `127.0.0.1` speaking the Python framing (4-byte big-endian
//!   length + frame, one connection per send), so a Rust node and
//!   a Python node on the same computer exchange frames over real
//!   sockets. [`TcpNodeLink`] wires it to a [`MeshNode`]: the
//!   node's transmit callbacks send to the configured peers, and
//!   `poll` feeds received frames into the node. Loopback only —
//!   this binds no external interface and is not a radio.
//!
//! Hardening where the Python reference is silent, stated plainly:
//! a received TCP frame is capped at [`MAX_TCP_FRAME_BYTES`], at
//! most [`MAX_TCP_CONNECTIONS`] connections are handled at once, a
//! connection that stalls mid-frame is dropped after a read
//! timeout, and the whole frame (header plus body) must arrive
//! within [`TCP_FRAME_DEADLINE`] of the connection being accepted,
//! however steadily its bytes drip in — so a slowloris-style drip
//! cannot hold a connection slot forever. The simulated medium's
//! delivery log is unbounded, as in Python: it is a test
//! instrument, not network-facing.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::node::{MeshNode, ReceiveStatus};

/// Characteristics of a transmission medium (SPEC section 6).
/// The values are realistic approximations of each technology,
/// not lab measurements — they exist so the emulation behaves
/// plausibly (BLE short and slow, LoRa long and slow).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TransportProfile {
    pub name: &'static str,
    /// Maximum range in meters.
    pub range_meters: f64,
    /// Smallest emulated latency, seconds.
    pub latency_min_s: f64,
    /// Largest emulated latency, seconds.
    pub latency_max_s: f64,
    /// Fraction of frames lost, 0.0 to 1.0.
    pub loss_rate: f64,
    /// Largest frame accepted, bytes.
    pub max_payload_bytes: usize,
}

pub const WIFI_DIRECT: TransportProfile = TransportProfile {
    name: "wifi-direct",
    range_meters: 100.0,
    latency_min_s: 0.01,
    latency_max_s: 0.05,
    loss_rate: 0.01,
    max_payload_bytes: 1_000_000,
};

pub const BLE: TransportProfile = TransportProfile {
    name: "ble",
    range_meters: 30.0,
    latency_min_s: 0.05,
    latency_max_s: 0.30,
    loss_rate: 0.05,
    max_payload_bytes: 512,
};

pub const LORA: TransportProfile = TransportProfile {
    name: "lora",
    range_meters: 3000.0,
    latency_min_s: 0.5,
    latency_max_s: 2.0,
    loss_rate: 0.10,
    max_payload_bytes: 200,
};

pub const LOOPBACK: TransportProfile = TransportProfile {
    name: "loopback",
    range_meters: f64::INFINITY,
    latency_min_s: 0.0,
    latency_max_s: 0.0,
    loss_rate: 0.0,
    max_payload_bytes: 1_000_000,
};

/// The built-in profile with this name, if any.
pub fn profile_by_name(name: &str) -> Option<TransportProfile> {
    [WIFI_DIRECT, BLE, LORA, LOOPBACK]
        .into_iter()
        .find(|profile| profile.name == name)
}

/// Deterministic xorshift64* — the emulation's dice. A fixed seed
/// reproduces a run exactly, which is what the tests need; this is
/// not cryptography and never feeds a key.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        // Zero is a fixed point of xorshift; map it to a constant.
        Rng(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform in [0, 1).
    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }

    fn uniform(&mut self, low: f64, high: f64) -> f64 {
        low + self.next_f64() * (high - low)
    }
}

/// One recorded delivery or loss, for debugging and for
/// reconstructing the path a packet took.
#[derive(Debug, Clone, PartialEq)]
pub struct DeliveryRecord {
    pub packet_id: String,
    pub from_node: String,
    pub to_node: String,
    pub transport: String,
    pub latency_s: f64,
    pub delivered: bool,
    /// Why not, when not delivered: "out of range", "lost
    /// (simulated loss)", "node offline", "packet too large for
    /// the transport" — the Python medium's vocabulary.
    pub reason: String,
}

/// One frame the medium delivers: the caller feeds `frame` to the
/// `to_node` node's `receive_from(frame, Some(&from_node))`.
#[derive(Debug, Clone, PartialEq)]
pub struct Delivery {
    pub from_node: String,
    pub to_node: String,
    pub via: String,
    pub frame: Vec<u8>,
    pub latency_s: f64,
}

/// The outcome of one transmission: who was reached, and the
/// deliveries to hand to those nodes.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Transmission {
    pub reached: Vec<String>,
    pub deliveries: Vec<Delivery>,
}

struct MediumNode {
    node_id: String,
    x: f64,
    y: f64,
    online: bool,
}

/// The emulated environment: positions, range, latency, loss and
/// online/offline state. Each node registers with a position
/// (x, y) in meters; a transmission reaches every registered node
/// within the profile's range, subject to size, online state and
/// the loss draw. This is emulation from the profile parameters,
/// never a radio measurement.
pub struct SimulatedMedium {
    rng: Rng,
    nodes: Vec<MediumNode>,
    deliveries: Vec<DeliveryRecord>,
    // Per-pair loss rates, keyed by the sorted pair: a link that
    // is bad in one direction is bad in both.
    link_loss: Vec<((String, String), f64)>,
}

impl SimulatedMedium {
    /// A medium with a deterministic loss/latency draw.
    pub fn with_seed(seed: u64) -> SimulatedMedium {
        SimulatedMedium {
            rng: Rng::new(seed),
            nodes: Vec::new(),
            deliveries: Vec::new(),
            link_loss: Vec::new(),
        }
    }

    /// A medium seeded from the clock and process id — runs differ,
    /// as a real medium's would.
    pub fn new() -> SimulatedMedium {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        SimulatedMedium::with_seed(nanos ^ ((std::process::id() as u64) << 32))
    }

    /// Place a node on the map at (x, y) meters, online.
    /// Registering the same id again moves it and marks it online,
    /// as in Python.
    pub fn register(&mut self, node_id: impl Into<String>, x: f64, y: f64) {
        let node_id = node_id.into();
        if let Some(entry) = self.nodes.iter_mut().find(|n| n.node_id == node_id) {
            entry.x = x;
            entry.y = y;
            entry.online = true;
        } else {
            self.nodes.push(MediumNode {
                node_id,
                x,
                y,
                online: true,
            });
        }
    }

    /// Move a node (emulates physical displacement).
    pub fn set_position(&mut self, node_id: &str, x: f64, y: f64) -> bool {
        match self.nodes.iter_mut().find(|n| n.node_id == node_id) {
            Some(entry) => {
                entry.x = x;
                entry.y = y;
                true
            }
            None => false,
        }
    }

    /// Move a registration to a new address (key rotation): the
    /// node keeps its position and online state under the new id.
    pub fn reidentify(&mut self, old_node_id: &str, new_node_id: &str) -> bool {
        match self.nodes.iter_mut().find(|n| n.node_id == old_node_id) {
            Some(entry) => {
                entry.node_id = new_node_id.to_string();
                true
            }
            None => false,
        }
    }

    /// Switch a node on/off (emulates running out of battery).
    pub fn set_online(&mut self, node_id: &str, online: bool) -> bool {
        match self.nodes.iter_mut().find(|n| n.node_id == node_id) {
            Some(entry) => {
                entry.online = online;
                true
            }
            None => false,
        }
    }

    pub fn is_online(&self, node_id: &str) -> bool {
        self.nodes
            .iter()
            .find(|n| n.node_id == node_id)
            .map(|entry| entry.online)
            .unwrap_or(false)
    }

    /// Nodes within reach of this node on this transport (online
    /// or not), in registration order.
    pub fn neighbors_of(&self, node_id: &str, profile: &TransportProfile) -> Vec<String> {
        let Some(me) = self.nodes.iter().find(|n| n.node_id == node_id) else {
            return Vec::new();
        };
        self.nodes
            .iter()
            .filter(|other| other.node_id != node_id)
            .filter(|other| distance(me, other) <= profile.range_meters)
            .map(|other| other.node_id.clone())
            .collect()
    }

    /// Make the link between two nodes lose frames at `loss_rate`
    /// (0.0 to 1.0), overriding the profile for that pair only —
    /// emulation only, so link-quality routing can be measured
    /// against a measurably worse link. Passing 0.0 restores the
    /// profile's rate.
    pub fn set_link_loss(&mut self, a: &str, b: &str, loss_rate: f64) -> Result<(), String> {
        if !(0.0..=1.0).contains(&loss_rate) {
            return Err(format!(
                "loss rate must be between 0 and 1, got {loss_rate}"
            ));
        }
        let key = pair_key(a, b);
        self.link_loss.retain(|(pair, _)| *pair != key);
        if loss_rate != 0.0 {
            self.link_loss.push((key, loss_rate));
        }
        Ok(())
    }

    fn loss_rate_for(&self, sender_id: &str, other_id: &str, profile: &TransportProfile) -> f64 {
        let key = pair_key(sender_id, other_id);
        self.link_loss
            .iter()
            .find(|(pair, _)| *pair == key)
            .map(|(_, rate)| *rate)
            .unwrap_or(profile.loss_rate)
    }

    /// Every recorded delivery and loss, oldest first.
    pub fn deliveries(&self) -> &[DeliveryRecord] {
        &self.deliveries
    }

    /// The path a packet took: (from, to, transport) for the
    /// deliveries that actually happened.
    pub fn path_for(&self, packet_id: &str) -> Vec<(String, String, String)> {
        self.deliveries
            .iter()
            .filter(|rec| rec.packet_id == packet_id && rec.delivered)
            .map(|rec| {
                (
                    rec.from_node.clone(),
                    rec.to_node.clone(),
                    rec.transport.clone(),
                )
            })
            .collect()
    }

    /// Transmit `data` from `sender_id` on this transport to every
    /// node in range. The caller delivers the returned frames;
    /// `reached` names the nodes that receive one (so a router
    /// knows whether the destination was reached or the packet
    /// needs store-and-forward). An unregistered sender reaches
    /// nobody.
    pub fn transmit(
        &mut self,
        sender_id: &str,
        profile: &TransportProfile,
        data: &[u8],
        packet_id: &str,
    ) -> Transmission {
        let Some(me) = self.nodes.iter().find(|n| n.node_id == sender_id) else {
            return Transmission::default();
        };
        let (sender_x, sender_y) = (me.x, me.y);
        let targets: Vec<(String, f64, bool)> = self
            .nodes
            .iter()
            .filter(|other| other.node_id != sender_id)
            .map(|other| {
                let dist = ((other.x - sender_x).powi(2) + (other.y - sender_y).powi(2)).sqrt();
                (other.node_id.clone(), dist, other.online)
            })
            .collect();
        let mut transmission = Transmission::default();
        for (other_id, dist, online) in targets {
            if let Some(delivery) =
                self.attempt(sender_id, &other_id, dist, online, profile, data, packet_id)
            {
                transmission.reached.push(other_id);
                transmission.deliveries.push(delivery);
            }
        }
        transmission
    }

    /// Transmit to ONE node only — the directed form routed
    /// unicast uses (SPEC section 4.7): the other nodes never hear
    /// it. The same checks apply; `reached` holds the target only
    /// when the frame gets through, so the caller can fall back
    /// to flooding.
    pub fn transmit_to(
        &mut self,
        sender_id: &str,
        profile: &TransportProfile,
        data: &[u8],
        packet_id: &str,
        target_id: &str,
    ) -> Transmission {
        let (Some(me), Some(target)) = (
            self.nodes.iter().find(|n| n.node_id == sender_id),
            self.nodes.iter().find(|n| n.node_id == target_id),
        ) else {
            return Transmission::default();
        };
        let dist = distance(me, target);
        let online = target.online;
        let mut transmission = Transmission::default();
        if let Some(delivery) =
            self.attempt(sender_id, target_id, dist, online, profile, data, packet_id)
        {
            transmission.reached.push(target_id.to_string());
            transmission.deliveries.push(delivery);
        }
        transmission
    }

    /// One delivery attempt, checks in the Python medium's order:
    /// range, size, online, loss. Records either way.
    #[allow(clippy::too_many_arguments)]
    fn attempt(
        &mut self,
        sender_id: &str,
        other_id: &str,
        dist: f64,
        online: bool,
        profile: &TransportProfile,
        data: &[u8],
        packet_id: &str,
    ) -> Option<Delivery> {
        let latency = self
            .rng
            .uniform(profile.latency_min_s, profile.latency_max_s);
        let reason = if dist > profile.range_meters {
            Some("out of range")
        } else if data.len() > profile.max_payload_bytes {
            Some("packet too large for the transport")
        } else if !online {
            Some("node offline")
        } else if self.rng.next_f64() < self.loss_rate_for(sender_id, other_id, profile) {
            Some("lost (simulated loss)")
        } else {
            None
        };
        self.deliveries.push(DeliveryRecord {
            packet_id: packet_id.to_string(),
            from_node: sender_id.to_string(),
            to_node: other_id.to_string(),
            transport: profile.name.to_string(),
            latency_s: latency,
            delivered: reason.is_none(),
            reason: reason.unwrap_or("").to_string(),
        });
        reason.is_none().then(|| Delivery {
            from_node: sender_id.to_string(),
            to_node: other_id.to_string(),
            via: profile.name.to_string(),
            frame: data.to_vec(),
            latency_s: latency,
        })
    }
}

impl Default for SimulatedMedium {
    fn default() -> SimulatedMedium {
        SimulatedMedium::new()
    }
}

fn distance(a: &MediumNode, b: &MediumNode) -> f64 {
    ((b.x - a.x).powi(2) + (b.y - a.y).powi(2)).sqrt()
}

fn pair_key(a: &str, b: &str) -> (String, String) {
    if a <= b {
        (a.to_string(), b.to_string())
    } else {
        (b.to_string(), a.to_string())
    }
}

/// Largest frame the loopback TCP transport accepts. This equals
/// `MAX_PACKET_BYTES`, the largest legitimate packet, so no
/// conforming peer is ever refused (control frames are at most
/// 200 bytes); anything larger is dropped unread.
pub const MAX_TCP_FRAME_BYTES: usize = 1_000_000;

/// Connections handled at once; further connections are dropped
/// rather than spawning unbounded threads.
pub const MAX_TCP_CONNECTIONS: usize = 64;

/// A connection that stalls mid-frame is dropped after this long.
const TCP_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Absolute deadline, from connection accept, for a complete TCP
/// frame (header plus body) to arrive, regardless of drip
/// activity. The per-read stall timeout alone would let a peer
/// hold a connection slot forever by sending one byte just
/// inside each stall window; this deadline bounds the whole
/// frame. A conforming peer sends a frame in one write, so 30
/// seconds is generous even for a maximum-size frame on a slow
/// link.
pub const TCP_FRAME_DEADLINE: Duration = Duration::from_secs(30);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A real TCP server on `127.0.0.1:port` (SPEC section 6.1).
///
/// Each message is a frame: 4 bytes (length, big-endian) + the
/// frame bytes — the Python framing, so the two implementations
/// talk. There is no persistent connection: each send opens a
/// connection, sends the frame and closes. Received frames queue
/// on a channel for [`LoopbackTcpTransport::recv_timeout`] /
/// [`LoopbackTcpTransport::drain`]; nothing here calls into a
/// node, so the caller decides when frames are fed in.
pub struct LoopbackTcpTransport {
    port: u16,
    receiver: Mutex<Receiver<Vec<u8>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl LoopbackTcpTransport {
    /// Bind `127.0.0.1:port` (port 0 lets the system pick a free
    /// one; read it back with `actual_port`) and start accepting.
    pub fn bind(port: u16) -> io::Result<LoopbackTcpTransport> {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))?;
        listener.set_nonblocking(true)?;
        let actual_port = listener.local_addr()?.port();
        let (sender, receiver) = mpsc::channel::<Vec<u8>>();
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = stop.clone();
            thread::spawn(move || accept_loop(listener, sender, stop))
        };
        Ok(LoopbackTcpTransport {
            port: actual_port,
            receiver: Mutex::new(receiver),
            stop,
            thread: Some(thread),
        })
    }

    /// The port actually listening (differs from the request when
    /// port 0 was bound).
    pub fn actual_port(&self) -> u16 {
        self.port
    }

    /// Wait up to `timeout` for one received frame.
    pub fn recv_timeout(&self, timeout: Duration) -> Option<Vec<u8>> {
        match lock(&self.receiver).recv_timeout(timeout) {
            Ok(frame) => Some(frame),
            Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => None,
        }
    }

    /// One already-received frame, without waiting.
    pub fn try_recv(&self) -> Option<Vec<u8>> {
        lock(&self.receiver).try_recv().ok()
    }

    /// Every frame received so far, without waiting.
    pub fn drain(&self) -> Vec<Vec<u8>> {
        let receiver = lock(&self.receiver);
        let mut frames = Vec::new();
        while let Ok(frame) = receiver.try_recv() {
            frames.push(frame);
        }
        frames
    }

    /// Send one frame to a peer. Returns true when the peer
    /// accepted the bytes. A frame over [`MAX_TCP_FRAME_BYTES`]
    /// is refused here rather than sent to be dropped there.
    pub fn send_frame(peer: SocketAddr, data: &[u8], timeout: Duration) -> bool {
        if data.len() > MAX_TCP_FRAME_BYTES || timeout.is_zero() {
            return false;
        }
        let Ok(mut stream) = TcpStream::connect_timeout(&peer, timeout) else {
            return false;
        };
        let _ = stream.set_write_timeout(Some(timeout));
        let header = (data.len() as u32).to_be_bytes();
        stream.write_all(&header).is_ok() && stream.write_all(data).is_ok()
    }

    /// Send one frame to `host:port`, the Python `send` shape.
    pub fn send(host: &str, port: u16, data: &[u8], timeout: Duration) -> bool {
        match (host, port).to_socket_addrs() {
            Ok(mut addrs) => match addrs.next() {
                Some(peer) => LoopbackTcpTransport::send_frame(peer, data, timeout),
                None => false,
            },
            Err(_) => false,
        }
    }

    /// Stop accepting and join the accept thread. Idempotent;
    /// also runs on drop.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for LoopbackTcpTransport {
    fn drop(&mut self) {
        self.stop();
    }
}

fn accept_loop(listener: TcpListener, sender: Sender<Vec<u8>>, stop: Arc<AtomicBool>) {
    let active = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if active.load(Ordering::SeqCst) >= MAX_TCP_CONNECTIONS {
                    // Over the cap: drop the connection instead of
                    // spawning a thread for it.
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                }
                active.fetch_add(1, Ordering::SeqCst);
                let sender = sender.clone();
                let active = active.clone();
                thread::spawn(move || {
                    handle_connection(stream, &sender, TCP_FRAME_DEADLINE);
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break,
        }
    }
}

/// Read exactly `buf.len()` bytes, failing when either the
/// per-read stall timeout ([`TCP_READ_TIMEOUT`]) or the absolute
/// frame `deadline` expires, whichever comes first. Each read
/// gets `min(stall timeout, time remaining until the deadline)`,
/// so drip activity can never extend the frame past the deadline
/// — unlike `read_exact` under a fixed read timeout, where every
/// dripped chunk would reset the stall window.
fn read_exact_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP frame deadline expired",
            ));
        }
        stream.set_read_timeout(Some(remaining.min(TCP_READ_TIMEOUT)))?;
        match stream.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed mid-frame",
                ));
            }
            Ok(n) => filled += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn handle_connection(mut stream: TcpStream, sender: &Sender<Vec<u8>>, deadline: Duration) {
    let deadline = Instant::now() + deadline;
    let mut header = [0u8; 4];
    if read_exact_deadline(&mut stream, &mut header, deadline).is_err() {
        return;
    }
    let size = u32::from_be_bytes(header) as usize;
    if size == 0 || size > MAX_TCP_FRAME_BYTES {
        // Sanity cap: never read a giant frame.
        return;
    }
    let mut data = vec![0u8; size];
    if read_exact_deadline(&mut stream, &mut data, deadline).is_err() {
        return;
    }
    let _ = sender.send(data);
}

/// A [`LoopbackTcpTransport`] wired to a [`MeshNode`]: `attach`
/// installs transmit callbacks that send each frame to every
/// configured peer (broadcast) or to the peer registered for a
/// node_id (directed, for routed unicast), and `poll` feeds
/// received frames into the node. Peers can be added before or
/// after attaching — the callbacks read the same peer list.
///
/// Honest limit, inherited from TCP itself (SPEC section 6.4): an
/// incoming connection's ephemeral port does not identify its
/// node, so received frames are fed without a sender and directed
/// sends work only for peers registered with a node_id. A frame
/// still has to verify on its own signature inside the node.
type PeerList = Arc<Mutex<Vec<(Option<String>, SocketAddr)>>>;

pub struct TcpNodeLink {
    transport: LoopbackTcpTransport,
    peers: PeerList,
}

impl TcpNodeLink {
    pub fn bind(port: u16) -> io::Result<TcpNodeLink> {
        Ok(TcpNodeLink {
            transport: LoopbackTcpTransport::bind(port)?,
            peers: Arc::new(Mutex::new(Vec::new())),
        })
    }

    pub fn actual_port(&self) -> u16 {
        self.transport.actual_port()
    }

    /// Add a broadcast peer. Adding the same address twice is a
    /// no-op, so a frame is never sent to one peer twice.
    pub fn add_peer(&self, peer: SocketAddr) {
        self.add_peer_inner(None, peer);
    }

    /// Add a peer under its node_id, enabling directed sends to
    /// it. Re-registering the id moves it to the new address.
    pub fn add_peer_node(&self, node_id: &str, peer: SocketAddr) {
        self.add_peer_inner(Some(node_id.to_string()), peer);
    }

    fn add_peer_inner(&self, node_id: Option<String>, peer: SocketAddr) {
        let mut peers = lock(&self.peers);
        if let Some(id) = &node_id {
            peers.retain(|(known, _)| known.as_deref() != Some(id.as_str()));
        }
        if peers.iter().any(|(_, addr)| *addr == peer) {
            // Already a broadcast peer; upgrade its identity if
            // this registration names one.
            if node_id.is_some() {
                for entry in peers.iter_mut().filter(|(_, addr)| *addr == peer) {
                    entry.0 = node_id.clone();
                }
            }
            return;
        }
        peers.push((node_id, peer));
    }

    /// The configured peers: (node_id when registered, address).
    pub fn peers(&self) -> Vec<(Option<String>, SocketAddr)> {
        lock(&self.peers).clone()
    }

    /// Install this link as the node's transport, replacing any
    /// transmit callbacks it had.
    pub fn attach(&self, node: &mut MeshNode) {
        let peers = self.peers.clone();
        node.transmit = Some(Box::new(move |frame| {
            let addrs: Vec<SocketAddr> = lock(&peers).iter().map(|(_, addr)| *addr).collect();
            addrs
                .iter()
                .filter(|peer| {
                    LoopbackTcpTransport::send_frame(**peer, frame, Duration::from_secs(5))
                })
                .count()
        }));
        let peers = self.peers.clone();
        node.transmit_to = Some(Box::new(move |target, frame| {
            let peer = lock(&peers)
                .iter()
                .find(|(known, _)| known.as_deref() == Some(target))
                .map(|(_, addr)| *addr);
            match peer {
                Some(peer) => LoopbackTcpTransport::send_frame(peer, frame, Duration::from_secs(5)),
                None => false,
            }
        }));
    }

    /// Feed received frames into the node: wait up to `wait` for
    /// the first, then take everything already queued. Returns
    /// each frame's receive status, in arrival order. A relayed
    /// frame leaves through the node's transmit callbacks during
    /// the call, as on any transport.
    pub fn poll(&self, node: &mut MeshNode, wait: Duration) -> Vec<ReceiveStatus> {
        let mut statuses = Vec::new();
        if let Some(frame) = self.transport.recv_timeout(wait) {
            statuses.push(node.receive(&frame));
        }
        for frame in self.transport.drain() {
            statuses.push(node.receive(&frame));
        }
        statuses
    }

    /// Stop the underlying server. The node's callbacks keep the
    /// peer list and can still send; they just reach nobody new
    /// on this side.
    pub fn stop(&mut self) {
        self.transport.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{Encryption, NodeOptions};

    fn lossless(name: &'static str, range: f64, max_payload: usize) -> TransportProfile {
        TransportProfile {
            name,
            range_meters: range,
            latency_min_s: 0.0,
            latency_max_s: 0.0,
            loss_rate: 0.0,
            max_payload_bytes: max_payload,
        }
    }

    #[test]
    fn profiles_match_the_python_reference() {
        assert_eq!(profile_by_name("ble"), Some(BLE));
        assert_eq!(BLE.range_meters, 30.0);
        assert_eq!(BLE.max_payload_bytes, 512);
        assert_eq!(LORA.range_meters, 3000.0);
        assert_eq!(LORA.loss_rate, 0.10);
        assert_eq!(LORA.max_payload_bytes, 200);
        assert_eq!(WIFI_DIRECT.max_payload_bytes, 1_000_000);
        assert!(LOOPBACK.range_meters.is_infinite());
        assert_eq!(profile_by_name("smoke-signals"), None);
    }

    #[test]
    fn medium_enforces_range_size_and_online() {
        let mut medium = SimulatedMedium::with_seed(1);
        medium.register("a", 0.0, 0.0);
        medium.register("near", 10.0, 0.0);
        medium.register("far", 500.0, 0.0);
        let wifi = lossless("wifi-direct", 100.0, 1_000_000);
        let sent = medium.transmit("a", &wifi, b"frame", "p1");
        assert_eq!(sent.reached, vec!["near".to_string()]);
        assert_eq!(sent.deliveries[0].frame, b"frame");
        assert!(medium
            .deliveries()
            .iter()
            .any(|rec| rec.to_node == "far" && rec.reason == "out of range"));
        assert_eq!(medium.neighbors_of("a", &wifi), vec!["near".to_string()]);
        assert_eq!(
            medium.path_for("p1"),
            vec![(
                "a".to_string(),
                "near".to_string(),
                "wifi-direct".to_string()
            )]
        );

        // A frame over the profile cap is refused and recorded.
        let lora = lossless("lora", 3000.0, 200);
        let big = vec![0u8; 201];
        let sent = medium.transmit("a", &lora, &big, "p2");
        assert!(sent.reached.is_empty());
        assert!(medium
            .deliveries()
            .iter()
            .any(|rec| rec.packet_id == "p2" && rec.reason.contains("too large")));

        // Offline receives nothing; back online, the next frame does.
        medium.set_online("near", false);
        assert!(!medium.is_online("near"));
        assert!(medium.transmit("a", &wifi, b"x", "p3").reached.is_empty());
        medium.set_online("near", true);
        assert_eq!(medium.transmit("a", &wifi, b"x", "p4").reached.len(), 1);

        // An unregistered sender reaches nobody and records nothing.
        let before = medium.deliveries().len();
        assert!(medium
            .transmit("ghost", &wifi, b"x", "p5")
            .reached
            .is_empty());
        assert_eq!(medium.deliveries().len(), before);
    }

    #[test]
    fn medium_loss_is_deterministic_and_link_loss_overrides() {
        let half = TransportProfile {
            loss_rate: 0.5,
            ..lossless("medium", 100.0, 1_000_000)
        };
        let run = || {
            let mut medium = SimulatedMedium::with_seed(42);
            medium.register("a", 0.0, 0.0);
            medium.register("b", 10.0, 0.0);
            (0..20)
                .filter(|i| {
                    !medium
                        .transmit("a", &half, b"x", &format!("p{i}"))
                        .reached
                        .is_empty()
                })
                .count()
        };
        assert_eq!(run(), run());
        assert!(run() > 0 && run() < 20, "half loss should lose some");

        // A per-pair override beats the profile, both directions,
        // and clearing it restores the profile.
        let mut medium = SimulatedMedium::with_seed(1);
        medium.register("a", 0.0, 0.0);
        medium.register("b", 10.0, 0.0);
        let clean = lossless("wifi-direct", 100.0, 1_000_000);
        medium.set_link_loss("a", "b", 1.0).unwrap();
        assert!(medium.transmit("a", &clean, b"x", "p1").reached.is_empty());
        assert!(medium.transmit("b", &clean, b"x", "p2").reached.is_empty());
        medium.set_link_loss("b", "a", 0.0).unwrap();
        assert_eq!(medium.transmit("a", &clean, b"x", "p3").reached.len(), 1);
        assert!(medium.set_link_loss("a", "b", 1.5).is_err());
        assert!(medium.set_link_loss("a", "b", f64::NAN).is_err());
    }

    #[test]
    fn medium_directed_reaches_only_the_target_and_reidentify_moves() {
        let mut medium = SimulatedMedium::with_seed(1);
        medium.register("a", 0.0, 0.0);
        medium.register("b", 10.0, 0.0);
        medium.register("c", 10.0, 0.0);
        let wifi = lossless("wifi-direct", 100.0, 1_000_000);
        let sent = medium.transmit_to("a", &wifi, b"x", "p1", "b");
        assert_eq!(sent.reached, vec!["b".to_string()]);
        assert_eq!(
            medium.deliveries().len(),
            1,
            "c never hears a directed frame"
        );

        assert!(medium.reidentify("b", "b2"));
        assert_eq!(medium.neighbors_of("a", &wifi).len(), 2);
        assert!(medium
            .transmit_to("a", &wifi, b"x", "p2", "b")
            .reached
            .is_empty());
        assert_eq!(
            medium.transmit_to("a", &wifi, b"x", "p3", "b2").reached,
            vec!["b2".to_string()]
        );
        assert!(!medium.reidentify("ghost", "x"));
        assert!(medium.set_position("c", 500.0, 0.0));
        assert_eq!(medium.neighbors_of("a", &wifi), vec!["b2".to_string()]);
    }

    #[test]
    fn loopback_tcp_carries_frames_and_refuses_giants() {
        let mut server = LoopbackTcpTransport::bind(0).unwrap();
        let port = server.actual_port();
        assert_ne!(port, 0);
        assert!(LoopbackTcpTransport::send(
            "127.0.0.1",
            port,
            b"hello frame",
            Duration::from_secs(2),
        ));
        assert_eq!(
            server.recv_timeout(Duration::from_secs(2)).as_deref(),
            Some(b"hello frame".as_slice())
        );

        // A header announcing more than the cap is dropped without
        // reading the body, and the server keeps serving.
        let mut raw = TcpStream::connect(("127.0.0.1", port)).unwrap();
        raw.write_all(&((MAX_TCP_FRAME_BYTES as u32 + 1).to_be_bytes()))
            .unwrap();
        drop(raw);
        assert!(LoopbackTcpTransport::send_frame(
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            b"still here",
            Duration::from_secs(2),
        ));
        assert_eq!(
            server.recv_timeout(Duration::from_secs(2)).as_deref(),
            Some(b"still here".as_slice())
        );

        // Sending an oversize frame is refused locally; sending to
        // a dead port reports false instead of panicking.
        let giant = vec![0u8; MAX_TCP_FRAME_BYTES + 1];
        assert!(!LoopbackTcpTransport::send_frame(
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            &giant,
            Duration::from_secs(2),
        ));
        server.stop();
        assert!(!LoopbackTcpTransport::send(
            "127.0.0.1",
            port,
            b"nobody",
            Duration::from_millis(500),
        ));
    }

    #[test]
    fn loopback_tcp_delivers_frame_at_exactly_the_cap() {
        let mut server = LoopbackTcpTransport::bind(0).unwrap();
        let port = server.actual_port();
        let frame: Vec<u8> = (0..MAX_TCP_FRAME_BYTES).map(|i| (i % 251) as u8).collect();
        assert!(LoopbackTcpTransport::send_frame(
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            &frame,
            Duration::from_secs(5),
        ));
        assert_eq!(
            server.recv_timeout(Duration::from_secs(5)),
            Some(frame),
            "a frame of exactly MAX_TCP_FRAME_BYTES arrives intact"
        );
        server.stop();
    }

    #[test]
    fn tcp_drip_is_cut_off_at_the_frame_deadline() {
        // A slowloris drip: the header promises a body, then one
        // byte arrives every 100 ms — always inside the 5 s stall
        // timeout, so only the absolute frame deadline can end
        // the connection. With a 350 ms deadline, handle_connection
        // must return around then, long before the drip completes
        // the frame, and deliver nothing.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
        let (server_side, _peer) = listener.accept().unwrap();
        let shutdown = client.try_clone().unwrap();
        let writer = thread::spawn(move || {
            let _ = client.write_all(&10u32.to_be_bytes());
            for _ in 0..10 {
                thread::sleep(Duration::from_millis(100));
                if client.write_all(b"x").is_err() {
                    break;
                }
            }
        });
        let (sender, receiver) = mpsc::channel::<Vec<u8>>();
        let started = Instant::now();
        handle_connection(server_side, &sender, Duration::from_millis(350));
        let elapsed = started.elapsed();
        let _ = shutdown.shutdown(Shutdown::Both);
        let _ = writer.join();
        assert!(
            elapsed >= Duration::from_millis(300),
            "returned before the deadline: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(900),
            "drip held the connection past the deadline: {elapsed:?}"
        );
        assert!(
            receiver.try_recv().is_err(),
            "an incomplete dripped frame is never delivered"
        );
    }

    #[test]
    fn two_rust_nodes_talk_over_real_loopback_tcp() {
        let mut alice =
            MeshNode::from_seeds(NodeOptions::named("alice"), [1; 32], [2; 32]).unwrap();
        let mut bob = MeshNode::from_seeds(NodeOptions::named("bob"), [3; 32], [4; 32]).unwrap();
        let alice_link = TcpNodeLink::bind(0).unwrap();
        let bob_link = TcpNodeLink::bind(0).unwrap();
        alice_link.add_peer_node(
            &bob.node_id.clone(),
            SocketAddr::from((Ipv4Addr::LOCALHOST, bob_link.actual_port())),
        );
        bob_link.add_peer_node(
            &alice.node_id.clone(),
            SocketAddr::from((Ipv4Addr::LOCALHOST, alice_link.actual_port())),
        );
        alice_link.attach(&mut alice);
        bob_link.attach(&mut bob);

        // Beacons cross real sockets; each learns the other.
        alice.send_beacon().unwrap();
        assert_eq!(
            bob_link.poll(&mut bob, Duration::from_secs(2)),
            vec![ReceiveStatus::Beacon]
        );
        bob.send_beacon().unwrap();
        assert_eq!(
            alice_link.poll(&mut alice, Duration::from_secs(2)),
            vec![ReceiveStatus::Beacon]
        );
        assert_eq!(alice.neighbors().len(), 1);
        assert_eq!(bob.neighbors().len(), 1);

        // The unicast is encrypted (beacon key exchange) and the
        // text arrives readable only at Bob.
        let bob_id = bob.node_id.clone();
        alice
            .send_text(&bob_id, "over real tcp", Encryption::Auto)
            .unwrap();
        let statuses = bob_link.poll(&mut bob, Duration::from_secs(2));
        assert_eq!(statuses, vec![ReceiveStatus::Delivered]);
        assert_eq!(bob.inbox().len(), 1);
        assert_eq!(bob.inbox()[0].text.as_deref(), Some("over real tcp"));
    }
    #[test]
    fn cap_sized_packet_crosses_real_tcp_in_cbor_not_oversized_json() {
        // The node encodes before the transport sees a frame, and
        // encode_packet is CBOR-first for every canonical packet,
        // so a packet at exactly the 1,000,000-byte CBOR send cap
        // (whose JSON spelling is past the TCP frame cap) must
        // cross real loopback TCP whole -- the Rust half of the
        // Python reference's TCP CBOR fallback, proved here rather
        // than assumed.
        let mut alice =
            MeshNode::from_seeds(NodeOptions::named("alice"), [1; 32], [2; 32]).unwrap();
        let mut bob = MeshNode::from_seeds(NodeOptions::named("bob"), [3; 32], [4; 32]).unwrap();
        let mut probe =
            MeshNode::from_seeds(NodeOptions::named("probe"), [5; 32], [6; 32]).unwrap();
        let bob_id = bob.node_id.clone();
        let overhead = probe
            .send_text(&bob_id, &"p".repeat(900_000), Encryption::Plain)
            .unwrap()
            .to_cbor()
            .unwrap()
            .len()
            - 900_000;
        let exact_text = "x".repeat(1_000_000 - overhead);
        let alice_link = TcpNodeLink::bind(0).unwrap();
        let bob_link = TcpNodeLink::bind(0).unwrap();
        alice_link.add_peer_node(
            &bob_id,
            SocketAddr::from((Ipv4Addr::LOCALHOST, bob_link.actual_port())),
        );
        alice_link.attach(&mut alice);
        bob_link.attach(&mut bob);
        let packet = alice
            .send_text(&bob_id, &exact_text, Encryption::Plain)
            .unwrap();
        assert_eq!(packet.to_cbor().unwrap().len(), 1_000_000);
        assert!(
            packet.to_json().unwrap().len() > 1_000_000,
            "JSON spelling must be past the frame cap for this test to mean anything"
        );
        assert_eq!(
            bob_link.poll(&mut bob, Duration::from_secs(5)),
            vec![ReceiveStatus::Delivered]
        );
        assert_eq!(bob.inbox().len(), 1);
        assert_eq!(bob.inbox()[0].text.as_deref(), Some(exact_text.as_str()));
        assert!(alice.pending().is_empty());
    }

}
