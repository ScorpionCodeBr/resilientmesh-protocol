//! ResilientMesh Protocol (RMP) — Rust identity persistence.
//!
//! Mirrors `rmp/identity.py`: a node identity is two keypairs —
//! Ed25519 for signing (the `node_id` is the SHA-256 of its public
//! key) and X25519 for receiving end-to-end encrypted messages —
//! saved to a file as two concatenated PKCS#8 PEM blocks (signing
//! first, encryption second) with permission 0600. The file format
//! is the Python reference's, byte for byte in structure: an
//! identity file written by Python (or by `impl-js/identity.mjs`)
//! loads here with the same `node_id`, and one written here loads
//! in Python (proved by `tests/test_rs_interop.py`). Whoever holds
//! the file can impersonate the node; guard it like a password.
//! Private keys are never logged or printed by this module.
//!
//! Loading a corrupt or unreadable identity file is an error,
//! exactly as the Python `Identity.load` raises: silently
//! generating a fresh identity instead would change the `node_id`
//! under the operator without a word. [`load_or_create_identity`]
//! is the one place a missing file becomes a new identity
//! (generated and saved at once, so the `node_id` survives the
//! next restart); an existing-but-invalid file still errors there.
//!
//! The PKCS#8 wrapping for these two key types is a fixed 16-byte
//! DER prefix around the 32-byte seed (RFC 8410), and PEM is
//! base64 between header lines, so both are written and parsed by
//! hand here — no new dependency for two fixed shapes. Anything
//! that is not exactly one Ed25519 block then one X25519 block is
//! an invalid identity file, as in the JavaScript implementation.

use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ed25519_dalek::{Signer, SigningKey};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::{decode_base64_canonical, encode_base64, node_id_from_public_key};

// PKCS#8 PrivateKeyInfo prefixes (RFC 8410): SEQUENCE { version 0,
// AlgorithmIdentifier { OID }, OCTET STRING { OCTET STRING seed } }.
// Ed25519 is OID 1.3.101.112 (2b 65 70), X25519 is 1.3.101.110
// (2b 65 6e); the rest of the prefix is identical.
const ED25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const X25519_PKCS8_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
];

const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";

/// Largest identity file [`Identity::load`] will read: an honest
/// file is two PKCS#8 PEM blocks, 238 bytes, with no rotation
/// history, so 64 KiB leaves generous room for whitespace while
/// refusing a file of thousands of copies (or anything else that
/// large) from its metadata, before a byte is read or parsed.
const MAX_IDENTITY_FILE_BYTES: u64 = 65_536;

fn random_seed() -> io::Result<[u8; 32]> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|e| io::Error::other(format!("system randomness unavailable: {e}")))?;
    Ok(seed)
}

fn invalid_identity(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("invalid identity file: {}", path.display()),
    )
}

fn identity_over_cap(path: &Path, size: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "invalid identity file: {} ({size} bytes, over the {MAX_IDENTITY_FILE_BYTES}-byte cap)",
            path.display()
        ),
    )
}

/// A node's keys: signing (Ed25519) + encryption (X25519), plus a
/// readable nickname for display only — the name is not part of
/// the identity and is not saved in the file, as in the Python
/// reference.
pub struct Identity {
    pub name: String,
    signing_key: SigningKey,
    encryption_secret: StaticSecret,
    signing_pubkey: [u8; 32],
    encryption_pubkey: [u8; 32],
}

// Never the key material: the Python `Identity.__repr__` shape.
impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.name.is_empty() {
            write!(f, "Identity({}...)", self.short_id())
        } else {
            write!(f, "Identity({}... {:?})", self.short_id(), self.name)
        }
    }
}

impl Identity {
    /// Create a new identity, with random keys from the system
    /// randomness source.
    pub fn generate(name: impl Into<String>) -> io::Result<Identity> {
        Ok(Identity::from_seeds(name, random_seed()?, random_seed()?))
    }

    /// An identity from fixed seeds: the Ed25519 signing seed and
    /// the X25519 encryption secret. Deterministic, which the
    /// tests use.
    pub fn from_seeds(
        name: impl Into<String>,
        signing_seed: [u8; 32],
        encryption_seed: [u8; 32],
    ) -> Identity {
        let signing_key = SigningKey::from_bytes(&signing_seed);
        let signing_pubkey = *signing_key.verifying_key().as_bytes();
        let encryption_secret = StaticSecret::from(encryption_seed);
        let encryption_pubkey = *X25519PublicKey::from(&encryption_secret).as_bytes();
        Identity {
            name: name.into(),
            signing_key,
            encryption_secret,
            signing_pubkey,
            encryption_pubkey,
        }
    }

    /// Raw Ed25519 public key (32 bytes).
    pub fn signing_pubkey(&self) -> [u8; 32] {
        self.signing_pubkey
    }

    /// Raw X25519 public key (32 bytes), for receiving encrypted
    /// messages.
    pub fn encryption_pubkey(&self) -> [u8; 32] {
        self.encryption_pubkey
    }

    /// Node address: SHA-256 of the signing public key, in
    /// hexadecimal.
    pub fn node_id(&self) -> String {
        node_id_from_public_key(&self.signing_pubkey)
    }

    /// The first 8 characters of the `node_id`, for display.
    pub fn short_id(&self) -> String {
        self.node_id()[..8].to_string()
    }

    /// Sign bytes with this node's Ed25519 key.
    pub fn sign(&self, data: &[u8]) -> [u8; 64] {
        self.signing_key.sign(data).to_bytes()
    }

    // The key material itself, for the node in this crate. Not
    // public: callers sign through `sign` and never handle the
    // private keys directly.
    pub(crate) fn encryption_secret(&self) -> &StaticSecret {
        &self.encryption_secret
    }

    fn pem_block(prefix: &[u8; 16], seed: &[u8; 32]) -> String {
        let mut der = Vec::with_capacity(48);
        der.extend_from_slice(prefix);
        der.extend_from_slice(seed);
        // 48 DER bytes base64-encode to 64 characters: one PEM
        // line, exactly as the Python and JavaScript writers emit.
        format!("{PEM_BEGIN}\n{}\n{PEM_END}\n", encode_base64(&der))
    }

    /// Save both private keys as concatenated PKCS#8 PEM blocks —
    /// the Python `Identity.save` format — permission 0600. The
    /// write goes to a fresh temp file in the same directory
    /// (created 0600 before any key material lands in it, fsynced),
    /// then renames over the target: a crash mid-save never leaves
    /// a torn identity file, a pre-existing target does not keep
    /// looser permissions, and a symlink target is replaced, not
    /// followed. Returns the path.
    pub fn save(&self, path: &Path) -> io::Result<PathBuf> {
        let blob = format!(
            "{}{}",
            Identity::pem_block(&ED25519_PKCS8_PREFIX, &self.signing_key.to_bytes()),
            Identity::pem_block(&X25519_PKCS8_PREFIX, &self.encryption_secret.to_bytes()),
        );
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
        std::fs::create_dir_all(&parent)?;
        // A fresh temp name in the same directory, created with
        // create_new so an existing file is never truncated into
        // service as the temp (the Python mkstemp / JS random
        // suffix, spelled with pid + a process-wide counter).
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "identity".to_string());
        let mut attempt = 0;
        let (tmp, mut file) = loop {
            let unique = format!(
                "{}.{}.{}.tmp",
                file_name,
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            );
            let tmp = parent.join(unique);
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&tmp) {
                Ok(file) => break (tmp, file),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists && attempt < 100 => {
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        };
        let result = (|| -> io::Result<()> {
            file.write_all(blob.as_bytes())?;
            file.sync_all()?;
            drop(file);
            std::fs::rename(&tmp, path)
        })();
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result?;
        Ok(path.to_path_buf())
    }

    /// Load an identity saved by [`Identity::save`] here or by the
    /// Python/JavaScript implementations. Errors on a missing,
    /// corrupt or wrong-shaped file (anything but exactly one
    /// Ed25519 block then one X25519 block) — never falls back to
    /// a fresh identity.
    pub fn load(path: &Path, name: impl Into<String>) -> io::Result<Identity> {
        // Size first, from metadata, before a single byte is
        // read: a file over the cap is refused untouched — not
        // read, parsed, trimmed or overwritten (and
        // `load_or_create_identity` never mints a new identity
        // over it, because it exists) — since no honest identity
        // is that large and parsing thousands of copied blocks
        // would be unbounded startup work. Exactly at the cap
        // loads. The length is checked again after the read, so
        // a file that grew between the two is refused the same
        // way rather than parsed whole.
        let size = std::fs::metadata(path)?.len();
        if size > MAX_IDENTITY_FILE_BYTES {
            return Err(identity_over_cap(path, size));
        }
        let data = std::fs::read(path)?;
        if data.len() as u64 > MAX_IDENTITY_FILE_BYTES {
            return Err(identity_over_cap(path, data.len() as u64));
        }
        let text = std::str::from_utf8(&data).map_err(|_| invalid_identity(path))?;
        // The file has two PEM blocks concatenated; split and load
        // one by one, as rmp/identity.py does. Anything outside a
        // block (leading junk, a trailing fragment) is invalid.
        // The non-empty blocks are counted before any key material
        // is parsed: a within-cap file of hundreds of blocks is
        // refused by the count alone, without a base64 or DER
        // parse of any of them.
        let blocks: Vec<&str> = text
            .split(PEM_END)
            .map(str::trim)
            .filter(|block| !block.is_empty())
            .collect();
        if blocks.len() != 2 {
            return Err(invalid_identity(path));
        }
        let mut seeds: Vec<([u8; 16], [u8; 32])> = Vec::new();
        for block in blocks {
            let Some(body) = block.strip_prefix(PEM_BEGIN) else {
                return Err(invalid_identity(path));
            };
            if !body.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=') || c.is_whitespace()
            }) {
                return Err(invalid_identity(path));
            }
            let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            let der = decode_base64_canonical(&compact, "identity key")
                .map_err(|_| invalid_identity(path))?;
            if der.len() != 48 {
                return Err(invalid_identity(path));
            }
            let prefix: [u8; 16] = der[..16].try_into().unwrap();
            let seed: [u8; 32] = der[16..].try_into().unwrap();
            seeds.push((prefix, seed));
        }
        if seeds.len() != 2
            || seeds[0].0 != ED25519_PKCS8_PREFIX
            || seeds[1].0 != X25519_PKCS8_PREFIX
        {
            return Err(invalid_identity(path));
        }
        Ok(Identity::from_seeds(name, seeds[0].1, seeds[1].1))
    }
}

/// The `MeshNode` `identity_path` wiring: an existing file is
/// loaded (and an invalid one errors — see [`Identity::load`]); a
/// missing file is a first run, so a fresh identity is generated
/// and saved immediately, and every later restart loads the same
/// `node_id`. One writer at a time: two processes racing a first
/// run can each generate an identity and the last save wins, as
/// with the Python keygen — there is no locking, here or in the
/// reference.
pub fn load_or_create_identity(path: &Path, name: impl Into<String>) -> io::Result<Identity> {
    let name = name.into();
    if path.exists() {
        Identity::load(path, name)
    } else {
        let identity = Identity::generate(name)?;
        identity.save(path)?;
        Ok(identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rmp-rs-identity-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn save_load_round_trip_two_pem_blocks_mode_0600() {
        let dir = temp_dir("round-trip");
        let path = dir.join("nested").join("identity.pem");
        let identity = Identity::from_seeds("A", [7; 32], [9; 32]);
        identity.save(&path).unwrap();
        let pem = std::fs::read_to_string(&path).unwrap();
        assert_eq!(pem.matches(PEM_BEGIN).count(), 2);
        assert_eq!(pem.len(), 238); // the Python/JS file, byte for byte in size
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let loaded = Identity::load(&path, "A").unwrap();
        assert_eq!(loaded.node_id(), identity.node_id());
        assert_eq!(loaded.encryption_pubkey(), identity.encryption_pubkey());
        assert_eq!(loaded.sign(b"hello"), identity.sign(b"hello"));
        // Saving over a pre-existing looser-permission file does
        // not keep its permissions (the rename replaces it).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            identity.save(&path).unwrap();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_identity_errors_and_is_left_untouched() {
        let dir = temp_dir("corrupt");
        let path = dir.join("identity.pem");
        std::fs::write(&path, "not a pem file\n").unwrap();
        let error = Identity::load(&path, "").err().unwrap();
        assert!(
            error.to_string().contains("invalid identity file"),
            "{error}"
        );
        // load_or_create must not silently mint a new node_id over
        // an existing-but-invalid file either.
        assert!(load_or_create_identity(&path, "").is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not a pem file\n");
        // One block only, swapped blocks, and a missing file all error.
        let identity = Identity::from_seeds("", [1; 32], [2; 32]);
        identity.save(&path).unwrap();
        let pem = std::fs::read_to_string(&path).unwrap();
        let blocks: Vec<&str> = pem.split_inclusive(&format!("{PEM_END}\n")).collect();
        std::fs::write(&path, blocks[0]).unwrap();
        assert!(Identity::load(&path, "").is_err());
        std::fs::write(&path, format!("{}{}", blocks[1], blocks[0])).unwrap();
        assert!(Identity::load(&path, "").is_err());
        assert!(Identity::load(&dir.join("missing.pem"), "").is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn identity_file_exactly_at_the_65536_byte_cap_loads() {
        let dir = temp_dir("exact-cap");
        let path = dir.join("identity.pem");
        let identity = Identity::from_seeds("A", [7; 32], [9; 32]);
        identity.save(&path).unwrap();
        let honest = std::fs::read_to_string(&path).unwrap();
        assert_eq!(honest.len(), 238);
        // The honest round trip first, then the same file padded
        // with trailing whitespace to exactly the cap: the cap
        // refuses what is over it, never what is at it.
        assert_eq!(
            Identity::load(&path, "A").unwrap().node_id(),
            identity.node_id()
        );
        let exact = format!("{honest}{}", " ".repeat(65_536 - honest.len()));
        assert_eq!(exact.len(), 65_536);
        std::fs::write(&path, &exact).unwrap();
        let loaded = Identity::load(&path, "A").unwrap();
        assert_eq!(loaded.node_id(), identity.node_id());
        assert_eq!(loaded.encryption_pubkey(), identity.encryption_pubkey());
        assert_eq!(loaded.sign(b"hello"), identity.sign(b"hello"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn identity_file_one_byte_over_the_cap_is_refused_intact() {
        let dir = temp_dir("over-cap");
        let path = dir.join("identity.pem");
        let identity = Identity::from_seeds("A", [7; 32], [9; 32]);
        identity.save(&path).unwrap();
        let honest = std::fs::read_to_string(&path).unwrap();
        let over = format!("{honest}{}", " ".repeat(65_537 - honest.len()));
        assert_eq!(over.len(), 65_537);
        std::fs::write(&path, &over).unwrap();
        let expected = format!(
            "invalid identity file: {} (65537 bytes, over the 65536-byte cap)",
            path.display()
        );
        let error = Identity::load(&path, "A").err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), expected);
        assert_eq!(std::fs::read(&path).unwrap(), over.as_bytes());
        // load_or_create must not mint a new identity over an
        // existing over-cap file either: same refusal, same bytes.
        let error = load_or_create_identity(&path, "A").err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), expected);
        assert_eq!(std::fs::read(&path).unwrap(), over.as_bytes());
        // A file of thousands of honest copies is refused by its
        // size alone, with the size named, and left untouched.
        let copies = honest.repeat(5_000);
        assert_eq!(copies.len(), 1_190_000);
        std::fs::write(&path, &copies).unwrap();
        let error = Identity::load(&path, "A").err().unwrap();
        assert_eq!(
            error.to_string(),
            format!(
                "invalid identity file: {} (1190000 bytes, over the 65536-byte cap)",
                path.display()
            )
        );
        assert_eq!(std::fs::read(&path).unwrap(), copies.as_bytes());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn many_identity_blocks_within_the_cap_are_refused_by_count_before_key_parsing() {
        let dir = temp_dir("many-blocks");
        let path = dir.join("identity.pem");
        Identity::from_seeds("A", [7; 32], [9; 32])
            .save(&path)
            .unwrap();
        let honest = std::fs::read_to_string(&path).unwrap();
        // 400 honest blocks, well within the byte cap: refused by
        // the block count, not by size, and left untouched.
        let many = honest.repeat(200);
        assert_eq!(many.len(), 47_600);
        std::fs::write(&path, &many).unwrap();
        let error = Identity::load(&path, "A").err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            error.to_string(),
            format!("invalid identity file: {}", path.display())
        );
        assert_eq!(std::fs::read(&path).unwrap(), many.as_bytes());
        // Three blocks whose bodies are not key material at all
        // get the same count refusal; the count is checked before
        // any base64 or DER parse in `load` (the messages are the
        // same either way, so the order is structural, in the
        // code, not something this assertion alone can see).
        let junk = format!("{PEM_BEGIN}\n!!!\n{PEM_END}\n").repeat(3);
        std::fs::write(&path, &junk).unwrap();
        let error = Identity::load(&path, "A").err().unwrap();
        assert_eq!(
            error.to_string(),
            format!("invalid identity file: {}", path.display())
        );
        assert_eq!(std::fs::read(&path).unwrap(), junk.as_bytes());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn missing_identity_file_is_not_found() {
        let dir = temp_dir("missing");
        let error = Identity::load(&dir.join("missing.pem"), "").err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn load_or_create_generates_once_then_loads_same_node_id() {
        let dir = temp_dir("load-or-create");
        let path = dir.join("identity.pem");
        let first = load_or_create_identity(&path, "A").unwrap();
        let second = load_or_create_identity(&path, "A").unwrap();
        assert_eq!(first.node_id(), second.node_id());
        assert_eq!(first.encryption_pubkey(), second.encryption_pubkey());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
