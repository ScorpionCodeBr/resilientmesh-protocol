// ResilientMesh Protocol (RMP) — JavaScript identity persistence.
//
// Mirrors rmp/identity.py: a node identity is two keypairs —
// Ed25519 for signing (the node_id is the SHA-256 of its public
// key) and X25519 for receiving end-to-end encrypted messages —
// saved to a file as two concatenated PKCS#8 PEM blocks (signing
// first, encryption second) with permission 0600. The file format
// is the Python reference's, byte for byte in structure: an
// identity file written by Python loads here with the same
// node_id, and one written here loads in Python (proved by
// tests/test_js_interop.py). Whoever holds the file can impersonate
// the node; guard it like a password. Private keys are never
// logged or printed by this module.
//
// Loading a corrupt or unreadable identity file throws, exactly as
// the Python Identity.load does: silently generating a fresh
// identity instead would change the node_id under the operator
// without a word. loadOrCreateIdentity is the one place a missing
// file becomes a new identity (generated and saved at once, so the
// node_id survives the next restart); an existing-but-invalid file
// still throws there.
//
// Node.js standard library only, like the rest of impl-js/.

import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
} from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";

import { nodeIdFromPublicKey } from "./rmp.mjs";

// Largest identity file load() will read: an honest file is two
// PKCS#8 PEM blocks, about 238 bytes, so 64 KiB is generous
// headroom for whitespace or a future block spelling, not a fit.
// Without it a file of 5,000 honest copies (1,190,000 bytes) cost
// some 810 ms of CPU here and a ~10 MB one some 7.2 s, every PEM
// block handed to the crypto parser before the count was judged
// (measured Dec/2026, shared machine, indicative). Past the cap
// the file is refused unread and untouched; exactly the cap
// proceeds.
export const MAX_IDENTITY_FILE_BYTES = 65_536;

function rawPublicKey(privateKey) {
  return Buffer.from(
    createPublicKey(privateKey)
      .export({ format: "der", type: "spki" })
      .subarray(-32),
  );
}

export class Identity {
  // signingPrivateKey / encryptionPrivateKey are node:crypto
  // KeyObjects (Ed25519 / X25519). name is a readable nickname,
  // display only — it is not part of the identity and is not saved
  // in the file, as in the Python reference.
  constructor(signingPrivateKey, encryptionPrivateKey, name = "") {
    if (signingPrivateKey?.asymmetricKeyType !== "ed25519")
      throw new TypeError("signing key must be an Ed25519 private key");
    if (encryptionPrivateKey?.asymmetricKeyType !== "x25519")
      throw new TypeError("encryption key must be an X25519 private key");
    this.signingPrivateKey = signingPrivateKey;
    this.encryptionPrivateKey = encryptionPrivateKey;
    this.name = name;
    this._signingPubkey = rawPublicKey(signingPrivateKey);
    this._encryptionPubkey = rawPublicKey(encryptionPrivateKey);
  }

  static generate(name = "") {
    return new Identity(
      generateKeyPairSync("ed25519").privateKey,
      generateKeyPairSync("x25519").privateKey,
      name,
    );
  }

  // Raw Ed25519 public key (32 bytes), a fresh copy each read.
  get signingPubkey() {
    return Buffer.from(this._signingPubkey);
  }

  // Raw X25519 public key (32 bytes), a fresh copy each read.
  get encryptionPubkey() {
    return Buffer.from(this._encryptionPubkey);
  }

  get nodeId() {
    return nodeIdFromPublicKey(this._signingPubkey);
  }

  get shortId() {
    return this.nodeId.slice(0, 8);
  }

  sign(data) {
    return cryptoSign(null, data, this.signingPrivateKey);
  }

  // Save both private keys as concatenated PKCS#8 PEM blocks —
  // the Python Identity.save format — permission 0600. The write
  // goes to a fresh temp file in the same directory (created 0600
  // before any key material lands in it, fsynced), then renames
  // over the target: a crash mid-save never leaves a torn identity
  // file, a pre-existing target does not keep looser permissions,
  // and a symlink target is replaced, not followed. Returns path.
  save(path) {
    const blob = Buffer.concat(
      [this.signingPrivateKey, this.encryptionPrivateKey].map((key) =>
        Buffer.from(key.export({ format: "pem", type: "pkcs8" }), "utf8"),
      ),
    );
    mkdirSync(dirname(path), { recursive: true });
    const tmp = `${path}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
    let fd = -1;
    try {
      fd = openSync(tmp, "wx", 0o600);
      let offset = 0;
      while (offset < blob.length)
        offset += writeSync(fd, blob, offset, blob.length - offset);
      fsyncSync(fd);
      closeSync(fd);
      fd = -1;
      renameSync(tmp, path);
    } catch (error) {
      if (fd >= 0) closeSync(fd);
      try {
        unlinkSync(tmp);
      } catch {
        // The temp file may never have been created.
      }
      throw error;
    }
    return path;
  }

  // Load an identity saved by save() here or by the Python
  // reference. Throws on a missing, corrupt or wrong-shaped file
  // (anything but exactly one Ed25519 block then one X25519
  // block) — never falls back to a fresh identity.
  static load(path, name = "") {
    // Stat before reading: a file past MAX_IDENTITY_FILE_BYTES is
    // refused without being read or parsed, and never modified,
    // trimmed or overwritten — unread contents cannot be judged,
    // and loadOrCreateIdentity must not mint a fresh identity
    // over them either. A missing file still throws ENOENT, now
    // from the stat. The byte length is judged again after the
    // read, in case the file grew in between; the read is bytes
    // so the cap judges bytes, not decoded characters, and the
    // UTF-8 decode after it is the one readFileSync(path, "utf8")
    // always did.
    const overCap = (size) =>
      new Error(
        `invalid identity file: ${path} (${size} bytes, over the ` +
          `${MAX_IDENTITY_FILE_BYTES}-byte cap)`,
      );
    const size = statSync(path).size;
    if (size > MAX_IDENTITY_FILE_BYTES) throw overCap(size);
    const raw = readFileSync(path);
    if (raw.length > MAX_IDENTITY_FILE_BYTES) throw overCap(raw.length);
    const data = raw.toString("utf8");
    // The file has two PEM blocks concatenated; split and load one
    // by one, as rmp/identity.py does. The blocks are counted
    // before any crypto parsing, so a within-cap file of hundreds
    // of blocks is refused on the count, not after hundreds of
    // key parses.
    const blocks = data
      .split("-----END PRIVATE KEY-----")
      .map((part) => part.trim())
      .filter((block) => block);
    if (blocks.length !== 2)
      throw new Error(`invalid identity file: ${path}`);
    const keys = [];
    for (const block of blocks) {
      if (
        !/^-----BEGIN PRIVATE KEY-----[A-Za-z0-9+/=\s]+$/.test(block)
      )
        throw new Error(`invalid identity file: ${path}`);
      let key;
      try {
        key = createPrivateKey(`${block}\n-----END PRIVATE KEY-----\n`);
      } catch {
        throw new Error(`invalid identity file: ${path}`);
      }
      keys.push(key);
    }
    if (
      keys[0].asymmetricKeyType !== "ed25519" ||
      keys[1].asymmetricKeyType !== "x25519"
    )
      throw new Error(`invalid identity file: ${path}`);
    return new Identity(keys[0], keys[1], name);
  }
}

// The MeshNode identityPath wiring: an existing file is loaded
// (and an invalid one throws — see Identity.load); a missing file
// is a first run, so a fresh identity is generated and saved
// immediately, and every later restart loads the same node_id.
// One writer at a time: two processes racing a first run can each
// generate an identity and the last save wins, as with the Python
// keygen — there is no locking, here or in the reference.
export function loadOrCreateIdentity(path, name = "") {
  if (existsSync(path)) return Identity.load(path, name);
  const identity = Identity.generate(name);
  identity.save(path);
  return identity;
}
