"""Identity of an RMP node (see docs/SPEC.md, section 3).

A node is identified by its public key: the `node_id` is the SHA-256 of
the Ed25519 public key. There is no central registry or server: anyone
generates their own identity offline, and the network trusts it because
all messages are signed (whoever lacks the private key cannot
impersonate the node).

The identity holds TWO keys, with separate roles:
* Ed25519 — sign packets and prove who you are (identity).
* X25519  — receive end-to-end encrypted messages (privacy).

Keys are saved to a file (PEM format, the industry standard) with
restricted permissions (only the owner can read it). Whoever loses
their private key loses the identity — there is no "forgot password"
in a decentralized protocol.
"""

from __future__ import annotations

import os
from pathlib import Path

from rmp import crypto

#: Largest identity file `load` will read, in bytes. An honest file
#: is two PKCS#8 PEM blocks, about 238 bytes, with no rotation
#: history in it; 64 KiB is over 250 times that, so no honest file
#: -- hand-copied, padded, or written by a future encoder with
#: longer lines -- comes close. Without it the size of the file
#: chose the startup cost: 5,000 honest copies in one file
#: (~1.19 MB) cost about 519 ms of CPU parsing keys that were then
#: refused for their count, and ~10 MB cost about 4.7 s (measured
#: Dec/2026). Past the cap the file is refused intact -- never
#: read whole, trimmed, or overwritten -- in all four
#: implementations.
MAX_IDENTITY_FILE_BYTES = 65_536


class Identity:
    """A node's keys: signing (Ed25519) + encryption (X25519)."""

    def __init__(self, signing_key, encryption_key, name: str = ""):
        self.signing_key = signing_key
        self.encryption_key = encryption_key
        self.name = name  # readable nickname, display only (not identity)

    # -- creation ---------------------------------------------------------

    @classmethod
    def generate(cls, name: str = "") -> "Identity":
        """Create a new identity, with random keys."""
        return cls(
            crypto.generate_signing_key(),
            crypto.generate_encryption_key(),
            name=name,
        )

    # -- identifiers -------------------------------------------------

    @property
    def public_key_bytes(self) -> bytes:
        """Raw Ed25519 public key (32 bytes)."""
        return crypto.public_key_bytes(self.signing_key)

    @property
    def node_id(self) -> str:
        """Node address: SHA-256 of the public key, in hexadecimal."""
        return crypto.node_id_from_public_key(self.public_key_bytes)

    @property
    def encryption_public_key_bytes(self) -> bytes:
        """Raw X25519 public key (32 bytes), for receiving encrypted messages."""
        return crypto.encryption_public_key_bytes(self.encryption_key)

    @property
    def short_id(self) -> str:
        """The first 8 characters of the node_id, for display."""
        return self.node_id[:8]

    # -- operations -------------------------------------------------------

    def sign(self, data: bytes) -> bytes:
        """Sign bytes with this node's Ed25519 key."""
        return crypto.sign(self.signing_key, data)

    # -- persistence ----------------------------------------------------

    def save(self, path: str | Path) -> Path:
        """Save the private keys to a PEM file (permission 0600: only the owner reads).

        The file contains both private keys. Guard it as you would a
        password: whoever holds this file can impersonate you on the network.
        """
        from cryptography.hazmat.primitives import serialization

        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        blob = b""
        for key in (self.signing_key, self.encryption_key):
            blob += key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        # Write to a fresh temp file in the same directory, then rename
        # over the target. Truncating the target in place (the old code)
        # meant a crash or power loss mid-save left a torn identity file
        # — and an unreadable identity is an error, never silently
        # replaced, so the node would not come back at all until the
        # owner restored the file. The temp
        # file is created 0600 by mkstemp before any key material lands
        # in it, and the rename also replaces a pre-existing target
        # wholesale: a target that was 0644 does not keep its old
        # permissions (os.open's mode only applies on creation), and a
        # symlink target is replaced, not followed.
        import tempfile

        fd, tmp_name = tempfile.mkstemp(
            dir=path.parent, prefix=path.name + ".", suffix=".tmp"
        )
        try:
            view = memoryview(blob)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
            os.close(fd)
            fd = -1
            os.replace(tmp_name, path)
        except BaseException:
            if fd >= 0:
                os.close(fd)
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return path

    @classmethod
    def load(cls, path: str | Path, name: str = "") -> "Identity":
        """Load an identity saved by `save()`."""
        from cryptography.hazmat.primitives import serialization

        # Stat before reading: a file past the cap is refused
        # without its contents ever being read or parsed, and a
        # file that grows between the stat and the read is refused
        # the same way on the size actually read. A missing file
        # still raises FileNotFoundError from the stat, exactly as
        # the read used to. The file itself is never modified.
        size = Path(path).stat().st_size
        if size > MAX_IDENTITY_FILE_BYTES:
            raise ValueError(
                f"invalid identity file: {path} ({size} bytes, over "
                f"the {MAX_IDENTITY_FILE_BYTES}-byte cap)"
            )
        data = Path(path).read_bytes()
        if len(data) > MAX_IDENTITY_FILE_BYTES:
            raise ValueError(
                f"invalid identity file: {path} ({len(data)} bytes, "
                f"over the {MAX_IDENTITY_FILE_BYTES}-byte cap)"
            )
        # The file has two PEM blocks concatenated; split and load one by one.
        # Anything outside the two blocks is rejected: silently ignoring
        # junk (or accepting swapped/duplicated key types) loaded a file
        # whose node_id came from the wrong key and only failed later,
        # far from the cause (hidden-client gate, 2026-12-16). The
        # blocks are counted BEFORE any key is parsed: a within-cap
        # file of hundreds of blocks owes one refusal, not hundreds
        # of PEM parses first (the Android loader already counted
        # first).
        blocks = [
            block.strip()
            for block in data.split(b"-----END PRIVATE KEY-----")
        ]
        blocks = [block for block in blocks if block]
        if len(blocks) != 2:
            raise ValueError(f"invalid identity file: {path}")
        keys = []
        for block in blocks:
            if not block.startswith(b"-----BEGIN PRIVATE KEY-----"):
                raise ValueError(f"invalid identity file: {path}")
            block += b"\n-----END PRIVATE KEY-----\n"
            keys.append(
                serialization.load_pem_private_key(block, password=None)
            )
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey,
        )

        if not isinstance(keys[0], Ed25519PrivateKey) or not isinstance(
            keys[1], X25519PrivateKey
        ):
            raise ValueError(
                f"invalid identity file: {path} "
                "(expected an Ed25519 signing key, then an X25519 "
                "encryption key)"
            )
        return cls(keys[0], keys[1], name=name)

    def __repr__(self) -> str:  # pragma: no cover - debugging
        label = f" {self.name!r}" if self.name else ""
        return f"Identity({self.short_id}...{label})"


def identity_file_permissions_warning(path: str | Path) -> str | None:
    """Warn if the identity file is readable beyond its owner.

    `save()` writes 0600, but a copy made by hand (cp, a backup, a
    shared folder) often lands 0644 — and whoever can read the file
    holds both private keys and IS the node. Loading it silently
    would keep that exposure invisible, so callers that face a human
    should surface this. It is a warning, not a refusal: the file may
    live on a filesystem where POSIX modes do not apply (FAT, some
    network mounts), and refusing would lock the owner out of their
    own identity. Returns None on non-POSIX systems, where mode bits
    do not describe access, and when the file cannot be stat'ed (the
    load itself reports that error).
    """
    if os.name != "posix":
        return None
    try:
        mode = os.stat(path).st_mode & 0o777
    except OSError:
        return None
    if not mode & 0o077:
        return None
    return (
        f"identity file {path} has permissions {mode:04o} — anyone who "
        "can read it holds your private keys and can impersonate this "
        "node; restrict it to yourself (chmod 600) or rotate the "
        "identity if it may already have been copied"
    )

