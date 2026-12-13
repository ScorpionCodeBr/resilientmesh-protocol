"""Tests for cryptography (rmp/crypto.py) and identity (rmp/identity.py)."""

import pytest

from rmp import crypto
from rmp.identity import Identity


@pytest.mark.skipif(not crypto.HAS_CRYPTOGRAPHY, reason="'cryptography' library missing")
def test_assinatura_verifica_e_adulteracao_falha():
    ident = Identity.generate("ana")
    data = b"important message"
    sig = ident.sign(data)
    # Valid signature passes.
    crypto.verify_signature(ident.public_key_bytes, sig, data)
    # Altered data: fails.
    with pytest.raises(Exception):
        crypto.verify_signature(ident.public_key_bytes, sig, b"altered message")
    # Someone else's signature: fails.
    outra = Identity.generate("bia")
    with pytest.raises(Exception):
        crypto.verify_signature(outra.public_key_bytes, sig, data)


def test_node_id_e_hash_da_chave_publica():
    ident = Identity.generate("ana")
    assert ident.node_id == crypto.node_id_from_public_key(ident.public_key_bytes)
    assert len(ident.node_id) == 64  # SHA-256 in hexadecimal
    outra = Identity.generate("bia")
    assert outra.node_id != ident.node_id


@pytest.mark.skipif(not crypto.HAS_CRYPTOGRAPHY, reason="'cryptography' library missing")
def test_e2ee_round_trip():
    """Encrypting for someone and decrypting with their key works."""
    remetente = Identity.generate("ana")
    destinatario = Identity.generate("bia")
    envelope = crypto.encrypt_for(
        destinatario.encryption_public_key_bytes, "secret".encode()
    )
    claro = crypto.decrypt_with(destinatario.encryption_key, envelope)
    assert claro == b"secret"


@pytest.mark.skipif(not crypto.HAS_CRYPTOGRAPHY, reason="'cryptography' library missing")
def test_e2ee_outra_chave_nao_decifra():
    """Someone who is not the recipient cannot read it (fails, no garbage out)."""
    destinatario = Identity.generate("bia")
    intruso = Identity.generate("mallory")
    envelope = crypto.encrypt_for(
        destinatario.encryption_public_key_bytes, "secret".encode()
    )
    with pytest.raises(Exception):
        crypto.decrypt_with(intruso.encryption_key, envelope)


@pytest.mark.skipif(not crypto.HAS_CRYPTOGRAPHY, reason="'cryptography' library missing")
def test_e2ee_ciphertext_adulterado_falha():
    """Tampering with the ciphertext is detected (ChaCha20-Poly1305 authenticates)."""
    destinatario = Identity.generate("bia")
    envelope = crypto.encrypt_for(
        destinatario.encryption_public_key_bytes, "secret".encode()
    )
    adulterado = dict(envelope)
    corpo = bytearray(adulterado["ciphertext"])
    corpo[0] ^= 0xFF
    adulterado["ciphertext"] = bytes(corpo)
    with pytest.raises(Exception):
        crypto.decrypt_with(destinatario.encryption_key, adulterado)


def test_identidade_salva_e_carregada(tmp_path):
    """Saving the identity to a file and loading it back returns the same node_id."""
    ident = Identity.generate("ana")
    path = tmp_path / "ana.pem"
    ident.save(path)
    assert oct(path.stat().st_mode & 0o777) == "0o600"  # only the owner can read
    carregada = Identity.load(path)
    assert carregada.node_id == ident.node_id
    assert carregada.sign(b"test") != b""
    # The loaded identity's signature verifies against the original key.
    sig = carregada.sign(b"test")
    crypto.verify_signature(ident.public_key_bytes, sig, b"test")


def test_salvar_sobre_arquivo_permissivo_restaura_0600(tmp_path):
    """Overwriting a world-readable identity file must not keep 0644.

    save() used to truncate the target in place: os.open's 0o600 mode
    only applies when the file is created, so a pre-existing 0644
    target stayed world-readable with private keys inside, and a
    crash mid-write left a torn file. The save now goes through a
    0600 temp file renamed over the target, leaving no temp behind.
    """
    import os

    path = tmp_path / "ana.pem"
    path.write_text("old identity")
    os.chmod(path, 0o644)
    ident = Identity.generate("ana")
    ident.save(path)
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    assert Identity.load(path).node_id == ident.node_id
    assert [p.name for p in tmp_path.iterdir()] == ["ana.pem"]


def test_arquivo_de_identidade_invalido_rejeitado(tmp_path):
    path = tmp_path / "bad.pem"
    path.write_text("not a key")
    with pytest.raises(ValueError):
        Identity.load(path)
