"""Tes modul app/crypto/sharing.py: wrap kunci, share copy, dan deteksi tamper."""

import pytest

from app.crypto import sharing
from app.crypto.errors import CryptoError

PASS = b"passphrase-uji-1234"
MASTER = b"m" * 32


@pytest.fixture(scope="module")
def keypair():
    # 2048 bit cukup untuk tes dan jauh lebih cepat dari default 3072.
    return sharing.generate_keypair(PASS, key_size=2048)


@pytest.fixture(scope="module")
def other_keypair():
    return sharing.generate_keypair(PASS, key_size=2048)


# ------------------------------------------------------------ RSA wrapping --


def test_wrap_unwrap_roundtrip(keypair):
    private_pem, public_pem = keypair
    k = sharing.new_share_key()
    blob = sharing.wrap_for_recipient(public_pem, k)
    assert sharing.unwrap_with_private(private_pem, PASS, blob) == k


def test_wrap_is_randomized(keypair):
    _, public_pem = keypair
    k = sharing.new_share_key()
    assert sharing.wrap_for_recipient(public_pem, k) != sharing.wrap_for_recipient(
        public_pem, k
    )


def test_unwrap_with_other_private_key_fails(keypair, other_keypair):
    _, public_pem = keypair
    other_private, _ = other_keypair
    blob = sharing.wrap_for_recipient(public_pem, sharing.new_share_key())
    with pytest.raises(CryptoError):
        sharing.unwrap_with_private(other_private, PASS, blob)


def test_unwrap_with_wrong_passphrase_fails(keypair):
    private_pem, public_pem = keypair
    blob = sharing.wrap_for_recipient(public_pem, sharing.new_share_key())
    with pytest.raises(CryptoError):
        sharing.unwrap_with_private(private_pem, b"passphrase-salah", blob)


def test_unwrap_tampered_blob_fails(keypair):
    private_pem, public_pem = keypair
    blob = bytearray(sharing.wrap_for_recipient(public_pem, sharing.new_share_key()))
    blob[10] ^= 0x01
    with pytest.raises(CryptoError):
        sharing.unwrap_with_private(private_pem, PASS, bytes(blob))


def test_private_pem_is_encrypted(keypair):
    private_pem, _ = keypair
    assert b"ENCRYPTED PRIVATE KEY" in private_pem


def test_share_keys_are_unique():
    assert sharing.new_share_key() != sharing.new_share_key()
    assert len(sharing.new_share_key()) == 32


def test_wrap_rejects_wrong_key_length(keypair):
    _, public_pem = keypair
    with pytest.raises(ValueError):
        sharing.wrap_for_recipient(public_pem, b"pendek")


# -------------------------------------------------------------- fingerprint --


def test_fingerprint_stable_and_distinct(keypair, other_keypair):
    _, pub1 = keypair
    _, pub2 = other_keypair
    assert sharing.fingerprint(pub1) == sharing.fingerprint(pub1)
    assert sharing.fingerprint(pub1) != sharing.fingerprint(pub2)
    assert len(sharing.fingerprint(pub1)) == 64


def test_fingerprint_rejects_garbage():
    with pytest.raises(CryptoError):
        sharing.fingerprint(b"bukan pem")


# ----------------------------------------------------------------- at rest --


def test_at_rest_roundtrip():
    k = sharing.new_share_key()
    blob = sharing.wrap_at_rest(MASTER, k, "uid1")
    assert k not in blob
    assert sharing.unwrap_at_rest(MASTER, blob, "uid1") == k


def test_at_rest_wrong_uid_fails():
    blob = sharing.wrap_at_rest(MASTER, sharing.new_share_key(), "uid1")
    with pytest.raises(CryptoError):
        sharing.unwrap_at_rest(MASTER, blob, "uid2")


def test_at_rest_wrong_master_key_fails():
    blob = sharing.wrap_at_rest(MASTER, sharing.new_share_key(), "uid1")
    with pytest.raises(CryptoError):
        sharing.unwrap_at_rest(b"x" * 32, blob, "uid1")


def test_at_rest_tamper_fails():
    blob = bytearray(sharing.wrap_at_rest(MASTER, sharing.new_share_key(), "uid1"))
    blob[-1] ^= 0x01
    with pytest.raises(CryptoError):
        sharing.unwrap_at_rest(MASTER, bytes(blob), "uid1")


# -------------------------------------------------------------- share copy --


def _store(tmp_path, data=b"%PDF-1.4 isi rahasia", aad=None):
    k = sharing.new_share_key()
    aad = aad or sharing.share_aad("uid1", 1, 2, 3)
    name, meta = sharing.encrypt_share_copy(
        data, k, storage_root=tmp_path, aad=aad
    )
    return k, aad, name, meta


def test_share_copy_roundtrip_and_ciphertext_differs(tmp_path):
    data = b"%PDF-1.4 isi rahasia"
    k, aad, name, meta = _store(tmp_path, data)
    assert (tmp_path / name).read_bytes() != data
    out = sharing.decrypt_share_copy(
        ciphertext_path=name, storage_root=tmp_path, share_key=k, metadata=meta, aad=aad
    )
    assert out == data


@pytest.mark.parametrize("payload", [b"", b"\x00\xff\xfe" * 100, b"a" * 100_000])
def test_share_copy_various_payloads(tmp_path, payload):
    k, aad, name, meta = _store(tmp_path, payload)
    assert (
        sharing.decrypt_share_copy(
            ciphertext_path=name,
            storage_root=tmp_path,
            share_key=k,
            metadata=meta,
            aad=aad,
        )
        == payload
    )


def test_share_copy_wrong_key_fails(tmp_path):
    _, aad, name, meta = _store(tmp_path)
    with pytest.raises(CryptoError):
        sharing.decrypt_share_copy(
            ciphertext_path=name,
            storage_root=tmp_path,
            share_key=sharing.new_share_key(),
            metadata=meta,
            aad=aad,
        )


def test_share_copy_wrong_aad_fails(tmp_path):
    k, _, name, meta = _store(tmp_path)
    with pytest.raises(CryptoError):
        sharing.decrypt_share_copy(
            ciphertext_path=name,
            storage_root=tmp_path,
            share_key=k,
            metadata=meta,
            aad=sharing.share_aad("uid1", 1, 99, 3),  # pemohon berbeda
        )


def test_share_copy_one_byte_tamper_fails(tmp_path):
    k, aad, name, meta = _store(tmp_path)
    path = tmp_path / name
    raw = bytearray(path.read_bytes())
    raw[0] ^= 0x01
    path.write_bytes(bytes(raw))
    with pytest.raises(CryptoError):
        sharing.decrypt_share_copy(
            ciphertext_path=name, storage_root=tmp_path, share_key=k, metadata=meta, aad=aad
        )


def test_share_copy_rejects_path_traversal(tmp_path):
    k, aad, _, meta = _store(tmp_path)
    for bad in ("../x.bin", "/etc/passwd", "share-x.txt", "dokumen.bin", "a/share-x.bin"):
        with pytest.raises(CryptoError):
            sharing.decrypt_share_copy(
                ciphertext_path=bad,
                storage_root=tmp_path,
                share_key=k,
                metadata=meta,
                aad=aad,
            )


def test_delete_share_copy(tmp_path):
    _, _, name, _ = _store(tmp_path)
    sharing.delete_share_copy(ciphertext_path=name, storage_root=tmp_path)
    assert not (tmp_path / name).exists()


# ---------------------------------------------------------------- parsing --


def test_parse_share_key():
    k = sharing.new_share_key()
    assert sharing.parse_share_key(sharing.b64(k)) == k
    for bad in ("", "bukan-base64!!", sharing.b64(b"pendek"), None, 123):
        with pytest.raises(CryptoError):
            sharing.parse_share_key(bad)


def test_share_aad_is_deterministic_and_context_bound():
    a = sharing.share_aad("u", 1, 2, 3)
    assert a == sharing.share_aad("u", 1, 2, 3)
    assert a != sharing.share_aad("u", 2, 2, 3)
    assert a != sharing.share_aad("u", 1, 3, 3)
    assert a != sharing.share_aad("u", 1, 2, 4)
    assert a != sharing.share_aad("v", 1, 2, 3)
    with pytest.raises(ValueError):
        sharing.share_aad("u", 0, 2, 3)
