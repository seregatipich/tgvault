from __future__ import annotations

import hashlib
import io
import os

import pytest

from tgvault.crypto import (
    MAX_SCRYPT_LOG_N,
    SHARD_OVERHEAD,
    UID_SIZE,
    VaultKey,
)
from tgvault.errors import IntegrityError, VaultError

from .fake_bot_api import FAST_SCRYPT_LOG_N, PASSPHRASE

UID = bytes(range(UID_SIZE))


@pytest.fixture(scope="module")
def key() -> VaultKey:
    return VaultKey.generate(PASSPHRASE, FAST_SCRYPT_LOG_N)


def seal(key: VaultKey, data: bytes, index: int = 0) -> bytes:
    blob = io.BytesIO()
    size = key.shard(UID, index).seal(io.BytesIO(data), len(data), blob, lambda _: None)
    assert size == len(data) + SHARD_OVERHEAD == len(blob.getvalue())
    return blob.getvalue()


def open_blob(key: VaultKey, blob: bytes, uid: bytes = UID, index: int = 0) -> bytes:
    out = io.BytesIO()
    key.shard(uid, index).open(io.BytesIO(blob), out, lambda _: None)
    return out.getvalue()


def test_shard_round_trip_reports_plaintext_to_digest(key: VaultKey) -> None:
    data = os.urandom(3 * 1024 * 1024 + 17)
    sealed_digest, opened_digest = hashlib.sha256(), hashlib.sha256()
    blob = io.BytesIO()
    key.shard(UID, 4).seal(io.BytesIO(data), len(data), blob, sealed_digest.update)
    out = io.BytesIO()
    written = key.shard(UID, 4).open(io.BytesIO(blob.getvalue()), out, opened_digest.update)
    assert out.getvalue() == data
    assert written == len(data)
    assert sealed_digest.hexdigest() == opened_digest.hexdigest() == hashlib.sha256(data).hexdigest()


def test_sealing_reads_exactly_length_bytes_from_current_position(key: VaultKey) -> None:
    source = io.BytesIO(b"skip-PAYLOAD-rest")
    source.seek(5)
    blob = io.BytesIO()
    key.shard(UID, 0).seal(source, 7, blob, lambda _: None)
    assert open_blob(key, blob.getvalue()) == b"PAYLOAD"


def test_empty_shard_round_trips(key: VaultKey) -> None:
    assert open_blob(key, seal(key, b"")) == b""


def test_sealed_shard_hides_plaintext_and_uses_fresh_nonces(key: VaultKey) -> None:
    data = b"SECRET-MARKER " * 100
    first, second = seal(key, data), seal(key, data)
    assert b"SECRET-MARKER" not in first
    assert first != second


@pytest.mark.parametrize(("uid", "index"), [(UID, 1), (bytes(UID_SIZE), 0)])
def test_shard_only_opens_in_its_own_slot(key: VaultKey, uid: bytes, index: int) -> None:
    blob = seal(key, b"payload", index=0)
    with pytest.raises(IntegrityError, match="failed authentication"):
        open_blob(key, blob, uid=uid, index=index)


def test_tampered_shard_is_rejected(key: VaultKey) -> None:
    blob = bytearray(seal(key, b"payload"))
    blob[20] ^= 1
    with pytest.raises(IntegrityError, match="failed authentication"):
        open_blob(key, bytes(blob))


@pytest.mark.parametrize(
    ("blob", "problem"),
    [(b"TGVS" + bytes(20), "truncated"), (b"XXXX" + bytes(40), "not a tgvault shard")],
)
def test_malformed_shard_is_rejected(key: VaultKey, blob: bytes, problem: str) -> None:
    with pytest.raises(IntegrityError, match=problem):
        open_blob(key, blob)


def test_other_key_cannot_open_shard(key: VaultKey) -> None:
    other = VaultKey(PASSPHRASE + "!", key.salt, key.log_n)
    with pytest.raises(IntegrityError):
        open_blob(other, seal(key, b"payload"))


def test_sealing_fails_when_source_is_shorter_than_promised(key: VaultKey) -> None:
    with pytest.raises(VaultError, match="shrank"):
        key.shard(UID, 0).seal(io.BytesIO(b"abc"), 10, io.BytesIO(), lambda _: None)


def test_catalog_round_trip_and_key_recovery_from_header(key: VaultKey) -> None:
    blob = key.seal_catalog(b"catalog bytes")
    recovered = VaultKey.for_catalog(PASSPHRASE, blob)
    assert (recovered.salt, recovered.log_n) == (key.salt, key.log_n)
    assert recovered.open_catalog(blob) == b"catalog bytes"
    assert b"catalog bytes" not in blob


def test_wrong_passphrase_cannot_open_catalog(key: VaultKey) -> None:
    blob = key.seal_catalog(b"catalog bytes")
    with pytest.raises(IntegrityError, match="wrong passphrase"):
        VaultKey.for_catalog("wrong passphrase", blob).open_catalog(blob)


def test_catalog_sealed_with_another_salt_is_rejected(key: VaultKey) -> None:
    other = VaultKey.generate(PASSPHRASE, FAST_SCRYPT_LOG_N)
    with pytest.raises(IntegrityError, match="different key"):
        key.open_catalog(other.seal_catalog(b"x"))


def test_tampered_catalog_header_is_rejected(key: VaultKey) -> None:
    blob = bytearray(key.seal_catalog(b"catalog bytes"))
    blob[-20] ^= 1
    with pytest.raises(IntegrityError, match="wrong passphrase or damaged"):
        key.open_catalog(bytes(blob))


@pytest.mark.parametrize(
    "blob",
    [
        b"short",
        b"NOPE" + bytes([FAST_SCRYPT_LOG_N]) + bytes(60),
        b"TGVC" + bytes([MAX_SCRYPT_LOG_N + 1]) + bytes(60),
    ],
)
def test_foreign_or_hostile_catalog_header_is_rejected(blob: bytes) -> None:
    with pytest.raises(IntegrityError):
        VaultKey.for_catalog(PASSPHRASE, blob)


@pytest.mark.parametrize(
    ("passphrase", "salt", "log_n"),
    [("", bytes(16), FAST_SCRYPT_LOG_N), ("x", bytes(15), FAST_SCRYPT_LOG_N), ("x", bytes(16), 9)],
)
def test_invalid_key_parameters_are_rejected(passphrase: str, salt: bytes, log_n: int) -> None:
    with pytest.raises(VaultError):
        VaultKey(passphrase, salt, log_n)


def test_repr_does_not_reveal_the_key(key: VaultKey) -> None:
    assert repr(key) == f"VaultKey(log_n={FAST_SCRYPT_LOG_N})"
