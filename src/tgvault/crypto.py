"""Client-side encryption of everything tgvault stores in Telegram.

Telegram cloud chats are not end-to-end encrypted, so shards and the catalog
are sealed with AES-256-GCM before they leave the machine. The key comes from
the vault passphrase through scrypt; the salt and cost are kept in clear in the
catalog header.

Shard blob::

    b"TGVS" | nonce (12) | ciphertext | tag (16)
    AAD = b"TGVS" | entry uid (16) | shard index (u32, big endian)

Catalog blob::

    b"TGVC" | scrypt log2(N) (1) | salt (16) | nonce (12) | ciphertext | tag (16)
    AAD = the 33-byte header

The entry uid and shard index in the AAD make a shard decrypt only in its own
slot, so swapped, reordered or foreign shards are rejected. Nonces are random
per blob and a retried upload re-sends bytes that were sealed once, so a
(key, nonce) pair never covers two different plaintexts.
"""

from __future__ import annotations

import os
import struct
from typing import TYPE_CHECKING, BinaryIO, override

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from tgvault.errors import IntegrityError, VaultError

if TYPE_CHECKING:
    from collections.abc import Callable

SHARD_MAGIC = b"TGVS"
CATALOG_MAGIC = b"TGVC"
NONCE_SIZE = 12
TAG_SIZE = 16
SALT_SIZE = 16
UID_SIZE = 16
SHARD_OVERHEAD = len(SHARD_MAGIC) + NONCE_SIZE + TAG_SIZE
"""Bytes a sealed shard adds to its plaintext."""
DEFAULT_SCRYPT_LOG_N = 17
"""scrypt cost of new vaults: N = 2**17 with r = 8 takes 128 MiB and about 0.3 s."""
MIN_SCRYPT_LOG_N = 10
MAX_SCRYPT_LOG_N = 20
"""Highest cost accepted from a catalog header, capping scrypt memory at 1 GiB."""

_KEY_SIZE = 32
_CHUNK_SIZE = 1 << 20
_SHARD_HEADER_SIZE = len(SHARD_MAGIC) + NONCE_SIZE
_SHARD_AAD = struct.Struct(">4s16sI")
_CATALOG_HEADER = struct.Struct(">4sB16s12s")


class VaultKey:
    """AES-256 key of a vault plus the scrypt salt and cost that produced it.

    The raw key stays private and never appears in ``repr``.

    Attributes:
        salt: scrypt salt, stored in clear in the catalog header.
        log_n: scrypt cost as log2(N), stored in clear in the catalog header.
    """

    __slots__ = ("_key", "log_n", "salt")

    def __init__(self, passphrase: str, salt: bytes, log_n: int) -> None:
        """Derive the key from a passphrase with scrypt (r=8, p=1).

        Args:
            passphrase: Vault passphrase.
            salt: scrypt salt of ``SALT_SIZE`` bytes.
            log_n: scrypt cost as log2(N), from ``MIN_SCRYPT_LOG_N`` to ``MAX_SCRYPT_LOG_N``.

        Raises:
            VaultError: The passphrase is empty or a parameter is out of range.
        """
        if not passphrase:
            msg = "the passphrase must not be empty"
            raise VaultError(msg)
        if len(salt) != SALT_SIZE or not MIN_SCRYPT_LOG_N <= log_n <= MAX_SCRYPT_LOG_N:
            msg = "invalid scrypt parameters"
            raise VaultError(msg)
        self.salt = salt
        self.log_n = log_n
        kdf = Scrypt(salt=salt, length=_KEY_SIZE, n=1 << log_n, r=8, p=1)
        self._key = kdf.derive(passphrase.encode())

    @override
    def __repr__(self) -> str:
        """Describe the key without revealing it."""
        return f"VaultKey(log_n={self.log_n})"

    @classmethod
    def generate(cls, passphrase: str, log_n: int = DEFAULT_SCRYPT_LOG_N) -> VaultKey:
        """Derive a key with a fresh random salt, for a new vault.

        Args:
            passphrase: Vault passphrase.
            log_n: scrypt cost as log2(N).

        Returns:
            The new key.

        Raises:
            VaultError: The passphrase is empty or ``log_n`` is out of range.
        """
        return cls(passphrase, os.urandom(SALT_SIZE), log_n)

    @classmethod
    def for_catalog(cls, passphrase: str, blob: bytes) -> VaultKey:
        """Derive the key a catalog blob was sealed with, from the salt and cost in its header.

        Args:
            passphrase: Vault passphrase.
            blob: Sealed catalog.

        Returns:
            The key; whether the passphrase is right shows only in ``open_catalog``.

        Raises:
            IntegrityError: The blob is not a tgvault catalog.
            VaultError: The passphrase is empty.
        """
        log_n, salt, _ = _parse_catalog_header(blob)
        return cls(passphrase, salt, log_n)

    def seal_catalog(self, plaintext: bytes) -> bytes:
        """Encrypt a serialized catalog.

        Args:
            plaintext: Serialized catalog.

        Returns:
            The catalog blob: header, ciphertext and tag.
        """
        nonce = os.urandom(NONCE_SIZE)
        header = _CATALOG_HEADER.pack(CATALOG_MAGIC, self.log_n, self.salt, nonce)
        return header + AESGCM(self._key).encrypt(nonce, plaintext, header)

    def open_catalog(self, blob: bytes) -> bytes:
        """Authenticate and decrypt a catalog blob.

        Args:
            blob: Sealed catalog.

        Returns:
            The serialized catalog.

        Raises:
            IntegrityError: Wrong passphrase, damaged data, or a blob sealed with another salt.
        """
        log_n, salt, nonce = _parse_catalog_header(blob)
        if (log_n, salt) != (self.log_n, self.salt):
            msg = "the catalog was sealed with a different key; was the vault re-created?"
            raise IntegrityError(msg)
        header = blob[: _CATALOG_HEADER.size]
        try:
            return AESGCM(self._key).decrypt(nonce, blob[_CATALOG_HEADER.size :], header)
        except InvalidTag:
            msg = "cannot decrypt the catalog: wrong passphrase or damaged data"
            raise IntegrityError(msg) from None

    def shard(self, uid: bytes, index: int) -> ShardCipher:
        """Return the cipher for one shard slot.

        Args:
            uid: Entry uid of ``UID_SIZE`` bytes.
            index: Position of the shard in the entry.

        Returns:
            A cipher bound to that slot.
        """
        return ShardCipher(self._key, uid, index)


class ShardCipher:
    """Streams one shard through AES-256-GCM, bound to its entry uid and index."""

    __slots__ = ("_aad", "_index", "_key")

    def __init__(self, key: bytes, uid: bytes, index: int) -> None:
        """Bind a cipher to a shard slot.

        Args:
            key: Raw 32-byte vault key.
            uid: Entry uid of ``UID_SIZE`` bytes.
            index: Position of the shard in the entry.
        """
        self._key = key
        self._index = index
        self._aad = _SHARD_AAD.pack(SHARD_MAGIC, uid, index)

    def seal(
        self,
        src: BinaryIO,
        length: int,
        dst: BinaryIO,
        on_plaintext: Callable[[bytes], object],
    ) -> int:
        """Encrypt exactly ``length`` bytes of ``src`` into a shard blob written to ``dst``.

        Args:
            src: Plaintext, read from its current position.
            length: Number of plaintext bytes to take.
            dst: Receives the blob.
            on_plaintext: Called with every plaintext chunk, e.g. a running ``sha256().update``.

        Returns:
            Size of the blob, ``length + SHARD_OVERHEAD``.

        Raises:
            VaultError: ``src`` ended early, i.e. the file shrank while it was read.
        """
        nonce = os.urandom(NONCE_SIZE)
        encryptor = Cipher(algorithms.AES(self._key), modes.GCM(nonce)).encryptor()
        encryptor.authenticate_additional_data(self._aad)
        dst.write(SHARD_MAGIC + nonce)
        remaining = length
        while remaining:
            chunk = src.read(min(_CHUNK_SIZE, remaining))
            if not chunk:
                msg = "the source file shrank while it was being read"
                raise VaultError(msg)
            on_plaintext(chunk)
            dst.write(encryptor.update(chunk))
            remaining -= len(chunk)
        dst.write(encryptor.finalize() + encryptor.tag)
        return length + SHARD_OVERHEAD

    def open(self, src: BinaryIO, dst: BinaryIO, on_plaintext: Callable[[bytes], object]) -> int:
        """Decrypt the shard blob that fills ``src`` and write its plaintext to ``dst``.

        Plaintext is written as it is decrypted and authenticated only at the end,
        so after an error ``dst`` holds unverified bytes and must be discarded.

        Args:
            src: Seekable stream holding exactly one blob.
            dst: Receives the plaintext at its current position.
            on_plaintext: Called with every plaintext chunk.

        Returns:
            Number of plaintext bytes written.

        Raises:
            IntegrityError: The blob is malformed or fails authentication: wrong key,
                tampering, or a shard that belongs to another slot.
        """
        truncated = f"shard {self._index} is truncated"
        size = src.seek(0, os.SEEK_END)
        if size < SHARD_OVERHEAD:
            raise IntegrityError(truncated)
        src.seek(0)
        header = src.read(_SHARD_HEADER_SIZE)
        if not header.startswith(SHARD_MAGIC):
            msg = f"shard {self._index} is not a tgvault shard"
            raise IntegrityError(msg)
        src.seek(size - TAG_SIZE)
        tag = src.read(TAG_SIZE)
        src.seek(_SHARD_HEADER_SIZE)
        nonce = header[len(SHARD_MAGIC) :]
        decryptor = Cipher(algorithms.AES(self._key), modes.GCM(nonce, tag)).decryptor()
        decryptor.authenticate_additional_data(self._aad)
        remaining = size - SHARD_OVERHEAD
        while remaining:
            chunk = src.read(min(_CHUNK_SIZE, remaining))
            if not chunk:
                raise IntegrityError(truncated)
            plaintext = decryptor.update(chunk)
            on_plaintext(plaintext)
            dst.write(plaintext)
            remaining -= len(chunk)
        try:
            decryptor.finalize()
        except InvalidTag:
            msg = f"shard {self._index} failed authentication (damaged, tampered or misplaced)"
            raise IntegrityError(msg) from None
        return size - SHARD_OVERHEAD


def _parse_catalog_header(blob: bytes) -> tuple[int, bytes, bytes]:
    """Return ``(log_n, salt, nonce)`` from a catalog blob.

    Raises:
        IntegrityError: The blob is too short, not a catalog, or has an out-of-range cost.
    """
    if len(blob) < _CATALOG_HEADER.size + TAG_SIZE:
        msg = "the catalog is truncated"
        raise IntegrityError(msg)
    magic, log_n, salt, nonce = _CATALOG_HEADER.unpack_from(blob)
    if magic != CATALOG_MAGIC or not MIN_SCRYPT_LOG_N <= log_n <= MAX_SCRYPT_LOG_N:
        msg = "the pinned document is not a tgvault catalog"
        raise IntegrityError(msg)
    return log_n, salt, nonce
