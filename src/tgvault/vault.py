"""Vault: files split into encrypted shards stored as documents in a Telegram chat.

What the chat holds:

* every shard is its own document message named ``<uid>-<index>.bin``;
* the catalog, the encrypted index of all files, is one document message that
  stays pinned and is edited in place on every change.

A bot can't read chat history, so the pinned catalog is the only way back to
the shards: if it is deleted or unpinned, or a newer message is pinned over it,
the vault is unreachable until the catalog is the latest pin again.
"""

from __future__ import annotations

import asyncio
import hashlib
import math
import os
import stat
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from aiogram.exceptions import TelegramAPIError
from aiogram.types import BufferedInputFile, FSInputFile

from tgvault.catalog import Catalog, Entry, Shard
from tgvault.crypto import DEFAULT_SCRYPT_LOG_N, SHARD_OVERHEAD, UID_SIZE, VaultKey
from tgvault.errors import IntegrityError, VaultError
from tgvault.telegram import CLOUD_DOCUMENT_LIMIT

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from tgvault.telegram import StoredDocument, TelegramTransport

CATALOG_FILENAME = "tgvault-catalog.bin"
CATALOG_CAPTION = "tgvault catalog: the index of this vault. Do not delete or unpin this message."
DEFAULT_SHARD_SIZE = CLOUD_DOCUMENT_LIMIT - SHARD_OVERHEAD
"""Largest shard whose sealed blob a bot can still download from api.telegram.org."""
PART_SUFFIX = ".tgvault-part"
"""Suffix of the private temporary file ``Vault.get`` assembles next to the destination."""

type ProgressCallback = Callable[[int, int], None]
"""Called with (shards done, shards total) after each shard."""


@dataclass(frozen=True)
class RemoveResult:
    """Outcome of ``Vault.remove``.

    Attributes:
        entry: Entry removed from the catalog.
        shards_deleted: Whether every shard message was deleted. Bots can't delete
            messages older than 48 hours; such shards stay in the chat, unreferenced.
    """

    entry: Entry
    shards_deleted: bool


@dataclass
class _PinnedCatalog:
    message_id: int
    catalog: Catalog


class Vault:
    """Encrypted file storage in one Telegram chat.

    Create a vault with ``create``, open an existing one with ``open``. Changes made
    through one ``Vault`` object are serialised. Separate processes must not write
    to the same vault at the same time: each change re-reads the catalog right
    before writing it back, which narrows the window for lost updates but can't
    close it.
    """

    def __init__(
        self,
        transport: TelegramTransport,
        key: VaultKey,
        pinned: _PinnedCatalog,
        shard_size: int,
    ) -> None:
        """Wrap an opened vault; use ``create`` or ``open`` instead of calling this.

        Args:
            transport: Chat holding the vault.
            key: Vault key.
            pinned: Catalog and the id of the pinned message that stores it.
            shard_size: Plaintext bytes per shard for new uploads.
        """
        self._transport = transport
        self._key = key
        self._pinned = pinned
        self._shard_size = shard_size
        self._lock = asyncio.Lock()

    @classmethod
    async def create(
        cls,
        transport: TelegramTransport,
        passphrase: str,
        *,
        shard_size: int = DEFAULT_SHARD_SIZE,
        scrypt_log_n: int = DEFAULT_SCRYPT_LOG_N,
    ) -> Vault:
        """Create an empty vault: post an empty catalog and pin it.

        Args:
            transport: Chat to create the vault in.
            passphrase: Vault passphrase. Nothing can be decrypted without it.
            shard_size: Plaintext bytes per shard for new uploads.
            scrypt_log_n: scrypt cost as log2(N); keep the default outside tests.

        Returns:
            The new, empty vault.

        Raises:
            VaultError: The chat already holds a vault, the passphrase is empty, or the
                shard size does not fit the server's document limit.
            aiogram.exceptions.TelegramAPIError: Telegram rejected a request, e.g. the bot
                can't post or pin in the chat.
        """
        _check_shard_size(transport, shard_size)
        pinned = await transport.pinned_document()
        if pinned is not None and pinned.file_name == CATALOG_FILENAME:
            msg = "this chat already holds a vault: its catalog is the pinned message"
            raise VaultError(msg)
        key = await asyncio.to_thread(VaultKey.generate, passphrase, scrypt_log_n)
        catalog = Catalog()
        blob = key.seal_catalog(catalog.to_bytes())
        document = BufferedInputFile(blob, CATALOG_FILENAME)
        stored = await transport.send_document(document, len(blob), CATALOG_CAPTION)
        try:
            await transport.pin(stored.message_id)
        except TelegramAPIError:
            await _discard(transport, [stored.message_id])
            raise
        return cls(transport, key, _PinnedCatalog(stored.message_id, catalog), shard_size)

    @classmethod
    async def open(
        cls,
        transport: TelegramTransport,
        passphrase: str,
        *,
        shard_size: int = DEFAULT_SHARD_SIZE,
    ) -> Vault:
        """Open the vault whose catalog is pinned in the transport's chat.

        Args:
            transport: Chat holding the vault.
            passphrase: Vault passphrase.
            shard_size: Plaintext bytes per shard for new uploads; existing files keep
                the shard size they were uploaded with.

        Returns:
            The vault.

        Raises:
            VaultError: The chat holds no vault, or the shard size does not fit.
            IntegrityError: Wrong passphrase or a damaged catalog.
            aiogram.exceptions.TelegramAPIError: Telegram rejected a request.
        """
        _check_shard_size(transport, shard_size)
        document = await _pinned_catalog(transport)
        blob = await _download_bytes(transport, document)
        key = await asyncio.to_thread(VaultKey.for_catalog, passphrase, blob)
        catalog = await asyncio.to_thread(_open_catalog, key, blob)
        return cls(transport, key, _PinnedCatalog(document.message_id, catalog), shard_size)

    def entries(self) -> list[Entry]:
        """List stored files as of the last open or change.

        Returns:
            Entries sorted by name.
        """
        return sorted(self._pinned.catalog.entries.values(), key=lambda entry: entry.name)

    async def put(
        self,
        source: Path,
        name: str | None = None,
        *,
        replace: bool = False,
        progress: ProgressCallback | None = None,
    ) -> Entry:
        """Upload a file.

        Each shard is encrypted into a temporary file and posted as its own document.
        The catalog changes only after every shard is stored, so a failed upload
        leaves the vault as it was; shards posted so far are deleted.

        Args:
            source: Regular file to upload; it must not change during the upload.
            name: Name inside the vault; defaults to the file name.
            replace: Overwrite an entry with the same name. Its old shards are deleted
                afterwards, as far as Telegram allows.
            progress: Called after every shard.

        Returns:
            The stored entry.

        Raises:
            VaultError: The name is invalid or taken, the source is not a regular file,
                or it changed during the upload.
            OSError: The source can't be read.
            aiogram.exceptions.TelegramAPIError: Telegram rejected a request.
        """
        name = source.name if name is None else name
        _check_name(name)
        if name in self._pinned.catalog.entries and not replace:
            msg = f"{name!r} already exists in the vault; replace it explicitly to overwrite"
            raise VaultError(msg)
        upload = await asyncio.to_thread(_Upload, self._key, source, self._shard_size)
        committing = False
        try:
            await self._send_shards(upload, progress)
            entry = await asyncio.to_thread(upload.entry, name)
            async with self._lock:
                latest = await self._latest()
                previous = latest.catalog.add(entry, replace=replace)
                blob = await asyncio.to_thread(self._seal, latest.catalog)
                # Once the write is sent the catalog may reference the new shards even if
                # the call fails (a timeout after Telegram applied it), so keep them.
                committing = True
                await self._write(latest, blob)
        except BaseException:
            if not committing:
                await _discard(self._transport, [shard.message_id for shard in upload.shards])
            raise
        if previous is not None:
            await _discard(self._transport, [shard.message_id for shard in previous.shards])
        return entry

    async def get(
        self,
        name: str,
        destination: Path,
        *,
        overwrite: bool = False,
        progress: ProgressCallback | None = None,
    ) -> Entry:
        """Download a file and verify it.

        The file is assembled in a private temporary file next to the destination
        (``.<name>.<random>.tgvault-part``, mode 0600) and moved into place only after
        every shard authenticated and the whole file matched its recorded size and
        SHA-256. The restored file keeps mode 0600.

        Args:
            name: Name inside the vault.
            destination: Output file path.
            overwrite: Replace an existing output file.
            progress: Called after every shard.

        Returns:
            The downloaded entry.

        Raises:
            VaultError: There is no such entry, or the destination exists (also if it
                appears during the download) and ``overwrite`` is False.
            IntegrityError: Stored data failed verification; nothing is written.
            OSError: The output can't be written or the transfer kept timing out.
            aiohttp.ClientError: The transfer kept failing.
            aiogram.exceptions.TelegramAPIError: Telegram rejected a request.
        """
        entry = self._pinned.catalog.entries.get(name)
        if entry is None:
            msg = f"{name!r} is not in the vault"
            raise VaultError(msg)
        if not overwrite and await asyncio.to_thread(destination.exists):
            raise _exists(destination)
        assembler = await asyncio.to_thread(_Assembler, self._key, entry, destination)
        try:
            with tempfile.TemporaryDirectory(prefix="tgvault-") as workdir:
                blob = Path(workdir) / "shard.bin"
                for index, shard in enumerate(entry.shards):
                    await self._transport.download(shard.file_id, shard.size, blob)
                    await asyncio.to_thread(assembler.add, index, blob)
                    if progress is not None:
                        progress(index + 1, len(entry.shards))
            await asyncio.to_thread(assembler.finish, overwrite=overwrite)
        except BaseException:
            assembler.discard()
            raise
        return entry

    async def remove(self, name: str) -> RemoveResult:
        """Remove a file from the catalog, then delete its shard messages.

        Args:
            name: Name inside the vault.

        Returns:
            The removed entry and whether all of its shards were deleted.

        Raises:
            VaultError: There is no such entry.
            aiogram.exceptions.TelegramAPIError: Updating the catalog failed.
        """
        async with self._lock:
            latest = await self._latest()
            entry = latest.catalog.remove(name)
            await self._write(latest, await asyncio.to_thread(self._seal, latest.catalog))
        deleted = await _discard(self._transport, [shard.message_id for shard in entry.shards])
        return RemoveResult(entry=entry, shards_deleted=deleted)

    async def _send_shards(self, upload: _Upload, progress: ProgressCallback | None) -> None:
        with tempfile.TemporaryDirectory(prefix="tgvault-") as workdir:
            blob = Path(workdir) / "shard.bin"
            for index in range(upload.count):
                blob_size = await asyncio.to_thread(upload.seal, index, blob)
                document = FSInputFile(blob, filename=f"{upload.uid.hex()}-{index:05d}.bin")
                stored = await self._transport.send_document(document, blob_size)
                upload.shards.append(Shard(stored.file_id, stored.message_id, blob_size))
                if progress is not None:
                    progress(index + 1, upload.count)

    async def _latest(self) -> _PinnedCatalog:
        """Re-read the pinned catalog so a change lands on top of other writers' changes."""
        document = await _pinned_catalog(self._transport)
        if document.message_id != self._pinned.message_id:
            msg = "the vault catalog moved to another message since the vault was opened; open it again"
            raise VaultError(msg)
        blob = await _download_bytes(self._transport, document)
        catalog = await asyncio.to_thread(_open_catalog, self._key, blob)
        return _PinnedCatalog(document.message_id, catalog)

    def _seal(self, catalog: Catalog) -> bytes:
        blob = self._key.seal_catalog(catalog.to_bytes())
        if len(blob) > self._transport.document_limit:
            msg = "the catalog outgrew the largest document this bot can download"
            raise VaultError(msg)
        return blob

    async def _write(self, pinned: _PinnedCatalog, blob: bytes) -> None:
        document = BufferedInputFile(blob, CATALOG_FILENAME)
        await self._transport.replace_document(pinned.message_id, document, len(blob), CATALOG_CAPTION)
        self._pinned = pinned


class _Upload:
    """State of one upload: seals the source shard by shard and records what was posted.

    Methods block on disk IO, so call them through ``asyncio.to_thread``. Shards must
    be sealed in order because the plaintext digest runs across all of them.
    """

    def __init__(self, key: VaultKey, source: Path, shard_size: int) -> None:
        self.uid = os.urandom(UID_SIZE)
        self.shards: list[Shard] = []
        self._key = key
        self._source = source
        self._shard_size = shard_size
        self._digest = hashlib.sha256()
        self._before = source.stat()
        if not stat.S_ISREG(self._before.st_mode):
            msg = f"{source} is not a regular file"
            raise VaultError(msg)
        self.count = math.ceil(self._before.st_size / shard_size)

    def seal(self, index: int, blob: Path) -> int:
        offset = index * self._shard_size
        length = min(self._shard_size, self._before.st_size - offset)
        with self._source.open("rb") as src, blob.open("wb") as dst:
            src.seek(offset)
            return self._key.shard(self.uid, index).seal(src, length, dst, self._digest.update)

    def entry(self, name: str) -> Entry:
        after = self._source.stat()
        if (after.st_size, after.st_mtime_ns) != (self._before.st_size, self._before.st_mtime_ns):
            msg = f"{self._source} changed during the upload; nothing was stored"
            raise VaultError(msg)
        return Entry(
            name=name,
            uid=self.uid.hex(),
            size=self._before.st_size,
            sha256=self._digest.hexdigest(),
            created=datetime.now(UTC).isoformat(timespec="seconds"),
            shards=tuple(self.shards),
        )


class _Assembler:
    """Decrypts shards in order into a private part file; blocking, so call it through ``asyncio.to_thread``.

    ``mkstemp`` creates the part file exclusively with mode 0600, so concurrent
    downloads never share it and a planted symlink is never followed.
    """

    def __init__(self, key: VaultKey, entry: Entry, destination: Path) -> None:
        self._key = key
        self._entry = entry
        self._uid = bytes.fromhex(entry.uid)
        self._destination = destination
        self._digest = hashlib.sha256()
        self._written = 0
        descriptor, part = tempfile.mkstemp(
            prefix=f".{destination.name}.",
            suffix=PART_SUFFIX,
            dir=destination.parent,
        )
        self._part = Path(part)
        self._out = os.fdopen(descriptor, "wb")

    def add(self, index: int, blob: Path) -> None:
        with blob.open("rb") as src:
            cipher = self._key.shard(self._uid, index)
            self._written += cipher.open(src, self._out, self._digest.update)

    def finish(self, *, overwrite: bool) -> None:
        if self._written != self._entry.size or self._digest.hexdigest() != self._entry.sha256:
            msg = f"{self._entry.name!r} does not match its recorded size and SHA-256"
            raise IntegrityError(msg)
        self._out.flush()
        os.fsync(self._out.fileno())
        self._out.close()
        if overwrite:
            self._part.replace(self._destination)
            return
        try:
            # A hard link never replaces an existing file, unlike rename.
            self._destination.hardlink_to(self._part)
        except FileExistsError:
            raise _exists(self._destination) from None
        except OSError:
            # No hard links on this filesystem (FAT, some FUSE mounts): check, then rename.
            if self._destination.exists():
                raise _exists(self._destination) from None
            self._part.replace(self._destination)
        else:
            self._part.unlink()

    def discard(self) -> None:
        self._out.close()
        self._part.unlink(missing_ok=True)


def _check_shard_size(transport: TelegramTransport, shard_size: int) -> None:
    limit = transport.document_limit - SHARD_OVERHEAD
    if not 0 < shard_size <= limit:
        msg = (
            f"shard size must be 1..{limit} bytes on this Bot API server: "
            "larger shards could be uploaded but the bot could not download them back"
        )
        raise VaultError(msg)


def _exists(path: Path) -> VaultError:
    return VaultError(f"{path} already exists")


def _open_catalog(key: VaultKey, blob: bytes) -> Catalog:
    return Catalog.from_bytes(key.open_catalog(blob))


def _check_name(name: str) -> None:
    if not name or not name.isprintable():
        msg = f"invalid name {name!r}: use a non-empty name without control characters"
        raise VaultError(msg)


async def _pinned_catalog(transport: TelegramTransport) -> StoredDocument:
    document = await transport.pinned_document()
    if document is None:
        msg = (
            "this chat has no vault: nothing is pinned. Create one with `tgvault init`, "
            "or pin the catalog message again if it was unpinned"
        )
        raise VaultError(msg)
    if document.file_name != CATALOG_FILENAME:
        msg = (
            "the latest pinned message is not the tgvault catalog: unpin newer messages "
            "so that the catalog is the latest pin again"
        )
        raise VaultError(msg)
    return document


async def _download_bytes(transport: TelegramTransport, document: StoredDocument) -> bytes:
    with tempfile.TemporaryDirectory(prefix="tgvault-") as workdir:
        path = Path(workdir) / "document.bin"
        await transport.download(document.file_id, document.size, path)
        return await asyncio.to_thread(path.read_bytes)


async def _discard(transport: TelegramTransport, message_ids: Sequence[int]) -> bool:
    """Delete messages nothing references; never raises, returns whether all went away."""
    if not message_ids:
        return True
    try:
        return await transport.delete(message_ids)
    except TelegramAPIError:
        return False
