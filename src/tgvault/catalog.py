"""The catalog: the vault's index of stored files, kept encrypted in the chat."""

from __future__ import annotations

import json
import zlib
from dataclasses import asdict, dataclass, field
from typing import Any

from tgvault.errors import VaultError

FORMAT_VERSION = 1


@dataclass(frozen=True)
class Shard:
    """One sealed piece of a stored file, kept as a document message in the chat.

    Attributes:
        file_id: Telegram file_id of the document; only the uploading bot can use it.
        message_id: Message that holds the document, needed to delete it.
        size: Size of the sealed blob in bytes.
    """

    file_id: str
    message_id: int
    size: int


@dataclass(frozen=True)
class Entry:
    """A stored file.

    Attributes:
        name: Name inside the vault.
        uid: Random 128-bit id in hex, bound into the AAD of every shard.
        size: Plaintext size in bytes.
        sha256: Hex SHA-256 of the plaintext.
        created: Upload time, ISO 8601 in UTC.
        shards: Sealed pieces in file order.
    """

    name: str
    uid: str
    size: int
    sha256: str
    created: str
    shards: tuple[Shard, ...]


@dataclass
class Catalog:
    """Index of a vault, mapping entry names to entries."""

    entries: dict[str, Entry] = field(default_factory=dict)

    def add(self, entry: Entry, *, replace: bool) -> Entry | None:
        """Insert an entry.

        Args:
            entry: Entry to insert.
            replace: Overwrite an entry with the same name.

        Returns:
            The entry that was replaced, if any.

        Raises:
            VaultError: The name is taken and ``replace`` is False.
        """
        previous = self.entries.get(entry.name)
        if previous is not None and not replace:
            msg = f"{entry.name!r} already exists in the vault; replace it explicitly to overwrite"
            raise VaultError(msg)
        self.entries[entry.name] = entry
        return previous

    def remove(self, name: str) -> Entry:
        """Remove an entry.

        Args:
            name: Name of the entry.

        Returns:
            The removed entry.

        Raises:
            VaultError: There is no such entry.
        """
        try:
            return self.entries.pop(name)
        except KeyError:
            msg = f"{name!r} is not in the vault"
            raise VaultError(msg) from None

    def to_bytes(self) -> bytes:
        """Serialize the catalog to compressed JSON.

        Returns:
            Bytes accepted by ``from_bytes``.
        """
        document = {
            "version": FORMAT_VERSION,
            "entries": [asdict(entry) for entry in self.entries.values()],
        }
        return zlib.compress(json.dumps(document, separators=(",", ":")).encode())

    @classmethod
    def from_bytes(cls, data: bytes) -> Catalog:
        """Parse a catalog serialized by ``to_bytes``.

        Args:
            data: Serialized catalog.

        Returns:
            The catalog.

        Raises:
            VaultError: The data is malformed or uses an unsupported format version.
        """
        try:
            document = json.loads(zlib.decompress(data))
        except (zlib.error, ValueError) as exc:
            msg = "the catalog is malformed"
            raise VaultError(msg) from exc
        if not isinstance(document, dict) or document.get("version") != FORMAT_VERSION:
            msg = "the catalog uses an unsupported format version; upgrade tgvault"
            raise VaultError(msg)
        try:
            entries = [_parse_entry(raw) for raw in document["entries"]]
        except (KeyError, TypeError, ValueError) as exc:
            msg = "the catalog is malformed"
            raise VaultError(msg) from exc
        return cls({entry.name: entry for entry in entries})


def _parse_entry(raw: dict[str, Any]) -> Entry:
    shards = tuple(
        Shard(file_id=str(item["file_id"]), message_id=int(item["message_id"]), size=int(item["size"]))
        for item in raw["shards"]
    )
    return Entry(
        name=str(raw["name"]),
        uid=str(raw["uid"]),
        size=int(raw["size"]),
        sha256=str(raw["sha256"]),
        created=str(raw["created"]),
        shards=shards,
    )
