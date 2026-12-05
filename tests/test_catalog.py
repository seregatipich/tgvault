from __future__ import annotations

import json
import zlib
from dataclasses import asdict

import pytest

from tgvault.catalog import Catalog, Entry, Shard
from tgvault.errors import VaultError


def make_entry(name: str = "db.sql.gz", shards: int = 2) -> Entry:
    return Entry(
        name=name,
        uid="00" * 16,
        size=123,
        sha256="ab" * 32,
        created="2026-12-05T00:00:00+00:00",
        shards=tuple(Shard(file_id=f"F{i}", message_id=10 + i, size=50) for i in range(shards)),
    )


def test_round_trip_keeps_every_field() -> None:
    catalog = Catalog({"a": make_entry("a"), "b": make_entry("b", shards=0)})
    assert Catalog.from_bytes(catalog.to_bytes()) == catalog


def test_add_refuses_taken_name_unless_replacing() -> None:
    catalog = Catalog()
    first, second = make_entry(), make_entry(shards=1)
    assert catalog.add(first, replace=False) is None
    with pytest.raises(VaultError, match="already exists"):
        catalog.add(second, replace=False)
    assert catalog.add(second, replace=True) == first
    assert catalog.entries["db.sql.gz"] == second


def test_remove_returns_entry_and_rejects_unknown_name() -> None:
    catalog = Catalog({"db.sql.gz": make_entry()})
    assert catalog.remove("db.sql.gz") == make_entry()
    with pytest.raises(VaultError, match="not in the vault"):
        catalog.remove("db.sql.gz")


@pytest.mark.parametrize(
    "data",
    [
        b"not zlib",
        zlib.compress(b"not json"),
        zlib.compress(json.dumps({"version": 1, "entries": [{"name": "x"}]}).encode()),
        zlib.compress(
            json.dumps({"version": 1, "entries": [{**asdict(make_entry()), "size": "big"}]}).encode()
        ),
    ],
)
def test_malformed_catalog_is_rejected(data: bytes) -> None:
    with pytest.raises(VaultError, match="malformed"):
        Catalog.from_bytes(data)


@pytest.mark.parametrize("document", [{"version": 2, "entries": []}, ["version", 1]])
def test_unknown_catalog_format_is_rejected(document: object) -> None:
    with pytest.raises(VaultError, match="unsupported format"):
        Catalog.from_bytes(zlib.compress(json.dumps(document).encode()))
