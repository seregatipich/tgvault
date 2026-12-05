from __future__ import annotations

import asyncio
import contextlib
import hashlib
import os
import stat
from typing import TYPE_CHECKING

import pytest
from aiogram.exceptions import TelegramBadRequest, TelegramForbiddenError, TelegramServerError

from tgvault.config import Settings
from tgvault.crypto import SHARD_OVERHEAD
from tgvault.errors import IntegrityError, VaultError
from tgvault.telegram import CLOUD_DOCUMENT_LIMIT, LOCAL_DOCUMENT_LIMIT, TelegramTransport
from tgvault.vault import CATALOG_FILENAME, DEFAULT_SHARD_SIZE, Vault

from .fake_bot_api import FAST_SCRYPT_LOG_N, PASSPHRASE, FakeBotApi, Fault, env_for

if TYPE_CHECKING:
    from collections.abc import AsyncIterator, Awaitable, Callable
    from pathlib import Path

    from tgvault.catalog import Entry
    from tgvault.vault import RemoveResult

SHARD = 64 * 1024


class SleepRecorder:
    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, delay: float) -> None:
        self.delays.append(delay)


@contextlib.asynccontextmanager
async def connect(api: FakeBotApi, sleep: SleepRecorder | None) -> AsyncIterator[TelegramTransport]:
    settings = Settings.from_env(env_for(api))
    async with settings.create_bot() as bot:
        yield TelegramTransport(bot, settings.require_chat_id(), sleep=sleep or SleepRecorder())


def run[T](
    api: FakeBotApi,
    scenario: Callable[[TelegramTransport], Awaitable[T]],
    sleep: SleepRecorder | None = None,
) -> T:
    async def main() -> T:
        async with connect(api, sleep) as transport:
            return await scenario(transport)

    return asyncio.run(main())


async def create(transport: TelegramTransport, shard_size: int = SHARD) -> Vault:
    return await Vault.create(transport, PASSPHRASE, shard_size=shard_size, scrypt_log_n=FAST_SCRYPT_LOG_N)


async def reopen(transport: TelegramTransport) -> Vault:
    return await Vault.open(transport, PASSPHRASE, shard_size=SHARD)


def shard_blobs(api: FakeBotApi) -> list[bytes]:
    return [content for message, content in api.documents() if message.file_name != CATALOG_FILENAME]


def write(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    return path


def test_put_and_get_round_trip_through_encrypted_shards(fake_api: FakeBotApi, tmp_path: Path) -> None:
    data = b"SECRET-MARKER " * 10_000 + os.urandom(SHARD)
    source = write(tmp_path / "db.sql.gz", data)
    restored = tmp_path / "restored.sql.gz"

    async def scenario(transport: TelegramTransport) -> Entry:
        entry = await (await create(transport)).put(source)
        await (await reopen(transport)).get("db.sql.gz", restored)
        return entry

    entry = run(fake_api, scenario)
    assert restored.read_bytes() == data
    assert (entry.size, entry.sha256) == (len(data), hashlib.sha256(data).hexdigest())
    full, rest = divmod(len(data), SHARD)
    assert [len(blob) for blob in shard_blobs(fake_api)] == [SHARD + SHARD_OVERHEAD] * full + [
        rest + SHARD_OVERHEAD,
    ]
    stored = b"".join(content for _, content in fake_api.documents())
    assert b"SECRET-MARKER" not in stored
    assert b"db.sql.gz" not in stored
    assert all("db.sql.gz" not in message.file_name for message, _ in fake_api.documents())
    assert sorted(path.name for path in tmp_path.iterdir()) == ["db.sql.gz", "restored.sql.gz"]


def test_catalog_is_one_pinned_message_edited_in_place(fake_api: FakeBotApi, tmp_path: Path) -> None:
    source = write(tmp_path / "a.txt", b"hello")

    async def scenario(transport: TelegramTransport) -> None:
        vault = await create(transport)
        await vault.put(source)
        await vault.put(source, "b.txt")
        await vault.remove("a.txt")

    run(fake_api, scenario)
    catalogs = [message for message, _ in fake_api.documents() if message.file_name == CATALOG_FILENAME]
    assert len(catalogs) == 1
    assert fake_api.pinned == {catalogs[0].message_id}
    assert "Do not delete or unpin" in (catalogs[0].caption or "")


@pytest.mark.parametrize(
    ("size", "shards"),
    [(0, 0), (1, 1), (SHARD, 1), (2 * SHARD, 2), (2 * SHARD + 1, 3)],
)
def test_sizes_around_shard_boundaries(fake_api: FakeBotApi, tmp_path: Path, size: int, shards: int) -> None:
    data = os.urandom(size)
    source = write(tmp_path / "file", data)

    async def scenario(transport: TelegramTransport) -> Entry:
        vault = await create(transport)
        entry = await vault.put(source)
        await vault.get("file", tmp_path / "restored")
        return entry

    assert len(run(fake_api, scenario).shards) == shards
    assert (tmp_path / "restored").read_bytes() == data


def test_wrong_passphrase_is_rejected(fake_api: FakeBotApi) -> None:
    async def scenario(transport: TelegramTransport) -> None:
        await create(transport)
        await Vault.open(transport, "not the passphrase")

    with pytest.raises(IntegrityError, match="wrong passphrase"):
        run(fake_api, scenario)


def test_open_without_vault_says_how_to_create_one(fake_api: FakeBotApi) -> None:
    with pytest.raises(VaultError, match="tgvault init"):
        run(fake_api, reopen)


def test_newer_pin_over_the_catalog_is_explained(fake_api: FakeBotApi) -> None:
    async def scenario(transport: TelegramTransport) -> None:
        await create(transport)
        fake_api.post_document("photo.jpg", b"jpeg", pin=True)
        await reopen(transport)

    with pytest.raises(VaultError, match="unpin newer messages"):
        run(fake_api, scenario)


def test_second_vault_in_the_same_chat_is_refused(fake_api: FakeBotApi) -> None:
    async def scenario(transport: TelegramTransport) -> None:
        await create(transport)
        await create(transport)

    with pytest.raises(VaultError, match="already holds a vault"):
        run(fake_api, scenario)
    assert len(fake_api.documents()) == 1


def test_existing_name_needs_replace_and_replace_drops_old_shards(
    fake_api: FakeBotApi, tmp_path: Path
) -> None:
    old = write(tmp_path / "old", os.urandom(SHARD + 1))
    new = write(tmp_path / "new", b"new content")
    restored = tmp_path / "restored"

    async def scenario(transport: TelegramTransport) -> None:
        vault = await create(transport)
        await vault.put(old, "file")
        with pytest.raises(VaultError, match="already exists"):
            await vault.put(new, "file")
        await vault.put(new, "file", replace=True)
        await vault.get("file", restored)

    run(fake_api, scenario)
    assert restored.read_bytes() == b"new content"
    assert len(shard_blobs(fake_api)) == 1


def test_concurrent_writers_keep_each_others_entries(fake_api: FakeBotApi, tmp_path: Path) -> None:
    source = write(tmp_path / "file", b"data")

    async def scenario(transport: TelegramTransport) -> list[str]:
        await create(transport)
        first, second = await reopen(transport), await reopen(transport)
        await first.put(source, "from-first")
        await second.put(source, "from-second")
        return [entry.name for entry in (await reopen(transport)).entries()]

    assert run(fake_api, scenario) == ["from-first", "from-second"]


def test_name_taken_by_another_writer_discards_uploaded_shards(fake_api: FakeBotApi, tmp_path: Path) -> None:
    source = write(tmp_path / "file", os.urandom(2 * SHARD))

    async def scenario(transport: TelegramTransport) -> None:
        await create(transport)
        first, second = await reopen(transport), await reopen(transport)
        await first.put(source, "same")
        with pytest.raises(VaultError, match="already exists"):
            await second.put(source, "same")

    run(fake_api, scenario)
    assert len(shard_blobs(fake_api)) == 2


def test_remove_drops_entry_and_shard_messages(fake_api: FakeBotApi, tmp_path: Path) -> None:
    source = write(tmp_path / "file", os.urandom(2 * SHARD))

    async def scenario(transport: TelegramTransport) -> tuple[RemoveResult, list[Entry]]:
        vault = await create(transport)
        await vault.put(source)
        result = await vault.remove("file")
        return result, (await reopen(transport)).entries()

    result, entries = run(fake_api, scenario)
    assert result.shards_deleted
    assert entries == []
    assert shard_blobs(fake_api) == []


def test_remove_reports_shards_telegram_refuses_to_delete(fake_api: FakeBotApi, tmp_path: Path) -> None:
    source = write(tmp_path / "file", b"data")

    async def scenario(transport: TelegramTransport) -> RemoveResult:
        vault = await create(transport)
        entry = await vault.put(source)
        fake_api.undeletable.add(entry.shards[0].message_id)
        return await vault.remove("file")

    result = run(fake_api, scenario)
    assert not result.shards_deleted
    assert result.entry.name == "file"
    assert len(shard_blobs(fake_api)) == 1


def test_remove_unknown_name_is_an_error(fake_api: FakeBotApi) -> None:
    async def scenario(transport: TelegramTransport) -> None:
        await (await create(transport)).remove("missing")

    with pytest.raises(VaultError, match="not in the vault"):
        run(fake_api, scenario)


def test_damaged_shard_fails_verification_and_writes_nothing(fake_api: FakeBotApi, tmp_path: Path) -> None:
    source = write(tmp_path / "file", os.urandom(2 * SHARD))
    restored = tmp_path / "restored"

    async def scenario(transport: TelegramTransport) -> None:
        vault = await create(transport)
        entry = await vault.put(source)
        message_id = entry.shards[1].message_id
        blob = bytearray(fake_api.files[fake_api.messages[message_id].file_id])
        blob[100] ^= 1
        fake_api.set_content(message_id, bytes(blob))
        await vault.get("file", restored)

    with pytest.raises(IntegrityError, match="shard 1 failed authentication"):
        run(fake_api, scenario)
    assert list(tmp_path.iterdir()) == [source]


def test_swapped_shards_are_rejected(fake_api: FakeBotApi, tmp_path: Path) -> None:
    source = write(tmp_path / "file", os.urandom(2 * SHARD))

    async def scenario(transport: TelegramTransport) -> None:
        vault = await create(transport)
        first, second = (shard.message_id for shard in (await vault.put(source)).shards)
        first_blob, second_blob = (fake_api.files[fake_api.messages[m].file_id] for m in (first, second))
        fake_api.set_content(first, second_blob)
        fake_api.set_content(second, first_blob)
        await vault.get("file", tmp_path / "restored")

    with pytest.raises(IntegrityError, match="shard 0 failed authentication"):
        run(fake_api, scenario)


def test_rate_limits_and_transient_failures_are_retried(fake_api: FakeBotApi, tmp_path: Path) -> None:
    source = write(tmp_path / "file", os.urandom(SHARD + 1))
    restored = tmp_path / "restored"
    sleep = SleepRecorder()

    async def scenario(transport: TelegramTransport) -> None:
        vault = await create(transport)
        fake_api.faults += [
            Fault("sendDocument", 429, "Too Many Requests: retry after 7", retry_after=7),
            Fault("getFile", 500, "Internal Server Error"),
        ]
        fake_api.download_faults = 1
        await vault.put(source)
        await vault.get("file", restored)

    run(fake_api, scenario, sleep)
    assert restored.read_bytes() == source.read_bytes()
    assert sleep.delays == [7.0, 2.0, 2.0]


def test_persistent_failure_gives_up_and_cleans_up(fake_api: FakeBotApi, tmp_path: Path) -> None:
    source = write(tmp_path / "file", os.urandom(2 * SHARD))
    sleep = SleepRecorder()

    def break_uploads(_done: int, _total: int) -> None:
        fake_api.faults += [Fault("sendDocument", 500, "Internal Server Error")] * 6

    async def scenario(transport: TelegramTransport) -> list[Entry]:
        vault = await create(transport)
        with pytest.raises(TelegramServerError):
            await vault.put(source, progress=break_uploads)
        return (await reopen(transport)).entries()

    assert run(fake_api, scenario, sleep) == []
    assert shard_blobs(fake_api) == []
    assert sleep.delays == [2.0, 4.0, 8.0, 16.0, 30.0]


def test_file_changed_during_upload_is_not_stored(fake_api: FakeBotApi, tmp_path: Path) -> None:
    source = write(tmp_path / "file", os.urandom(2 * SHARD))

    def append(_done: int, _total: int) -> None:
        with source.open("ab") as file:
            file.write(b"more")

    async def scenario(transport: TelegramTransport) -> list[Entry]:
        vault = await create(transport)
        with pytest.raises(VaultError, match="changed during the upload"):
            await vault.put(source, progress=append)
        return (await reopen(transport)).entries()

    assert run(fake_api, scenario) == []
    assert shard_blobs(fake_api) == []


@pytest.mark.parametrize("name", ["", "line\nbreak", "nul\x00"])
def test_invalid_names_are_refused(fake_api: FakeBotApi, tmp_path: Path, name: str) -> None:
    source = write(tmp_path / "file", b"data")

    async def scenario(transport: TelegramTransport) -> None:
        await (await create(transport)).put(source, name)

    with pytest.raises(VaultError, match="invalid name"):
        run(fake_api, scenario)


def test_directory_is_not_uploaded(fake_api: FakeBotApi, tmp_path: Path) -> None:
    async def scenario(transport: TelegramTransport) -> None:
        await (await create(transport)).put(tmp_path)

    with pytest.raises(VaultError, match="not a regular file"):
        run(fake_api, scenario)


def test_get_protects_existing_files_unless_overwriting(fake_api: FakeBotApi, tmp_path: Path) -> None:
    source = write(tmp_path / "file", b"vault copy")
    existing = write(tmp_path / "existing", b"local copy")

    async def scenario(transport: TelegramTransport) -> None:
        vault = await create(transport)
        await vault.put(source)
        with pytest.raises(VaultError, match="already exists"):
            await vault.get("file", existing)
        assert existing.read_bytes() == b"local copy"
        await vault.get("file", existing, overwrite=True)
        with pytest.raises(VaultError, match="not in the vault"):
            await vault.get("missing", tmp_path / "out")

    run(fake_api, scenario)
    assert existing.read_bytes() == b"vault copy"


def test_default_shard_is_the_largest_a_bot_can_download_back() -> None:
    assert DEFAULT_SHARD_SIZE + SHARD_OVERHEAD == CLOUD_DOCUMENT_LIMIT == 20 * 1024 * 1024


@pytest.mark.parametrize("shard_size", [0, DEFAULT_SHARD_SIZE + 1, 50 * 1024 * 1024])
def test_shards_that_could_not_be_downloaded_back_are_refused(fake_api: FakeBotApi, shard_size: int) -> None:
    with pytest.raises(VaultError, match="could not download them back"):
        run(fake_api, lambda transport: create(transport, shard_size))
    assert fake_api.documents() == []


def test_full_size_shards_round_trip_within_the_download_limit(fake_api: FakeBotApi, tmp_path: Path) -> None:
    data = os.urandom(DEFAULT_SHARD_SIZE + 1)
    source = write(tmp_path / "big.bin", data)

    async def scenario(transport: TelegramTransport) -> None:
        vault = await create(transport, DEFAULT_SHARD_SIZE)
        await vault.put(source)
        await vault.get("big.bin", tmp_path / "restored")

    run(fake_api, scenario)
    assert [len(blob) for blob in shard_blobs(fake_api)] == [CLOUD_DOCUMENT_LIMIT, 1 + SHARD_OVERHEAD]
    assert (tmp_path / "restored").read_bytes() == data


def test_fake_cloud_refuses_downloads_over_20_mib_like_telegram(fake_api: FakeBotApi, tmp_path: Path) -> None:
    size = CLOUD_DOCUMENT_LIMIT + 1
    file_id = fake_api.messages[fake_api.post_document("big.bin", bytes(size))].file_id

    async def scenario(transport: TelegramTransport) -> None:
        await transport.download(file_id, size, tmp_path / "big.bin")

    with pytest.raises(TelegramBadRequest, match="file is too big"):
        run(fake_api, scenario)


def test_local_server_takes_bigger_shards_and_serves_files_from_disk(
    local_api: FakeBotApi, tmp_path: Path
) -> None:
    shard_size = 21 * 1024 * 1024
    data = os.urandom(shard_size + 10)
    source = write(tmp_path / "big.bin", data)

    async def scenario(transport: TelegramTransport) -> None:
        assert transport.document_limit == LOCAL_DOCUMENT_LIMIT
        vault = await create(transport, shard_size)
        await vault.put(source)
        await vault.get("big.bin", tmp_path / "restored")

    run(local_api, scenario)
    assert [len(blob) for blob in shard_blobs(local_api)] == [
        shard_size + SHARD_OVERHEAD,
        10 + SHARD_OVERHEAD,
    ]
    assert (tmp_path / "restored").read_bytes() == data


def test_catalog_too_big_to_download_back_is_not_written(
    fake_api: FakeBotApi,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = write(tmp_path / "file", os.urandom(2 * 1024))

    async def scenario(transport: TelegramTransport) -> list[Entry]:
        vault = await create(transport, shard_size=1024)
        monkeypatch.setattr(TelegramTransport, "document_limit", property(lambda _: 120))
        with pytest.raises(VaultError, match="catalog outgrew"):
            await vault.put(source)
        monkeypatch.undo()
        return (await reopen(transport)).entries()

    assert run(fake_api, scenario) == []
    assert shard_blobs(fake_api) == []


def test_restored_file_is_private(fake_api: FakeBotApi, tmp_path: Path) -> None:
    source = write(tmp_path / "file", b"secret")

    async def scenario(transport: TelegramTransport) -> None:
        vault = await create(transport)
        await vault.put(source)
        await vault.get("file", tmp_path / "restored")

    run(fake_api, scenario)
    assert stat.S_IMODE((tmp_path / "restored").stat().st_mode) == 0o600


def test_concurrent_downloads_to_one_destination_both_produce_the_file(
    fake_api: FakeBotApi,
    tmp_path: Path,
) -> None:
    data = os.urandom(8 * SHARD)
    source = write(tmp_path / "file", data)
    destination = tmp_path / "restored"

    async def scenario(transport: TelegramTransport) -> None:
        vault = await create(transport)
        await vault.put(source)
        await asyncio.gather(*(vault.get("file", destination, overwrite=True) for _ in range(2)))

    run(fake_api, scenario)
    assert destination.read_bytes() == data
    assert sorted(path.name for path in tmp_path.iterdir()) == ["file", "restored"]


def test_destination_created_during_download_is_not_overwritten(fake_api: FakeBotApi, tmp_path: Path) -> None:
    source = write(tmp_path / "file", os.urandom(2 * SHARD))
    destination = tmp_path / "restored"

    def someone_else_writes(_done: int, _total: int) -> None:
        destination.write_bytes(b"other")

    async def scenario(transport: TelegramTransport) -> None:
        vault = await create(transport)
        await vault.put(source)
        with pytest.raises(VaultError, match="already exists"):
            await vault.get("file", destination, progress=someone_else_writes)

    run(fake_api, scenario)
    assert destination.read_bytes() == b"other"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["file", "restored"]


def test_concurrent_changes_on_one_vault_keep_every_entry_and_its_shards(
    fake_api: FakeBotApi,
    tmp_path: Path,
) -> None:
    old, new, other = (write(tmp_path / name, os.urandom(SHARD)) for name in ("old", "new", "other"))
    restored = tmp_path / "restored"

    async def scenario(transport: TelegramTransport) -> list[Entry]:
        vault = await create(transport)
        await vault.put(old, "x")
        await asyncio.gather(vault.put(new, "x", replace=True), vault.put(other, "y"))
        reopened = await reopen(transport)
        await reopened.get("x", restored)
        return reopened.entries()

    entries = run(fake_api, scenario)
    assert [entry.name for entry in entries] == ["x", "y"]
    assert restored.read_bytes() == new.read_bytes()
    referenced = {shard.message_id for entry in entries for shard in entry.shards}
    assert referenced <= set(fake_api.messages)
    assert len(shard_blobs(fake_api)) == 2


def test_html_gateway_error_is_retried(fake_api: FakeBotApi, tmp_path: Path) -> None:
    source = write(tmp_path / "file", b"data")
    sleep = SleepRecorder()

    async def scenario(transport: TelegramTransport) -> list[Entry]:
        vault = await create(transport)
        fake_api.faults.append(
            Fault("sendDocument", 502, "", html="<html><body>502 Bad Gateway</body></html>"),
        )
        await vault.put(source)
        return (await reopen(transport)).entries()

    assert [entry.name for entry in run(fake_api, scenario, sleep)] == ["file"]
    assert sleep.delays == [2.0]


def test_refused_catalog_write_leaves_catalog_unchanged_and_keeps_new_shards(
    fake_api: FakeBotApi,
    tmp_path: Path,
) -> None:
    source = write(tmp_path / "file", b"data")

    async def scenario(transport: TelegramTransport) -> list[Entry]:
        vault = await create(transport)
        fake_api.faults.append(Fault("editMessageMedia", 403, "Forbidden: bot was blocked by the user"))
        with pytest.raises(TelegramForbiddenError):
            await vault.put(source)
        return (await reopen(transport)).entries()

    assert run(fake_api, scenario) == []
    assert len(shard_blobs(fake_api)) == 1


@pytest.mark.parametrize(
    ("damage", "problem"),
    [
        (lambda own, _foreign: own[:10], "shard 0 is truncated"),
        (lambda _own, foreign: foreign, "shard 0 failed authentication"),
    ],
)
def test_truncated_or_foreign_shard_is_rejected(
    fake_api: FakeBotApi,
    tmp_path: Path,
    damage: Callable[[bytes, bytes], bytes],
    problem: str,
) -> None:
    first = write(tmp_path / "first", os.urandom(100))
    second = write(tmp_path / "second", os.urandom(100))

    async def scenario(transport: TelegramTransport) -> None:
        vault = await create(transport)
        own = (await vault.put(first)).shards[0].message_id
        foreign = (await vault.put(second)).shards[0].message_id
        blobs = {m: fake_api.files[fake_api.messages[m].file_id] for m in (own, foreign)}
        fake_api.set_content(own, damage(blobs[own], blobs[foreign]))
        await vault.get("first", tmp_path / "restored")

    with pytest.raises(IntegrityError, match=problem):
        run(fake_api, scenario)
    assert not (tmp_path / "restored").exists()
