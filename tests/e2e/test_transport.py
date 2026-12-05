"""Pack sizes, local mode, Range downloads, retries and upload concurrency."""

from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING

import pytest

from .conftest import random_bytes, write_file
from .fake_bot_api import CLOUD_DOWNLOAD_LIMIT, Fault

if TYPE_CHECKING:
    from .conftest import Vault

MIB = 1024 * 1024


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def get_back(vault: Vault, name: str) -> bytes:
    out = vault.work / "out"
    out.mkdir(exist_ok=True)
    target = out / name.rsplit("/", 1)[-1]
    target.unlink(missing_ok=True)
    vault.ok("get", name, str(target))
    return target.read_bytes()


@pytest.mark.slow
def test_large_file_in_cloud_mode_is_split_into_small_packs(inited: Vault) -> None:
    content = random_bytes(45 * MIB, 1)
    inited.ok("put", str(write_file(inited.work / "big.bin", content)))

    documents = inited.api.documents()
    assert max(len(data) for _, data in documents) <= CLOUD_DOWNLOAD_LIMIT == 20_971_520
    assert len(inited.pack_documents()) >= 3
    assert digest(get_back(inited, "big.bin")) == digest(content)


@pytest.mark.slow
def test_local_mode_allows_packs_over_20_mib(local_vault: Vault) -> None:
    local_vault.ok("init")
    content = random_bytes(40 * MIB, 2)
    env: dict[str, str | None] = {"TGVAULT_PACK_SIZE": "30M"}
    local_vault.ok("put", str(write_file(local_vault.work / "big.bin", content)), env=env)

    assert max(len(data) for _, data in local_vault.pack_documents()) > CLOUD_DOWNLOAD_LIMIT
    assert digest(get_back(local_vault, "big.bin")) == digest(content)
    assert local_vault.api.downloaded_bytes == 0  # local mode reads files from disk, not over HTTP


def test_one_small_file_is_fetched_with_range_requests(inited: Vault) -> None:
    tree = inited.work / "tree"
    big = random_bytes(8 * MIB, 3)
    small = random_bytes(4096, 4)
    write_file(tree / "a-big.bin", big)
    write_file(tree / "z-small.bin", small)
    inited.ok("put", str(tree))
    [(_, pack)] = inited.pack_documents()

    inited.api.range_requests = 0
    inited.api.downloaded_bytes = 0
    assert get_back(inited, "tree/z-small.bin") == small
    assert inited.api.range_requests >= 1
    assert inited.api.downloaded_bytes < len(pack) // 4


def test_html_502_on_upload_is_retried(inited: Vault) -> None:
    content = random_bytes(30_000, 5)
    inited.api.faults.append(Fault("sendDocument", 502, "", html="<html>502 Bad Gateway</html>"))
    inited.ok("put", str(write_file(inited.work / "f.bin", content)))
    assert inited.api.faults == []
    assert get_back(inited, "f.bin") == content


def test_429_on_upload_is_retried_after_the_given_delay(inited: Vault) -> None:
    content = random_bytes(30_000, 6)
    inited.api.faults.append(Fault("sendDocument", 429, "Too Many Requests: retry after 1", retry_after=1))
    inited.ok("put", str(write_file(inited.work / "f.bin", content)))
    assert inited.api.faults == []
    assert get_back(inited, "f.bin") == content


def test_json_5xx_is_retried(inited: Vault) -> None:
    inited.api.faults.append(Fault("getChat", 500, "Internal Server Error"))
    assert inited.ok("ls").stdout == "the vault is empty\n"
    assert inited.api.faults == []


def test_download_502_is_retried(inited: Vault) -> None:
    content = random_bytes(30_000, 7)
    inited.ok("put", str(write_file(inited.work / "f.bin", content)))
    inited.api.download_faults = 1
    assert get_back(inited, "f.bin") == content
    assert inited.api.download_faults == 0


@pytest.mark.slow
def test_uploads_run_in_parallel(inited: Vault) -> None:
    content = random_bytes(60 * MIB, 8)
    inited.api.upload_delay = 0.5
    env: dict[str, str | None] = {"TGVAULT_UPLOADS": "4", "TGVAULT_PACK_SIZE": "5M"}
    inited.ok("put", str(write_file(inited.work / "big.bin", content)), env=env)
    assert inited.api.max_in_flight >= 2
    assert len(inited.pack_documents()) >= 12
    assert digest(get_back(inited, "big.bin")) == digest(content)


def test_single_upload_slot_never_overlaps(inited: Vault) -> None:
    content = random_bytes(12 * MIB, 9)
    inited.api.upload_delay = 0.2
    # The smallest pack that holds the largest chunk (4 MiB) gives several packs to upload.
    env: dict[str, str | None] = {"TGVAULT_UPLOADS": "1", "TGVAULT_PACK_SIZE": "5M"}
    inited.ok("put", str(write_file(inited.work / "big.bin", content)), env=env)
    assert len(inited.pack_documents()) >= 3
    assert inited.api.max_in_flight == 1
