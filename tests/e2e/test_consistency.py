"""A vault never goes back: the CLI refuses an older root and reports lost concurrent changes."""

from __future__ import annotations

import shutil
from typing import TYPE_CHECKING

from .conftest import ls_names, random_bytes, write_file

if TYPE_CHECKING:
    from pathlib import Path

    from .conftest import Vault

ROOT_NAME = "tgvault-root.bin"


def root_message(vault: Vault) -> tuple[int, bytes]:
    """The id and current bytes of the vault's root document."""
    for message, content in vault.api.documents():
        if message.file_name == ROOT_NAME:
            return message.message_id, content
    raise AssertionError(ROOT_NAME)


def put(vault: Vault, name: str, seed: int, env: dict[str, str | None] | None = None) -> None:
    vault.ok("put", str(write_file(vault.work / name, random_bytes(1000, seed))), env=env)


def test_an_older_root_is_refused_until_the_cache_is_deleted(inited: Vault) -> None:
    put(inited, "a", 1)
    root_id, first = root_message(inited)
    put(inited, "b", 2)
    inited.api.replace_document(root_id, first)

    refused = inited.fail("ls")

    assert "the vault root went back from generation 2 to 1:" in refused.stderr
    assert f"delete {inited.cache}/" in refused.stderr
    shutil.rmtree(inited.cache)
    assert ls_names(inited.ok("ls").stdout) == ["a"]


def test_a_lost_concurrent_change_is_reported_once(inited: Vault, tmp_path: Path) -> None:
    root_id, empty = root_message(inited)
    put(inited, "a", 1)
    # A writer elsewhere that still saw generation 0 commits its own generation 1 over "a".
    inited.api.replace_document(root_id, empty)
    put(inited, "b", 2, env={"TGVAULT_CACHE_DIR": str(tmp_path / "elsewhere")})

    warned = inited.run("ls")

    assert warned.returncode == 0
    assert warned.stderr == (
        "tgvault: warning: the vault root of generation 1 is not the one this computer saw: two tgvault "
        "processes changed the vault at the same time and one change was lost; check `tgvault ls`\n"
    )
    assert ls_names(warned.stdout) == ["b"]
    assert ls_names(inited.ok("ls").stdout) == ["b"]
