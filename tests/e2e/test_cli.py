"""Commands and error messages of the tgvault binary."""

from __future__ import annotations

import os
import re
import stat
import time
from typing import TYPE_CHECKING

from .conftest import LS_HEADER, Vault, human, ls_names, random_bytes, write_file
from .fake_bot_api import CHAT_ID, TOKEN, Fault

if TYPE_CHECKING:
    from pathlib import Path

MTIME = 1_700_000_000
SIZE = r"\d+(?:\.\d)? (?:B|KiB|MiB|GiB|TiB)"


def ls_row(size: int, name: str, mtime: int = MTIME) -> str:
    return f"{human(size):>10}  {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(mtime))}  {name}"


def sent_documents(vault: Vault) -> int:
    return vault.api.calls.count("sendDocument")


def test_round_trip_of_one_file(vault: Vault) -> None:
    content = random_bytes(100_000)
    source = write_file(vault.work / "photo.bin", content)

    created = vault.ok("init")
    assert (
        created.stdout
        == "vault created; its root is the pinned message: keep it pinned and never delete it\n"
    )
    assert len(vault.api.pinned) == 1

    stored = vault.ok("put", str(source))
    assert re.fullmatch(
        rf"stored 1 file\(s\), 97\.7 KiB: 1 new, 0 replaced, 0 unchanged; uploaded {SIZE} in 1 pack\(s\)\n",
        stored.stdout,
    )

    listing = vault.ok("ls").stdout.splitlines()
    assert listing[:2] == [LS_HEADER, ls_row(len(content), "photo.bin")]
    assert len(listing) == 3
    assert re.fullmatch(rf"1 file\(s\), 97\.7 KiB; vault: 1 pack\(s\), {SIZE} stored", listing[2])

    destination = vault.work / "out"
    destination.mkdir()
    restored = vault.ok("get", "photo.bin", cwd=destination)
    assert restored.stdout == "restored photo.bin to photo.bin (97.7 KiB, verified)\n"
    assert (destination / "photo.bin").read_bytes() == content

    assert vault.ok("rm", "photo.bin").stdout == "removed photo.bin\n"
    assert vault.ok("ls").stdout == "the vault is empty\n"


def test_second_init_is_refused(inited: Vault) -> None:
    assert "already holds a vault" in inited.fail("init").stderr


def test_get_into_directory_and_explicit_destination(inited: Vault) -> None:
    content = random_bytes(5000, 1)
    write_file(inited.work / "a" / "note.txt", content)
    inited.ok("put", str(inited.work / "a" / "note.txt"), "--name", "docs/note.txt")

    target = inited.work / "target"
    target.mkdir()
    result = inited.ok("get", "docs/note.txt", str(target))
    assert result.stdout == f"restored docs/note.txt to {target / 'note.txt'} (4.9 KiB, verified)\n"
    assert (target / "note.txt").read_bytes() == content

    explicit = inited.work / "copy.bin"
    result = inited.ok("get", "docs/note.txt", str(explicit))
    assert result.stdout == f"restored docs/note.txt to {explicit} (4.9 KiB, verified)\n"
    assert explicit.read_bytes() == content


def test_get_keeps_mtime_and_permissions(inited: Vault) -> None:
    source = write_file(inited.work / "script.sh", random_bytes(3000, 2), mtime=1_600_000_123, mode=0o750)
    inited.ok("put", str(source))
    out = inited.work / "out"
    out.mkdir()
    inited.ok("get", "script.sh", cwd=out)
    restored = (out / "script.sh").stat()
    assert int(restored.st_mtime) == 1_600_000_123
    assert stat.S_IMODE(restored.st_mode) == 0o750


def test_get_refuses_to_overwrite_unless_asked(inited: Vault) -> None:
    content = random_bytes(2000, 3)
    inited.ok("put", str(write_file(inited.work / "keep.bin", content)))
    out = inited.work / "out"
    out.mkdir()
    (out / "keep.bin").write_bytes(b"precious")

    assert "already exists; pass --overwrite" in inited.fail("get", "keep.bin", cwd=out).stderr
    assert (out / "keep.bin").read_bytes() == b"precious"

    inited.ok("get", "keep.bin", "--overwrite", cwd=out)
    assert (out / "keep.bin").read_bytes() == content


def test_missing_names_are_reported(inited: Vault) -> None:
    assert inited.fail("get", "nope.bin").stderr == "tgvault: error: 'nope.bin' is not in the vault\n"
    assert inited.fail("rm", "nope.bin").stderr == "tgvault: error: 'nope.bin' is not in the vault\n"


def test_directory_put_and_prefix_get(inited: Vault) -> None:
    tree = inited.work / "tree"
    files: dict[str, bytes] = {}
    for index in range(200):
        relative = f"d{index % 7}/sub{index % 3}/file{index}.dat"
        files[relative] = random_bytes(500 + index, index)
        write_file(tree / relative, files[relative], mtime=MTIME + index * 60)

    before = sent_documents(inited)
    stored = inited.ok("put", str(tree)).stdout
    assert stored.startswith("stored 200 file(s), ")
    assert ": 200 new, 0 replaced, 0 unchanged; uploaded " in stored
    assert sent_documents(inited) - before <= 2

    names = ls_names(inited.ok("ls", "tree/").stdout)
    assert names == sorted(f"tree/{relative}" for relative in files)

    out = inited.work / "out"
    out.mkdir()
    restored = inited.ok("get", "tree/", cwd=out).stdout
    assert re.fullmatch(rf"restored 200 file\(s\) from tree/ to tree \({SIZE}, verified\)\n", restored)
    for relative, content in files.items():
        path = out / "tree" / relative
        assert path.read_bytes() == content
        assert int(path.stat().st_mtime) == MTIME + int(relative.rsplit("file", 1)[1][:-4]) * 60


def test_prefix_get_of_more_files_than_the_descriptor_limit(inited: Vault) -> None:
    tree = inited.work / "many"
    files = {f"f{index:03}.bin": random_bytes(300, index) for index in range(150)}
    for name, content in files.items():
        write_file(tree / name, content)
    inited.ok("put", str(tree))

    inited.ok("get", "many/", str(inited.work / "restored"), fd_limit=48)

    for name, content in files.items():
        assert (inited.work / "restored" / name).read_bytes() == content


def test_put_with_name_prefixes_a_directory(inited: Vault) -> None:
    write_file(inited.work / "src" / "x" / "y.txt", b"y" * 10)
    inited.ok("put", str(inited.work / "src"), "--name", "backup")
    assert ls_names(inited.ok("ls").stdout) == ["backup/x/y.txt"]
    out = inited.work / "out"
    out.mkdir()
    assert inited.ok("get", "backup/", "restored", cwd=out).stdout.startswith(
        "restored 1 file(s) from backup/ to restored ("
    )
    assert (out / "restored" / "x" / "y.txt").read_bytes() == b"y" * 10


def test_name_with_several_paths_is_rejected(inited: Vault) -> None:
    first = write_file(inited.work / "one", b"1")
    second = write_file(inited.work / "two", b"2")
    before = sent_documents(inited)
    assert inited.run("put", str(first), str(second), "--name", "x").returncode in {1, 2}
    assert sent_documents(inited) == before


def test_identical_content_under_a_new_name_is_deduplicated(inited: Vault) -> None:
    content = random_bytes(50_000, 4)
    inited.ok("put", str(write_file(inited.work / "first.bin", content)))
    documents = len(inited.api.messages)

    copy = write_file(inited.work / "second.bin", content)
    stored = inited.ok("put", str(copy)).stdout
    assert stored.endswith("; uploaded 0 B in 0 pack(s)\n")
    assert ": 1 new, 0 replaced, 0 unchanged;" in stored
    assert len(inited.api.messages) == documents


def test_unchanged_file_is_not_read_or_uploaded(inited: Vault) -> None:
    source = write_file(inited.work / "same.bin", random_bytes(20_000, 5))
    inited.ok("put", str(source))
    before = sent_documents(inited)

    stored = inited.ok("put", str(source)).stdout
    assert ": 0 new, 0 replaced, 1 unchanged; uploaded 0 B in 0 pack(s)\n" in stored
    assert sent_documents(inited) == before

    source.chmod(0)  # an unchanged file must not be opened at all
    try:
        assert ": 0 new, 0 replaced, 1 unchanged;" in inited.ok("put", str(source)).stdout
    finally:
        source.chmod(0o644)


def test_changed_file_needs_replace(inited: Vault) -> None:
    source = write_file(inited.work / "doc.bin", random_bytes(10_000, 6))
    inited.ok("put", str(source))
    before = sent_documents(inited)

    updated = random_bytes(12_000, 7)
    write_file(source, updated, mtime=MTIME + 100)
    assert "pass --replace" in inited.fail("put", str(source)).stderr
    assert sent_documents(inited) == before

    stored = inited.ok("put", str(source), "--replace").stdout
    assert ": 0 new, 1 replaced, 0 unchanged;" in stored
    out = inited.work / "out"
    out.mkdir()
    inited.ok("get", "doc.bin", cwd=out)
    assert (out / "doc.bin").read_bytes() == updated


def test_same_size_different_mtime_needs_replace(inited: Vault) -> None:
    source = write_file(inited.work / "doc.bin", random_bytes(10_000, 8))
    inited.ok("put", str(source))
    os.utime(source, (MTIME + 5, MTIME + 5))
    assert "pass --replace" in inited.fail("put", str(source)).stderr


def test_ls_empty_prefix_and_no_match(inited: Vault) -> None:
    assert inited.ok("ls").stdout == "the vault is empty\n"
    write_file(inited.work / "a" / "one.txt", b"1")
    write_file(inited.work / "b" / "two.txt", b"22")
    inited.ok("put", str(inited.work / "a"), str(inited.work / "b"))
    assert inited.ok("ls", "zzz/").stdout == "no files under zzz/\n"
    lines = inited.ok("ls", "a/").stdout.splitlines()
    assert lines[:2] == [LS_HEADER, ls_row(1, "a/one.txt")]
    assert len(lines) == 3


def test_rm_removes_a_prefix(inited: Vault) -> None:
    for name in ("p/one", "p/two", "q/three"):
        inited.ok("put", str(write_file(inited.work / "src", name.encode())), "--name", name)
    result = inited.ok("rm", "p/")
    assert result.stdout.splitlines() == ["removed p/one", "removed p/two"]
    remaining = ls_names(inited.ok("ls").stdout)
    assert remaining == ["q/three"]


def test_rm_several_names(inited: Vault) -> None:
    inited.ok("put", str(write_file(inited.work / "a.bin", b"a")))
    inited.ok("put", str(write_file(inited.work / "b.bin", b"b")))
    assert inited.ok("rm", "a.bin", "b.bin").stdout.splitlines() == ["removed a.bin", "removed b.bin"]


def test_damaged_pack_fails_authentication_and_leaves_nothing(inited: Vault) -> None:
    inited.ok("put", str(write_file(inited.work / "victim.bin", random_bytes(200_000, 9))))
    [(message_id, pack)] = inited.pack_documents()
    middle = len(pack) // 2
    inited.api.set_content(message_id, pack[:middle] + bytes([pack[middle] ^ 0xFF]) + pack[middle + 1 :])

    out = inited.work / "out"
    out.mkdir()
    assert "failed authentication" in inited.fail("get", "victim.bin", cwd=out).stderr
    assert list(out.iterdir()) == []


def test_damaged_pack_in_prefix_restore_leaves_no_partial_files(inited: Vault) -> None:
    write_file(inited.work / "t" / "a.bin", random_bytes(100_000, 10))
    inited.ok("put", str(inited.work / "t"))
    [(message_id, pack)] = inited.pack_documents()
    inited.api.set_content(message_id, pack[:-1] + bytes([pack[-1] ^ 0xFF]))
    out = inited.work / "out"
    out.mkdir()
    assert "failed authentication" in inited.fail("get", "t/", cwd=out).stderr
    assert not list(out.rglob("*.tgvault-part"))
    assert not list(out.rglob("a.bin"))


def test_no_pinned_root_points_at_init(vault: Vault) -> None:
    assert "tgvault init" in vault.fail("ls").stderr


def test_wrong_passphrase(inited: Vault) -> None:
    assert "wrong passphrase" in inited.fail("ls", env={"TGVAULT_PASSPHRASE": "not it"}).stderr


def test_missing_passphrase_without_terminal(inited: Vault) -> None:
    result = inited.fail("ls", env={"TGVAULT_PASSPHRASE": None})
    assert "TGVAULT_PASSPHRASE is not set and there is no terminal to ask for it" in result.stderr


def test_missing_token(vault: Vault) -> None:
    assert "TGVAULT_BOT_TOKEN is not set" in vault.fail("ls", env={"TGVAULT_BOT_TOKEN": None}).stderr


def test_non_json_answer(inited: Vault) -> None:
    inited.api.faults.append(Fault("getChat", 404, "", html="<html>nginx: not found</html>"))
    assert (
        "the Bot API server sent an answer that is not Bot API JSON; check TGVAULT_API_URL"
        in inited.fail("ls").stderr
    )


def test_cloud_pack_size_above_the_limit_is_refused(vault: Vault) -> None:
    result = vault.fail("init", env={"TGVAULT_PACK_SIZE": "21M"})
    assert "20 MiB" in result.stderr


def test_unknown_command_is_a_usage_error(vault: Vault) -> None:
    assert vault.run("frobnicate").returncode == 2
    assert vault.run("get").returncode == 2


def test_chats(vault: Vault) -> None:
    env: dict[str, str | None] = {"TGVAULT_CHAT_ID": None, "TGVAULT_PASSPHRASE": None}
    assert vault.ok("chats", env=env).stdout == (
        "no recent chats: send /start to @vault_bot (or add it to a group), then run this again\n"
    )

    chat = {"id": CHAT_ID, "type": "private", "first_name": "Owner", "username": "owner"}
    vault.api.updates = [
        {"update_id": 1, "message": {"message_id": 5, "date": 0, "chat": chat, "text": "/start"}}
    ]
    lines = vault.ok("chats", env=env).stdout.splitlines()
    assert lines[0] == f"{'CHAT ID':>16}  {'TYPE':<10}  NAME"
    assert lines[1].split() == [str(CHAT_ID), "private", "@owner"]


def test_cache_spares_the_root_download(inited: Vault) -> None:
    inited.ok("put", str(write_file(inited.work / "f.bin", random_bytes(1000, 11))))
    inited.ok("ls")
    inited.api.calls.clear()
    inited.ok("ls")
    assert "getFile" not in inited.api.calls
    assert "getChat" in inited.api.calls


def test_token_never_appears_in_output(inited: Vault) -> None:
    encoded = TOKEN.replace(":", "%3A")
    page = f"<html>The requested URL /bot{TOKEN}/getChat was not found on this server.</html>"
    inited.api.faults.append(Fault("getChat", 404, "", html=page))
    failed = inited.fail("ls")
    assert TOKEN not in failed.stderr + failed.stdout
    assert encoded not in failed.stderr + failed.stdout

    inited.api.faults.append(Fault("getChat", 400, f"Bad Request: echo {TOKEN} and {encoded}"))
    failed = inited.fail("ls")
    assert TOKEN not in failed.stderr + failed.stdout
    assert encoded not in failed.stderr + failed.stdout
    assert "<token>" in failed.stderr


def test_put_of_a_missing_path_fails(inited: Vault) -> None:
    before = sent_documents(inited)
    inited.fail("put", str(inited.work / "missing.bin"))
    assert sent_documents(inited) == before


def test_ls_rows_are_sorted_by_name(inited: Vault, tmp_path: Path) -> None:
    for name in ("b.txt", "a.txt", "c.txt"):
        inited.ok("put", str(write_file(tmp_path / name, name.encode())))
    names = ls_names(inited.ok("ls").stdout)
    assert names == ["a.txt", "b.txt", "c.txt"]
