from __future__ import annotations

import io
import os
import sys
from typing import TYPE_CHECKING

import pytest

from tgvault import cli

from .fake_bot_api import CHAT_ID, PASSPHRASE, TOKEN, FakeBotApi, Fault, env_for

if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture
def cli_api(fake_api: FakeBotApi, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> FakeBotApi:
    """Point the CLI at the fake server with a fixed passphrase and 64 KiB shards."""
    for name in [name for name in os.environ if name.startswith("TGVAULT_")]:
        monkeypatch.delenv(name)
    for name, value in env_for(fake_api, TGVAULT_PASSPHRASE=PASSPHRASE, TGVAULT_SHARD_SIZE="64K").items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(sys, "stdin", io.StringIO())
    monkeypatch.chdir(tmp_path)
    return fake_api


@pytest.mark.usefixtures("cli_api")
def test_init_put_ls_get_rm(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    data = os.urandom(150 * 1024)
    (tmp_path / "backup.tar").write_bytes(data)
    (tmp_path / "out").mkdir()

    assert cli.main(["init"]) == 0
    assert cli.main(["put", "backup.tar", "--name", "backups/backup.tar"]) == 0
    assert cli.main(["ls"]) == 0
    assert cli.main(["get", "backups/backup.tar", "out"]) == 0
    assert cli.main(["rm", "backups/backup.tar"]) == 0
    assert cli.main(["ls"]) == 0

    assert (tmp_path / "out" / "backup.tar").read_bytes() == data
    lines = capsys.readouterr().out.splitlines()
    assert lines[0].startswith("vault created")
    assert lines[1] == "stored backups/backup.tar: 150.0 KiB in 3 shard(s)"
    assert lines[2].split() == ["SIZE", "SHARDS", "CREATED", "(UTC)", "NAME"]
    size, unit, shards, _day, _time, name = lines[3].split()
    assert (size, unit, shards, name) == ("150.0", "KiB", "3", "backups/backup.tar")
    assert lines[4] == "restored backups/backup.tar to out/backup.tar (150.0 KiB, SHA-256 verified)"
    assert lines[5:] == ["removed backups/backup.tar", "the vault is empty"]


@pytest.mark.usefixtures("cli_api")
def test_errors_exit_with_1_and_a_message(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "file").write_bytes(b"data")
    assert cli.main(["ls"]) == 1
    assert "tgvault init" in capsys.readouterr().err

    assert cli.main(["init"]) == 0
    assert cli.main(["init"]) == 1
    assert "already holds a vault" in capsys.readouterr().err

    assert cli.main(["get", "missing"]) == 1
    assert "'missing' is not in the vault" in capsys.readouterr().err

    assert cli.main(["put", "file"]) == 0
    assert cli.main(["get", "file"]) == 1
    assert "file already exists" in capsys.readouterr().err
    assert cli.main(["get", "file", "--overwrite"]) == 0


@pytest.mark.usefixtures("cli_api")
def test_wrong_passphrase_exits_with_1(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["init"]) == 0
    monkeypatch.setenv("TGVAULT_PASSPHRASE", "something else")
    assert cli.main(["ls"]) == 1
    assert "wrong passphrase" in capsys.readouterr().err


@pytest.mark.usefixtures("cli_api")
def test_missing_passphrase_without_terminal(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("TGVAULT_PASSPHRASE")
    assert cli.main(["ls"]) == 1
    assert "TGVAULT_PASSPHRASE is not set" in capsys.readouterr().err


def test_missing_token(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    for name in [name for name in os.environ if name.startswith("TGVAULT_")]:
        monkeypatch.delenv(name)
    assert cli.main(["ls"]) == 1
    assert "TGVAULT_BOT_TOKEN is not set" in capsys.readouterr().err


def test_chats_lists_recent_chats_without_chat_id_or_passphrase(
    cli_api: FakeBotApi,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("TGVAULT_CHAT_ID")
    monkeypatch.delenv("TGVAULT_PASSPHRASE")
    assert cli.main(["chats"]) == 0
    assert "send /start to @vault_bot" in capsys.readouterr().out

    chat = {"id": CHAT_ID, "type": "private", "first_name": "Owner", "username": "owner"}
    cli_api.updates = [
        {"update_id": 1, "message": {"message_id": 5, "date": 0, "chat": chat, "text": "/start"}}
    ]
    assert cli.main(["chats"]) == 0
    assert capsys.readouterr().out.splitlines()[1].split() == [str(CHAT_ID), "private", "@owner"]


def test_errors_never_show_the_bot_token(cli_api: FakeBotApi, capsys: pytest.CaptureFixture[str]) -> None:
    page = f"<html>The requested URL /bot{TOKEN}/getChat was not found on this server.</html>"
    cli_api.faults.append(Fault("getChat", 404, "", html=page))
    assert cli.main(["ls"]) == 1
    err = capsys.readouterr().err
    assert "not Bot API JSON; check TGVAULT_API_URL" in err
    assert TOKEN not in err

    cli_api.faults.append(Fault("getChat", 400, f"Bad Request: echo {TOKEN} and {TOKEN.replace(':', '%3A')}"))
    assert cli.main(["ls"]) == 1
    err = capsys.readouterr().err
    assert "echo <token> and <token>" in err
    assert TOKEN.split(":")[1] not in err
