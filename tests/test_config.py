from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from tgvault.config import DEFAULT_API_URL, Settings, parse_size
from tgvault.errors import VaultError
from tgvault.vault import DEFAULT_SHARD_SIZE

from .fake_bot_api import TOKEN

BASE = {"TGVAULT_BOT_TOKEN": TOKEN}


def test_defaults_target_api_telegram_org_with_largest_downloadable_shard() -> None:
    settings = Settings.from_env({**BASE, "TGVAULT_CHAT_ID": "-1001234"})
    assert settings == Settings(token=TOKEN, chat_id=-1001234)
    assert settings.api_url == DEFAULT_API_URL
    assert settings.shard_size == DEFAULT_SHARD_SIZE
    assert not settings.local_mode


def test_local_server_settings() -> None:
    settings = Settings.from_env(
        {
            **BASE,
            "TGVAULT_CHAT_ID": "@my_vault",
            "TGVAULT_API_URL": "http://127.0.0.1:8081",
            "TGVAULT_LOCAL_MODE": "yes",
            "TGVAULT_LOCAL_FILES_MAP": "/var/lib/telegram-bot-api:/srv/bot-api",
            "TGVAULT_SHARD_SIZE": "1G",
        },
    )
    assert settings.chat_id == "@my_vault"
    assert settings.local_mode
    assert settings.files_map == (Path("/var/lib/telegram-bot-api"), Path("/srv/bot-api"))
    assert settings.shard_size == 1 << 30


@pytest.mark.parametrize(
    ("text", "size"),
    [("1048576", 1048576), ("512K", 512 * 1024), ("19M", 19 << 20), (" 19m ", 19 << 20), ("2G", 2 << 30)],
)
def test_parse_size(text: str, size: int) -> None:
    assert parse_size(text) == size


@pytest.mark.parametrize("text", ["", "0", "0M", "-1", "1.5M", "19MB", "big"])
def test_parse_size_rejects_garbage(text: str) -> None:
    with pytest.raises(VaultError, match="invalid size"):
        parse_size(text)


@pytest.mark.parametrize(
    ("env", "problem"),
    [
        ({}, "TGVAULT_BOT_TOKEN is not set"),
        ({**BASE, "TGVAULT_CHAT_ID": "my chat"}, "TGVAULT_CHAT_ID must be"),
        ({**BASE, "TGVAULT_LOCAL_MODE": "1"}, "needs TGVAULT_API_URL"),
        ({**BASE, "TGVAULT_LOCAL_MODE": "maybe"}, "must be 1 or 0"),
        ({**BASE, "TGVAULT_LOCAL_FILES_MAP": "/a:/b"}, "only applies with TGVAULT_LOCAL_MODE"),
        (
            {
                **BASE,
                "TGVAULT_API_URL": "http://x",
                "TGVAULT_LOCAL_MODE": "1",
                "TGVAULT_LOCAL_FILES_MAP": "/a",
            },
            "must look like",
        ),
        ({**BASE, "TGVAULT_SHARD_SIZE": "lots"}, "invalid size"),
    ],
)
def test_invalid_environment_is_rejected(env: dict[str, str], problem: str) -> None:
    with pytest.raises(VaultError, match=problem):
        Settings.from_env(env)


def test_missing_chat_id_is_reported_with_a_hint() -> None:
    with pytest.raises(VaultError, match="tgvault chats"):
        Settings.from_env(BASE).require_chat_id()


def test_token_never_appears_in_repr() -> None:
    assert TOKEN not in repr(Settings.from_env(BASE))


def test_malformed_token_is_rejected_without_echoing_it() -> None:
    settings = Settings.from_env({"TGVAULT_BOT_TOKEN": "not-a-token"})
    with pytest.raises(VaultError, match="malformed") as caught:
        settings.create_bot()
    assert "not-a-token" not in str(caught.value)


def test_bot_uses_configured_server_and_mode() -> None:
    settings = Settings.from_env(
        {**BASE, "TGVAULT_API_URL": "http://127.0.0.1:8081/", "TGVAULT_LOCAL_MODE": "1"},
    )

    async def build() -> tuple[str, bool]:
        async with settings.create_bot() as bot:
            api = bot.session.api
            return api.api_url(TOKEN, "getMe"), api.is_local

    assert asyncio.run(build()) == (f"http://127.0.0.1:8081/bot{TOKEN}/getMe", True)
