"""CLI settings read from ``TGVAULT_*`` environment variables."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from aiogram import Bot
from aiogram.client.telegram import (
    BareFilesPathWrapper,
    FilesPathWrapper,
    SimpleFilesPathWrapper,
    TelegramAPIServer,
)
from aiogram.utils.token import TokenValidationError, validate_token

from tgvault.errors import VaultError
from tgvault.telegram import BotApiSession
from tgvault.vault import DEFAULT_SHARD_SIZE

if TYPE_CHECKING:
    from collections.abc import Mapping

DEFAULT_API_URL = "https://api.telegram.org"
_SIZE = re.compile(r"(\d+)([KMG]?)", re.IGNORECASE)
_SIZE_UNITS = {"": 1, "K": 1 << 10, "M": 1 << 20, "G": 1 << 30}
_FLAGS = {
    "1": True,
    "true": True,
    "yes": True,
    "on": True,
    "0": False,
    "false": False,
    "no": False,
    "off": False,
}


@dataclass(frozen=True)
class Settings:
    """Configuration of the tgvault CLI.

    Attributes:
        token: Bot token from @BotFather (``TGVAULT_BOT_TOKEN``); hidden from ``repr``.
        chat_id: Chat that holds the vault (``TGVAULT_CHAT_ID``): a numeric id or
            ``@channel_username``; None if unset.
        api_url: Bot API base URL (``TGVAULT_API_URL``).
        local_mode: The server at ``api_url`` runs with ``--local``
            (``TGVAULT_LOCAL_MODE=1``): documents up to 2000 MB, files read from its directory.
        files_map: ``(server dir, local dir)`` when that directory is mounted at another
            path on this machine (``TGVAULT_LOCAL_FILES_MAP=SERVER_DIR:LOCAL_DIR``).
        shard_size: Plaintext bytes per shard (``TGVAULT_SHARD_SIZE``, e.g. ``19M`` or ``1G``).
    """

    token: str = field(repr=False)
    chat_id: int | str | None = None
    api_url: str = DEFAULT_API_URL
    local_mode: bool = False
    files_map: tuple[Path, Path] | None = None
    shard_size: int = DEFAULT_SHARD_SIZE

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Settings:
        """Read settings from environment variables.

        Args:
            env: Environment, usually ``os.environ``.

        Returns:
            The settings.

        Raises:
            VaultError: A variable is missing or malformed.
        """
        token = env.get("TGVAULT_BOT_TOKEN", "").strip()
        if not token:
            msg = "TGVAULT_BOT_TOKEN is not set: create a bot with @BotFather and export its token"
            raise VaultError(msg)
        api_url = env.get("TGVAULT_API_URL", "").strip() or DEFAULT_API_URL
        local_mode = _parse_flag(env.get("TGVAULT_LOCAL_MODE", ""))
        if local_mode and api_url == DEFAULT_API_URL:
            msg = "TGVAULT_LOCAL_MODE needs TGVAULT_API_URL pointing at your own Bot API server"
            raise VaultError(msg)
        files_map_text = env.get("TGVAULT_LOCAL_FILES_MAP", "").strip()
        if files_map_text and not local_mode:
            msg = "TGVAULT_LOCAL_FILES_MAP only applies with TGVAULT_LOCAL_MODE=1"
            raise VaultError(msg)
        chat_text = env.get("TGVAULT_CHAT_ID", "").strip()
        size_text = env.get("TGVAULT_SHARD_SIZE", "").strip()
        return cls(
            token=token,
            chat_id=_parse_chat_id(chat_text) if chat_text else None,
            api_url=api_url,
            local_mode=local_mode,
            files_map=_parse_files_map(files_map_text) if files_map_text else None,
            shard_size=parse_size(size_text) if size_text else DEFAULT_SHARD_SIZE,
        )

    def require_chat_id(self) -> int | str:
        """Return the vault chat.

        Returns:
            ``chat_id``.

        Raises:
            VaultError: ``TGVAULT_CHAT_ID`` is not set.
        """
        if self.chat_id is None:
            msg = "TGVAULT_CHAT_ID is not set: send /start to the bot, then run `tgvault chats`"
            raise VaultError(msg)
        return self.chat_id

    def create_bot(self) -> Bot:
        """Create the aiogram bot; close it with ``async with`` or ``await bot.session.close()``.

        Returns:
            A bot talking to ``api_url``.

        Raises:
            VaultError: The token is malformed.
        """
        try:
            validate_token(self.token)
        except TokenValidationError:
            msg = "TGVAULT_BOT_TOKEN is malformed: expected <digits>:<secret> from @BotFather"
            raise VaultError(msg) from None
        wrapper: FilesPathWrapper = (
            SimpleFilesPathWrapper(*self.files_map) if self.files_map else BareFilesPathWrapper()
        )
        api = TelegramAPIServer.from_base(
            self.api_url,
            is_local=self.local_mode,
            wrap_local_file=wrapper,
        )
        return Bot(self.token, session=BotApiSession(api=api))


def parse_size(text: str) -> int:
    """Parse a byte count with an optional binary unit.

    Args:
        text: ``1048576``, ``512K``, ``19M`` or ``1G`` (case-insensitive; K = 1024).

    Returns:
        The number of bytes, at least 1.

    Raises:
        VaultError: The text is not a positive size.
    """
    match = _SIZE.fullmatch(text.strip())
    size = int(match[1]) * _SIZE_UNITS[match[2].upper()] if match else 0
    if size <= 0:
        msg = f"invalid size {text!r}: use bytes or a K/M/G suffix, e.g. 19M"
        raise VaultError(msg)
    return size


def _parse_flag(text: str) -> bool:
    value = _FLAGS.get(text.strip().lower() or "0")
    if value is None:
        msg = f"TGVAULT_LOCAL_MODE must be 1 or 0, not {text!r}"
        raise VaultError(msg)
    return value


def _parse_chat_id(text: str) -> int | str:
    if re.fullmatch(r"-?\d+", text):
        return int(text)
    if re.fullmatch(r"@\w{4,}", text):
        return text
    msg = f"TGVAULT_CHAT_ID must be a numeric chat id or @channel_username, not {text!r}"
    raise VaultError(msg)


def _parse_files_map(text: str) -> tuple[Path, Path]:
    server, _, local = text.partition(":")
    if not (Path(server).is_absolute() and Path(local).is_absolute()):
        msg = "TGVAULT_LOCAL_FILES_MAP must look like /server/dir:/local/dir"
        raise VaultError(msg)
    return Path(server), Path(local)
