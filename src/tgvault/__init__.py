"""tgvault: encrypted file storage in a Telegram chat, sharded to fit Bot API limits.

Library use from an aiogram bot::

    bot = Bot(token, session=BotApiSession())
    transport = TelegramTransport(bot, chat_id)
    vault = await Vault.open(transport, passphrase)
    await vault.put(Path("backup.sql.gz"), "backups/2026-12-05.sql.gz")
"""

from tgvault.catalog import Entry, Shard
from tgvault.errors import IntegrityError, VaultError
from tgvault.telegram import CLOUD_DOCUMENT_LIMIT, LOCAL_DOCUMENT_LIMIT, BotApiSession, TelegramTransport
from tgvault.vault import DEFAULT_SHARD_SIZE, RemoveResult, Vault

__all__ = [
    "CLOUD_DOCUMENT_LIMIT",
    "DEFAULT_SHARD_SIZE",
    "LOCAL_DOCUMENT_LIMIT",
    "BotApiSession",
    "Entry",
    "IntegrityError",
    "RemoveResult",
    "Shard",
    "TelegramTransport",
    "Vault",
    "VaultError",
]
