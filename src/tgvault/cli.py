"""Command-line interface: ``tgvault init | put | get | ls | rm | chats``."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING
from urllib.parse import quote

from aiogram.exceptions import AiogramError, ClientDecodeError
from aiohttp import ClientError

from tgvault.config import Settings
from tgvault.errors import VaultError
from tgvault.telegram import TelegramTransport
from tgvault.vault import Vault

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping, Sequence

    from aiogram import Bot
    from aiogram.types import Chat

    from tgvault.vault import ProgressCallback

_ENVIRONMENT_HELP = """\
environment:
  TGVAULT_BOT_TOKEN        bot token from @BotFather (required)
  TGVAULT_CHAT_ID          chat that holds the vault; find it with `tgvault chats`
  TGVAULT_PASSPHRASE       vault passphrase; asked interactively when unset
  TGVAULT_SHARD_SIZE       plaintext bytes per shard, e.g. 19M (default: the largest
                           that still downloads, 20 MiB minus 32 bytes)
  TGVAULT_API_URL          your own Bot API server, e.g. http://127.0.0.1:8081
  TGVAULT_LOCAL_MODE=1     that server runs with --local: shards up to 2000 MB
  TGVAULT_LOCAL_FILES_MAP  SERVER_DIR:LOCAL_DIR if its --dir is mounted elsewhere here
"""
_SIZE_UNITS = ("B", "KiB", "MiB", "GiB", "TiB")
_UNIT_STEP = 1024


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI.

    Args:
        argv: Arguments without the program name; defaults to ``sys.argv[1:]``.

    Returns:
        Exit code: 0 on success, 1 on error, 130 when interrupted.
    """
    args = _parser().parse_args(argv)
    token = ""
    try:
        settings = Settings.from_env(os.environ)
        token = settings.token
        needs_passphrase = args.command != "chats"
        passphrase = _passphrase(os.environ, confirm=args.command == "init") if needs_passphrase else ""
        asyncio.run(_run(args, settings, passphrase))
    except (VaultError, AiogramError, ClientError, OSError) as exc:
        print(f"tgvault: error: {_describe(exc, token)}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("tgvault: interrupted", file=sys.stderr)
        return 130
    return 0


def _describe(exc: Exception, token: str) -> str:
    """Return an error message for the user with the bot token blanked out."""
    if isinstance(exc, ClientDecodeError):
        text = "the Bot API server sent an answer that is not Bot API JSON; check TGVAULT_API_URL"
    else:
        text = str(exc)
    for secret in {token, quote(token, safe="")} - {""}:
        text = text.replace(secret, "<token>")
    return text


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tgvault",
        description=(
            "Encrypted file storage in a Telegram chat. Files are split into shards a bot "
            "can both upload and download back (20 MiB on api.telegram.org)."
        ),
        epilog=_ENVIRONMENT_HELP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    commands.add_parser("init", help="create a vault in the chat and pin its catalog")
    put = commands.add_parser("put", help="upload a file")
    put.add_argument("file", type=Path, help="file to upload")
    put.add_argument("--name", help="name in the vault (default: the file name)")
    put.add_argument("--replace", action="store_true", help="overwrite an entry with the same name")
    get = commands.add_parser("get", help="download a file")
    get.add_argument("name", help="name in the vault")
    get.add_argument(
        "destination",
        nargs="?",
        type=Path,
        help="output file or directory (default: the last part of NAME in the current directory)",
    )
    get.add_argument("--overwrite", action="store_true", help="replace an existing output file")
    commands.add_parser("ls", help="list stored files")
    remove = commands.add_parser("rm", help="remove a file")
    remove.add_argument("name", help="name in the vault")
    commands.add_parser("chats", help="show chats that recently wrote to the bot, with their ids")
    return parser


async def _run(args: argparse.Namespace, settings: Settings, passphrase: str) -> None:
    async with settings.create_bot() as bot:
        if args.command == "chats":
            await _show_chats(bot)
            return
        transport = TelegramTransport(bot, settings.require_chat_id())
        if args.command == "init":
            await Vault.create(transport, passphrase, shard_size=settings.shard_size)
            print("vault created; its catalog is the pinned message: keep it pinned and never delete it")
            return
        vault = await Vault.open(transport, passphrase, shard_size=settings.shard_size)
        await _VAULT_COMMANDS[args.command](vault, args)


async def _list(vault: Vault, _: argparse.Namespace) -> None:
    entries = vault.entries()
    if not entries:
        print("the vault is empty")
        return
    print(f"{'SIZE':>10}  {'SHARDS':>6}  {'CREATED (UTC)':<19}  NAME")
    for entry in entries:
        created = entry.created.removesuffix("+00:00").replace("T", " ")
        print(f"{_format_size(entry.size):>10}  {len(entry.shards):>6}  {created:<19}  {entry.name}")


async def _put(vault: Vault, args: argparse.Namespace) -> None:
    source: Path = args.file
    progress = _progress(f"uploading {source.name}")
    entry = await vault.put(source, args.name, replace=args.replace, progress=progress)
    print(f"stored {entry.name}: {_format_size(entry.size)} in {len(entry.shards)} shard(s)")


async def _get(vault: Vault, args: argparse.Namespace) -> None:
    destination = _destination(args.name, args.destination)
    progress = _progress(f"downloading {args.name}")
    entry = await vault.get(args.name, destination, overwrite=args.overwrite, progress=progress)
    print(f"restored {entry.name} to {destination} ({_format_size(entry.size)}, SHA-256 verified)")


async def _remove(vault: Vault, args: argparse.Namespace) -> None:
    result = await vault.remove(args.name)
    print(f"removed {result.entry.name}")
    if not result.shards_deleted:
        print(
            "tgvault: note: Telegram kept some shard messages (bots can only delete messages "
            "younger than 48 hours); delete them in the chat by hand if needed",
            file=sys.stderr,
        )


_VAULT_COMMANDS: dict[str, Callable[[Vault, argparse.Namespace], Awaitable[None]]] = {
    "ls": _list,
    "put": _put,
    "get": _get,
    "rm": _remove,
}


def _passphrase(env: Mapping[str, str], *, confirm: bool) -> str:
    passphrase = env.get("TGVAULT_PASSPHRASE", "")
    if passphrase:
        return passphrase
    if not sys.stdin.isatty():
        msg = "TGVAULT_PASSPHRASE is not set and there is no terminal to ask for it"
        raise VaultError(msg)
    passphrase = getpass.getpass("Vault passphrase: ")
    if confirm and getpass.getpass("Repeat the passphrase: ") != passphrase:
        msg = "the passphrases do not match"
        raise VaultError(msg)
    return passphrase


def _destination(name: str, given: Path | None) -> Path:
    base = PurePosixPath(name).name or "tgvault-file"
    if given is None:
        return Path(base)
    return given / base if given.is_dir() else given


def _progress(label: str) -> ProgressCallback | None:
    if not sys.stderr.isatty():
        return None

    def report(done: int, total: int) -> None:
        end = "\n" if done == total else ""
        print(f"\r{label}: shard {done}/{total}", end=end, file=sys.stderr, flush=True)

    return report


async def _show_chats(bot: Bot) -> None:
    me = await bot.get_me()
    updates = await bot.get_updates(limit=100, timeout=0)
    chats: dict[int, Chat] = {}
    for update in updates:
        for event in (
            update.message,
            update.edited_message,
            update.channel_post,
            update.edited_channel_post,
            update.my_chat_member,
        ):
            if event is not None:
                chats[event.chat.id] = event.chat
    if not chats:
        print(f"no recent chats: send /start to @{me.username} (or add it to a group), then run this again")
        return
    print(f"{'CHAT ID':>16}  {'TYPE':<10}  NAME")
    for chat in chats.values():
        name = chat.title or (f"@{chat.username}" if chat.username else chat.full_name)
        print(f"{chat.id:>16}  {chat.type:<10}  {name}")


def _format_size(size: int) -> str:
    value = float(size)
    for unit in _SIZE_UNITS[:-1]:
        if value < _UNIT_STEP:
            return f"{size} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= _UNIT_STEP
    return f"{value:.1f} {_SIZE_UNITS[-1]}"
