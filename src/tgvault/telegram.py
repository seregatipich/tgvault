"""Bot API transport: the handful of calls a vault needs, with retries."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from http import HTTPStatus
from typing import TYPE_CHECKING, override

from aiogram.client.session.aiohttp import AiohttpSession
from aiogram.exceptions import (
    TelegramBadRequest,
    TelegramEntityTooLarge,
    TelegramNetworkError,
    TelegramRetryAfter,
    TelegramServerError,
)
from aiogram.methods import (
    DeleteMessages,
    EditMessageMedia,
    GetChat,
    GetFile,
    PinChatMessage,
    SendDocument,
)
from aiogram.types import InputMediaDocument, Message
from aiohttp import ClientError

from tgvault.errors import VaultError

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Sequence
    from pathlib import Path

    from aiogram import Bot
    from aiogram.methods import Response, TelegramMethod
    from aiogram.types import InputFile

CLOUD_DOCUMENT_LIMIT = 20 * 1024 * 1024
"""Largest document a bot can download from api.telegram.org.

Uploads are accepted up to 50 MB, but getFile refuses anything above 20 MiB
(``MAX_DOWNLOAD_FILE_SIZE`` in telegram-bot-api), so a bigger shard could be
stored but never read back by the bot.
"""
LOCAL_DOCUMENT_LIMIT = 2000 * 1000 * 1000
"""Upload limit of a Bot API server started with ``--local`` ("2000 MB", taken in
decimal megabytes to stay on the safe side); such a server has no download limit.
"""
BASE_TIMEOUT = 60
"""Seconds allowed for a request that carries no file."""
MIN_THROUGHPUT = 256 * 1024
"""Bytes per second assumed when sizing the timeout of a file transfer."""
DELETE_BATCH = 100
"""deleteMessages accepts at most 100 ids per call."""
MAX_BACKOFF = 30.0
"""Longest pause, in seconds, between retries of a failed request."""


@dataclass(frozen=True)
class StoredDocument:
    """A document message in the vault chat.

    Attributes:
        message_id: Id of the message.
        file_id: Telegram file_id of the document; only this bot can use it.
        size: Document size in bytes as reported by Telegram, 0 if unknown.
        file_name: Document file name, empty if unknown.
    """

    message_id: int
    file_id: str
    size: int
    file_name: str


class BotApiSession(AiohttpSession):
    """aiogram HTTP session that reports non-JSON 5xx answers as Telegram server errors.

    A proxy or gateway in front of the Bot API (nginx answering 502 with an HTML
    page, for example) makes aiogram raise ``ClientDecodeError``, which is not a
    ``TelegramAPIError`` and would not be retried. This session turns such answers
    into ``TelegramServerError`` so ``TelegramTransport`` retries them. Pass it to
    the bot that backs a transport: ``Bot(token, session=BotApiSession())``.
    """

    @override
    def check_response[T](
        self,
        bot: Bot,
        method: TelegramMethod[T],
        status_code: int,
        content: str,
    ) -> Response[T]:
        """Validate an HTTP answer; see ``aiogram.client.session.base.BaseSession.check_response``.

        Raises:
            TelegramServerError: A 5xx answer whose body is not JSON.
        """
        if status_code >= HTTPStatus.INTERNAL_SERVER_ERROR and not _is_json(content):
            raise TelegramServerError(method=method, message=f"HTTP {status_code} without a Bot API body")
        return super().check_response(bot, method, status_code, content)


def transfer_timeout(size: int) -> int:
    """Return the timeout for a request that moves a file.

    Args:
        size: File size in bytes.

    Returns:
        Seconds: ``BASE_TIMEOUT`` plus the time ``size`` takes at ``MIN_THROUGHPUT``.
    """
    return BASE_TIMEOUT + size // MIN_THROUGHPUT


class TelegramTransport:
    """Moves documents in and out of one Telegram chat through the Bot API.

    Rate limits (HTTP 429) are retried after the delay Telegram asks for; network
    errors and 5xx answers are retried with exponential backoff. Other API errors
    are raised as the corresponding ``aiogram.exceptions.TelegramAPIError``. Give
    the bot a ``BotApiSession`` so that 5xx pages from proxies are retried too.

    A request that times out may still have reached Telegram, so a retried upload
    can leave an extra, unreferenced copy of a shard in the chat.
    """

    def __init__(
        self,
        bot: Bot,
        chat_id: int | str,
        *,
        attempts: int = 6,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        """Bind the transport to a chat.

        Args:
            bot: aiogram bot; its session decides between api.telegram.org and a
                local Bot API server. The caller owns it and closes it.
            chat_id: Chat that holds the vault: a numeric id or ``@channel_username``.
            attempts: Attempts per request, including the first one.
            sleep: Coroutine that waits between attempts.

        Raises:
            ValueError: ``attempts`` is below 1.
        """
        if attempts < 1:
            msg = "attempts must be at least 1"
            raise ValueError(msg)
        self.bot = bot
        self.chat_id = chat_id
        self._attempts = attempts
        self._sleep = sleep

    @property
    def document_limit(self) -> int:
        """Largest document, in bytes, this server lets the bot both upload and download."""
        return LOCAL_DOCUMENT_LIMIT if self.bot.session.api.is_local else CLOUD_DOCUMENT_LIMIT

    async def send_document(
        self,
        document: InputFile,
        size: int,
        caption: str | None = None,
    ) -> StoredDocument:
        """Post a file as a silent document message.

        Args:
            document: File to upload.
            size: Its size in bytes, used for the timeout.
            caption: Optional message caption.

        Returns:
            The posted document.

        Raises:
            aiogram.exceptions.TelegramAPIError: Telegram rejected the request or it kept failing.
        """
        method = SendDocument(
            chat_id=self.chat_id,
            document=document,
            caption=caption,
            disable_notification=True,
            disable_content_type_detection=True,
        )
        return _stored(await self._call(method, transfer_timeout(size)))

    async def replace_document(
        self,
        message_id: int,
        document: InputFile,
        size: int,
        caption: str | None = None,
    ) -> StoredDocument:
        """Swap the file of an existing document message, keeping its id and pin.

        Args:
            message_id: Message to edit.
            document: New file.
            size: Its size in bytes, used for the timeout.
            caption: New caption.

        Returns:
            The edited document.

        Raises:
            VaultError: Telegram answered without the edited message.
            aiogram.exceptions.TelegramAPIError: Telegram rejected the request or it kept failing.
        """
        media = InputMediaDocument(
            media=document,
            caption=caption,
            disable_content_type_detection=True,
        )
        method = EditMessageMedia(chat_id=self.chat_id, message_id=message_id, media=media)
        result = await self._call(method, transfer_timeout(size))
        if not isinstance(result, Message):
            msg = "editMessageMedia did not return the edited message"
            raise VaultError(msg)
        return _stored(result)

    async def download(self, file_id: str, size: int, destination: Path) -> None:
        """Download a document; a failed transfer is retried from the start.

        Args:
            file_id: Document to fetch.
            size: Expected size in bytes, used for the timeout.
            destination: File to create or overwrite.

        Raises:
            VaultError: Telegram returned no file path.
            aiogram.exceptions.TelegramBadRequest: The file is unknown or too big for this
                server (over 20 MiB on api.telegram.org).
            aiohttp.ClientError: The transfer kept failing.
            OSError: The transfer kept timing out, or in local mode the server's file is not
                readable from this machine (see ``TGVAULT_LOCAL_FILES_MAP``).
        """
        attempt = 1
        while True:
            file = await self._call(GetFile(file_id=file_id), BASE_TIMEOUT)
            if file.file_path is None:
                msg = f"Telegram returned no download path for file {file_id}"
                raise VaultError(msg)
            try:
                await self.bot.download_file(file.file_path, destination, timeout=transfer_timeout(size))
            except (ClientError, TimeoutError):
                if attempt >= self._attempts:
                    raise
            else:
                return
            await self._sleep(_backoff(attempt))
            attempt += 1

    async def pinned_document(self) -> StoredDocument | None:
        """Return the most recently pinned message of the chat if it is a document.

        Returns:
            The pinned document, or None if nothing is pinned or the pin is not a document.

        Raises:
            aiogram.exceptions.TelegramAPIError: Telegram rejected the request or it kept failing.
        """
        chat = await self._call(GetChat(chat_id=self.chat_id), BASE_TIMEOUT)
        message = chat.pinned_message
        if message is None or message.document is None:
            return None
        return _stored(message)

    async def pin(self, message_id: int) -> None:
        """Pin a message silently.

        Args:
            message_id: Message to pin.

        Raises:
            aiogram.exceptions.TelegramAPIError: Telegram rejected the request, e.g. the bot
                lacks the right to pin in a group or channel.
        """
        method = PinChatMessage(
            chat_id=self.chat_id,
            message_id=message_id,
            disable_notification=True,
        )
        await self._call(method, BASE_TIMEOUT)

    async def delete(self, message_ids: Sequence[int]) -> bool:
        """Delete messages, ``DELETE_BATCH`` per request.

        Args:
            message_ids: Messages to delete; ids that no longer exist are skipped.

        Returns:
            True if Telegram accepted every batch. Bots can't delete messages older
            than 48 hours, so False is expected for old messages, which stay in the chat.

        Raises:
            aiogram.exceptions.TelegramAPIError: A request failed for another reason.
        """
        complete = True
        for start in range(0, len(message_ids), DELETE_BATCH):
            batch = list(message_ids[start : start + DELETE_BATCH])
            try:
                await self._call(DeleteMessages(chat_id=self.chat_id, message_ids=batch), BASE_TIMEOUT)
            except TelegramBadRequest:
                complete = False
        return complete

    async def _call[T](self, method: TelegramMethod[T], request_timeout: int) -> T:
        attempt = 1
        while True:
            try:
                return await self.bot(method, request_timeout=request_timeout)
            except TelegramEntityTooLarge:
                raise
            except TelegramRetryAfter as exc:
                if attempt >= self._attempts:
                    raise
                delay = float(exc.retry_after)
            except (TelegramNetworkError, TelegramServerError):
                if attempt >= self._attempts:
                    raise
                delay = _backoff(attempt)
            await self._sleep(delay)
            attempt += 1


def _stored(message: Message) -> StoredDocument:
    document = message.document
    if document is None:
        msg = "Telegram returned a message without a document"
        raise VaultError(msg)
    return StoredDocument(
        message_id=message.message_id,
        file_id=document.file_id,
        size=document.file_size or 0,
        file_name=document.file_name or "",
    )


def _is_json(content: str) -> bool:
    try:
        json.loads(content)
    except ValueError:
        return False
    return True


def _backoff(attempt: int) -> float:
    return min(2.0**attempt, MAX_BACKOFF)
