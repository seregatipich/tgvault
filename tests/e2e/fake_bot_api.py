"""In-process stand-in for the Telegram Bot API, used by the tests.

It implements the methods tgvault calls and reproduces the behaviour the vault
relies on: the 50 MB upload and 20 MiB getFile limits of api.telegram.org,
absolute file paths of a ``--local`` server, ``pinned_message`` in getChat,
HTTP Range downloads, Telegram's JSON error replies and the bare 400 that the
nginx in front of it gives a multipart body without parts. It runs on its own
event-loop thread, so tests can inspect it while the tgvault binary talks to it.
A request whose client hangs up is dropped: an upload cut short never becomes
a message and leaves no file open.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import re
import threading
import time
from collections import Counter
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from aiohttp import BodyPartReader, web

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping
    from pathlib import Path

TOKEN = "123456:TEST-token"
CHAT_ID = 777
PASSPHRASE = "correct horse battery staple"
CLOUD_UPLOAD_LIMIT = 50 * 1024 * 1024
CLOUD_DOWNLOAD_LIMIT = 20 * 1024 * 1024
LOCAL_UPLOAD_LIMIT = 2000 * 1024 * 1024

_BOT_FLAGS = (
    "can_join_groups",
    "can_read_all_group_messages",
    "supports_guest_queries",
    "supports_inline_queries",
    "needs_inline_query_location",
    "can_connect_to_business",
    "has_main_web_app",
    "has_topics_enabled",
    "allows_users_to_create_topics",
    "has_topic_sidebar",
    "can_manage_bots",
    "supports_join_request_queries",
)
BOT_INFO = {"id": 4242, "is_bot": True, "first_name": "Vault", "username": "vault_bot"} | dict.fromkeys(
    _BOT_FLAGS,
    False,
)

_RANGE = re.compile(r"bytes=(?P<first>\d+)-(?P<last>\d*)")
_CHUNK = 1 << 16

type Form = Mapping[str, Any]


@dataclass
class FakeMessage:
    message_id: int
    file_id: str
    file_name: str
    caption: str | None
    date: int


@dataclass(frozen=True)
class Upload:
    """A file sent in a request's form, read into memory."""

    filename: str
    content: bytes


@dataclass(frozen=True)
class Fault:
    """Canned error answered to the next call of ``method``.

    Telegram answers with JSON; ``html`` replaces that with a raw page, the way a
    proxy in front of the Bot API answers.
    """

    method: str
    status: int
    description: str
    retry_after: int | None = None
    html: str | None = None


class _ReplyError(Exception):
    def __init__(self, response: web.Response) -> None:
        super().__init__(response.status)
        self.response = response


class FakeBotApi:
    """Bot API emulation holding one private chat; inspect and tweak its state in tests."""

    def __init__(
        self,
        *,
        local_dir: Path | None = None,
        server_dir: Path | None = None,
    ) -> None:
        self.local_dir = local_dir
        self.server_dir = server_dir or local_dir
        self.messages: dict[int, FakeMessage] = {}
        self.files: dict[str, bytes] = {}
        self.pinned: set[int] = set()
        self.undeletable: set[int] = set()
        self.faults: list[Fault] = []
        self.download_faults = 0
        self.calls: list[str] = []
        self.upload_delay = 0.0
        self.in_flight = 0
        self.max_in_flight = 0
        # Calls of a method, or "download" for file downloads, that still go through; once a
        # name has used them up, its requests hang until their client hangs up.
        self.passes: dict[str, int] = {}
        self.hanging: Counter[str] = Counter()
        self.range_requests = 0
        self.downloaded_bytes = 0
        self.uploaded_bytes = 0
        # Requests that ended without an answer: their client hung up, or they could not be read.
        self.dropped = 0
        self.updates: list[dict[str, Any]] = []
        self.base_url = ""
        self._message_ids = itertools.count(1)
        self._file_ids = itertools.count(1)
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._runner: web.AppRunner | None = None
        self._handlers: dict[str, Callable[[Form], web.Response]] = {
            "sendDocument": self._send_document,
            "editMessageMedia": self._edit_message_media,
            "getFile": self._get_file,
            "getChat": self._get_chat,
            "pinChatMessage": self._pin_chat_message,
            "deleteMessages": self._delete_messages,
            "getUpdates": lambda _: _ok(self.updates),
            "getMe": lambda _: _ok(BOT_INFO),
        }

    def start(self) -> None:
        self._thread.start()
        self.base_url = asyncio.run_coroutine_threadsafe(self._serve(), self._loop).result(timeout=10)

    def stop(self) -> None:
        if self._runner is not None:
            asyncio.run_coroutine_threadsafe(self._runner.cleanup(), self._loop).result(timeout=10)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=10)
        self._loop.close()

    def documents(self) -> list[tuple[FakeMessage, bytes]]:
        """Messages in the chat, oldest first, with the bytes of their documents."""
        return [(message, self.files[message.file_id]) for _, message in sorted(self.messages.items())]

    def post_document(self, file_name: str, content: bytes, *, pin: bool = False) -> int:
        """Add a document as if the user posted (and maybe pinned) it."""
        message = self._new_message(file_name, content, None)
        if pin:
            self.pinned.add(message.message_id)
        return message.message_id

    def set_content(self, message_id: int, content: bytes) -> None:
        """Replace the bytes behind a message's document, as corruption would."""
        self.files[self.messages[message_id].file_id] = content

    def replace_document(self, message_id: int, content: bytes) -> None:
        """Give a message's document new bytes under a new file id, as an edit by another client would."""
        self.messages[message_id].file_id = self._new_file(content)

    async def _serve(self) -> str:
        app = web.Application(client_max_size=LOCAL_UPLOAD_LIMIT + (1 << 20))
        app.router.add_post("/bot{token}/{method}", self._api)
        app.router.add_get("/file/bot{token}/{path:.+}", self._download)
        self._runner = web.AppRunner(app, handler_cancellation=True)
        await self._runner.setup()
        site = web.TCPSite(self._runner, "127.0.0.1", 0)
        await site.start()
        host, port = self._runner.addresses[0][:2]
        return f"http://{host}:{port}"

    async def _api(self, request: web.Request) -> web.Response:
        method = request.match_info["method"]
        self.calls.append(method)
        try:
            form = await self._read_form(request)
            if request.content_type == "multipart/form-data" and not form:
                return web.Response(status=400)
            self._admit(request.match_info["token"], method, form)
            await self._gate(method)
            if method == "sendDocument":
                self.in_flight += 1
                self.max_in_flight = max(self.max_in_flight, self.in_flight)
                try:
                    await asyncio.sleep(self.upload_delay)
                finally:
                    self.in_flight -= 1
            return self._handlers.get(method, _unknown_method)(form)
        except _ReplyError as reply:
            return reply.response
        except BaseException:
            self.dropped += 1
            raise

    async def _read_form(self, request: web.Request) -> Form:
        """The request's fields, with each file read into memory as an ``Upload``.

        ``request.post()`` would spool files to temporary files, and it leaves them open when the
        client hangs up in the middle of a body, as tgvault does when a signal stops a transfer.
        """
        if request.content_type != "multipart/form-data":
            return await request.post()
        form: dict[str, Any] = {}
        reader = await request.multipart()
        while (part := await reader.next()) is not None:
            if not isinstance(part, BodyPartReader) or part.name is None:
                raise _ReplyError(_error(400, "Bad Request: unsupported form part"))
            if part.filename is None:
                form[part.name] = await part.text()
                continue
            content = bytearray()
            while chunk := await part.read_chunk(_CHUNK):
                content += chunk
                self.uploaded_bytes += len(chunk)
            form[part.name] = Upload(part.filename, bytes(content))
        return form

    def _admit(self, token: str, method: str, form: Form) -> None:
        """Answer like Telegram does before a method runs: auth, injected faults, chat lookup."""
        if token != TOKEN:
            raise _ReplyError(_error(401, "Unauthorized"))
        if self.faults and self.faults[0].method == method:
            fault = self.faults.pop(0)
            if fault.html is not None:
                raise _ReplyError(
                    web.Response(status=fault.status, text=fault.html, content_type="text/html")
                )
            raise _ReplyError(_error(fault.status, fault.description, fault.retry_after))
        if "chat_id" in form and form["chat_id"] != str(CHAT_ID):
            raise _ReplyError(_error(400, "Bad Request: chat not found"))

    async def _download(self, request: web.Request) -> web.Response:
        if self.download_faults:
            self.download_faults -= 1
            return web.Response(status=502)
        file_id = request.match_info["path"].removeprefix("documents/").removesuffix(".bin")
        if request.match_info["token"] != TOKEN or self.local_dir is not None or file_id not in self.files:
            return web.Response(status=404)
        await self._gate("download")
        content = self.files[file_id]
        header = request.headers.get("Range")
        if header is None:
            self.downloaded_bytes += len(content)
            return web.Response(body=content)
        self.range_requests += 1
        match = _RANGE.fullmatch(header)
        if match is None:
            return web.Response(status=416, headers={"Content-Range": f"bytes */{len(content)}"})
        first = int(match["first"])
        last = min(int(match["last"]) if match["last"] else len(content) - 1, len(content) - 1)
        if first > last:
            return web.Response(status=416, headers={"Content-Range": f"bytes */{len(content)}"})
        body = content[first : last + 1]
        self.downloaded_bytes += len(body)
        return web.Response(
            status=206,
            body=body,
            headers={"Content-Range": f"bytes {first}-{last}/{len(content)}"},
        )

    async def _gate(self, name: str) -> None:
        """Let the request through while ``name`` has passes left; otherwise hang until it is cancelled."""
        left = self.passes.get(name)
        if left is None:
            return
        if left > 0:
            self.passes[name] = left - 1
            return
        self.hanging[name] += 1
        try:
            await asyncio.Event().wait()
        finally:
            self.hanging[name] -= 1

    def _send_document(self, form: Form) -> web.Response:
        file_name, content = self._attachment(form, form.get("document"))
        return _ok(self._message_json(self._new_message(file_name, content, form.get("caption"))))

    def _edit_message_media(self, form: Form) -> web.Response:
        message = self._message(form)
        media = json.loads(form["media"])
        file_name, content = self._attachment(form, media.get("media"))
        message.file_id = self._new_file(content)
        message.file_name = file_name
        message.caption = media.get("caption")
        return _ok(self._message_json(message))

    def _get_file(self, form: Form) -> web.Response:
        file_id = form["file_id"]
        content = self.files.get(file_id)
        if content is None:
            raise _ReplyError(_error(400, "Bad Request: invalid file_id"))
        if self.local_dir is None or self.server_dir is None:
            if len(content) > CLOUD_DOWNLOAD_LIMIT:
                raise _ReplyError(_error(400, "Bad Request: file is too big"))
            path = f"documents/{file_id}.bin"
        else:
            target = self.local_dir / "documents" / f"{file_id}.bin"
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            path = str(self.server_dir / "documents" / f"{file_id}.bin")
        return _ok(
            {"file_id": file_id, "file_unique_id": file_id, "file_size": len(content), "file_path": path}
        )

    def _get_chat(self, _: Form) -> web.Response:
        gift_types = ("unlimited_gifts", "limited_gifts", "unique_gifts", "premium_subscription")
        chat: dict[str, Any] = {
            "id": CHAT_ID,
            "type": "private",
            "first_name": "Owner",
            "accent_color_id": 0,
            "max_reaction_count": 11,
            "accepted_gift_types": dict.fromkeys((*gift_types, "gifts_from_channels"), False),
        }
        if self.pinned:
            chat["pinned_message"] = self._message_json(self.messages[max(self.pinned)])
        return _ok(chat)

    def _pin_chat_message(self, form: Form) -> web.Response:
        self.pinned.add(self._message(form).message_id)
        return _ok(result=True)

    def _delete_messages(self, form: Form) -> web.Response:
        ids = [int(message_id) for message_id in json.loads(form["message_ids"])]
        refused = [message_id for message_id in ids if message_id in self.undeletable]
        for message_id in ids:
            if message_id not in refused:
                self.messages.pop(message_id, None)
                self.pinned.discard(message_id)
        if refused:
            raise _ReplyError(_error(400, "Bad Request: message can't be deleted"))
        return _ok(result=True)

    def _attachment(self, form: Form, reference: object) -> tuple[str, bytes]:
        field = reference
        if isinstance(reference, str) and reference.startswith("attach://"):
            field = form.get(reference.removeprefix("attach://"))
        if not isinstance(field, Upload):
            raise _ReplyError(_error(400, "Bad Request: there is no document in the request"))
        limit = LOCAL_UPLOAD_LIMIT if self.local_dir is not None else CLOUD_UPLOAD_LIMIT
        if len(field.content) > limit:
            raise _ReplyError(_error(413, "Request Entity Too Large"))
        return field.filename, field.content

    def _message(self, form: Form) -> FakeMessage:
        message = self.messages.get(int(form["message_id"]))
        if message is None:
            raise _ReplyError(_error(400, "Bad Request: message not found"))
        return message

    def _new_message(self, file_name: str, content: bytes, caption: str | None) -> FakeMessage:
        message = FakeMessage(
            message_id=next(self._message_ids),
            file_id=self._new_file(content),
            file_name=file_name,
            caption=caption,
            date=int(time.time()),
        )
        self.messages[message.message_id] = message
        return message

    def _new_file(self, content: bytes) -> str:
        file_id = f"BQACAgIAAx{next(self._file_ids):06d}"
        self.files[file_id] = content
        return file_id

    def _message_json(self, message: FakeMessage) -> dict[str, Any]:
        data: dict[str, Any] = {
            "message_id": message.message_id,
            "date": message.date,
            "chat": {"id": CHAT_ID, "type": "private", "first_name": "Owner"},
            "document": {
                "file_id": message.file_id,
                "file_unique_id": message.file_id,
                "file_name": message.file_name,
                "file_size": len(self.files[message.file_id]),
            },
        }
        if message.caption:
            data["caption"] = message.caption
        return data


def env_for(api: FakeBotApi, **overrides: str) -> dict[str, str]:
    """Environment that points tgvault at ``api``, with client-side send pacing off."""
    env = {
        "TGVAULT_BOT_TOKEN": TOKEN,
        "TGVAULT_CHAT_ID": str(CHAT_ID),
        "TGVAULT_API_URL": api.base_url,
        "TGVAULT_SEND_RATE": "0",
    }
    if api.local_dir is not None:
        env["TGVAULT_LOCAL_MODE"] = "1"
        env["TGVAULT_LOCAL_FILES_MAP"] = f"{api.server_dir}:{api.local_dir}"
    return env | overrides


def _unknown_method(_: Form) -> web.Response:
    return _error(404, "Not Found")


def _ok(result: object) -> web.Response:
    return web.json_response({"ok": True, "result": result})


def _error(status: int, description: str, retry_after: int | None = None) -> web.Response:
    body: dict[str, Any] = {"ok": False, "error_code": status, "description": description}
    if retry_after is not None:
        body["parameters"] = {"retry_after": retry_after}
    return web.json_response(body, status=status)
