"""The fake Bot API itself: as strict as api.telegram.org, and unharmed by clients that hang up."""

from __future__ import annotations

import gc
import http.client
import socket
import urllib.parse
from typing import TYPE_CHECKING

import pytest

from .conftest import WAIT_TIMEOUT, wait_until
from .fake_bot_api import CHAT_ID, TOKEN, FakeBotApi

if TYPE_CHECKING:
    from collections.abc import Iterator

MIB = 1024 * 1024
FORM = "application/x-www-form-urlencoded"


@pytest.fixture
def api() -> Iterator[FakeBotApi]:
    server = FakeBotApi()
    server.start()
    yield server
    server.stop()


def address(api: FakeBotApi) -> tuple[str, int]:
    url = urllib.parse.urlsplit(api.base_url)
    assert url.hostname is not None
    assert url.port is not None
    return url.hostname, url.port


def post(api: FakeBotApi, method: str, body: bytes, content_type: str) -> tuple[int, bytes]:
    connection = http.client.HTTPConnection(*address(api), timeout=WAIT_TIMEOUT)
    try:
        connection.request("POST", f"/bot{TOKEN}/{method}", body=body, headers={"Content-Type": content_type})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def test_a_multipart_body_without_parts_gets_a_bare_400(api: FakeBotApi) -> None:
    assert post(api, "getMe", b"--b--\r\n", "multipart/form-data; boundary=b") == (400, b"")
    assert post(api, "getMe", b"", FORM)[0] == 200


def test_an_upload_cut_off_mid_body_leaves_no_file_open(api: FakeBotApi) -> None:
    """What tgvault does to an upload when a signal stops it; a leak there fails other tests at random."""
    boundary = "cut-off"
    sent = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="chat_id"\r\n\r\n{CHAT_ID}\r\n'
        f'--{boundary}\r\nContent-Disposition: form-data; name="document"; filename="pack.bin"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + bytes(MIB)
    head = (
        f"POST /bot{TOKEN}/sendDocument HTTP/1.1\r\nHost: {api.base_url.removeprefix('http://')}\r\n"
        f"Content-Type: multipart/form-data; boundary={boundary}\r\n"
        f"Content-Length: {len(sent) + MIB}\r\n\r\n"
    ).encode()
    with socket.create_connection(address(api), timeout=WAIT_TIMEOUT) as connection:
        connection.sendall(head + sent)
        # The parser holds back the end of what it got until it knows that is no boundary.
        wait_until(lambda: api.uploaded_bytes >= MIB // 2)

    wait_until(lambda: api.dropped == 1)
    gc.collect()  # A file left open would warn here, and the warning fails the test.
    assert api.documents() == []
    assert post(api, "getMe", b"", FORM)[0] == 200
