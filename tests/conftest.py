from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from .fake_bot_api import FakeBotApi

if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture
def fake_api() -> Iterator[FakeBotApi]:
    """Fake api.telegram.org: 50 MB uploads, 20 MiB downloads over HTTP."""
    api = FakeBotApi()
    api.start()
    yield api
    api.stop()


@pytest.fixture
def local_api(tmp_path: Path) -> Iterator[FakeBotApi]:
    """Fake ``--local`` Bot API server whose directory is mounted elsewhere on this machine."""
    api = FakeBotApi(local_dir=tmp_path / "bot-api-data", server_dir=Path("/var/lib/telegram-bot-api"))
    api.start()
    yield api
    api.stop()
