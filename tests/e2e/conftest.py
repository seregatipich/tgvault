"""Fixtures that run the built ``tgvault`` binary against the in-process fake Bot API."""

from __future__ import annotations

import contextlib
import os
import random
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

import pytest

from .fake_bot_api import PASSPHRASE, FakeBotApi, env_for

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

ROOT = Path(__file__).resolve().parents[2]
# Absolute, so that a relative TGVAULT_BIN still works: the tests run tgvault in other directories.
BINARY = Path(os.environ.get("TGVAULT_BIN", ROOT / "build" / "release" / "tgvault")).resolve()
COMMAND_TIMEOUT = 600
WAIT_TIMEOUT = 60
LOCAL_SERVER_DIR = Path("/var/lib/telegram-bot-api")
LS_HEADER = f"{'SIZE':>10}  {'MODIFIED (UTC)':<19}  NAME"


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "slow: end-to-end test that takes more than ten seconds")


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Skip every e2e test when the binary has not been built."""
    if BINARY.is_file():
        return
    skip = pytest.mark.skip(reason=f"tgvault binary not found at {BINARY}; build it or set TGVAULT_BIN")
    for item in items:
        if Path(item.fspath).parent == Path(__file__).parent:
            item.add_marker(skip)


@dataclass
class Vault:
    """One test's sandbox: a fake Bot API, a working directory and a cache directory."""

    api: FakeBotApi
    work: Path
    cache: Path
    env: dict[str, str] = field(default_factory=dict)

    def run(
        self,
        *args: str,
        env: dict[str, str | None] | None = None,
        cwd: Path | None = None,
        fd_limit: int | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run ``tgvault ARGS``; a ``None`` value in ``env`` removes that variable.

        ``fd_limit`` caps the open descriptors of the process (soft and hard limit).
        """
        command = [str(BINARY), *args]
        if fd_limit is not None:
            command = ["sh", "-c", f'ulimit -n {fd_limit} && exec "$0" "$@"', *command]
        return subprocess.run(  # noqa: S603
            command,
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            cwd=cwd or self.work,
            env=self.environment(env),
            timeout=COMMAND_TIMEOUT,
            check=False,
        )

    @contextlib.contextmanager
    def start(
        self, *args: str, env: dict[str, str | None] | None = None, cwd: Path | None = None
    ) -> Iterator[subprocess.Popen[str]]:
        """Run ``tgvault ARGS`` in the background with its output piped, for signal tests.

        The process is killed if it is still running when the block ends.
        """
        process = subprocess.Popen(  # noqa: S603
            [str(BINARY), *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            cwd=cwd or self.work,
            env=self.environment(env),
        )
        try:
            yield process
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()

    def environment(self, env: dict[str, str | None] | None = None) -> dict[str, str]:
        """The sandbox environment with ``env`` applied; a ``None`` value removes that variable."""
        full: dict[str, str] = {"PATH": os.environ.get("PATH", ""), "HOME": str(self.work)} | self.env
        for key, value in (env or {}).items():
            if value is None:
                full.pop(key, None)
            else:
                full[key] = value
        return full

    def ok(
        self,
        *args: str,
        env: dict[str, str | None] | None = None,
        cwd: Path | None = None,
        fd_limit: int | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run a command that must exit 0 with an empty stderr."""
        result = self.run(*args, env=env, cwd=cwd, fd_limit=fd_limit)
        assert result.returncode == 0, result.stderr
        assert result.stderr == ""
        return result

    def fail(
        self, *args: str, env: dict[str, str | None] | None = None, cwd: Path | None = None
    ) -> subprocess.CompletedProcess[str]:
        """Run a command that must exit 1 with ``tgvault: error:`` on stderr."""
        result = self.run(*args, env=env, cwd=cwd)
        assert result.returncode == 1, (result.returncode, result.stdout, result.stderr)
        assert result.stderr.startswith("tgvault: error: ")
        return result

    def pack_documents(self) -> list[tuple[int, bytes]]:
        """Documents in the chat other than the pinned root, as ``(message_id, bytes)``."""
        return [
            (message.message_id, content)
            for message, content in self.api.documents()
            if message.message_id not in self.api.pinned
        ]


def _vault(api: FakeBotApi, tmp_path: Path) -> Vault:
    work = tmp_path / "work"
    cache = tmp_path / "cache"
    work.mkdir()
    env = env_for(api, TGVAULT_CACHE_DIR=str(cache), TGVAULT_PASSPHRASE=PASSPHRASE)
    return Vault(api=api, work=work, cache=cache, env=env)


@pytest.fixture
def vault(tmp_path: Path) -> Iterator[Vault]:
    """Sandbox against a fake api.telegram.org (50 MB uploads, 20 MiB downloads)."""
    api = FakeBotApi()
    api.start()
    yield _vault(api, tmp_path)
    api.stop()


@pytest.fixture
def local_vault(tmp_path: Path) -> Iterator[Vault]:
    """Sandbox against a fake ``--local`` Bot API server sharing a directory with the binary."""
    api = FakeBotApi(local_dir=tmp_path / "bot-api-data", server_dir=LOCAL_SERVER_DIR)
    api.start()
    yield _vault(api, tmp_path)
    api.stop()


@pytest.fixture
def inited(vault: Vault) -> Vault:
    """A sandbox whose vault is already created."""
    vault.ok("init")
    return vault


def random_bytes(size: int, seed: int = 0) -> bytes:
    """Incompressible, reproducible content."""
    return random.Random(seed).randbytes(size)  # noqa: S311 - test data, not secrets


def write_file(path: Path, content: bytes, mtime: int = 1_700_000_000, mode: int = 0o644) -> Path:
    """Create ``path`` with a fixed mtime (whole seconds) and permission bits."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    path.chmod(mode)
    os.utime(path, (mtime, mtime))
    return path


def wait_until(condition: Callable[[], bool], timeout: float = WAIT_TIMEOUT) -> None:
    """Poll ``condition`` until it holds; fail the test after ``timeout`` seconds."""
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            message = f"condition not met within {timeout} s"
            raise AssertionError(message)
        time.sleep(0.01)


def ls_names(stdout: str) -> list[str]:
    """Names from `ls` rows: the NAME column starts after the fixed-width SIZE and MODIFIED columns."""
    return [line[len(LS_HEADER) - len("NAME") :] for line in stdout.splitlines()[1:-1]]


def human(size: int) -> str:
    """Size the way tgvault prints it."""
    if size < 1024:
        return f"{size} B"
    value = float(size)
    for unit in ("KiB", "MiB", "GiB", "TiB"):
        value /= 1024
        if value < 1024 or unit == "TiB":
            return f"{value:.1f} {unit}"
    raise AssertionError(size)  # pragma: no cover
