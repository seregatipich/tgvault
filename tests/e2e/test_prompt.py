"""The passphrase prompt on a terminal: what is typed is not echoed, and Ctrl+C restores the terminal."""

from __future__ import annotations

import contextlib
import os
import pty
import select
import subprocess
import termios
import time
from typing import TYPE_CHECKING, Self

from .conftest import BINARY
from .fake_bot_api import PASSPHRASE

if TYPE_CHECKING:
    from .conftest import Vault

PROMPT = b"Vault passphrase: "
TIMEOUT = 60
INTERRUPTED = 130
CTRL_C = b"\x03"
# A second Ctrl+C this soon after the first usually comes before the prompt has seen the first.
QUICK_SECOND_KEY = 0.005
QUICK_TRIES = 5


class Terminal:
    """tgvault started from a shell on a pseudo-terminal, with no passphrase in its environment."""

    def __init__(self, vault: Vault, *args: str) -> None:
        self.master, self.slave = pty.openpty()
        self.output = b""
        env = vault.environment({"TGVAULT_PASSPHRASE": None, "TTY": os.ttyname(self.slave)})
        # A session leader that opens a terminal makes it its controlling terminal: tgvault can
        # then open /dev/tty, and Ctrl+C typed there sends it SIGINT.
        self.process = subprocess.Popen(  # noqa: S603
            ["sh", "-c", 'exec "$0" "$@" <"$TTY" >"$TTY" 2>"$TTY"', str(BINARY), *args],  # noqa: S607
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            cwd=vault.work,
            env=env,
            start_new_session=True,
        )

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait()
        os.close(self.master)
        os.close(self.slave)

    def read_until(self, text: bytes) -> None:
        """Read what tgvault writes until ``text`` has appeared."""
        deadline = time.monotonic() + TIMEOUT
        while text not in self.output:
            remaining = deadline - time.monotonic()
            assert remaining > 0, self.output
            ready, _, _ = select.select([self.master], [], [], remaining)
            if ready:
                self.output += os.read(self.master, 4096)

    def type(self, keys: bytes) -> None:
        os.write(self.master, keys)

    def wait(self) -> int:
        """Wait for tgvault to exit, read the rest of its output and return its exit code."""
        code = self.process.wait(timeout=TIMEOUT)
        # The slave stays open, so reading stops at the end of the output instead of failing.
        os.set_blocking(self.master, False)
        with contextlib.suppress(BlockingIOError):
            while chunk := os.read(self.master, 4096):
                self.output += chunk
        return code

    def echoes(self) -> bool:
        """Whether the terminal echoes what is typed."""
        return bool(termios.tcgetattr(self.slave)[3] & termios.ECHO)


def test_passphrase_typed_at_the_prompt_is_not_echoed(inited: Vault) -> None:
    with Terminal(inited, "ls") as terminal:
        terminal.read_until(PROMPT)
        assert not terminal.echoes()
        terminal.type(PASSPHRASE.encode() + b"\n")
        assert terminal.wait() == 0
        assert terminal.output.endswith(b"the vault is empty\r\n")
        assert PASSPHRASE.encode() not in terminal.output
        assert terminal.echoes()


def test_ctrl_c_at_the_prompt_interrupts_and_restores_the_echo(vault: Vault) -> None:
    with Terminal(vault, "ls") as terminal:
        terminal.read_until(PROMPT)
        terminal.type(CTRL_C)
        assert terminal.wait() == INTERRUPTED
        assert terminal.output.endswith(b"tgvault: interrupted\r\n")
        assert terminal.echoes()


def test_second_ctrl_c_at_the_prompt_ends_tgvault_with_the_echo_back_on(vault: Vault) -> None:
    for _ in range(QUICK_TRIES):
        with Terminal(vault, "ls") as terminal:
            terminal.read_until(PROMPT)
            terminal.type(CTRL_C)
            time.sleep(QUICK_SECOND_KEY)
            terminal.type(CTRL_C)
            assert terminal.wait() == INTERRUPTED
            assert terminal.echoes()
