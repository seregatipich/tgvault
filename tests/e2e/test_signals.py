"""SIGINT (Ctrl+C) and SIGTERM: the first stops a transfer cleanly, a second ends tgvault at once."""

from __future__ import annotations

import signal
from typing import TYPE_CHECKING

import pytest

from .conftest import random_bytes, wait_until, write_file

if TYPE_CHECKING:
    import subprocess

    from .conftest import Vault

MIB = 1024 * 1024
INTERRUPTED = 130
EXIT_TIMEOUT = 60
SECOND_SIGNAL_TIMEOUT = 5
# The smallest pack that holds the largest chunk (4 MiB): a 24 MiB file makes about five packs.
SMALL_PACKS: dict[str, str | None] = {"TGVAULT_PACK_SIZE": "5M"}
SIGNALS = [signal.SIGINT, signal.SIGTERM]


def interrupt(
    process: subprocess.Popen[str], signum: signal.Signals = signal.SIGINT, timeout: float = EXIT_TIMEOUT
) -> str:
    """Send ``signum`` to ``process`` and return its stderr once it has exited."""
    process.send_signal(signum)
    _, stderr = process.communicate(timeout=timeout)
    return stderr


@pytest.mark.parametrize("signum", SIGNALS, ids=[signum.name for signum in SIGNALS])
def test_interrupted_put_deletes_the_packs_it_sent(inited: Vault, signum: signal.Signals) -> None:
    source = write_file(inited.work / "big.bin", random_bytes(24 * MIB, 30))
    inited.api.passes["sendDocument"] = 2
    with inited.start("put", str(source), env=SMALL_PACKS) as process:
        wait_until(lambda: len(inited.pack_documents()) == 2 and inited.api.hanging["sendDocument"] > 0)
        assert interrupt(process, signum) == "tgvault: interrupted\n"
    assert process.returncode == INTERRUPTED
    # The uploads under way were cut short and the two packs sent before were deleted.
    wait_until(lambda: inited.api.hanging["sendDocument"] == 0)
    assert "deleteMessages" in inited.api.calls
    assert inited.pack_documents() == []
    assert inited.ok("ls").stdout == "the vault is empty\n"


def test_interrupted_get_leaves_no_files(inited: Vault) -> None:
    content = random_bytes(12 * MIB, 31)
    inited.ok("put", str(write_file(inited.work / "big.bin", content)), env=SMALL_PACKS)
    out = inited.work / "out"
    out.mkdir()
    # One pack arrives and is written to the temporary file; the others never do.
    inited.api.passes["download"] = 1
    with inited.start("get", "big.bin", cwd=out) as process:
        wait_until(lambda: inited.api.hanging["download"] > 0 and len(list(out.iterdir())) == 1)
        assert interrupt(process) == "tgvault: interrupted\n"
    assert process.returncode == INTERRUPTED
    assert list(out.iterdir()) == []
    wait_until(lambda: inited.api.hanging["download"] == 0)
    # Nothing is left half-done: the next get restores the file.
    del inited.api.passes["download"]
    inited.ok("get", "big.bin", cwd=out)
    assert (out / "big.bin").read_bytes() == content


def test_second_signal_ends_tgvault_at_once(inited: Vault) -> None:
    source = write_file(inited.work / "big.bin", random_bytes(24 * MIB, 32))
    inited.api.passes["sendDocument"] = 1
    inited.api.passes["deleteMessages"] = 0
    with inited.start("put", str(source), env=SMALL_PACKS) as process:
        wait_until(lambda: len(inited.pack_documents()) == 1 and inited.api.hanging["sendDocument"] > 0)
        process.send_signal(signal.SIGINT)
        # The clean stop now waits for its deleteMessages call, which never gets an answer.
        wait_until(lambda: inited.api.hanging["deleteMessages"] == 1)
        assert interrupt(process, signal.SIGINT, SECOND_SIGNAL_TIMEOUT) == ""
    assert process.returncode == INTERRUPTED
    wait_until(lambda: inited.api.hanging["deleteMessages"] == 0)
