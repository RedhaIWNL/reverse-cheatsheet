"""Shared helpers for the side-channel oracle scripts.

Kept small and stdlib-only. Handles command-template substitution
(``{input}``, ``{hex}``, ``{b64}``), process timing/capture, numeric metric
parsing and charset loading.
"""

from __future__ import annotations

import base64
import os
import re
import shlex
import signal
import subprocess
import threading
import time

DEFAULT_CHARSET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_{}-"
PLACEHOLDERS = ("{input}", "{hex}", "{b64}")
_NUMBER_RE = re.compile(r"[-+]?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?")


class OracleError(Exception):
    """Configuration or oracle execution error."""


class OracleTimeout(OracleError):
    """The oracle process exceeded its timeout."""

    def __init__(self, message: str, timeout_ns: int | None = None):
        super().__init__(message)
        self.timeout_ns = timeout_ns


def pin_cpu(cpu: int) -> None:
    """Pin the current process (and inherited children) to one CPU."""
    if not hasattr(os, "sched_setaffinity"):
        raise OracleError("CPU pinning is not supported on this platform")
    try:
        os.sched_setaffinity(0, {cpu})
    except (OSError, ValueError) as exc:
        raise OracleError(f"cannot pin to CPU {cpu}: {exc}") from exc


def _has_placeholder(text: str) -> bool:
    return any(p in text for p in PLACEHOLDERS)


def prepare_command(
    template: str,
    input_bytes: bytes,
    stdin_mode: bool = False,
    shell: bool = False,
):
    """Build ``(cmd, stdin_data)`` for one oracle invocation.

    Without ``shell`` the template is split with ``shlex.split`` and each token
    is kept as bytes, so raw candidate bytes in ``{input}`` reach argv exactly.
    With ``shell`` the template is used as a shell string and substituted
    values are quoted with ``shlex.quote``.
    """
    if not template.strip():
        raise OracleError("empty --cmd template")
    if b"\x00" in input_bytes and any(p in template for p in ("{input}",)):
        raise OracleError("input contains a NUL byte; use --stdin instead of {input}")
    if not _has_placeholder(template) and not stdin_mode:
        raise OracleError("command template has no {input}/{hex}/{b64} placeholder and --stdin was not given")
    stdin_data = input_bytes if stdin_mode else None

    if shell:
        quoted_input = shlex.quote(os.fsdecode(input_bytes))
        cmd = template.replace("{input}", quoted_input)
        cmd = cmd.replace("{hex}", input_bytes.hex())
        cmd = cmd.replace("{b64}", base64.b64encode(input_bytes).decode("ascii"))
        return cmd, stdin_data

    tokens = shlex.split(template)
    if not tokens:
        raise OracleError("empty --cmd template")
    argv: list[bytes] = []
    for token in tokens:
        raw = os.fsencode(token)
        if b"{input}" in raw:
            raw = raw.replace(b"{input}", input_bytes)
        if b"{hex}" in raw:
            raw = raw.replace(b"{hex}", input_bytes.hex().encode("ascii"))
        if b"{b64}" in raw:
            raw = raw.replace(b"{b64}", base64.b64encode(input_bytes))
        if b"\x00" in raw:
            raise OracleError("substituted argv token contains a NUL byte; use --stdin instead")
        argv.append(raw)
    return argv, stdin_data


class _SignalTimeout(Exception):
    pass


def _alarm_handler(_signum, _frame):
    raise _SignalTimeout()


def run_command(cmd, stdin_data: bytes | None, timeout: float, capture: bool = False):
    """Run a prepared command. Returns ``(elapsed_ns, returncode, stdout, stderr)``.

    Timeout enforcement avoids ``subprocess.run(timeout=...)``: Python 3.14's
    timed wait path adds several milliseconds of polling quantization, which
    would swamp the timing differences we are trying to measure. Instead we
    block in ``communicate()`` and use a SIGALRM timer (or a timer thread when
    called off the main thread).
    """
    start = time.perf_counter_ns()
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if stdin_data is not None else None,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.PIPE if capture else subprocess.DEVNULL,
        )
    except OSError as exc:
        raise OracleError(f"failed to execute command: {exc}") from exc

    use_alarm = bool(timeout and timeout > 0 and threading.current_thread() is threading.main_thread())
    old_handler = None
    timer_set = False
    timed_out = False
    watchdog = None
    if timeout and timeout > 0 and not use_alarm:
        def _watchdog_kill():
            nonlocal timed_out
            timed_out = True
            try:
                proc.kill()
            except OSError:
                pass

        watchdog = threading.Timer(timeout, _watchdog_kill)
        watchdog.daemon = True
        watchdog.start()

    try:
        if use_alarm:
            old_handler = signal.signal(signal.SIGALRM, _alarm_handler)
            signal.setitimer(signal.ITIMER_REAL, timeout)
            timer_set = True
        out, err = proc.communicate(input=stdin_data)
    except _SignalTimeout as exc:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.communicate()
        except Exception:
            pass
        raise OracleTimeout(
            f"command timed out after {timeout:g}s",
            timeout_ns=int(timeout * 1_000_000_000),
        ) from exc
    except Exception:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.communicate()
        except Exception:
            pass
        raise
    finally:
        if timer_set:
            signal.setitimer(signal.ITIMER_REAL, 0)
            if old_handler is not None:
                signal.signal(signal.SIGALRM, old_handler)
        if watchdog is not None:
            watchdog.cancel()

    if timed_out:
        raise OracleTimeout(
            f"command timed out after {timeout:g}s",
            timeout_ns=int(timeout * 1_000_000_000),
        )
    elapsed = time.perf_counter_ns() - start
    if not capture:
        out, err = b"", b""
    return elapsed, proc.returncode, out or b"", err or b""

def parse_metric(
    stdout: bytes,
    stderr: bytes,
    regex: str | None = None,
    source: str = "both",
):
    """Extract a number from command output.

    ``source`` is ``stdout``, ``stderr`` or ``both``. With ``regex`` the first
    capture group (or whole match) is parsed; regex matching is multiline.
    Thousands separators (``1,234,567``) and underscores are stripped.
    """
    if source == "stdout":
        text = stdout.decode("utf-8", errors="replace")
    elif source == "stderr":
        text = stderr.decode("utf-8", errors="replace")
    elif source == "both":
        text = (
            stdout.decode("utf-8", errors="replace")
            + "\n"
            + stderr.decode("utf-8", errors="replace")
        )
    else:
        raise OracleError(f"unknown metric source: {source}")

    if regex:
        try:
            match = re.search(regex, text, re.MULTILINE)
        except re.error as exc:
            raise OracleError(f"invalid --regex: {exc}") from exc
        if not match:
            snippet = text.strip().replace("\n", " ")[:160]
            raise OracleError(f"--regex did not match command output (got: {snippet!r})")
        raw = match.group(1) if match.lastindex else match.group(0)
    else:
        match = _NUMBER_RE.search(text)
        if not match:
            snippet = text.strip().replace("\n", " ")[:160]
            raise OracleError(f"no numeric value found in command output (got: {snippet!r}); use --regex")
        raw = match.group(0)

    cleaned = raw.strip().replace(",", "").replace("_", "")
    try:
        if re.fullmatch(r"[-+]?\d+", cleaned):
            return int(cleaned)
        return float(cleaned)
    except ValueError as exc:
        raise OracleError(f"matched value is not numeric: {raw!r}") from exc


def load_charset(
    charset_text: str | None,
    charset_file: str | None,
    default: str = DEFAULT_CHARSET,
) -> list[int]:
    """Load candidate bytes from ``--charset`` / ``--charset-file``.

    Order is preserved and duplicates are removed. NUL is rejected because
    argv templates cannot carry it.
    """
    if charset_text is not None and charset_file is not None:
        raise OracleError("use either --charset or --charset-file, not both")
    if charset_file is not None:
        try:
            raw = open(charset_file, "rb").read()
        except OSError as exc:
            raise OracleError(f"cannot read --charset-file: {exc}") from exc
    else:
        text = default if charset_text is None else charset_text
        try:
            raw = text.encode("ascii")
        except UnicodeEncodeError as exc:
            raise OracleError("--charset must be ASCII; use --charset-file for raw bytes") from exc
    if not raw:
        raise OracleError("charset is empty")
    if b"\x00" in raw:
        raise OracleError("charset contains a NUL byte")
    seen: set[int] = set()
    out: list[int] = []
    for b in raw:
        if b not in seen:
            seen.add(b)
            out.append(b)
    return out


def load_filler(filler: str | None, charset: list[int]) -> int:
    """Return the filler byte used after the guessed position."""
    if filler is None:
        return charset[0]
    try:
        raw = filler.encode("ascii")
    except UnicodeEncodeError as exc:
        raise OracleError("--filler must be one ASCII byte") from exc
    if len(raw) != 1:
        raise OracleError("--filler must be exactly one ASCII byte")
    if raw[0] == 0:
        raise OracleError("--filler cannot be NUL")
    return raw[0]


def read_lines_bytes(path: str) -> list[bytes]:
    """Read one candidate per line from a file (strips line endings)."""
    try:
        data = open(path, "rb").read()
    except OSError as exc:
        raise OracleError(f"cannot read candidates file: {exc}") from exc
    candidates = data.splitlines()
    if not candidates:
        raise OracleError("candidates file is empty")
    return candidates


def text_to_bytes(value: str) -> bytes:
    """Convert a CLI text argument to bytes preserving the local encoding."""
    return os.fsencode(value)


def format_bytes(data: bytes) -> str:
    """Printable text if possible, else a Python bytes repr."""
    try:
        text = data.decode("utf-8")
        if all(ch.isprintable() for ch in text):
            return text
    except UnicodeDecodeError:
        pass
    return repr(data)


def format_number(value) -> str:
    """Compact integer/float formatting for human-readable output."""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return f"{value:.6g}"
