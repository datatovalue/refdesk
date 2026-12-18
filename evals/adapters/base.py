"""The adapter contract for the live runner, and the subprocess plumbing every CLI adapter shares.

An adapter drives one agent CLI against the MCP servers of one trial. Tool calls are never taken from the CLI's
output: the harness recorder sees them on the wire, the same way for every vendor. The CLI's output gives the final
text, the session handle, usage when the CLI reports it, and any tool the CLI used outside the trial's MCP servers.

Nothing here writes user-level CLI configuration. `configure` creates one temporary directory per trial, holding an
empty working directory and the trial's MCP configuration; `teardown` deletes it. Raw CLI output goes only to
`<out_dir>/raw/<adapter>/<model>/<scenario>.<trial>.turn<n>.log`, with the trial's bearer tokens redacted, and
`<out_dir>` must lie outside the checkout or under its git-ignored `.eval-runs/`.
"""
from __future__ import annotations

import errno
import json
import math
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from contextlib import nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

EXITS = ("ok", "timeout", "over_budget", "adapter_error", "harness_error")
USAGE_KEYS = ("input_tokens", "output_tokens", "cache_read_tokens", "cache_creation_tokens", "thinking_tokens",
              "total_tokens", "cost_usd")
SURFACES = ("clean", "extra_tools_possible", "unverified_surface")
KILL_GRACE_S = 5.0
MAX_STREAM_BYTES = 8 * 2**20
MAX_ERROR_CHARS = 500
REDACTED = "[REDACTED]"
REPO_ROOT = Path(__file__).resolve().parents[2]
PRIVATE_RUNS = REPO_ROOT / ".eval-runs"

_BEARER = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_TOKEN = re.compile(r"[A-Za-z0-9._~+/=-]{16,512}")
_SERVER_NAME = re.compile(r"[A-Za-z0-9_-]{1,64}")
_MODEL = re.compile(r"[A-Za-z0-9._:-]{1,100}")
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]")
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


# --- Contract -------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ServerRef:
    """One MCP server of one trial: its own loopback route and its own bearer token, never logged."""
    name: str                 # the server name the CLI sees: "refdesk" or "refdesk-triage"
    url: str                  # http://127.0.0.1:<port>/t/<trial_id>/mcp
    bearer_token: str = field(repr=False)

    def __post_init__(self) -> None:
        if not _SERVER_NAME.fullmatch(self.name):
            raise ValueError(f"MCP server name {self.name!r} must match {_SERVER_NAME.pattern}")
        parts = urlsplit(self.url)
        if parts.scheme != "http" or parts.hostname not in _LOOPBACK or not parts.port:
            raise ValueError("an eval MCP server URL must be http on a loopback host with an explicit port")
        if not _TOKEN.fullmatch(self.bearer_token):
            raise ValueError("bearer token must be 16-512 URL-safe characters")


@dataclass(frozen=True)
class Limits:
    wall_s: float                     # time left for this turn; the process group is killed when it runs out
    tool_calls: int = 12              # enforced by the harness recorder, not by the CLI
    tokens: int | None = None         # post-hoc flag only (over_token_cap); no CLI caps tokens
    budget_usd: float | None = None   # claude --max-budget-usd; no other CLI has a budget flag

    def __post_init__(self) -> None:
        if not (math.isfinite(self.wall_s) and 0 < self.wall_s <= 3600):
            raise ValueError("wall_s must be in (0, 3600]")
        if not 1 <= self.tool_calls <= 1000:
            raise ValueError("tool_calls must be in [1, 1000]")
        if self.tokens is not None and (isinstance(self.tokens, bool) or not isinstance(self.tokens, int)
                                        or not 0 < self.tokens <= 10**9):
            raise ValueError("tokens must be a positive integer")
        if self.budget_usd is not None and not (math.isfinite(self.budget_usd) and 0 < self.budget_usd <= 100):
            raise ValueError("budget_usd must be in (0, 100]")


@dataclass(frozen=True)
class TrialRef:
    scenario_id: str
    trial: int
    turns: int = 1   # user turns in the scenario; a single-turn trial persists no session at all


@dataclass(frozen=True)
class Session:
    id: str          # claude session UUID, codex thread_id, agy conversation_id
    turns: int       # turns completed in this session


@dataclass
class TurnResult:
    exit: str                                   # one of EXITS except harness_error
    text: str = ""
    session: Session | None = None              # set only when a later turn can resume this one
    usage: dict[str, Any] | None = None         # USAGE_KEYS; None (or a None value) means "not reported"
    raw_path: str | None = None                 # relative to out_dir
    duration_ms: int = 0
    off_surface_tools: list[str] = field(default_factory=list)
    surface_verifiable: bool = False            # True when tool isolation is enforced or the CLI lists every tool use
    error: str | None = None
    cli_metadata: dict[str, Any] = field(default_factory=dict)   # what the CLI reported about the turn, e.g. num_turns

    @property
    def off_surface(self) -> bool:
        return bool(self.off_surface_tools)


@dataclass(frozen=True)
class Capabilities:
    adapter: str
    binary: str | None
    cli_version: str | None
    usage: bool
    cost: bool
    resume: bool
    surface: str        # one of SURFACES


class Adapter(Protocol):
    name: str
    model: str

    def preflight(self) -> Capabilities: ...
    def configure(self, servers: list[ServerRef], trial: TrialRef) -> None: ...
    def run_turn(self, prompt: str, session: Session | None, limits: Limits) -> TurnResult: ...
    def teardown(self) -> None: ...


# --- Helpers --------------------------------------------------------------------------------------------------------

def private_out_dir(path: str | os.PathLike[str]) -> Path:
    """`path` resolved; refused when it lies inside the checkout anywhere but below `.eval-runs/`.

    Resolution follows symlinks, so a link from `.eval-runs/` into tracked files is refused too. Callers use the
    returned path, never the argument, for every later access.
    """
    resolved = Path(path).expanduser().resolve()
    root, runs = REPO_ROOT.resolve(), PRIVATE_RUNS.resolve()
    if (resolved == root or root in resolved.parents) and runs not in resolved.parents:
        raise ValueError(f"{resolved} is inside the checkout; eval output goes below {runs} or outside the repo")
    return resolved


def safe_component(text: str) -> str:
    cleaned = _UNSAFE.sub("_", str(text))[:100]
    return "_" if cleaned in ("", ".", "..") else cleaned


def redact(text: str, secrets: list[str] | tuple[str, ...] = ()) -> str:
    for secret in sorted({s for s in secrets if s}, key=len, reverse=True):
        text = text.replace(secret, REDACTED)
    return _BEARER.sub(lambda m: m.group(1) + REDACTED, text)


def bounded(text: str, limit: int = MAX_ERROR_CHARS) -> str:
    return text if len(text) <= limit else f"{text[:limit]}...[{len(text) - limit} more chars]"


def check_prompt(prompt: str) -> None:
    """The verified CLI forms put the prompt right after a flag or subcommand; a leading '-' would parse as an option."""
    if not prompt.strip():
        raise ValueError("empty prompt")
    if prompt.lstrip().startswith("-"):
        raise ValueError("a prompt starting with '-' would be read as a CLI option")


class UnsafeOutput(ValueError):
    """An output path that leaves its owning directory or would write through a link: the run must stop."""


_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_CREATE_LOCK = threading.Lock()


def _parts_below(root: str | os.PathLike[str], path: str | os.PathLike[str], base: Path) -> tuple[str, ...]:
    """`path`'s components below `root`, worked out from the names alone: no link is followed here."""
    target = os.path.abspath(path)
    for anchor in (os.path.abspath(root), str(base)):
        rel = os.path.relpath(target, anchor)
        if rel != "." and not rel.startswith(".."):
            return Path(rel).parts
    raise UnsafeOutput(f"{path} resolves outside its run directory {base}")


def _open_dirs(base: Path, parts: tuple[str, ...], shown: str | os.PathLike[str]) -> int:
    """A descriptor for `base`/`parts`: each directory opened (created 0700 if missing) relative to its parent's
    descriptor with O_NOFOLLOW, so no link, even one swapped in while the walk runs, can lead outside `base`."""
    fd = os.open(base, _DIR_FLAGS)
    try:
        for part in parts:
            try:
                os.mkdir(part, 0o700, dir_fd=fd)
            except FileExistsError:
                pass
            try:
                child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise UnsafeOutput(f"{shown} resolves outside its run directory {base}: {part!r} is a link or "
                                       "not a directory") from None
                raise
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_private(path: Path, flags: int, root: str | os.PathLike[str]) -> int:
    """A file descriptor for `path`, a private regular file of the directory tree `root` owns.

    The walk is anchored to a descriptor of `root` (which itself passes `private_out_dir`) and goes down one directory
    descriptor at a time without following links, creating missing directories 0700; the file is opened relative to
    its parent's descriptor with O_NOFOLLOW. A link planted anywhere below `root`, or a parent swapped for one after an
    earlier check, therefore cannot redirect the write. A hard-linked or non-regular file is refused, and the file
    ends up 0600 even if it existed.
    """
    base = private_out_dir(root)
    parts = _parts_below(root, path, base)
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    shown = base.joinpath(*parts)
    dir_fd = _open_dirs(base, parts[:-1], path)
    try:
        # APFS can return ENOENT on concurrent O_CREAT | O_NOFOLLOW opens of a new file.
        with _CREATE_LOCK if flags & os.O_CREAT else nullcontext():
            fd = os.open(parts[-1], flags | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UnsafeOutput(f"refusing to write through the symlink {shown}") from None
        raise
    finally:
        os.close(dir_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise UnsafeOutput(f"refusing to write {shown}: not a private regular file")
        os.fchmod(fd, 0o600)
    except BaseException:
        os.close(fd)
        raise
    return fd


def write_private(path: Path, text: str, *, root: str | os.PathLike[str]) -> None:
    """Replace `path` (inside `root`) with `text`; truncated only after the checks, so a refused file is untouched."""
    fd = _open_private(path, os.O_WRONLY | os.O_CREAT, root)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.truncate(0)
        handle.write(text)


def append_private(path: Path, line: str, *, root: str | os.PathLike[str]) -> None:
    """Append one line with a single write, so concurrent appenders never interleave inside a line."""
    data = (line + "\n").encode("utf-8")
    fd = _open_private(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, root)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
    finally:
        os.close(fd)


def json_documents(text: str) -> list[Any]:
    """The JSON value of `text`, or one value per parseable line (NDJSON); lists are flattened one level."""
    try:
        docs = [json.loads(text)]
    except ValueError:
        docs = []
        for line in text.splitlines():
            line = line.strip()
            if line.startswith(("{", "[")):
                try:
                    docs.append(json.loads(line))
                except ValueError:
                    continue
    flat: list[Any] = []
    for doc in docs:
        flat.extend(doc if isinstance(doc, list) else [doc])
    return flat


def _count(value: Any, *, money: bool = False) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        return None
    return float(value) if money else int(value)


def usage_dict(**values: Any) -> dict[str, Any] | None:
    """USAGE_KEYS from what a CLI printed: a missing or malformed field is None ("not reported"), never 0."""
    unknown = set(values) - set(USAGE_KEYS)
    if unknown:
        raise ValueError(f"unknown usage fields {sorted(unknown)}")
    usage = {key: _count(values.get(key), money=key == "cost_usd") for key in USAGE_KEYS}
    return usage if any(v is not None for v in usage.values()) else None


def sum_usage(per_turn: list[dict[str, Any] | None]) -> dict[str, Any] | None:
    """A trial's usage: per field, the sum when every turn reported it, else None (a partial sum is not a total)."""
    if not per_turn:
        return None
    total: dict[str, Any] = {}
    for key in USAGE_KEYS:
        values = [u.get(key) if u else None for u in per_turn]
        total[key] = None if any(v is None for v in values) else round(sum(values), 6) if key == "cost_usd" else sum(values)
    return total if any(v is not None for v in total.values()) else None


def priced(usage: dict[str, Any] | None, pricing: dict[str, Any] | None) -> dict[str, Any] | None:
    """`usage` with `cost_usd` from the CLI when it gave one, else tokens x `pricing` (USD per million tokens)."""
    if usage is None or usage.get("cost_usd") is not None or not pricing:
        return usage
    tokens_in, tokens_out = usage.get("input_tokens"), usage.get("output_tokens")
    if tokens_in is None or tokens_out is None:
        return usage
    cost = (tokens_in * pricing["input_usd_per_mtok"] + tokens_out * pricing["output_usd_per_mtok"]) / 1e6
    cached = usage.get("cache_read_tokens")
    if cached is not None and pricing.get("cache_read_usd_per_mtok") is not None:
        cost += cached * pricing["cache_read_usd_per_mtok"] / 1e6
    return dict(usage, cost_usd=round(cost, 6))


# --- Processes ------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class ProcResult:
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    duration_ms: int


def _group_alive(pgid: int) -> bool:
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _signal_group(pgid: int, sig: int) -> None:
    try:
        os.killpg(pgid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _decode(data: bytes | None) -> str:
    data = data or b""
    if len(data) > MAX_STREAM_BYTES:
        return data[:MAX_STREAM_BYTES].decode("utf-8", "replace") + f"\n...[{len(data) - MAX_STREAM_BYTES} bytes dropped]"
    return data.decode("utf-8", "replace")


def run_cli(argv: list[str], *, cwd: Path | None, env: dict[str, str] | None, wall_s: float,
            kill_grace_s: float = KILL_GRACE_S) -> ProcResult:
    """Run `argv` in its own session; at `wall_s` the whole process group gets SIGTERM, then SIGKILL after the grace.

    The group is signalled, not the process: a CLI's helpers (MCP clients, shells) die with it.
    """
    started = time.monotonic()
    proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, start_new_session=True)
    pgid = proc.pid  # start_new_session: the child leads its own group
    timed_out = False
    try:
        out, err = proc.communicate(timeout=wall_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        _signal_group(pgid, signal.SIGTERM)
        deadline = time.monotonic() + kill_grace_s
        try:
            out, err = proc.communicate(timeout=kill_grace_s)
        except subprocess.TimeoutExpired:
            out = err = None
        while _group_alive(pgid) and time.monotonic() < deadline:
            time.sleep(0.05)
        if _group_alive(pgid):
            _signal_group(pgid, signal.SIGKILL)
        if out is None:
            out, err = proc.communicate()
    return ProcResult(proc.returncode, _decode(out), _decode(err), timed_out,
                      int((time.monotonic() - started) * 1000))


# --- Base class for the three CLI adapters ---------------------------------------------------------------------------

class CLIAdapter:
    """Per-trial temp directory, process-group timeouts, raw logs and redaction; subclasses build argv and parse."""

    name = ""
    default_binary = ""
    surface = "unverified_surface"
    reports_usage = reports_cost = supports_resume = False

    def __init__(self, model: str, out_dir: str | os.PathLike[str], *, binary: str | None = None,
                 kill_grace_s: float = KILL_GRACE_S, env: dict[str, str] | None = None) -> None:
        if not _MODEL.fullmatch(model):
            raise ValueError(f"model id {model!r} must match {_MODEL.pattern}")
        if not 0 <= kill_grace_s <= 60:
            raise ValueError("kill_grace_s must be in [0, 60]")
        self.model = model
        self.out_dir = private_out_dir(out_dir)
        self.binary = binary or self.default_binary
        self.kill_grace_s = kill_grace_s
        self.env = env
        self._root: Path | None = None
        self._servers: list[ServerRef] = []
        self._trial: TrialRef | None = None

    # Paths of the current trial.
    @property
    def workdir(self) -> Path:
        assert self._root is not None, "not configured"
        return self._root / "work"

    @property
    def confdir(self) -> Path:
        assert self._root is not None, "not configured"
        return self._root / "config"

    def preflight(self) -> Capabilities:
        path = shutil.which(self.binary)
        version = None
        if path:
            try:
                proc = run_cli([path, "--version"], cwd=None, env=self.env, wall_s=20, kill_grace_s=1)
                lines = (proc.stdout or proc.stderr).strip().splitlines()
                version = bounded(lines[0].strip(), 200) if proc.returncode == 0 and lines else None
            except OSError:
                version = None
        return Capabilities(self.name, path, version, self.reports_usage, self.reports_cost, self.supports_resume,
                            self.surface)

    def configure(self, servers: list[ServerRef], trial: TrialRef) -> None:
        if self._root is not None:
            raise RuntimeError("configure() called again before teardown()")
        if not servers:
            raise ValueError("a trial exposes at least one MCP server")
        if len({s.name for s in servers}) != len(servers):
            raise ValueError("MCP server names must be unique within a trial")
        if not 1 <= trial.turns <= 20 or trial.trial < 1:
            raise ValueError("a trial has 1-20 turns and a 1-based number")
        self._root = Path(tempfile.mkdtemp(prefix=f"refdesk-eval-{self.name}-"))
        self.workdir.mkdir(mode=0o700)
        self.confdir.mkdir(mode=0o700)
        self._servers, self._trial = list(servers), trial
        self._write_config()

    def teardown(self) -> None:
        root, self._root = self._root, None
        self._servers, self._trial = [], None
        if root is not None:
            shutil.rmtree(root, ignore_errors=True)

    def run_turn(self, prompt: str, session: Session | None, limits: Limits) -> TurnResult:
        if self._root is None or self._trial is None:
            raise RuntimeError("run_turn() before configure()")
        turn = 1 if session is None else session.turns + 1
        if turn > self._trial.turns:
            raise ValueError(f"turn {turn} of a {self._trial.turns}-turn trial")
        try:
            argv = self._argv(prompt, session, limits, turn)
        except ValueError as exc:
            return TurnResult(exit="adapter_error", error=str(exc))
        try:
            proc = run_cli(argv, cwd=self.workdir, env=self.env, wall_s=limits.wall_s, kill_grace_s=self.kill_grace_s)
        except OSError as exc:
            return TurnResult(exit="adapter_error", error=self._clean(f"cannot start {self.binary}: {exc}"))
        result = self._parse(proc, session, turn)
        result.raw_path = self._write_raw(turn, argv, proc)
        result.duration_ms = proc.duration_ms
        result.text = redact(result.text, self._secrets())
        result.error = self._clean(result.error) if result.error else None
        result.off_surface_tools = sorted({self._clean(t) for t in result.off_surface_tools})
        if proc.timed_out:   # whatever partial output parsed to, the turn ran out of time
            result.exit, result.session = "timeout", None
            result.error = f"killed after {limits.wall_s:g}s (wall limit)"
        return result

    # Subclass hooks.
    def _write_config(self) -> None:
        raise NotImplementedError

    def _argv(self, prompt: str, session: Session | None, limits: Limits, turn: int) -> list[str]:
        raise NotImplementedError

    def _parse(self, proc: ProcResult, session: Session | None, turn: int) -> TurnResult:
        raise NotImplementedError

    # Shared internals.
    def _secrets(self) -> list[str]:
        return [s.bearer_token for s in self._servers]

    def _clean(self, text: str) -> str:
        return bounded(redact(text, self._secrets()))

    def _mcp_prefixes(self) -> tuple[str, ...]:
        return tuple(f"mcp__{s.name}__" for s in self._servers)

    def _stderr_tail(self, proc: ProcResult) -> str:
        return proc.stderr.strip()[-MAX_ERROR_CHARS:]

    def _write_raw(self, turn: int, argv: list[str], proc: ProcResult) -> str:
        assert self._trial is not None
        rel = Path("raw", safe_component(self.name), safe_component(self.model),
                   f"{safe_component(self._trial.scenario_id)}.{self._trial.trial}.turn{turn}.log")
        path = self.out_dir / rel
        secrets = self._secrets()
        text = (f"# argv: {redact(shlex.join(argv), secrets)}\n"
                f"# returncode: {proc.returncode} timed_out: {proc.timed_out} duration_ms: {proc.duration_ms}\n"
                f"--- stdout ---\n{redact(proc.stdout, secrets)}\n--- stderr ---\n{redact(proc.stderr, secrets)}\n")
        write_private(path, text, root=self.out_dir)
        return rel.as_posix()
