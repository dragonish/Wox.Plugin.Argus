"""Wox plugin that queries a running Argus task manager through its MCP bridge.

Argus exposes a read-only MCP server when "Allow AI client access" is enabled
in its settings. External programs start ``argus.exe --mcp`` and exchange
newline-delimited JSON-RPC over stdio; the bridge forwards each request to
the running Argus instance over a per-user named pipe. This plugin is such a
client. It never reads Argus data files and never writes to Argus.

The only write operation in this plugin is ending a process, which is done
directly through the Windows API after an explicit confirmation, because the
Argus MCP interface is read-only by design.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import time
import unicodedata
from collections import deque
from collections.abc import Awaitable, Callable, Iterable
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

from wox_plugin import (
    ActionContext,
    ChangeQueryParam,
    Context,
    CopyParams,
    CopyType,
    FormActionContext,
    GetTriggerKeywordsOption,
    GetWidgetSnapshotsOption,
    GetWidgetSnapshotsResult,
    LogLevel,
    Plugin,
    PluginInitParams,
    PublicAPI,
    Query,
    QueryLayout,
    QueryResponse,
    QueryType,
    Result,
    ResultAction,
    ResultActionType,
    ResultTail,
    ResultTailTextCategory,
    ResultTailType,
    RunWidgetActionOption,
    RunWidgetActionResult,
    ShowToastMsgOption,
    WidgetAction,
    WidgetChart,
    WidgetItem,
    WidgetLineSeries,
    WidgetMetric,
    WidgetSnapshot,
    WidgetTimedPoint,
    WoxImage,
    WoxImageType,
    WoxPreview,
    WoxPreviewType,
    create_checkbox_setting,
)

PLUGIN_ICON = "images/app.svg"
REQUEST_TIMEOUT_SECONDS = 4.0
DEFAULT_RESULT_LIMIT = 15
MAX_RESULT_LIMIT = 50
DEFAULT_DETAIL_LIMIT = 15
MAX_DETAIL_LIMIT = 50
LIST_PREVIEW_WIDTH_RATIO = 0.45
DETAIL_PREVIEW_WIDTH_RATIO = 0.4
WINDOW_TITLE_PREVIEW_COUNT = 5
WINDOW_TITLE_PREVIEW_CHARS = 80

SORT_COMMANDS = {
    "cpu": "cpu",
    "mem": "memory",
    "memory": "memory",
    "gpu": "gpu",
    "npu": "npu",
    "disk": "disk",
    "net": "network",
    "network": "network",
}
RESOURCE_KEYS = {
    "cpu": "resource.cpu",
    "memory": "resource.memory",
    "gpu": "resource.gpu",
    "npu": "resource.npu",
    "disk": "resource.disk",
    "network": "resource.network",
}

HISTORY_SORT_ALIASES = {
    "cpu": "cpu",
    "peak": "cpuPeak",
    "cpupeak": "cpuPeak",
    "mem": "memory",
    "memory": "memory",
    "disk": "disk",
    "net": "network",
    "network": "network",
    "gpu": "gpu",
    "npu": "npu",
}
HISTORY_SORT_QUERY_TOKENS = {
    "cpu": "cpu",
    "cpuPeak": "peak",
    "memory": "mem",
    "disk": "disk",
    "network": "net",
    "gpu": "gpu",
    "npu": "npu",
}
HISTORY_SORT_RESOURCE_KEYS = {
    "cpu": "resource.cpu",
    "cpuPeak": "resource.cpu_peak",
    "memory": "resource.memory",
    "disk": "resource.disk",
    "network": "resource.network",
    "gpu": "resource.gpu",
    "npu": "resource.npu",
}

TREND_METRIC_ALIASES = {
    "cpu": "cpu",
    "temp": "temp",
    "temperature": "temp",
    "power": "power",
    "mem": "mem",
    "memory": "mem",
    "gpu": "gpu",
    "npu": "npu",
    "disk": "disk",
    "net": "net",
    "network": "net",
    "battery": "battery",
}
TREND_METRIC_PRESETS = {
    "cpu": ["cpu"],
    "temp": ["cpuTemp"],
    "power": ["cpuPower"],
    "mem": ["memUsed"],
    "gpu": ["gpu"],
    "npu": ["npu"],
    "disk": ["diskRead", "diskWrite"],
    "net": ["netReceive", "netSend"],
    "battery": ["battery"],
}
TREND_METRIC_LABEL_KEYS = {
    "cpu": "resource.cpu",
    "temp": "resource.cpu_temperature",
    "power": "history.trend.metric.power",
    "mem": "resource.memory",
    "gpu": "resource.gpu",
    "npu": "resource.npu",
    "disk": "resource.disk",
    "net": "resource.network",
    "battery": "history.trend.metric.battery",
}
TREND_KEY_LABEL_KEYS = {
    "diskRead": "history.trend.key.read",
    "diskWrite": "history.trend.key.write",
    "netReceive": "label.receive",
    "netSend": "label.send",
}

PROCESS_HISTORY_METRIC_ALIASES = {
    "cpu": "cpu",
    "mem": "memory",
    "memory": "memory",
    "disk": "disk",
    "net": "network",
    "network": "network",
    "gpu": "gpu",
    "npu": "npu",
}
PROCESS_HISTORY_METRICS = ("cpu", "memory", "disk", "network", "gpu", "npu")
PROCESS_HISTORY_POINTS = 24
PROCESS_HISTORY_SERIES = {
    "cpu": ("cpuPercent", "resource.cpu", "percent"),
    "memory": ("memoryMiB", "resource.memory", "mib"),
    "disk": ("diskKiBps", "resource.disk", "kibps"),
    "network": ("networkKiBps", "resource.network", "kibps"),
    "gpu": ("gpuPercent", "resource.gpu", "percent"),
    "npu": ("npuPercent", "resource.npu", "percent"),
}

SIGNATURE_STATE_KEYS = {
    "embedded": "process.signature.embedded",
    "catalog": "process.signature.catalog",
    "package": "process.signature.package",
    "unsigned": "process.signature.unsigned",
    "modified": "process.signature.modified",
    "untrusted": "process.signature.untrusted",
    "expired": "process.signature.expired",
    "invalid": "process.signature.invalid",
    "unconfirmed": "process.signature.unconfirmed",
    "unknown": "process.signature.unknown",
}
SIGNATURE_INVALID_STATES = frozenset({"modified", "untrusted", "expired", "invalid"})

STARTUP_TRIGGER_KEYS = {
    "boot": "startup.trigger.boot",
    "logon": "startup.trigger.logon",
    "time": "startup.trigger.time",
    "daily": "startup.trigger.daily",
    "weekly": "startup.trigger.weekly",
    "monthly": "startup.trigger.monthly",
}

SERVICE_STATE_ALIASES = {
    "all": "all",
    "running": "running",
    "stopped": "stopped",
    "全部": "all",
    "运行中": "running",
    "已停止": "stopped",
}

MOMENT_SYSTEM_UNITS = {
    "cpu": "percent",
    "cpuTemp": "celsius",
    "cpuPower": "watts",
    "memUsed": "bytes",
    "memTotal": "bytes",
    "gpu": "percent",
    "npu": "percent",
    "diskRead": "bytesPerSecond",
    "diskWrite": "bytesPerSecond",
    "netReceive": "bytesPerSecond",
    "netSend": "bytesPerSecond",
}

WIDGET_OVERVIEW_ID = "argus-overview"
WIDGET_STATS_ID = "argus-stats"
WIDGET_PROCESSES_ID = "argus-top-processes"
WIDGET_HISTORY_ID = "argus-history"

WIDGET_TITLE_KEYS = {
    WIDGET_OVERVIEW_ID: "widget.overview.title",
    WIDGET_STATS_ID: "widget.stats.title",
    WIDGET_PROCESSES_ID: "widget.top_processes.title",
    WIDGET_HISTORY_ID: "widget.history.title",
}
WIDGET_PROCESS_SORTS = {
    "cpu": ("cpu", "cpu"),
    "mem": ("memory", "mem"),
    "memory": ("memory", "mem"),
    "gpu": ("gpu", "gpu"),
    "npu": ("npu", "npu"),
    "disk": ("disk", "disk"),
    "net": ("network", "net"),
    "network": ("network", "net"),
}
WIDGET_HISTORY_RANGES = ("1h", "24h", "7d", "30d")
WIDGET_STATS_METRIC_ORDER = (
    "cpu",
    "cpu_temp",
    "cpu_power",
    "cpu_clock",
    "memory",
    "memory_available",
    "gpu",
    "gpu_temp",
    "gpu_power",
    "gpu_vram",
    "npu",
    "disk_read",
    "disk_write",
    "network_receive",
    "network_send",
    "processes",
    "threads",
    "handles",
    "uptime",
)
WIDGET_STATS_DEFAULT_METRICS = (
    "cpu",
    "cpu_temp",
    "cpu_power",
    "memory",
    "gpu",
    "gpu_temp",
    "gpu_power",
    "disk_read",
    "disk_write",
    "network_receive",
    "network_send",
    "processes",
)
WIDGET_STATS_DEFAULT_LIMIT = 12

ERROR_MESSAGE_KEYS = {
    "connection_lost": "error.connection_lost",
    "invalid_response": "error.invalid_response",
    "launch_failed": "error.launch_failed",
    "bridge_not_started": "error.bridge_not_started",
    "timeout": "error.timeout",
    "bridge_exited": "error.bridge_exited",
    "argus_updating": "error.argus_updating",
    "configured_path_missing": "error.configured_path_missing",
    "executable_missing": "error.executable_missing_message",
}


class ArgusError(Exception):
    """An error with a stable code; the plugin localizes it for display."""

    def __init__(self, code: str, *, raw_message: str = "", **params: Any) -> None:
        self.code = code
        self.raw_message = raw_message
        self.params = params
        super().__init__(raw_message or code)


class Translator:
    """Per-query translation cache with simple {name} placeholder formatting."""

    def __init__(self, api: PublicAPI, ctx: Context) -> None:
        self._api = api
        self._ctx = ctx
        self._cache: dict[str, str] = {}

    async def text(self, key: str, **params: Any) -> str:
        template = self._cache.get(key)
        if template is None:
            try:
                template = await self._api.get_translation(self._ctx, key)
            except Exception:  # noqa: BLE001 - a broken translation must not break queries
                template = ""
            if not template:
                template = key
            self._cache[key] = template
        if not params:
            return template
        try:
            return template.format(**params)
        except (KeyError, IndexError, ValueError):
            return template


# ---------------------------------------------------------------------------
# Locating argus.exe
# ---------------------------------------------------------------------------


def _candidate_paths() -> list[Path]:
    candidates: list[Path] = []
    env_path = os.environ.get("ARGUS_PATH", "").strip()
    if env_path:
        candidates.append(Path(os.path.expandvars(env_path)))

    which = shutil.which("argus") or shutil.which("argus.exe")
    if which:
        candidates.append(Path(which))

    for variable in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
        base = os.environ.get(variable, "").strip()
        if not base:
            continue
        candidates.append(Path(base) / "Argus" / "argus.exe")
        candidates.append(Path(base) / "Programs" / "Argus" / "argus.exe")

    scoop_roots = [Path.home() / "scoop"]
    scoop_env = os.environ.get("SCOOP", "").strip()
    if scoop_env:
        scoop_roots.insert(0, Path(os.path.expandvars(scoop_env)))
    for scoop_root in scoop_roots:
        candidates.append(scoop_root / "apps" / "argus" / "current" / "argus.exe")
        candidates.append(scoop_root / "shims" / "argus.exe")
    return candidates


def find_argus_executable(configured: str = "") -> str | None:
    """Resolve argus.exe from the setting first, then common locations."""
    configured = configured.strip().strip('"')
    if configured:
        path = Path(os.path.expandvars(configured))
        if path.is_dir():
            path = path / "argus.exe"
        return str(path) if path.is_file() else None

    seen: set[str] = set()
    for candidate in _candidate_paths():
        key = str(candidate).lower()
        if key in seen:
            continue
        seen.add(key)
        if candidate.is_file():
            return str(candidate)
    return None


# ---------------------------------------------------------------------------
# MCP client over the argus.exe --mcp stdio bridge
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _plugin_version() -> str:
    base = Path(__file__).resolve().parent
    for candidate in (base / "plugin.json", base.parent / "plugin.json"):
        try:
            data = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        version = data.get("Version") if isinstance(data, dict) else None
        if isinstance(version, str) and version.strip():
            return version.strip()
    return "0.1.0"


class ArgusMcpClient:
    """One persistent bridge process, requests serialized with a lock.

    Argus answers one query at a time, so serializing here also avoids the
    "busy answering another request" error from our own plugin.
    """

    def __init__(self, executable: str | list[str]) -> None:
        # A list is a command prefix, e.g. [sys.executable, "fake-bridge.py"]
        # in tests; production passes the argus.exe path as a string.
        self.command = [executable] if isinstance(executable, str) else list(executable)
        self.executable = self.command[0]
        self._process: asyncio.subprocess.Process | None = None
        self._lock = asyncio.Lock()
        self._next_id = 0
        self._stderr_task: asyncio.Task[None] | None = None
        self._stderr_lines: deque[str] = deque(maxlen=20)

    async def call(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        async with self._lock:
            try:
                return await self._call_locked(tool, arguments)
            except ArgusError:
                raise
            except Exception as exc:  # transport failure: drop the bridge
                stderr_text = await self._stderr_tail()
                await self.close()
                if "being updated" in stderr_text.lower():
                    raise ArgusError("argus_updating", raw_message=stderr_text) from exc
                if stderr_text:
                    raise ArgusError("bridge_exited", raw_message=stderr_text) from exc
                raise ArgusError("connection_lost", error=str(exc)) from exc

    async def _call_locked(self, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        await self._ensure_started()
        reply = await self._request(
            "tools/call",
            {"name": tool, "arguments": arguments},
        )
        result = reply.get("result") or {}
        content = result.get("content") or []
        text = ""
        if content and isinstance(content[0], dict):
            text = str(content[0].get("text") or "")
        if result.get("isError"):
            raise ArgusError("query_rejected", raw_message=text)
        try:
            answer = json.loads(text)
        except (TypeError, ValueError) as exc:
            raise ArgusError("invalid_response") from exc
        if not isinstance(answer, dict):
            raise ArgusError("invalid_response")
        return answer

    async def _ensure_started(self) -> None:
        if self._process is not None and self._process.returncode is None:
            return
        self._stderr_lines.clear()
        creationflags = 0
        if sys.platform == "win32":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            process = await asyncio.create_subprocess_exec(
                *self.command,
                "--mcp",
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=4 * 1024 * 1024,
                creationflags=creationflags,
            )
        except OSError as exc:
            raise ArgusError("launch_failed", error=str(exc)) from exc
        self._process = process
        self._stderr_task = asyncio.create_task(self._drain_stderr(process))
        await self._request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "wox-plugin-argus", "version": _plugin_version()},
            },
        )
        await self._notify("notifications/initialized")

    async def _drain_stderr(self, process: asyncio.subprocess.Process) -> None:
        stream = process.stderr
        if stream is None:
            return
        try:
            while True:
                line = await stream.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").strip()
                if text:
                    self._stderr_lines.append(text[:500])
        except (OSError, ValueError, asyncio.IncompleteReadError):
            return

    async def _stderr_tail(self, timeout: float = 0.5) -> str:
        task = self._stderr_task
        if task is not None:
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=timeout)
            except (asyncio.TimeoutError, asyncio.CancelledError, OSError, ValueError):
                pass
        lines = [line for line in self._stderr_lines if line.strip()]
        return lines[-1] if lines else ""

    async def _bridge_exit_error(self) -> ArgusError:
        stderr_text = await self._stderr_tail()
        await self.close()
        if "being updated" in stderr_text.lower():
            return ArgusError("argus_updating", raw_message=stderr_text)
        return ArgusError("bridge_exited", raw_message=stderr_text)

    async def _request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        process = self._process
        if process is None or process.stdin is None or process.stdout is None:
            raise ArgusError("bridge_not_started")
        self._next_id += 1
        request_id = self._next_id
        payload = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
        process.stdin.write((json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8"))
        await process.stdin.drain()
        deadline = time.monotonic() + REQUEST_TIMEOUT_SECONDS
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                await self.close()
                raise ArgusError("timeout")
            try:
                line = await asyncio.wait_for(process.stdout.readline(), timeout=remaining)
            except asyncio.TimeoutError:
                await self.close()
                raise ArgusError("timeout") from None
            if not line:
                raise await self._bridge_exit_error()
            try:
                reply = json.loads(line.decode("utf-8", errors="replace"))
            except ValueError:
                continue
            if not isinstance(reply, dict) or reply.get("id") != request_id:
                continue  # notification or unrelated message
            if reply.get("error"):
                message = str((reply["error"] or {}).get("message") or "")
                raise ArgusError("rpc_error", raw_message=message)
            return reply

    async def _notify(self, method: str) -> None:
        process = self._process
        if process is None or process.stdin is None:
            return
        payload = {"jsonrpc": "2.0", "method": method}
        process.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
        await process.stdin.drain()

    async def close(self) -> None:
        process, self._process = self._process, None
        task, self._stderr_task = self._stderr_task, None
        if process is not None and process.returncode is None:
            try:
                if process.stdin is not None:
                    process.stdin.close()
                process.terminate()
                try:
                    await asyncio.wait_for(process.wait(), timeout=2.0)
                except asyncio.TimeoutError:
                    process.kill()
                    await process.wait()
            except (OSError, ProcessLookupError):
                pass
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, OSError, ValueError):
                pass
        self._stderr_lines.clear()


# ---------------------------------------------------------------------------
# Formatting helpers
# ---------------------------------------------------------------------------


def _num(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def sum_known(values: Iterable[Any]) -> float | None:
    """Sum the numeric values, or None when none of them is a number."""
    numbers = [number for value in values if (number := _num(value)) is not None]
    return sum(numbers) if numbers else None


def fmt_count(value: Any) -> str:
    if value is None:
        return "—"
    number = _num(value)
    if number is None:
        return str(value)
    return f"{number:.0f}"


def series_has_values(info: Any) -> bool:
    if not isinstance(info, dict):
        return False
    for field in ("mean", "max"):
        values = info.get(field)
        if isinstance(values, list) and any(_num(value) is not None for value in values):
            return True
    return False


def fmt_percent(value: Any) -> str:
    number = _num(value)
    return "—" if number is None else f"{number:.1f}%"


def fmt_percent_value(value: Any) -> str:
    number = _num(value)
    return "—" if number is None else f"{number:.1f}"


def fraction(value: Any) -> float:
    number = _num(value)
    if number is None:
        return 0.0
    return max(0.0, min(1.0, number / 100.0))


def widget_query_id(query: str) -> str:
    return f"open_query:{query}"


def trigger_query(keyword: str, suffix: str = "") -> str:
    """Build a plugin query using the user's effective trigger keyword.

    A bare keyword must keep its trailing space so Wox treats it as a directed
    query rather than the trigger keyword alone.
    """
    keyword = keyword.strip()
    suffix = suffix.strip()
    if not keyword:
        return suffix
    if not suffix:
        return f"{keyword} "
    return f"{keyword} {suffix}"


_BINARY_BYTE_UNITS = (
    (1024.0**5, "PiB", "P"),
    (1024.0**4, "TiB", "T"),
    (1024.0**3, "GiB", "G"),
    (1024.0**2, "MiB", "M"),
    (1024.0, "KiB", "K"),
    (1.0, "B", "B"),
)
_BINARY_RATE_UNITS = tuple((factor, f"{unit}/s", f"{compact}/s") for factor, unit, compact in _BINARY_BYTE_UNITS)
_MIB_UNITS = (
    (1024.0**3, "PiB", "P"),
    (1024.0**2, "TiB", "T"),
    (1024.0, "GiB", "G"),
    (1.0, "MiB", "M"),
)
_GIB_UNITS = (
    (1024.0**2, "PiB", "P"),
    (1024.0, "TiB", "T"),
    (1.0, "GiB", "G"),
)
_KIBPS_UNITS = (
    (1024.0**4, "PiB/s", "P/s"),
    (1024.0**3, "TiB/s", "T/s"),
    (1024.0**2, "GiB/s", "G/s"),
    (1024.0, "MiB/s", "M/s"),
    (1.0, "KiB/s", "K/s"),
)
_POWER_WATT_UNITS = (
    (1_000_000.0, "MW", "MW"),
    (1_000.0, "kW", "kW"),
    (1.0, "W", "W"),
)
_POWER_MILLIWATT_UNITS = (
    (1_000_000.0, "kW", "kW"),
    (1_000.0, "W", "W"),
    (1.0, "mW", "mW"),
)
_FREQUENCY_MHZ_UNITS = (
    (1_000_000.0, "THz", "THz"),
    (1_000.0, "GHz", "GHz"),
    (1.0, "MHz", "MHz"),
)
_NETWORK_MBPS_UNITS = (
    (1_000_000.0, "Tbps", "Tbps"),
    (1_000.0, "Gbps", "Gbps"),
    (1.0, "Mbps", "Mbps"),
)
_TIME_MS_UNITS = (
    (3_600_000.0, "h", "h"),
    (60_000.0, "min", "min"),
    (1_000.0, "s", "s"),
    (1.0, "ms", "ms"),
)


def _format_scaled(
    number: float,
    units: tuple[tuple[float, str, str], ...],
    *,
    compact: bool = False,
    base_decimals: int = 0,
    scaled_decimals: int = 1,
) -> str:
    """Format a number by scaling it upward through a descending unit ladder."""
    magnitude = abs(number)
    index = len(units) - 1
    for candidate, (factor, _full, _compact) in enumerate(units):
        if magnitude >= factor:
            index = candidate
            break
    while True:
        factor, full_unit, compact_unit = units[index]
        decimals = base_decimals if index == len(units) - 1 else scaled_decimals
        scaled = number / factor
        if index > 0:
            ratio = units[index - 1][0] / factor
            if abs(scaled) >= ratio - 0.5 * (10**-decimals):
                index -= 1
                continue
        break
    unit = compact_unit if compact else full_unit
    formatted = f"{scaled:.{decimals}f}"
    if not unit:
        return formatted
    return f"{formatted}{unit}" if compact else f"{formatted} {unit}"


def fmt_mib(value: Any) -> str:
    number = _num(value)
    if number is None:
        return "—"
    return _format_scaled(number, _MIB_UNITS, base_decimals=0, scaled_decimals=1)


def fmt_mib_compact(value: Any) -> str:
    """Short MiB/GiB/TiB label for narrow result tails; tooltips keep the full form."""
    number = _num(value)
    if number is None:
        return "—"
    return _format_scaled(number, _MIB_UNITS, compact=True, base_decimals=0, scaled_decimals=1)


def fmt_kibps(value: Any) -> str:
    number = _num(value)
    if number is None:
        return "—"
    return _format_scaled(number, _KIBPS_UNITS, base_decimals=0, scaled_decimals=1)


def _split_formatted_value(text: str) -> tuple[str, str]:
    number_text, separator, unit_text = text.rpartition(" ")
    if separator:
        return number_text, unit_text
    return text, ""


def split_kibps(value: Any) -> tuple[str, str]:
    """Split a formatted KiB/s reading such as '2.0 MiB/s' into value and unit parts."""
    return _split_formatted_value(fmt_kibps(value))


def split_mib(value: Any) -> tuple[str, str]:
    """Split a formatted MiB reading such as '4.0 GiB' into value and unit parts."""
    return _split_formatted_value(fmt_mib(value))


def fmt_pair(down: Any, up: Any, down_label: str, up_label: str) -> str:
    if _num(down) is None and _num(up) is None:
        return "—"
    return f"{down_label} {fmt_kibps(down)} · {up_label} {fmt_kibps(up)}"


UNIT_SYMBOLS = {
    "percent": "%",
    "celsius": "°C",
    "watts": "W",
    "milliwatts": "mW",
    "volts": "V",
    "megahertz": "MHz",
    "bytes": "B",
    "bytesPerSecond": "B/s",
    "megabitsPerSecond": "Mbps",
    "rpm": "rpm",
    "milliseconds": "ms",
    "count": "",
}

_BYTE_UNIT_FACTORS = {
    "B": 1.0,
    "KiB": 1024.0,
    "MiB": 1024.0**2,
    "GiB": 1024.0**3,
    "TiB": 1024.0**4,
    "PiB": 1024.0**5,
}
_RATE_UNIT_FACTORS = {f"{unit}/s": factor for unit, factor in _BYTE_UNIT_FACTORS.items()}


def unit_symbol(unit: Any) -> str:
    """Return the display symbol for a unit name reported by Argus."""
    key = str(unit or "")
    if key in UNIT_SYMBOLS:
        return UNIT_SYMBOLS[key]
    return key


def _normalize_quantity(number: float, unit: Any) -> tuple[float, str] | None:
    """Convert canonical or suffixed unit names into a base value and canonical unit."""
    key = str(unit or "").strip()
    if not key:
        return None
    if key == "bytes":
        return number, "bytes"
    if key in _BYTE_UNIT_FACTORS:
        return number * _BYTE_UNIT_FACTORS[key], "bytes"
    if key in ("bytesPerSecond", "bytes/s"):
        return number, "bytesPerSecond"
    if key in _RATE_UNIT_FACTORS:
        return number * _RATE_UNIT_FACTORS[key], "bytesPerSecond"
    if key in ("percent", "%"):
        return number, "percent"
    if key in ("celsius", "°C", "℃"):
        return number, "celsius"
    if key in ("watts", "W"):
        return number, "watts"
    if key in ("milliwatts", "mW"):
        return number, "milliwatts"
    if key in ("kilowatts", "kW"):
        return number * 1000.0, "watts"
    if key in ("volts", "V"):
        return number, "volts"
    if key in ("megahertz", "MHz"):
        return number, "megahertz"
    if key in ("gigahertz", "GHz"):
        return number * 1000.0, "megahertz"
    if key in ("megabitsPerSecond", "Mbps"):
        return number, "megabitsPerSecond"
    if key == "Gbps":
        return number * 1000.0, "megabitsPerSecond"
    if key == "rpm":
        return number, "rpm"
    if key in ("milliseconds", "ms"):
        return number, "milliseconds"
    if key == "count":
        return number, "count"
    return None


def fmt_quantity(value: Any, unit: str) -> str:
    """Format a metric value using the unit names or suffixed symbols Argus reports."""
    number = _num(value)
    if number is None:
        return "—"
    normalized = _normalize_quantity(number, unit)
    if normalized is None:
        if number == int(number):
            return f"{number:.0f}"
        return f"{number:.1f}"
    number, canonical = normalized
    if canonical == "percent":
        return f"{number:.1f}%"
    if canonical == "celsius":
        return f"{number:.1f} °C"
    if canonical == "bytes":
        return _format_scaled(number, _BINARY_BYTE_UNITS, base_decimals=0, scaled_decimals=1)
    if canonical == "bytesPerSecond":
        return _format_scaled(number, _BINARY_RATE_UNITS, base_decimals=0, scaled_decimals=1)
    if canonical == "watts":
        return _format_scaled(number, _POWER_WATT_UNITS, base_decimals=1, scaled_decimals=1)
    if canonical == "milliwatts":
        return _format_scaled(number, _POWER_MILLIWATT_UNITS, base_decimals=0, scaled_decimals=1)
    if canonical == "volts":
        return f"{number:.1f} V"
    if canonical == "megahertz":
        return _format_scaled(number, _FREQUENCY_MHZ_UNITS, base_decimals=0, scaled_decimals=1)
    if canonical == "megabitsPerSecond":
        return _format_scaled(number, _NETWORK_MBPS_UNITS, base_decimals=0, scaled_decimals=1)
    if canonical == "rpm":
        return f"{number:.0f} rpm"
    if canonical == "milliseconds":
        return _format_scaled(number, _TIME_MS_UNITS, base_decimals=1, scaled_decimals=1)
    if canonical == "count":
        return f"{number:.0f}"
    return f"{number:.0f}" if number == int(number) else f"{number:.1f}"


def fmt_quantity_with_unit(value: Any, unit: Any) -> str:
    """Format a quantity with its raw unit preserved when the unit is unknown."""
    number = _num(value)
    if number is None:
        return "—"
    key = str(unit or "").strip()
    if _normalize_quantity(number, key) is not None:
        return fmt_quantity(number, key)
    text = f"{number:.0f}" if number == int(number) else f"{number:.1f}"
    return f"{text} {key}".strip()


def split_quantity(value: Any, unit: str) -> tuple[str, str]:
    """Split a spaced formatted quantity such as '65.0 W' into value and unit parts."""
    text = fmt_quantity(value, unit)
    number_text, separator, unit_text = text.rpartition(" ")
    if separator:
        return number_text, unit_text
    return text, ""


def fmt_size_gib(value: Any) -> str:
    number = _num(value)
    if number is None:
        return "—"
    return _format_scaled(number, _GIB_UNITS, base_decimals=1, scaled_decimals=1)


def fmt_iso_time(text: Any, *, with_date: bool = True) -> str:
    raw = str(text or "")
    if not raw:
        return "—"
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return raw
    return f"{parsed:%m-%d %H:%M}" if with_date else f"{parsed:%H:%M}"


def fmt_time_range(start: Any, end: Any) -> str:
    """Format an ISO time range compactly for a result subtitle."""
    raw_start = str(start or "")
    raw_end = str(end or "")
    if not raw_start and not raw_end:
        return "—"
    try:
        start_dt = datetime.fromisoformat(raw_start.replace("Z", "+00:00"))
        end_dt = datetime.fromisoformat(raw_end.replace("Z", "+00:00"))
    except ValueError:
        pass
    else:
        if start_dt.date() == end_dt.date():
            return f"{start_dt:%m-%d %H:%M}–{end_dt:%H:%M}"
        return f"{start_dt:%m-%d %H:%M}–{end_dt:%m-%d %H:%M}"
    return f"{fmt_iso_time(raw_start)}–{fmt_iso_time(raw_end)}"


def iso_to_millis(value: Any) -> int | None:
    raw = str(value or "")
    if not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.astimezone()
    return int(parsed.timestamp() * 1000)


DURATION_UNIT_KEYS = {
    "seconds": "duration.seconds",
    "minutes": "duration.minutes",
    "hours": "duration.hours",
    "days": "duration.days",
}


def fmt_duration_seconds(seconds: Any) -> tuple[str, float]:
    """Return (unit_key, value) describing a duration, promoting near unit boundaries."""
    number = _num(seconds)
    if number is None or number <= 0:
        return "seconds", 0
    if number >= 86400 - 180:
        return "days", number / 86400
    if number >= 3600 - 30:
        return "hours", number / 3600
    if number >= 60 - 0.5:
        return "minutes", number / 60
    return "seconds", number


async def format_duration_text(
    tr: Translator,
    seconds: Any,
    *,
    seconds_decimals: int = 0,
    minutes_decimals: int = 0,
) -> str:
    unit, value = fmt_duration_seconds(seconds)
    if unit in ("days", "hours"):
        value_text = f"{value:.1f}"
    elif unit == "minutes":
        value_text = f"{value:.{minutes_decimals}f}"
    else:
        value_text = f"{value:.{seconds_decimals}f}"
    return await tr.text(DURATION_UNIT_KEYS[unit], value=value_text)


def expand_path(path: str) -> str:
    """Expand %VAR% placeholders Argus leaves in paths; keep <user> as is."""
    return os.path.expandvars(path)


def path_is_openable(path: str) -> bool:
    return bool(path) and "<" not in path and ">" not in path


def md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


_BIDI_CONTROL_CHARS = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
_WHITESPACE_RUN = re.compile(r"\s+")
_MD_INLINE_SPECIAL = re.compile(r"([\\`*_\[\]{}<>|~&])")


def clean_window_titles(detail: dict[str, Any] | None) -> list[str]:
    """Return display-safe taskbar window titles in Argus's front-to-back order."""
    raw = detail.get("windows") if isinstance(detail, dict) else None
    if not isinstance(raw, list):
        return []
    titles: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            continue
        text = _WHITESPACE_RUN.sub(" ", item)
        text = "".join(char for char in text if char not in _BIDI_CONTROL_CHARS and unicodedata.category(char) != "Cc").strip()
        if text:
            titles.append(text)
    return titles


def md_escape_inline(text: str) -> str:
    """Escape characters that can start inline Markdown or HTML constructs."""
    return _MD_INLINE_SPECIAL.sub(r"\\\1", text)


def truncate_window_title(title: str, limit: int = WINDOW_TITLE_PREVIEW_CHARS) -> str:
    """Truncate before Markdown escaping so escapes never count toward the limit."""
    if len(title) <= limit:
        return title
    return title[: limit - 1].rstrip() + "…"


def icon(relative: str = PLUGIN_ICON) -> WoxImage:
    return WoxImage(image_type=WoxImageType.RELATIVE, image_data=relative)


def tail(
    text: str,
    category: ResultTailTextCategory = ResultTailTextCategory.DEFAULT,
    *,
    tooltip: str = "",
) -> ResultTail:
    return ResultTail(type=ResultTailType.TEXT, text=text, text_category=category, tooltip=tooltip)


def markdown_preview(text: str, *, hidden: bool = False) -> WoxPreview:
    return WoxPreview(preview_type=WoxPreviewType.MARKDOWN, preview_data=text, default_hidden=hidden)


# ---------------------------------------------------------------------------
# Windows helpers (plugin-side, not through Argus)
# ---------------------------------------------------------------------------


def service_image_path(service_name: str) -> str:
    """Argus does not return service program paths; read ImagePath ourselves."""
    if sys.platform != "win32" or not service_name:
        return ""
    try:
        import winreg

        key_path = rf"SYSTEM\CurrentControlSet\Services\{service_name}"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
            value, _ = winreg.QueryValueEx(key, "ImagePath")
    except OSError:
        return ""
    text = os.path.expandvars(str(value)).strip()
    if text.startswith('"'):
        end = text.find('"', 1)
        return text[1:end] if end > 0 else text.strip('"')
    # Unquoted paths may carry arguments; cut at the first .exe boundary.
    match = re.search(r"\.exe\b", text, flags=re.IGNORECASE)
    return text[: match.end()] if match else text


def terminate_process(pid: int) -> tuple[bool, str]:
    """Terminate a process and return (ok, translation_key)."""
    if sys.platform != "win32":
        return False, "terminate.windows_only"
    import ctypes
    from ctypes import wintypes

    process_terminate = 0x0001
    process_query_limited = 0x1000
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    handle = kernel32.OpenProcess(process_terminate | process_query_limited, False, pid)
    if not handle:
        return False, "terminate.open_failed"
    try:
        if not kernel32.TerminateProcess(handle, 1):
            return False, "terminate.failed"
        kernel32.WaitForSingleObject(handle, 3000)
        exit_code = wintypes.DWORD()
        if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)) and exit_code.value == 259:
            return False, "terminate.still_running"
        return True, "terminate.success"
    finally:
        kernel32.CloseHandle(handle)


def launch_detached(command: str | list[str]) -> None:
    """Start an independent Windows app outside Wox's plugin job.

    Wox assigns each plugin host to a kill-on-close Job Object. Python children
    only break away when launched with DETACHED_PROCESS, which the host extends
    with CREATE_BREAKAWAY_FROM_JOB.
    """
    args = [command] if isinstance(command, str) else list(command)
    subprocess.Popen(args, close_fds=True, creationflags=subprocess.DETACHED_PROCESS)  # type: ignore[attr-defined]


def open_in_explorer(path: str) -> None:
    expanded = expand_path(path)
    if os.path.isdir(expanded):
        os.startfile(expanded)  # type: ignore[attr-defined]  # Windows only
    else:
        launch_detached(["explorer.exe", f"/select,{expanded}"])


# ---------------------------------------------------------------------------
# Query parsing
# ---------------------------------------------------------------------------


def parse_query(command: str, search: str) -> tuple[str, str]:
    """Return (mode, argument). Modes: overview, sort:<key>, search, pid,
    history, trend, services, group, startup, help."""
    command = (command or "").strip().lower()
    search = (search or "").strip()
    if command:
        if command in SORT_COMMANDS:
            return f"sort:{SORT_COMMANDS[command]}", search
        if command in ("history", "trend", "services", "service", "group", "startup", "pid", "help"):
            mode = "services" if command == "service" else command
            return mode, search
        return "search", f"{command} {search}".strip()

    if not search:
        return "overview", ""
    head, _, rest = search.partition(" ")
    head = head.lower()
    rest = rest.strip()
    if head in SORT_COMMANDS:
        return f"sort:{SORT_COMMANDS[head]}", rest
    if head in ("history", "trend", "services", "service", "group", "startup", "pid", "help"):
        mode = "services" if head == "service" else head
        return mode, rest
    return "search", search


def parse_history_range(
    argument: str,
    now: datetime | None = None,
    default: str = "yesterday",
) -> tuple[datetime, datetime, str, str] | None:
    """Parse a time range into (from, to, label, canonical_token)."""
    now = now or datetime.now().astimezone()
    text = argument.strip().lower()
    token = text or default
    today = now.replace(hour=0, minute=0, second=0, microsecond=0)
    if token in ("yesterday", "昨天"):
        return today - timedelta(days=1), today, "history.range.yesterday", "yesterday"
    if token in ("today", "今天"):
        return today, now, "history.range.today", "today"
    if token in ("7d", "week", "一周", "7天"):
        return now - timedelta(days=7), now, "history.range.7d", "7d"
    if token in ("30d", "month", "一个月", "30天"):
        return now - timedelta(days=30), now, "history.range.30d", "30d"
    if token in ("1h", "hour", "一小时"):
        return now - timedelta(hours=1), now, "history.range.1h", "1h"
    if token in ("24h", "一天"):
        return now - timedelta(hours=24), now, "history.range.24h", "24h"
    date_match = re.fullmatch(r"(\d{4}-\d{2}-\d{2})", text)
    if date_match:
        try:
            day = datetime.strptime(text, "%Y-%m-%d").replace(tzinfo=now.tzinfo)
        except ValueError:
            return None
        return day, day + timedelta(days=1), text, text
    return None


def history_range(argument: str, now: datetime | None = None) -> tuple[datetime, datetime, str] | None:
    """Parse a history argument into (from, to, label); label is a translation key or date."""
    parsed = parse_history_range(argument, now)
    if parsed is None:
        return None
    start, end, label, _token = parsed
    return start, end, label


def parse_history_argument(
    argument: str,
    now: datetime | None = None,
) -> tuple[str, datetime | None, tuple[datetime, datetime, str, str] | None, str]:
    """Parse `[range] [sort]` history input.

    Returns (kind, moment, range_tuple, sort_by), where kind is
    'moment', 'range' or 'invalid'.
    """
    moment = history_moment(argument, now)
    if moment is not None and history_range(argument, now) is None:
        return "moment", moment, None, "cpu"

    tokens = argument.split()
    sort_tokens: list[str] = []
    range_tokens: list[str] = []
    for token in tokens:
        lowered = token.lower()
        if lowered in HISTORY_SORT_ALIASES:
            sort_tokens.append(lowered)
        else:
            range_tokens.append(token)
    if len(sort_tokens) > 1:
        return "invalid", None, None, "cpu"
    sort_by = HISTORY_SORT_ALIASES[sort_tokens[0]] if sort_tokens else "cpu"
    parsed = parse_history_range(" ".join(range_tokens), now)
    if parsed is None:
        return "invalid", None, None, sort_by
    return "range", None, parsed, sort_by


def parse_trend_argument(
    argument: str,
    now: datetime | None = None,
) -> tuple[tuple[datetime, datetime, str, str] | None, str, bool]:
    """Parse `[range] [metric]` input.

    Returns (range_tuple, metric_input, valid). metric_input may be a preset
    alias or a raw metric key returned by list_history_metrics.
    """
    tokens = argument.split()
    range_token = ""
    metric_token = ""
    for token in tokens:
        lowered = token.lower()
        if lowered in TREND_METRIC_ALIASES and not metric_token:
            metric_token = lowered
        elif parse_history_range(token, now) is not None and not range_token:
            range_token = token.lower()
        elif not metric_token:
            metric_token = token
        else:
            return None, metric_token, False
    parsed = parse_history_range(range_token, now, default="24h")
    if parsed is None:
        return None, metric_token, False
    return parsed, metric_token or "cpu", True


def parse_service_argument(argument: str) -> tuple[str, str]:
    """Return (state, name_filter) from `[running|stopped|all] [name]`."""
    parts = argument.strip().split(None, 1)
    if parts and parts[0].lower() in SERVICE_STATE_ALIASES:
        state = SERVICE_STATE_ALIASES[parts[0].lower()]
        name_filter = parts[1].strip() if len(parts) > 1 else ""
        return state, name_filter
    return "all", argument.strip()


def parse_process_history_argument(
    argument: str,
    now: datetime | None = None,
) -> tuple[tuple[datetime, datetime, str, str] | None, list[str], bool]:
    """Parse `[range] [metrics...]` for `pid <pid> history`."""
    now = now or datetime.now().astimezone()
    range_token = ""
    metrics: list[str] = []
    for token in argument.split():
        lowered = token.lower()
        if lowered in PROCESS_HISTORY_METRIC_ALIASES:
            metric = PROCESS_HISTORY_METRIC_ALIASES[lowered]
            if metric not in metrics:
                metrics.append(metric)
        elif parse_history_range(token, now) is not None and not range_token:
            range_token = lowered
        else:
            return None, [], False
    parsed = parse_history_range(range_token, now, default="24h")
    if parsed is None:
        return None, [], False
    if not metrics:
        metrics = ["cpu", "memory"]
    return parsed, metrics, True


def parse_group_argument(argument: str) -> tuple[str, str]:
    """Return (sort_by, name_filter) from `[cpu|mem|gpu|npu|disk|net] [name]`."""
    parts = argument.strip().split(None, 1)
    if parts and parts[0].lower() in HISTORY_SORT_ALIASES:
        sort_by = HISTORY_SORT_ALIASES[parts[0].lower()]
        if sort_by == "cpuPeak":
            sort_by = "cpu"
        name_filter = parts[1].strip() if len(parts) > 1 else ""
        return sort_by, name_filter
    return "cpu", argument.strip()


def history_moment(argument: str, now: datetime | None = None) -> datetime | None:
    now = now or datetime.now().astimezone()
    text = argument.strip()
    for pattern in ("%Y-%m-%d %H:%M", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text, pattern).replace(tzinfo=now.tzinfo)
        except ValueError:
            pass
    time_match = re.fullmatch(r"(\d{1,2}):(\d{2})", text)
    if time_match:
        hour, minute = int(time_match.group(1)), int(time_match.group(2))
        if hour > 23 or minute > 59:
            return None
        return now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    return None


# ---------------------------------------------------------------------------
# Plugin
# ---------------------------------------------------------------------------

ActionCallback = Callable[[Context, ActionContext], Awaitable[None]]


class ArgusPlugin(Plugin):
    api: PublicAPI

    def __init__(self) -> None:
        self._client: ArgusMcpClient | None = None
        self._client_path: str = ""
        self._cache: dict[str, tuple[float, dict[str, Any]]] = {}
        # Injectable for tests: replaces the MCP round trip.
        self.call_override: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]] | None = None
        self.executable_override: str | None = None

    async def init(self, ctx: Context, params: PluginInitParams) -> None:
        self.api = params.api
        await self.api.on_setting_changed(ctx, self._on_setting_changed)

    async def _on_setting_changed(self, ctx: Context, key: str, value: str) -> None:
        if key == "argus_path":
            self._cache.clear()
            if self._client is not None:
                await self._client.close()
                self._client = None
                self._client_path = ""

    # -- settings and MCP access -------------------------------------------

    async def _setting(self, ctx: Context, key: str, default: str = "") -> str:
        try:
            value = await self.api.get_setting(ctx, key)
        except Exception:  # noqa: BLE001 - a broken setting must not break queries
            return default
        value = (value or "").strip()
        return value if value else default

    async def _executable(self, ctx: Context) -> str:
        if self.executable_override:
            return self.executable_override
        configured = await self._setting(ctx, "argus_path")
        executable = find_argus_executable(configured)
        if executable is None:
            if configured:
                raise ArgusError("configured_path_missing", path=configured)
            raise ArgusError("executable_missing")
        return executable

    async def _limit(self, ctx: Context) -> int:
        raw = await self._setting(ctx, "result_limit", str(DEFAULT_RESULT_LIMIT))
        try:
            return max(1, min(MAX_RESULT_LIMIT, int(raw)))
        except ValueError:
            return DEFAULT_RESULT_LIMIT

    async def _detail_limit(self, ctx: Context) -> int:
        raw = await self._setting(ctx, "detail_limit", str(DEFAULT_DETAIL_LIMIT))
        try:
            return max(0, min(MAX_DETAIL_LIMIT, int(raw)))
        except ValueError:
            return DEFAULT_DETAIL_LIMIT

    async def _confirm_end(self, ctx: Context) -> bool:
        return (await self._setting(ctx, "confirm_end_process", "true")).lower() != "false"

    async def _call(
        self,
        ctx: Context,
        tool: str,
        arguments: dict[str, Any],
        cache_ttl: float = 0.0,
    ) -> dict[str, Any]:
        cache_key = json.dumps([tool, arguments], sort_keys=True, ensure_ascii=False)
        if cache_ttl > 0:
            cached = self._cache.get(cache_key)
            if cached and time.monotonic() - cached[0] < cache_ttl:
                return cached[1]
        if self.call_override is not None:
            answer = await self.call_override(tool, arguments)
        else:
            executable = await self._executable(ctx)
            if self._client is None or self._client_path != executable:
                if self._client is not None:
                    await self._client.close()
                self._client = ArgusMcpClient(executable)
                self._client_path = executable
            answer = await self._client.call(tool, arguments)
        if cache_ttl > 0:
            self._cache[cache_key] = (time.monotonic(), answer)
        return answer

    def _evict(self, tool: str, arguments: dict[str, Any]) -> None:
        cache_key = json.dumps([tool, arguments], sort_keys=True, ensure_ascii=False)
        self._cache.pop(cache_key, None)

    async def _history_metrics(self, ctx: Context) -> dict[str, dict[str, Any]]:
        answer = await self._call(ctx, "list_history_metrics", {}, cache_ttl=60.0)
        metrics: dict[str, dict[str, Any]] = {}
        for metric in answer.get("metrics") or []:
            if not isinstance(metric, dict):
                continue
            key = str(metric.get("key") or "")
            if key:
                metrics[key] = metric
        return metrics

    # -- homepage widgets ----------------------------------------------------

    def _widget_action(self, action_id: str, title_key: str) -> WidgetAction:
        return {"Id": action_id, "Title": f"i18n:{title_key}"}

    async def _effective_trigger_keyword(self, ctx: Context, query: Query | None = None) -> str:
        keyword = (query.trigger_keyword if query is not None else "").strip()
        if keyword and keyword != "*":
            return keyword
        try:
            result = await self.api.get_trigger_keywords(ctx, GetTriggerKeywordsOption())
        except Exception:  # noqa: BLE001 - query actions degrade gracefully without a keyword
            return ""
        for candidate in result.trigger_keywords:
            candidate = str(candidate or "").strip()
            if candidate and candidate != "*":
                return candidate
        return ""

    def _widget_query_action(self, keyword: str, suffix: str = "") -> WidgetAction:
        action_id = widget_query_id(trigger_query(keyword, suffix))
        if not suffix.strip():
            return self._widget_action(action_id, "widget.action.open_overview")
        if suffix.startswith("pid "):
            return self._widget_action(action_id, "action.view_details")
        if suffix.startswith("trend "):
            return self._widget_action(action_id, "widget.action.open_trend")
        return self._widget_action(action_id, "widget.action.open_sorted")

    async def _widget_open_argus_action(self, ctx: Context) -> WidgetAction | None:
        try:
            await self._executable(ctx)
        except ArgusError:
            return None
        return self._widget_action("open_argus", "action.open_argus")

    async def _widget_failure_snapshot(
        self,
        ctx: Context,
        tr: Translator,
        instance_id: str,
        widget_id: str,
        err: ArgusError,
    ) -> WidgetSnapshot:
        actions: list[WidgetAction] = []
        open_action = await self._widget_open_argus_action(ctx)
        if open_action is not None:
            actions.append(open_action)
        title_key = WIDGET_TITLE_KEYS.get(widget_id, "widget.unknown")
        summary = await self._error_summary(tr, err)
        return {
            "InstanceId": instance_id,
            "Title": await tr.text(title_key),
            "TitleIcon": "relative:images/app.svg",
            "Error": summary[1] if summary is not None else await self._error_message(tr, err),
            "Actions": actions,
            "CardActionIds": [action["Id"] for action in actions],
            "UpdatedAtMs": int(time.time() * 1000),
        }

    async def _widget_overview_snapshot(
        self,
        ctx: Context,
        tr: Translator,
        instance_id: str,
        keyword: str,
    ) -> WidgetSnapshot:
        overview = await self._call(ctx, "get_overview", {}, cache_ttl=1.0)
        gauges: list[WidgetMetric] = []

        cpu = overview.get("cpu") or {}
        cpu_usage = _num(cpu.get("usagePercent"))
        cpu_details: list[str] = []
        if cpu.get("packageCelsius") is not None:
            cpu_details.append(fmt_quantity(cpu.get("packageCelsius"), "celsius"))
        if cpu.get("clockMHz"):
            cpu_details.append(fmt_quantity(cpu.get("clockMHz"), "megahertz"))
        gauges.append(
            {
                "Id": "cpu",
                "Label": await tr.text("resource.cpu"),
                "Value": fmt_percent_value(cpu_usage),
                "Unit": "%",
                "Fraction": fraction(cpu_usage),
                "Subtitle": " · ".join(cpu_details) or str(cpu.get("name") or ""),
                "Tooltip": f"{cpu.get('name') or 'CPU'} · {fmt_percent(cpu_usage)}",
            }
        )

        memory = overview.get("memory") or {}
        memory_usage = _num(memory.get("usedPercent"))
        gauges.append(
            {
                "Id": "memory",
                "Label": await tr.text("resource.memory"),
                "Value": fmt_percent_value(memory_usage),
                "Unit": "%",
                "Fraction": fraction(memory_usage),
                "Subtitle": f"{fmt_mib(memory.get('usedMiB'))} / {fmt_mib(memory.get('totalMiB'))}",
                "Tooltip": f"{fmt_percent(memory_usage)} · {fmt_mib(memory.get('usedMiB'))} / {fmt_mib(memory.get('totalMiB'))}",
            }
        )

        for gpu in overview.get("gpus") or []:
            if not isinstance(gpu, dict):
                continue
            gpu_usage = _num(gpu.get("usagePercent"))
            gpu_details: list[str] = []
            if gpu.get("celsius") is not None:
                gpu_details.append(fmt_quantity(gpu.get("celsius"), "celsius"))
            if gpu.get("watts") is not None:
                gpu_details.append(fmt_quantity(gpu.get("watts"), "watts"))
            gauges.append(
                {
                    "Id": f"gpu_{len([g for g in gauges if str(g.get('Id', '')).startswith('gpu')])}",
                    "Label": await tr.text("resource.gpu"),
                    "Value": fmt_percent_value(gpu_usage),
                    "Unit": "%",
                    "Fraction": fraction(gpu_usage),
                    "Subtitle": " · ".join([str(gpu.get("name") or "GPU"), *gpu_details]),
                    "Tooltip": f"{gpu.get('name') or 'GPU'} · {fmt_percent(gpu_usage)}",
                }
            )

        for npu in overview.get("npus") or []:
            if not isinstance(npu, dict):
                continue
            npu_usage = _num(npu.get("utilizationPercent"))
            if npu_usage is None:
                continue
            npu_name = str(npu.get("name") or await tr.text("resource.npu"))
            gauges.append(
                {
                    "Id": f"npu_{len([g for g in gauges if str(g.get('Id', '')).startswith('npu')])}",
                    "Label": await tr.text("resource.npu"),
                    "Value": fmt_percent_value(npu_usage),
                    "Unit": "%",
                    "Fraction": fraction(npu_usage),
                    "Subtitle": npu_name,
                    "Tooltip": f"{npu_name} · {fmt_percent(npu_usage)}",
                }
            )

        actions: list[WidgetAction] = []
        open_action = await self._widget_open_argus_action(ctx)
        if open_action is not None:
            actions.append(open_action)
        overview_action = self._widget_query_action(keyword)
        actions.append(overview_action)
        return {
            "InstanceId": instance_id,
            "Title": await tr.text("widget.overview.title"),
            "TitleIcon": "relative:images/app.svg",
            "GaugeStyle": "ring",
            "Gauges": gauges,
            "Actions": actions,
            "CardActionIds": [action["Id"] for action in actions],
            "UpdatedAtMs": int(time.time() * 1000),
        }

    def _widget_stats_settings(self, settings: dict[str, Any]) -> list[str]:
        valid = set(WIDGET_STATS_METRIC_ORDER)
        raw_metrics = settings.get("metrics")
        if raw_metrics is None or not str(raw_metrics).strip():
            selected = set(WIDGET_STATS_DEFAULT_METRICS)
        else:
            tokens = [token for token in re.split(r"[,\s]+", str(raw_metrics).lower()) if token]
            if "all" in tokens:
                selected = set(valid)
            else:
                selected = {token for token in tokens if token in valid}
            if not selected:
                selected = set(WIDGET_STATS_DEFAULT_METRICS)

        ordered: list[str] = []
        raw_order = str(settings.get("order") or "")
        for token in re.split(r"[,\s]+", raw_order.lower()):
            if token in selected and token not in ordered:
                ordered.append(token)
        for metric_id in WIDGET_STATS_METRIC_ORDER:
            if metric_id in selected and metric_id not in ordered:
                ordered.append(metric_id)

        raw_limit = str(settings.get("limit") or str(WIDGET_STATS_DEFAULT_LIMIT)).strip()
        try:
            limit = int(raw_limit)
        except ValueError:
            limit = WIDGET_STATS_DEFAULT_LIMIT
        limit = max(1, min(WIDGET_STATS_DEFAULT_LIMIT, limit))
        return ordered[:limit]

    async def _widget_stats_snapshot(
        self,
        ctx: Context,
        tr: Translator,
        instance_id: str,
        settings: dict[str, Any],
        keyword: str,
    ) -> WidgetSnapshot:
        overview = await self._call(ctx, "get_overview", {}, cache_ttl=1.0)
        metrics_by_key: dict[str, list[WidgetMetric]] = {}
        cpu_query_action = self._widget_query_action(keyword, "cpu")
        memory_query_action = self._widget_query_action(keyword, "mem")
        gpu_query_action = self._widget_query_action(keyword, "gpu")
        npu_query_action = self._widget_query_action(keyword, "npu")
        disk_query_action = self._widget_query_action(keyword, "disk")
        network_query_action = self._widget_query_action(keyword, "net")
        query_actions = {
            action["Id"]: action
            for action in (
                cpu_query_action,
                memory_query_action,
                gpu_query_action,
                npu_query_action,
                disk_query_action,
                network_query_action,
            )
        }

        def add_metric(metric_key: str, metric: WidgetMetric) -> None:
            metrics_by_key.setdefault(metric_key, []).append(metric)

        cpu = overview.get("cpu") or {}
        cpu_usage = _num(cpu.get("usagePercent"))
        cpu_details: list[str] = []
        if cpu.get("packageCelsius") is not None:
            cpu_details.append(fmt_quantity(cpu.get("packageCelsius"), "celsius"))
        if cpu.get("clockMHz"):
            cpu_details.append(fmt_quantity(cpu.get("clockMHz"), "megahertz"))
        cpu_action = cpu_query_action["Id"]
        add_metric(
            "cpu",
            {
                "Id": "cpu",
                "Label": await tr.text("resource.cpu"),
                "Value": fmt_percent_value(cpu_usage),
                "Unit": "%",
                "Subtitle": " · ".join(cpu_details),
                "Tooltip": await tr.text(
                    "overview.cpu.subtitle",
                    cores=cpu.get("cores") or "—",
                    logical=cpu.get("logicalProcessors") or "—",
                ),
                "ActionIds": [cpu_action],
            },
        )
        if cpu.get("packageCelsius") is not None:
            cpu_temp_value, cpu_temp_unit = split_quantity(cpu.get("packageCelsius"), "celsius")
            cpu_temp_label = await tr.text("widget.stats.cpu_temp")
            add_metric(
                "cpu_temp",
                {
                    "Id": "cpu_temp",
                    "Label": cpu_temp_label,
                    "Value": cpu_temp_value,
                    "Unit": cpu_temp_unit,
                    "Tooltip": f"{cpu_temp_label} · {fmt_quantity(cpu.get('packageCelsius'), 'celsius')}",
                    "ActionIds": [cpu_action],
                },
            )
        if cpu.get("packageWatts") is not None:
            cpu_power_value, cpu_power_unit = split_quantity(cpu.get("packageWatts"), "watts")
            cpu_power_label = await tr.text("widget.stats.cpu_power")
            add_metric(
                "cpu_power",
                {
                    "Id": "cpu_power",
                    "Label": cpu_power_label,
                    "Value": cpu_power_value,
                    "Unit": cpu_power_unit,
                    "Tooltip": f"{cpu_power_label} · {fmt_quantity(cpu.get('packageWatts'), 'watts')}",
                    "ActionIds": [cpu_action],
                },
            )
        if cpu.get("clockMHz"):
            cpu_clock_value, cpu_clock_unit = split_quantity(cpu.get("clockMHz"), "megahertz")
            cpu_clock_label = await tr.text("widget.stats.cpu_clock")
            add_metric(
                "cpu_clock",
                {
                    "Id": "cpu_clock",
                    "Label": cpu_clock_label,
                    "Value": cpu_clock_value,
                    "Unit": cpu_clock_unit,
                    "Tooltip": f"{cpu_clock_label} · {fmt_quantity(cpu.get('clockMHz'), 'megahertz')}",
                    "ActionIds": [cpu_action],
                },
            )

        memory = overview.get("memory") or {}
        memory_usage = _num(memory.get("usedPercent"))
        memory_action = memory_query_action["Id"]
        add_metric(
            "memory",
            {
                "Id": "memory",
                "Label": await tr.text("resource.memory"),
                "Value": fmt_percent_value(memory_usage),
                "Unit": "%",
                "Subtitle": f"{fmt_mib(memory.get('usedMiB'))} / {fmt_mib(memory.get('totalMiB'))}",
                "Tooltip": await tr.text(
                    "overview.memory.subtitle",
                    used=fmt_mib(memory.get("usedMiB")),
                    total=fmt_mib(memory.get("totalMiB")),
                    available=fmt_mib(memory.get("availableMiB")),
                    committed=fmt_mib(memory.get("committedMiB")),
                    commit_limit=fmt_mib(memory.get("commitLimitMiB")),
                ),
                "ActionIds": [memory_action],
            },
        )
        available_mib = _num(memory.get("availableMiB"))
        if available_mib is not None:
            memory_available_value, memory_available_unit = split_mib(available_mib)
            memory_available_label = await tr.text("widget.stats.memory_available")
            add_metric(
                "memory_available",
                {
                    "Id": "memory_available",
                    "Label": memory_available_label,
                    "Value": memory_available_value,
                    "Unit": memory_available_unit,
                    "Tooltip": f"{memory_available_label} · {fmt_mib(available_mib)}",
                    "ActionIds": [memory_action],
                },
            )

        gpus = [gpu for gpu in overview.get("gpus") or [] if isinstance(gpu, dict)]
        gpu_action = gpu_query_action["Id"]
        multiple_gpus = len(gpus) > 1
        for gpu_index, gpu in enumerate(gpus):
            id_suffix = "" if gpu_index == 0 else f"_{gpu_index}"
            label_suffix = f" {gpu_index + 1}" if multiple_gpus else ""
            gpu_name = str(gpu.get("name") or await tr.text("resource.gpu"))
            gpu_usage = _num(gpu.get("usagePercent"))
            add_metric(
                "gpu",
                {
                    "Id": f"gpu{id_suffix}",
                    "Label": gpu_name,
                    "Value": fmt_percent_value(gpu_usage),
                    "Unit": "%",
                    "Subtitle": f"{fmt_mib(gpu.get('dedicatedUsedMiB'))} / {fmt_mib(gpu.get('dedicatedTotalMiB'))}",
                    "Tooltip": await tr.text(
                        "overview.gpu.subtitle",
                        used=fmt_mib(gpu.get("dedicatedUsedMiB")),
                        total=fmt_mib(gpu.get("dedicatedTotalMiB")),
                        shared=fmt_mib(gpu.get("sharedUsedMiB")),
                    ),
                    "ActionIds": [gpu_action],
                },
            )
            gpu_celsius = _num(gpu.get("celsius"))
            if gpu_celsius is not None:
                gpu_temp_value, gpu_temp_unit = split_quantity(gpu_celsius, "celsius")
                gpu_temp_label = await tr.text("widget.stats.gpu_temp")
                gpu_temp_label += label_suffix
                add_metric(
                    "gpu_temp",
                    {
                        "Id": f"gpu_temp{id_suffix}",
                        "Label": gpu_temp_label,
                        "Value": gpu_temp_value,
                        "Unit": gpu_temp_unit,
                        "Tooltip": f"{gpu_name} · {gpu_temp_label} · {fmt_quantity(gpu_celsius, 'celsius')}",
                        "ActionIds": [gpu_action],
                    },
                )
            gpu_watts = _num(gpu.get("watts"))
            if gpu_watts is not None:
                gpu_power_value, gpu_power_unit = split_quantity(gpu_watts, "watts")
                gpu_power_label = await tr.text("widget.stats.gpu_power")
                gpu_power_label += label_suffix
                add_metric(
                    "gpu_power",
                    {
                        "Id": f"gpu_power{id_suffix}",
                        "Label": gpu_power_label,
                        "Value": gpu_power_value,
                        "Unit": gpu_power_unit,
                        "Tooltip": f"{gpu_name} · {gpu_power_label} · {fmt_quantity(gpu_watts, 'watts')}",
                        "ActionIds": [gpu_action],
                    },
                )
            gpu_used_mib = _num(gpu.get("dedicatedUsedMiB"))
            if gpu_used_mib is not None:
                gpu_vram_value, gpu_vram_unit = split_mib(gpu_used_mib)
                gpu_vram_label = await tr.text("widget.stats.gpu_vram")
                gpu_vram_label += label_suffix
                gpu_total_mib = _num(gpu.get("dedicatedTotalMiB"))
                vram_detail = fmt_mib(gpu_used_mib)
                if gpu_total_mib is not None:
                    vram_detail = f"{vram_detail} / {fmt_mib(gpu_total_mib)}"
                add_metric(
                    "gpu_vram",
                    {
                        "Id": f"gpu_vram{id_suffix}",
                        "Label": gpu_vram_label,
                        "Value": gpu_vram_value,
                        "Unit": gpu_vram_unit,
                        "Tooltip": f"{gpu_name} · {gpu_vram_label} · {vram_detail}",
                        "ActionIds": [gpu_action],
                    },
                )

        npus = [(npu, _num(npu.get("utilizationPercent"))) for npu in overview.get("npus") or [] if isinstance(npu, dict)]
        npus = [(npu, usage) for npu, usage in npus if usage is not None]
        npu_action = npu_query_action["Id"]
        multiple_npus = len(npus) > 1
        for npu_index, (npu, npu_usage) in enumerate(npus):
            npu_id_suffix = "" if npu_index == 0 else f"_{npu_index}"
            npu_label_suffix = f" {npu_index + 1}" if multiple_npus else ""
            npu_name = str(npu.get("name") or await tr.text("resource.npu"))
            npu_metric_label = npu_name + npu_label_suffix
            add_metric(
                "npu",
                {
                    "Id": f"npu{npu_id_suffix}",
                    "Label": npu_metric_label,
                    "Value": fmt_percent_value(npu_usage),
                    "Unit": "%",
                    "Tooltip": f"{npu_metric_label} · {fmt_percent(npu_usage)}",
                    "ActionIds": [npu_action],
                },
            )

        disks = [d for d in overview.get("disks") or [] if isinstance(d, dict)]
        disk_read = sum_known(d.get("readKiBps") for d in disks)
        disk_write = sum_known(d.get("writeKiBps") for d in disks)
        disk_action = disk_query_action["Id"]
        if disk_read is not None:
            disk_read_label = await tr.text("widget.stats.disk_read")
            disk_read_value, disk_read_unit = split_kibps(disk_read)
            add_metric(
                "disk_read",
                {
                    "Id": "disk_read",
                    "Label": disk_read_label,
                    "Value": disk_read_value,
                    "Unit": disk_read_unit,
                    "Tooltip": f"{disk_read_label} · {fmt_kibps(disk_read)}",
                    "ActionIds": [disk_action],
                },
            )
        if disk_write is not None:
            disk_write_label = await tr.text("widget.stats.disk_write")
            disk_write_value, disk_write_unit = split_kibps(disk_write)
            add_metric(
                "disk_write",
                {
                    "Id": "disk_write",
                    "Label": disk_write_label,
                    "Value": disk_write_value,
                    "Unit": disk_write_unit,
                    "Tooltip": f"{disk_write_label} · {fmt_kibps(disk_write)}",
                    "ActionIds": [disk_action],
                },
            )

        adapters = [n for n in overview.get("networkAdapters") or [] if isinstance(n, dict)]
        net_rx = sum_known(n.get("receiveKiBps") for n in adapters)
        net_tx = sum_known(n.get("sendKiBps") for n in adapters)
        network_action = network_query_action["Id"]
        if net_rx is not None:
            network_receive_label = await tr.text("widget.stats.network_receive")
            network_receive_value, network_receive_unit = split_kibps(net_rx)
            add_metric(
                "network_receive",
                {
                    "Id": "network_receive",
                    "Label": network_receive_label,
                    "Value": network_receive_value,
                    "Unit": network_receive_unit,
                    "Tooltip": f"{network_receive_label} · {fmt_kibps(net_rx)}",
                    "ActionIds": [network_action],
                },
            )
        if net_tx is not None:
            network_send_label = await tr.text("widget.stats.network_send")
            network_send_value, network_send_unit = split_kibps(net_tx)
            add_metric(
                "network_send",
                {
                    "Id": "network_send",
                    "Label": network_send_label,
                    "Value": network_send_value,
                    "Unit": network_send_unit,
                    "Tooltip": f"{network_send_label} · {fmt_kibps(net_tx)}",
                    "ActionIds": [network_action],
                },
            )

        processes = overview.get("processes") or {}
        processes_count_text = fmt_count(processes.get("count"))
        add_metric(
            "processes",
            {
                "Id": "processes",
                "Label": await tr.text("widget.stats.processes"),
                "Value": processes_count_text,
                "Tooltip": await tr.text("overview.processes.title", count=processes_count_text),
            },
        )
        threads = _num(processes.get("threads"))
        if threads is not None:
            threads_label = await tr.text("widget.stats.threads")
            threads_value = f"{threads:.0f}"
            add_metric(
                "threads",
                {
                    "Id": "threads",
                    "Label": threads_label,
                    "Value": threads_value,
                    "Tooltip": f"{threads_label} · {threads_value}",
                },
            )
        handles = _num(processes.get("handles"))
        if handles is not None:
            handles_label = await tr.text("widget.stats.handles")
            handles_value = f"{handles:.0f}"
            add_metric(
                "handles",
                {
                    "Id": "handles",
                    "Label": handles_label,
                    "Value": handles_value,
                    "Tooltip": f"{handles_label} · {handles_value}",
                },
            )
        uptime_hours = _num(overview.get("uptimeHours"))
        if uptime_hours is not None:
            uptime_label = await tr.text("widget.stats.uptime")
            uptime_text = await format_duration_text(tr, uptime_hours * 3600)
            add_metric(
                "uptime",
                {
                    "Id": "uptime",
                    "Label": uptime_label,
                    "Value": uptime_text,
                    "Tooltip": f"{uptime_label} · {uptime_text}",
                },
            )

        metrics: list[WidgetMetric] = []
        for metric_key in self._widget_stats_settings(settings):
            metrics.extend(metrics_by_key.get(metric_key, []))

        actions: list[WidgetAction] = []
        open_action = await self._widget_open_argus_action(ctx)
        if open_action is not None:
            actions.append(open_action)
        action_ids = {action["Id"] for action in actions}
        overview_action = self._widget_query_action(keyword)
        if overview_action["Id"] not in action_ids:
            actions.append(overview_action)
            action_ids.add(overview_action["Id"])
        for metric in metrics:
            for action_id in metric.get("ActionIds") or []:
                action = query_actions.get(action_id)
                if action is None or action_id in action_ids:
                    continue
                actions.append(action)
                action_ids.add(action_id)

        return {
            "InstanceId": instance_id,
            "Title": await tr.text("widget.stats.title"),
            "TitleIcon": "relative:images/app.svg",
            "Stats": metrics,
            "Actions": actions,
            "CardActionIds": [action["Id"] for action in actions[:2]],
            "UpdatedAtMs": int(time.time() * 1000),
        }

    def _widget_process_settings(self, settings: dict[str, Any]) -> tuple[str, str, int]:
        raw_sort = str(settings.get("sortBy") or "cpu").strip().lower()
        sort_by, query_token = WIDGET_PROCESS_SORTS.get(raw_sort, WIDGET_PROCESS_SORTS["cpu"])
        raw_limit = str(settings.get("limit") or "6").strip()
        try:
            limit = int(raw_limit)
        except ValueError:
            limit = 6
        return sort_by, query_token, max(1, min(12, limit))

    def _widget_process_accessory(self, sort_by: str, row: dict[str, Any]) -> str:
        if sort_by == "memory":
            return fmt_mib_compact(row.get("memoryMiB"))
        if sort_by == "gpu":
            return fmt_percent(row.get("gpuPercent"))
        if sort_by == "npu":
            return fmt_percent(row.get("npuPercent"))
        if sort_by == "disk":
            return f"{fmt_kibps(row.get('diskReadKiBps'))} · {fmt_kibps(row.get('diskWriteKiBps'))}"
        if sort_by == "network":
            return fmt_kibps(row.get("networkKiBps"))
        return fmt_percent(row.get("cpuPercent"))

    async def _widget_processes_snapshot(
        self,
        ctx: Context,
        tr: Translator,
        instance_id: str,
        settings: dict[str, Any],
        keyword: str,
    ) -> WidgetSnapshot:
        sort_by, query_token, limit = self._widget_process_settings(settings)
        answer = await self._call(ctx, "list_processes", {"sortBy": sort_by, "limit": limit}, cache_ttl=1.0)
        rows = [row for row in answer.get("processes") or [] if isinstance(row, dict)]
        list_action = self._widget_query_action(keyword, query_token)
        actions: list[WidgetAction] = []
        open_action = await self._widget_open_argus_action(ctx)
        if open_action is not None:
            actions.append(open_action)
        actions.append(list_action)

        items: list[WidgetItem] = []
        for row in rows:
            pid = int(row.get("pid") or 0)
            name = str(row.get("name") or await tr.text("generic.unknown_process"))
            subtitle_parts = [f"PID {pid}"]
            description = str(row.get("description") or "")
            if description and description.lower() != name.lower():
                subtitle_parts.append(description)
            item_action = self._widget_query_action(keyword, f"pid {pid}")
            actions.append(item_action)
            items.append(
                {
                    "Id": str(pid),
                    "Title": name,
                    "Subtitle": " · ".join(subtitle_parts),
                    "Accessory": self._widget_process_accessory(sort_by, row),
                    "ActionId": item_action["Id"],
                }
            )

        resource_label = await tr.text(RESOURCE_KEYS.get(sort_by, sort_by))
        snapshot: WidgetSnapshot = {
            "InstanceId": instance_id,
            "Title": await tr.text("widget.top_processes.title"),
            "TitleIcon": "relative:images/app.svg",
            "TitleAccessory": [{"Text": resource_label}],
            "ListLayout": "rows",
            "Items": items,
            "Actions": actions,
            "CardActionIds": [action["Id"] for action in actions if action["Id"] in ("open_argus", list_action["Id"])],
            "UpdatedAtMs": int(time.time() * 1000),
        }
        if not items:
            snapshot["EmptyState"] = {
                "Title": await tr.text("process.no_data_title"),
                "Subtitle": await tr.text("process.empty_subtitle"),
            }
        return snapshot

    def _widget_history_settings(self, settings: dict[str, Any]) -> tuple[str, str]:
        raw_range = str(settings.get("range") or "24h").strip().lower()
        range_token = raw_range if raw_range in WIDGET_HISTORY_RANGES else "24h"
        raw_metric = str(settings.get("metric") or "cpu").strip().lower()
        metric = TREND_METRIC_ALIASES.get(raw_metric, "cpu")
        if metric not in TREND_METRIC_PRESETS:
            metric = "cpu"
        return range_token, metric

    async def _widget_history_snapshot(
        self,
        ctx: Context,
        tr: Translator,
        instance_id: str,
        settings: dict[str, Any],
        keyword: str,
    ) -> WidgetSnapshot:
        range_token, metric = self._widget_history_settings(settings)
        now = datetime.now().astimezone()
        parsed = parse_history_range(range_token, now, default="24h")
        if parsed is None:
            parsed = (now - timedelta(hours=24), now, "history.range.24h", "24h")
        start, end, range_label, canonical_range = parsed
        metric_label = await tr.text(TREND_METRIC_LABEL_KEYS.get(metric, "resource.cpu"))
        trend_action = self._widget_query_action(keyword, f"trend {canonical_range} {metric}")
        actions: list[WidgetAction] = []
        open_action = await self._widget_open_argus_action(ctx)
        if open_action is not None:
            actions.append(open_action)
        actions.append(trend_action)

        snapshot: WidgetSnapshot = {
            "InstanceId": instance_id,
            "Title": await tr.text("widget.history.title"),
            "TitleIcon": "relative:images/app.svg",
            "TitleAccessory": [{"Text": await tr.text(range_label)}, {"Text": metric_label}],
            "Charts": [],
            "Actions": actions,
            "CardActionIds": [action["Id"] for action in actions],
            "UpdatedAtMs": int(time.time() * 1000),
        }

        metrics = await self._history_metrics(ctx)
        preset_keys = TREND_METRIC_PRESETS.get(metric, ["cpu"])
        present_keys = [key for key in preset_keys if key in metrics]
        if not present_keys:
            snapshot["EmptyState"] = {
                "Title": await tr.text("widget.history.empty_title"),
                "Subtitle": await tr.text("widget.history.empty_subtitle"),
            }
            return snapshot

        answer = await self._call(
            ctx,
            "get_history_series",
            {
                "keys": present_keys,
                "from": start.isoformat(timespec="seconds"),
                "to": end.isoformat(timespec="seconds"),
                "points": 24,
            },
            cache_ttl=30.0,
        )
        at = [str(value) for value in answer.get("at") or []]
        series = answer.get("series") or {}
        charts: list[WidgetChart] = []
        for key in present_keys:
            info = series.get(key)
            if not isinstance(info, dict):
                continue
            means = info.get("mean") or []
            points: list[WidgetTimedPoint] = []
            for index, at_text in enumerate(at):
                millis = iso_to_millis(at_text)
                if millis is None:
                    continue
                value = _num(means[index]) if index < len(means) else None
                points.append({"Time": millis, "Value": value})
            if not points or not any(point["Value"] is not None for point in points):
                continue
            unit = str(info.get("unit") or (metrics.get(key) or {}).get("unit") or "")
            unit_text = unit_symbol(unit)
            if len(present_keys) > 1 and key in TREND_KEY_LABEL_KEYS:
                key_label = await tr.text(TREND_KEY_LABEL_KEYS[key])
            elif len(present_keys) > 1:
                key_label = str((metrics.get(key) or {}).get("label") or key)
            else:
                key_label = metric_label
            series_payload: WidgetLineSeries = {"Points": points}
            if unit == "percent":
                series_payload["Min"] = 0.0
                series_payload["Max"] = 100.0
            charts.append(
                {
                    "type": "line-chart",
                    "Id": f"chart-{key}",
                    "Title": f"{key_label} ({unit_text})" if unit_text else key_label,
                    "Series": series_payload,
                }
            )

        if not charts:
            snapshot["EmptyState"] = {
                "Title": await tr.text("widget.history.empty_title"),
                "Subtitle": await tr.text("widget.history.empty_subtitle"),
            }
            return snapshot
        snapshot["Charts"] = charts
        return snapshot

    async def get_widget_snapshots(
        self,
        ctx: Context,
        option: GetWidgetSnapshotsOption,
    ) -> GetWidgetSnapshotsResult:
        tr = Translator(self.api, ctx)
        keyword = await self._effective_trigger_keyword(ctx)
        snapshots: list[WidgetSnapshot] = []
        for instance in option.get("Instances") or []:
            instance_id = str(instance.get("InstanceId") or "")
            widget_id = str(instance.get("WidgetId") or "")
            settings = instance.get("Settings") or {}
            try:
                if widget_id == WIDGET_OVERVIEW_ID:
                    snapshot = await self._widget_overview_snapshot(ctx, tr, instance_id, keyword)
                elif widget_id == WIDGET_STATS_ID:
                    snapshot = await self._widget_stats_snapshot(ctx, tr, instance_id, settings, keyword)
                elif widget_id == WIDGET_PROCESSES_ID:
                    snapshot = await self._widget_processes_snapshot(ctx, tr, instance_id, settings, keyword)
                elif widget_id == WIDGET_HISTORY_ID:
                    snapshot = await self._widget_history_snapshot(ctx, tr, instance_id, settings, keyword)
                else:
                    snapshot = await self._widget_failure_snapshot(
                        ctx,
                        tr,
                        instance_id,
                        widget_id,
                        ArgusError("unknown_widget", raw_message=widget_id),
                    )
            except ArgusError as exc:
                snapshot = await self._widget_failure_snapshot(ctx, tr, instance_id, widget_id, exc)
            except Exception as exc:  # noqa: BLE001 - one broken card must not break the rest
                await self.api.log(ctx, LogLevel.ERROR, f"argus widget snapshot failed: {exc!r}")
                snapshot = await self._widget_failure_snapshot(
                    ctx,
                    tr,
                    instance_id,
                    widget_id,
                    ArgusError("internal_error", error=str(exc)),
                )
            snapshots.append(snapshot)
        return {"Snapshots": snapshots}

    async def run_widget_action(self, ctx: Context, option: RunWidgetActionOption) -> RunWidgetActionResult:
        action_id = str(option.get("ActionId") or "")
        try:
            if action_id == "open_argus":
                executable = await self._executable(ctx)
                try:
                    await asyncio.to_thread(launch_detached, executable)
                except OSError as exc:
                    message = await Translator(self.api, ctx).text("toast.open_argus_failed", error=str(exc))
                    await self.api.show_toast_msg(ctx, ShowToastMsgOption(message=message))
                    return {"Success": False}
                return {"Success": True}
            if action_id.startswith("open_query:"):
                query_text = action_id.split(":", 1)[1]
                if query_text.strip():
                    await self.api.change_query(
                        ctx,
                        ChangeQueryParam(query_type=QueryType.INPUT, query_text=query_text),
                    )
                    return {"Success": True}
        except ArgusError as exc:
            tr = Translator(self.api, ctx)
            await self.api.show_toast_msg(ctx, ShowToastMsgOption(message=await self._error_message(tr, exc)))
        return {"Success": False}

    # -- shared actions ------------------------------------------------------

    async def _open_argus_action(self, tr: Translator, executable: str) -> ResultAction:
        async def run(ctx: Context, action_ctx: ActionContext) -> None:
            try:
                await asyncio.to_thread(launch_detached, executable)
            except OSError as exc:
                message = await Translator(self.api, ctx).text("toast.open_argus_failed", error=str(exc))
                await self.api.show_toast_msg(ctx, ShowToastMsgOption(message=message))

        return ResultAction(
            id="open_argus",
            name=await tr.text("action.open_argus"),
            icon=icon("images/open.svg"),
            is_default=True,
            action=run,
        )

    def _copy_action(self, action_id: str, name: str, text: str) -> ResultAction:
        async def run(ctx: Context, action_ctx: ActionContext) -> None:
            await self.api.copy(ctx, CopyParams(type=CopyType.TEXT, text=text))

        return ResultAction(id=action_id, name=name, icon=icon("images/copy.svg"), action=run)

    async def _open_folder_action(self, tr: Translator, path: str) -> ResultAction:
        async def run(ctx: Context, action_ctx: ActionContext) -> None:
            try:
                await asyncio.to_thread(open_in_explorer, path)
            except OSError as exc:
                message = await Translator(self.api, ctx).text("toast.open_folder_failed", error=str(exc))
                await self.api.show_toast_msg(ctx, ShowToastMsgOption(message=message))

        return ResultAction(
            id="open_folder",
            name=await tr.text("action.open_containing_folder"),
            icon=icon("images/open-containing-folder.svg"),
            action=run,
        )

    def _change_query_action(
        self,
        action_id: str,
        name: str,
        query_text: str,
        action_icon: str = "images/search.svg",
    ) -> ResultAction:
        async def run(ctx: Context, action_ctx: ActionContext) -> None:
            await self.api.change_query(
                ctx,
                ChangeQueryParam(query_type=QueryType.INPUT, query_text=query_text),
            )

        return ResultAction(
            id=action_id,
            name=name,
            icon=icon(action_icon),
            prevent_hide_after_action=True,
            action=run,
        )

    async def _end_process_action(
        self,
        tr: Translator,
        name: str,
        pid: int,
        started_at: str,
        confirm: bool,
    ) -> ResultAction:
        context_data = {"pid": str(pid), "name": name, "started_at": started_at}

        async def finish(ctx: Context) -> None:
            t = Translator(self.api, ctx)
            # Re-check identity so a reused PID is never killed by mistake.
            self._evict("get_process", {"pid": pid})
            try:
                detail = await self._call(ctx, "get_process", {"pid": pid})
            except ArgusError as exc:
                message = await t.text("toast.end_process_not_ended", error=await self._error_message(t, exc))
                await self.api.show_toast_msg(ctx, ShowToastMsgOption(message=message))
                return
            if str(detail.get("name") or "") != name or (started_at and str(detail.get("startedAt") or "") != started_at):
                await self.api.show_toast_msg(
                    ctx,
                    ShowToastMsgOption(message=await t.text("toast.end_process_changed")),
                )
                return
            ok, message_key = await asyncio.to_thread(terminate_process, pid)
            outcome = await t.text(message_key)
            result_message = await t.text("toast.end_process_result", name=name, pid=pid, message=outcome)
            await self.api.show_toast_msg(ctx, ShowToastMsgOption(message=result_message))
            if ok:
                self._cache.clear()
                from wox_plugin import RefreshQueryParam

                await self.api.refresh_query(ctx, RefreshQueryParam(preserve_selected_index=True))

        if confirm:

            async def submit(ctx: Context, form_ctx: FormActionContext) -> None:
                if str(form_ctx.values.get("confirm") or "").lower() != "true":
                    message = await Translator(self.api, ctx).text("toast.end_process_confirmation_missing")
                    await self.api.show_toast_msg(ctx, ShowToastMsgOption(message=message))
                    return
                await finish(ctx)

            return ResultAction(
                id="end_process",
                name=await tr.text("action.end_process_ellipsis"),
                icon=icon("images/delete.svg"),
                type=ResultActionType.FORM,
                form=[
                    create_checkbox_setting(
                        "confirm",
                        await tr.text("form.end_process.checkbox_label", name=name, pid=pid),
                        "false",
                        await tr.text("form.end_process.tooltip"),
                    )
                ],
                on_submit=submit,
                prevent_hide_after_action=True,
                context_data=context_data,
            )

        async def run(ctx: Context, action_ctx: ActionContext) -> None:
            await finish(ctx)

        return ResultAction(
            id="end_process",
            name=await tr.text("action.end_process"),
            icon=icon("images/delete.svg"),
            prevent_hide_after_action=True,
            context_data=context_data,
            action=run,
        )

    # -- query entry ---------------------------------------------------------

    async def query(self, ctx: Context, query: Query) -> QueryResponse:
        tr = Translator(self.api, ctx)
        keyword = await self._effective_trigger_keyword(ctx, query)
        mode, argument = parse_query(query.command, query.search)
        try:
            if mode == "help":
                results = await self._help_results(tr, keyword)
            elif mode == "overview":
                results = await self._overview_results(ctx, tr, keyword)
            elif mode.startswith("sort:"):
                results = await self._process_results(ctx, tr, mode.split(":", 1)[1], argument, keyword)
            elif mode == "search":
                results = await self._process_results(ctx, tr, "cpu", argument, search=True, keyword=keyword)
            elif mode == "pid":
                results = await self._pid_results(ctx, tr, argument, keyword)
            elif mode == "history":
                results = await self._history_results(ctx, tr, argument, keyword)
            elif mode == "trend":
                results = await self._trend_results(ctx, tr, argument, keyword)
            elif mode == "services":
                results = await self._service_results(ctx, tr, argument, keyword)
            elif mode == "group":
                results = await self._group_results(ctx, tr, argument, keyword)
            elif mode == "startup":
                results = await self._startup_results(ctx, tr, argument)
            else:
                results = await self._help_results(tr, keyword)
        except ArgusError as exc:
            results = await self._error_results(ctx, tr, exc, keyword)
        except Exception as exc:  # noqa: BLE001 - never leave the user with an empty list
            await self.api.log(ctx, LogLevel.ERROR, f"argus plugin query failed: {exc!r}")
            results = await self._error_results(ctx, tr, ArgusError("internal_error", error=str(exc)), keyword)
        if mode == "pid":
            ratio = DETAIL_PREVIEW_WIDTH_RATIO
        elif mode == "trend":
            ratio = 0.5
        else:
            ratio = LIST_PREVIEW_WIDTH_RATIO
        return QueryResponse(
            results=results,
            layout=QueryLayout(result_preview_width_ratio=ratio),
        )

    async def _error_summary(self, tr: Translator, err: ArgusError) -> tuple[str, str] | None:
        lowered = (err.raw_message or "").lower()
        if err.code == "argus_updating" or "being updated" in lowered:
            title_key, subtitle_key = "error.title.argus_updating", "error.subtitle.argus_updating"
        elif "not running" in lowered:
            title_key, subtitle_key = "error.title.argus_not_running", "error.subtitle.argus_not_running"
        elif "ai access is turned off" in lowered:
            title_key, subtitle_key = "error.title.ai_access_off", "error.subtitle.ai_access_off"
        elif "busy" in lowered:
            title_key, subtitle_key = "error.title.argus_busy", "error.subtitle.argus_busy"
        elif "first sample" in lowered:
            title_key, subtitle_key = "error.title.argus_starting", "error.subtitle.argus_starting"
        elif "same windows user" in lowered or "not sandboxed" in lowered or "did not answer" in lowered:
            title_key, subtitle_key = "error.title.same_user_sandbox", "error.subtitle.same_user_sandbox"
        elif "another version" in lowered or "different versions" in lowered or "cannot read" in lowered or "speaks protocol" in lowered:
            title_key, subtitle_key = "error.title.version_mismatch", "error.subtitle.version_mismatch"
        elif "unknown tool" in lowered:
            title_key, subtitle_key = "error.title.unsupported_tool", "error.subtitle.unsupported_tool"
        else:
            return None
        return await tr.text(title_key), await tr.text(subtitle_key)

    async def _error_message(self, tr: Translator, err: ArgusError) -> str:
        if err.code == "query_rejected":
            return err.raw_message or await tr.text("error.query_rejected")
        if err.code == "rpc_error":
            message = err.raw_message or await tr.text("error.unknown_error")
            return await tr.text("error.rpc_error", message=message)
        if err.code == "internal_error":
            return await tr.text("error.internal", error=str(err.params.get("error", "")))
        if err.code == "argus_updating":
            return await tr.text("error.argus_updating")
        if err.code == "bridge_exited" and err.raw_message:
            return await tr.text("error.bridge_exited_detail", detail=err.raw_message)
        key = ERROR_MESSAGE_KEYS.get(err.code)
        if key:
            if err.code == "configured_path_missing":
                return await tr.text(key, path=str(err.params.get("path", "")))
            return await tr.text(key, **err.params)
        return err.raw_message or str(err)

    async def _error_results(self, ctx: Context, tr: Translator, err: ArgusError, keyword: str) -> list[Result]:
        summary = await self._error_summary(tr, err)
        if summary is not None:
            title, subtitle = summary
        elif err.code in ("executable_missing", "configured_path_missing"):
            title = await tr.text("error.title.executable_missing")
            subtitle = await tr.text("error.subtitle.executable_missing")
        else:
            title = await tr.text("error.title.query_failed")
            subtitle = await self._error_message(tr, err)
        message = await self._error_message(tr, err)
        preview = await tr.text(
            "error.preview_raw",
            title=md_escape(title),
            subtitle=md_escape(subtitle),
            message=md_escape(message),
        )
        actions: list[ResultAction] = []
        try:
            executable = await self._executable(ctx)
            actions.append(await self._open_argus_action(tr, executable))
        except ArgusError:
            pass
        actions.append(self._change_query_action("view_help", await tr.text("action.view_help"), trigger_query(keyword, "help")))
        return [
            Result(
                title=title,
                sub_title=subtitle,
                icon=icon(),
                score=1000,
                preview=markdown_preview(preview),
                actions=actions,
            )
        ]

    async def _help_results(self, tr: Translator, keyword: str) -> list[Result]:
        rows = [
            ("", "help.overview"),
            ("chrome", "help.search"),
            ("cpu / mem / gpu / npu / disk / net", "help.sort"),
            ("pid 1234", "help.pid"),
            ("history", "help.history"),
            ("trend", "help.trend"),
            ("services", "help.services"),
            ("group", "help.group"),
            ("startup", "help.startup"),
        ]
        try_it = await tr.text("action.try_it")
        results: list[Result] = []
        for index, (suffix, description_key) in enumerate(rows):
            example_suffix = suffix.split(" / ")[0]
            if example_suffix.startswith("pid "):
                example_suffix = "cpu"
            title = f"{keyword} {suffix}".strip() if keyword else suffix
            results.append(
                Result(
                    title=title,
                    sub_title=await tr.text(description_key),
                    icon=icon(),
                    score=1000 - index,
                    actions=[self._change_query_action("try_it", try_it, trigger_query(keyword, example_suffix))],
                )
            )
        return results

    # -- overview ------------------------------------------------------------

    async def _overview_results(self, ctx: Context, tr: Translator, keyword: str) -> list[Result]:
        executable = await self._executable(ctx)
        overview = await self._call(ctx, "get_overview", {}, cache_ttl=1.0)
        top = await self._call(
            ctx,
            "list_processes",
            {"sortBy": "cpu", "limit": 5},
            cache_ttl=1.0,
        )
        confirm = await self._confirm_end(ctx)
        results: list[Result] = []
        score = 1000.0
        open_argus = await self._open_argus_action(tr, executable)
        group_overview = await tr.text("group.system_overview")
        read_label = await tr.text("label.read")
        write_label = await tr.text("label.write")
        receive_label = await tr.text("label.receive")
        send_label = await tr.text("label.send")
        semicolon = await tr.text("list.separator_semicolon")
        no_data = await tr.text("generic.no_data")
        disk_label = await tr.text("generic.disk")
        adapter_label = await tr.text("generic.network_adapter")

        async def sort_action(action_id: str, resource_key: str, query_text: str) -> ResultAction:
            name = await tr.text("action.sort_processes", resource=await tr.text(resource_key))
            return self._change_query_action(action_id, name, query_text)

        def add(result: Result) -> None:
            nonlocal score
            result.score = score
            score -= 1
            results.append(result)

        cpu = overview.get("cpu") or {}
        cpu_name = str(cpu.get("name") or "CPU")
        cpu_subtitle = await tr.text(
            "overview.cpu.subtitle",
            cores=cpu.get("cores") or "—",
            logical=cpu.get("logicalProcessors") or "—",
        )
        if cpu.get("clockMHz"):
            cpu_subtitle += f" · {fmt_quantity(cpu.get('clockMHz'), 'megahertz')}"
        if cpu.get("packageCelsius") is not None:
            cpu_subtitle += f" · {fmt_quantity(cpu.get('packageCelsius'), 'celsius')}"
        cpu_preview = await tr.text(
            "overview.cpu.preview",
            name=md_escape(cpu_name),
            usage=fmt_percent(cpu.get("usagePercent")),
            kernel=fmt_percent(cpu.get("kernelPercent")),
            busiest=fmt_percent(cpu.get("busiestLogicalProcessorPercent")),
            clock=fmt_quantity(cpu.get("clockMHz") or None, "megahertz"),
            temperature=fmt_quantity(cpu.get("packageCelsius"), "celsius"),
            watts=fmt_quantity(cpu.get("packageWatts"), "watts"),
        )
        if cpu.get("thermalThrottling") is not None:
            throttling = await tr.text("generic.yes" if cpu.get("thermalThrottling") else "generic.no")
            cpu_preview += "\n" + await tr.text("overview.cpu.throttling", state=throttling)
        add(
            Result(
                title=f"CPU {fmt_percent(cpu.get('usagePercent'))}",
                sub_title=cpu_subtitle,
                icon=icon(),
                group=group_overview,
                group_score=100,
                preview=markdown_preview(cpu_preview, hidden=True),
                actions=[open_argus, await sort_action("sort_cpu", "resource.cpu", trigger_query(keyword, "cpu"))],
            )
        )

        memory = overview.get("memory") or {}
        memory_tails: list[ResultTail] = []
        cached_mib = memory.get("cachedMiB")
        if _num(cached_mib) is not None:
            memory_tails.append(
                tail(
                    await tr.text("overview.memory.tail_cache", value=fmt_mib_compact(cached_mib)),
                    tooltip=await tr.text("overview.memory.tail_cache", value=fmt_mib(cached_mib)),
                )
            )
        add(
            Result(
                title=await tr.text("overview.memory.title", percent=fmt_percent(memory.get("usedPercent"))),
                sub_title=await tr.text(
                    "overview.memory.subtitle",
                    used=fmt_mib(memory.get("usedMiB")),
                    total=fmt_mib(memory.get("totalMiB")),
                    available=fmt_mib(memory.get("availableMiB")),
                    committed=fmt_mib(memory.get("committedMiB")),
                    commit_limit=fmt_mib(memory.get("commitLimitMiB")),
                ),
                icon=icon(),
                group=group_overview,
                group_score=100,
                tails=memory_tails,
                actions=[open_argus, await sort_action("sort_memory", "resource.memory", trigger_query(keyword, "mem"))],
            )
        )

        for gpu in overview.get("gpus") or []:
            gpu_subtitle = await tr.text(
                "overview.gpu.subtitle",
                used=fmt_mib(gpu.get("dedicatedUsedMiB")),
                total=fmt_mib(gpu.get("dedicatedTotalMiB")),
                shared=fmt_mib(gpu.get("sharedUsedMiB")),
            )
            if gpu.get("celsius") is not None:
                gpu_subtitle += f" · {fmt_quantity(gpu.get('celsius'), 'celsius')}"
            if gpu.get("watts") is not None:
                gpu_subtitle += f" · {fmt_quantity(gpu.get('watts'), 'watts')}"
            add(
                Result(
                    title=f"{gpu.get('name') or 'GPU'} {fmt_percent(gpu.get('usagePercent'))}",
                    sub_title=gpu_subtitle,
                    icon=icon(),
                    group=group_overview,
                    group_score=100,
                    actions=[open_argus, await sort_action("sort_gpu", "resource.gpu", trigger_query(keyword, "gpu"))],
                )
            )

        for npu in overview.get("npus") or []:
            if not isinstance(npu, dict):
                continue
            npu_usage = _num(npu.get("utilizationPercent"))
            npu_name = str(npu.get("name") or await tr.text("resource.npu"))
            add(
                Result(
                    title=f"{npu_name} {fmt_percent(npu_usage)}",
                    sub_title=await tr.text("resource.npu"),
                    icon=icon(),
                    group=group_overview,
                    group_score=100,
                    actions=[open_argus, await sort_action("sort_npu", "resource.npu", trigger_query(keyword, "npu"))],
                )
            )

        disks = overview.get("disks") or []
        disk_read = sum_known(d.get("readKiBps") for d in disks)
        disk_write = sum_known(d.get("writeKiBps") for d in disks)
        no_volumes = await tr.text("generic.no_volumes")
        disk_lines_list: list[str] = []
        disk_subtitle_items: list[str] = []
        for d in disks:
            model = str(d.get("model") or disk_label)
            volumes = ", ".join(str(volume) for volume in d.get("volumes") or []) or no_volumes
            disk_line = await tr.text(
                "overview.disk.line",
                model=md_escape(model),
                volumes=volumes,
                active=fmt_percent(d.get("activePercent")),
                traffic=fmt_pair(d.get("readKiBps"), d.get("writeKiBps"), read_label, write_label),
            )
            disk_extra: list[str] = []
            ssd = d.get("ssd")
            size_gib = _num(d.get("sizeGiB"))
            if isinstance(ssd, bool) or size_gib is not None:
                kind = ""
                if isinstance(ssd, bool):
                    kind = await tr.text("overview.disk.kind_ssd" if ssd else "overview.disk.kind_hdd")
                if size_gib is not None:
                    size_text = fmt_size_gib(size_gib)
                    kind = await tr.text("overview.disk.kind_size", kind=kind, size=size_text) if kind else size_text
                if kind:
                    disk_extra.append(kind)
            if _num(d.get("responseMs")) is not None:
                disk_extra.append(await tr.text("overview.disk.response_part", value=fmt_quantity(d.get("responseMs"), "milliseconds")))
            if _num(d.get("celsius")) is not None:
                disk_extra.append(await tr.text("overview.disk.temp_part", value=fmt_quantity(d.get("celsius"), "celsius")))
            if disk_extra:
                disk_line += " · " + " · ".join(disk_extra)
            disk_lines_list.append(disk_line)
            disk_subtitle_items.append(
                await tr.text(
                    "overview.disk.subtitle_item",
                    model=model,
                    active=fmt_percent(d.get("activePercent")),
                )
            )
        disk_lines = "\n".join(disk_lines_list)
        add(
            Result(
                title=await tr.text(
                    "overview.disk.title",
                    traffic=fmt_pair(disk_read, disk_write, read_label, write_label),
                ),
                sub_title=semicolon.join(disk_subtitle_items) or await tr.text("overview.disk.no_data"),
                icon=icon(),
                group=group_overview,
                group_score=100,
                preview=markdown_preview(await tr.text("overview.disk.preview", lines=disk_lines or no_data), hidden=True),
                actions=[open_argus, await sort_action("sort_disk", "resource.disk", trigger_query(keyword, "disk"))],
            )
        )

        adapters = overview.get("networkAdapters") or []
        net_rx = sum_known(n.get("receiveKiBps") for n in adapters)
        net_tx = sum_known(n.get("sendKiBps") for n in adapters)
        net_lines_list: list[str] = []
        adapter_names: list[str] = []
        for n in adapters:
            adapter_name = str(n.get("description") or n.get("name") or adapter_label)
            net_line = await tr.text(
                "overview.network.line",
                name=md_escape(adapter_name),
                traffic=fmt_pair(n.get("receiveKiBps"), n.get("sendKiBps"), receive_label, send_label),
            )
            net_extra: list[str] = []
            kind = str(n.get("kind") or "").lower()
            if kind:
                kind_key = f"overview.network.kind.{kind}"
                kind_label = await tr.text(kind_key)
                net_extra.append(kind_label if kind_label != kind_key else kind)
            link_mbps = _num(n.get("linkMbps"))
            if link_mbps is not None:
                net_extra.append(await tr.text("overview.network.link_part", value=fmt_quantity(link_mbps, "megabitsPerSecond")))
            if net_extra:
                net_line += " · " + " · ".join(net_extra)
            net_lines_list.append(net_line)
            adapter_names.append(adapter_name)
        net_lines = "\n".join(net_lines_list)
        add(
            Result(
                title=await tr.text(
                    "overview.network.title",
                    traffic=fmt_pair(net_rx, net_tx, receive_label, send_label),
                ),
                sub_title=semicolon.join(adapter_names) or await tr.text("overview.network.no_adapters"),
                icon=icon(),
                group=group_overview,
                group_score=100,
                preview=markdown_preview(await tr.text("overview.network.preview", lines=net_lines or no_data), hidden=True),
                actions=[open_argus, await sort_action("sort_network", "resource.network", trigger_query(keyword, "net"))],
            )
        )

        processes_info = overview.get("processes") or {}
        history = overview.get("history") or {}
        recording = await tr.text("overview.processes.history_on" if history.get("recording") else "overview.processes.history_off")
        processes_preview_lines = [
            await tr.text("overview.processes.preview_title"),
            "",
            await tr.text(
                "overview.processes.preview_recording",
                state=await tr.text("overview.processes.preview_on" if history.get("recording") else "overview.processes.preview_off"),
            ),
        ]
        if history.get("recording") and (history.get("from") or history.get("to")):
            processes_preview_lines.append(
                await tr.text(
                    "overview.processes.preview_range",
                    start=fmt_iso_time(history.get("from")),
                    end=fmt_iso_time(history.get("to")),
                )
            )
        uptime_hours = _num(overview.get("uptimeHours"))
        uptime_text = await format_duration_text(tr, uptime_hours * 3600) if uptime_hours is not None else "—"
        add(
            Result(
                title=await tr.text("overview.processes.title", count=fmt_count(processes_info.get("count"))),
                sub_title=await tr.text(
                    "overview.processes.subtitle",
                    threads=fmt_count(processes_info.get("threads")),
                    handles=fmt_count(processes_info.get("handles")),
                    uptime=uptime_text,
                    recording=recording,
                ),
                icon=icon(),
                group=group_overview,
                group_score=100,
                preview=markdown_preview("\n".join(processes_preview_lines), hidden=True),
                actions=[
                    open_argus,
                    self._change_query_action(
                        "history_yesterday",
                        await tr.text("action.view_yesterday_history"),
                        trigger_query(keyword, "history"),
                    ),
                ],
            )
        )

        group_top = await tr.text("group.top_processes")
        for row in top.get("processes") or []:
            add(
                await self._process_result(
                    tr,
                    row,
                    detail=None,
                    executable=executable,
                    confirm=confirm,
                    keyword=keyword,
                    group=group_top,
                    group_score=90,
                )
            )
        return results

    # -- processes -----------------------------------------------------------

    async def _process_results(
        self,
        ctx: Context,
        tr: Translator,
        sort: str,
        name_filter: str,
        keyword: str,
        search: bool = False,
    ) -> list[Result]:
        executable = await self._executable(ctx)
        limit = await self._limit(ctx)
        arguments: dict[str, Any] = {"sortBy": sort, "limit": limit}
        if name_filter:
            arguments["nameContains"] = name_filter
        answer = await self._call(ctx, "list_processes", arguments, cache_ttl=1.0)
        rows = answer.get("processes") or []
        confirm = await self._confirm_end(ctx)
        open_argus = await self._open_argus_action(tr, executable)
        if not rows:
            title = await tr.text("process.no_match_title", name=name_filter) if name_filter else await tr.text("process.no_data_title")
            return [
                Result(
                    title=title,
                    sub_title=await tr.text("process.empty_subtitle"),
                    icon=icon(),
                    score=1000,
                    actions=[open_argus],
                )
            ]

        if search:
            group = await tr.text("group.search_results")
        else:
            resource = await tr.text(RESOURCE_KEYS.get(sort, sort))
            group = await tr.text("group.sorted_by", resource=resource)
        detail_limit = await self._detail_limit(ctx)
        details = await self._fetch_details(ctx, rows[:detail_limit] if detail_limit > 0 else [])
        results: list[Result] = []
        for index, row in enumerate(rows):
            result = await self._process_result(
                tr,
                row,
                detail=details.get(int(row.get("pid") or 0)),
                executable=executable,
                confirm=confirm,
                keyword=keyword,
                group=group,
                group_score=100,
                tail_mode=sort,
            )
            result.score = 1000 - index
            results.append(result)
        if answer.get("note"):
            results.append(
                Result(
                    title=await tr.text("process.network_unmeasured_title"),
                    sub_title=await tr.text("process.network_unmeasured_subtitle"),
                    icon=icon(),
                    score=1,
                    actions=[open_argus],
                )
            )
        return results

    async def _fetch_details(
        self,
        ctx: Context,
        rows: list[dict[str, Any]],
    ) -> dict[int, dict[str, Any]]:
        details: dict[int, dict[str, Any]] = {}
        for row in rows:
            pid = int(row.get("pid") or 0)
            if pid <= 0:
                continue
            try:
                details[pid] = await self._call(ctx, "get_process", {"pid": pid}, cache_ttl=5.0)
            except ArgusError:
                continue  # process may have exited between the two calls
        return details

    async def _process_tails(
        self,
        tr: Translator,
        row: dict[str, Any],
        mode: str = "cpu",
    ) -> list[ResultTail]:
        if mode == "none":
            return []
        cpu = _num(row.get("cpuPercent"))
        memory = _num(row.get("memoryMiB"))
        gpu = _num(row.get("gpuPercent"))
        vram = _num(row.get("gpuMemoryMiB"))
        npu = _num(row.get("npuPercent"))
        profiles = {
            "cpu": ("cpu", "memory"),
            "memory": ("memory", "cpu"),
            "gpu": ("gpu", "vram", "cpu", "memory"),
            "npu": ("npu", "cpu", "memory"),
            "disk": ("disk", "cpu"),
            "network": ("network", "cpu"),
        }
        order = profiles.get(mode, profiles["cpu"])
        tails: list[ResultTail] = []
        for metric in order:
            if len(tails) >= 2:
                break
            if metric == "cpu" and cpu is not None:
                tails.append(tail(await tr.text("process.tail_cpu", value=fmt_percent(cpu))))
            elif metric == "memory" and memory is not None:
                tails.append(
                    tail(
                        await tr.text("process.tail_memory", value=fmt_mib_compact(memory)),
                        tooltip=await tr.text("process.tail_memory", value=fmt_mib(memory)),
                    )
                )
            elif metric == "gpu" and gpu is not None and gpu > 0:
                tails.append(tail(await tr.text("process.tail_gpu", value=fmt_percent(gpu))))
            elif metric == "npu" and npu is not None and npu > 0:
                tails.append(tail(await tr.text("process.tail_npu", value=fmt_percent(npu))))
            elif metric == "vram" and vram is not None and vram > 0:
                tails.append(
                    tail(
                        await tr.text("process.tail_vram", value=fmt_mib_compact(vram)),
                        tooltip=await tr.text("process.tail_vram", value=fmt_mib(vram)),
                    )
                )
            elif metric == "disk":
                read = _num(row.get("diskReadKiBps"))
                write = _num(row.get("diskWriteKiBps"))
                if read is not None or write is not None:
                    tails.append(
                        tail(
                            await tr.text(
                                "process.tail_disk",
                                read=fmt_kibps(row.get("diskReadKiBps")),
                                write=fmt_kibps(row.get("diskWriteKiBps")),
                            )
                        )
                    )
            elif metric == "network":
                network = _num(row.get("networkKiBps"))
                if network is not None:
                    tails.append(tail(await tr.text("process.tail_network", value=fmt_kibps(network))))
        return tails

    async def _signature_info(self, tr: Translator, detail: dict[str, Any] | None) -> tuple[str, str, bool] | None:
        if not detail:
            return None
        signature = detail.get("signature")
        if not isinstance(signature, str) or not signature.strip():
            return None
        normalized = signature.strip().lower()
        state_key = SIGNATURE_STATE_KEYS.get(normalized)
        state_label = await tr.text(state_key) if state_key else signature.strip()
        signer = detail.get("signer")
        signer_text = signer.strip() if isinstance(signer, str) else ""
        return state_label, signer_text, normalized in SIGNATURE_INVALID_STATES

    async def _process_result(
        self,
        tr: Translator,
        row: dict[str, Any],
        detail: dict[str, Any] | None,
        executable: str,
        confirm: bool,
        keyword: str,
        group: str = "",
        group_score: float = 0,
        tail_mode: str = "cpu",
        preview_hidden: bool = True,
    ) -> Result:
        pid = int(row.get("pid") or 0)
        name = str(row.get("name") or await tr.text("generic.unknown_process"))
        description = str(row.get("description") or "")
        path = expand_path(str((detail or {}).get("path") or ""))
        subtitle_parts = [f"PID {pid}"]
        if description and description.lower() != name.lower():
            subtitle_parts.append(description)
        flags = row.get("flags") or []
        flag_keys = {
            "suspended": "process.flag.suspended",
            "efficiencyMode": "process.flag.efficiency",
            "elevated": "process.flag.elevated",
        }
        for flag in flags:
            key = flag_keys.get(str(flag))
            subtitle_parts.append(await tr.text(key) if key else str(flag))

        result_icon = WoxImage(image_type=WoxImageType.FILE_ICON, image_data=path) if path_is_openable(path) else icon()
        actions: list[ResultAction] = [await self._open_argus_action(tr, executable)]
        actions.append(self._change_query_action("details", await tr.text("action.view_details"), trigger_query(keyword, f"pid {pid}")))
        actions.append(
            self._change_query_action(
                "view_process_history",
                await tr.text("action.view_process_history"),
                trigger_query(keyword, f"pid {pid} history"),
            )
        )
        actions.append(self._copy_action("copy_pid", await tr.text("action.copy_pid"), str(pid)))
        if path:
            actions.append(self._copy_action("copy_path", await tr.text("action.copy_path"), path))
        window_titles = clean_window_titles(detail) if detail else []
        if window_titles:
            actions.append(
                self._copy_action(
                    "copy_window_titles",
                    await tr.text("action.copy_window_titles"),
                    "\n".join(window_titles),
                )
            )
        if path and path_is_openable(path):
            actions.append(await self._open_folder_action(tr, path))
        if pid > 4:  # never offer to end System / idle pseudo-processes
            actions.append(
                await self._end_process_action(
                    tr,
                    name,
                    pid,
                    str(row.get("startedAt") or (detail or {}).get("startedAt") or ""),
                    confirm,
                )
            )
        tails = await self._process_tails(tr, row, tail_mode)
        signature_info = await self._signature_info(tr, detail)
        if signature_info is not None and signature_info[2]:
            tails = [tail(signature_info[0], ResultTailTextCategory.WARNING), *tails][:2]
        return Result(
            title=name,
            sub_title=" · ".join(subtitle_parts),
            icon=result_icon,
            group=group,
            group_score=group_score,
            tails=tails,
            preview=markdown_preview(await self._process_preview(tr, row, detail), hidden=preview_hidden),
            actions=actions,
        )

    async def _process_preview(
        self,
        tr: Translator,
        row: dict[str, Any],
        detail: dict[str, Any] | None,
    ) -> str:
        name = str(row.get("name") or (detail or {}).get("name") or await tr.text("generic.unknown_process"))
        lines = [
            await tr.text(
                "process.preview.title",
                name=md_escape(name),
                pid=row.get("pid") or (detail or {}).get("pid") or "—",
            ),
            "",
        ]
        lines.append(
            await tr.text(
                "process.preview.stats",
                cpu=fmt_percent(row.get("cpuPercent")),
                memory=fmt_mib(row.get("memoryMiB")),
                gpu=fmt_percent(row.get("gpuPercent")),
                vram=fmt_mib(row.get("gpuMemoryMiB")),
            )
        )
        disk_read = await tr.text("label.disk_read")
        disk_write = await tr.text("label.disk_write")
        lines.append(f"- {fmt_pair(row.get('diskReadKiBps'), row.get('diskWriteKiBps'), disk_read, disk_write)}")
        if row.get("networkKiBps") is not None:
            lines.append(await tr.text("process.preview.network", value=fmt_kibps(row.get("networkKiBps"))))
        npu_value = _num(row.get("npuPercent"))
        if npu_value is None:
            npu_value = _num((detail or {}).get("npuPercent"))
        npu_engine = row.get("npuEngine") or (detail or {}).get("npuEngine")
        if npu_value is not None and (npu_value > 0 or npu_engine):
            npu_line = await tr.text("process.preview.npu", value=fmt_percent(npu_value))
            if npu_engine:
                npu_line += f" · {md_escape_inline(str(npu_engine))}"
            lines.append(npu_line)
        if detail is None:
            lines.append("")
            lines.append(await tr.text("process.preview.hint"))
            return "\n".join(lines)

        path = expand_path(str(detail.get("path") or ""))
        if path:
            lines.append(await tr.text("process.preview.path", path=path))
        if detail.get("company") or detail.get("version"):
            lines.append(
                await tr.text(
                    "process.preview.publisher",
                    company=md_escape(str(detail.get("company") or "—")),
                    version=md_escape(str(detail.get("version") or "—")),
                )
            )
        signature_info = await self._signature_info(tr, detail)
        if signature_info is not None:
            state_label, signer_text, _invalid = signature_info
            lines.append(await tr.text("process.preview.signature", state=md_escape_inline(state_label)))
            if signer_text:
                lines.append(await tr.text("process.preview.signer", signer=md_escape_inline(signer_text)))
        parent = detail.get("parent") or {}
        if parent:
            lines.append(
                await tr.text(
                    "process.preview.parent",
                    name=md_escape(str(parent.get("name") or "—")),
                    pid=parent.get("pid") or "—",
                )
            )
        children = detail.get("children") or {}
        if children.get("count"):
            separator = await tr.text("list.separator")
            names = separator.join(md_escape(str(item)) for item in children.get("names") or [])
            names_text = await tr.text("process.preview.children_names", names=names) if names else ""
            lines.append(
                await tr.text(
                    "process.preview.children",
                    count=children.get("count"),
                    names=names_text,
                )
            )
        windows = clean_window_titles(detail)
        if windows:
            window_separator = await tr.text("list.separator_semicolon")
            shown_windows = windows[:WINDOW_TITLE_PREVIEW_COUNT]
            window_text = window_separator.join(md_escape_inline(truncate_window_title(title)) for title in shown_windows)
            remaining_windows = len(windows) - len(shown_windows)
            if remaining_windows > 0:
                window_text += await tr.text("process.preview.windows_more", count=remaining_windows)
            lines.append(await tr.text("process.preview.windows", titles=window_text))
        lines.append(
            await tr.text(
                "process.preview.runtime",
                threads=fmt_count(detail.get("threads")),
                handles=fmt_count(detail.get("handles")),
                started=detail.get("startedAt") or "—",
            )
        )
        states: list[str] = []
        if detail.get("elevated"):
            states.append(await tr.text("process.state.elevated"))
        if detail.get("suspended"):
            states.append(await tr.text("process.state.suspended"))
        if detail.get("efficiencyMode"):
            states.append(await tr.text("process.state.efficiency"))
        if states:
            separator = await tr.text("list.separator")
            lines.append(await tr.text("process.preview.state", states=separator.join(states)))
        return "\n".join(lines)

    async def _process_history_error_result(
        self,
        tr: Translator,
        executable: str,
        err: ArgusError,
        keyword: str,
    ) -> Result | None:
        lowered = (err.raw_message or "").lower()
        if "nothing was recorded in this range" in lowered:
            title = await tr.text("pid.history.no_history_title")
            subtitle = await tr.text("pid.history.no_history_subtitle")
        elif "is not in the history of this range" in lowered:
            title = await tr.text("pid.history.not_recorded_title")
            subtitle = await tr.text("pid.history.not_recorded_subtitle")
        elif err.code == "rpc_error" and "unknown tool" in lowered:
            title = await tr.text("pid.history.unsupported_title")
            subtitle = await tr.text("pid.history.unsupported_subtitle")
        else:
            return None
        message = await self._error_message(tr, err)
        preview = await tr.text(
            "error.preview_raw",
            title=md_escape(title),
            subtitle=md_escape(subtitle),
            message=md_escape(message),
        )
        return Result(
            title=title,
            sub_title=subtitle,
            icon=icon(),
            score=1000,
            preview=markdown_preview(preview, hidden=True),
            actions=[
                await self._open_argus_action(tr, executable),
                self._change_query_action("view_help", await tr.text("action.view_help"), trigger_query(keyword, "help")),
            ],
        )

    async def _process_history_preview(
        self,
        tr: Translator,
        row: dict[str, Any],
        metrics: list[str],
        at: list[str],
        answer: dict[str, Any],
    ) -> str:
        name = str(row.get("name") or await tr.text("generic.unknown_program"))
        lines = [
            await tr.text(
                "history.process.preview.title",
                name=md_escape(name),
                pid=row.get("pid") or "—",
            )
        ]
        cpu_avg = _num(row.get("cpuAveragePercent"))
        cpu_peak = _num(row.get("cpuPeakPercent"))
        if cpu_avg is not None or cpu_peak is not None:
            lines.append(
                await tr.text(
                    "history.process.preview.cpu",
                    average=fmt_percent(row.get("cpuAveragePercent")),
                    peak=fmt_percent(row.get("cpuPeakPercent")),
                )
            )
        if _num(row.get("memoryPeakMiB")) is not None:
            lines.append(await tr.text("history.process.preview.memory", value=fmt_mib(row.get("memoryPeakMiB"))))
        if _num(row.get("diskReadMiB")) is not None or _num(row.get("diskWriteMiB")) is not None:
            lines.append(
                await tr.text(
                    "history.process.preview.disk",
                    read=fmt_mib(row.get("diskReadMiB")),
                    write=fmt_mib(row.get("diskWriteMiB")),
                )
            )
        if _num(row.get("networkMiB")) is not None:
            lines.append(await tr.text("history.process.preview.network", value=fmt_mib(row.get("networkMiB"))))
        gpu_avg = _num(row.get("gpuAveragePercent"))
        if gpu_avg is not None and gpu_avg > 0:
            lines.append(await tr.text("history.process.preview.gpu", value=fmt_percent(gpu_avg)))
        npu_avg = _num(row.get("npuAveragePercent"))
        if npu_avg is not None and npu_avg > 0:
            lines.append(await tr.text("history.process.preview.npu", value=fmt_percent(npu_avg)))
        started = str(row.get("startedAt") or "")
        if started:
            lines.append(await tr.text("history.process.preview.started", started=started))
        first_seen = str(row.get("firstSeen") or "")
        last_seen = str(row.get("lastSeen") or "")
        if first_seen or last_seen:
            lines.append(await tr.text("history.process.preview.range", range=fmt_time_range(first_seen, last_seen)))
        bucket_text = await format_duration_text(tr, answer.get("bucketSeconds"))
        lines.append(await tr.text("process.history.preview.bucket", value=bucket_text))
        series = row.get("series")
        if not isinstance(series, dict):
            series = {}
        for metric in metrics:
            definition = PROCESS_HISTORY_SERIES.get(metric)
            if definition is None:
                continue
            key, label_key, kind = definition
            label = await tr.text(label_key)
            raw_values = series.get(key)
            values = raw_values if isinstance(raw_values, list) else []
            unit_suffix = " (%)" if kind == "percent" else ""
            lines.append("")
            lines.append(f"**{md_escape(label)}**{unit_suffix}")
            numeric = [abs(number) for value in values if (number := _num(value)) is not None]
            scale = max(numeric, default=0) or 1
            chart_lines: list[str] = []
            for index, at_text in enumerate(at):
                raw_value = values[index] if index < len(values) else None
                number = _num(raw_value)
                if kind == "percent":
                    value_text = fmt_quantity(raw_value, "percent")
                elif kind == "mib":
                    value_text = fmt_mib(raw_value)
                else:
                    value_text = fmt_kibps(raw_value)
                if number is None:
                    bar_length = 0
                else:
                    bar_length = max(0, min(10, round(10 * (abs(number) / scale))))
                bar = "█" * bar_length + "░" * (10 - bar_length)
                chart_lines.append(f"{fmt_iso_time(at_text)} {bar} {value_text}")
            lines.append("```text")
            lines.extend(chart_lines or ["—"])
            lines.append("```")
        return "\n".join(lines)

    async def _process_history_results(
        self,
        ctx: Context,
        tr: Translator,
        executable: str,
        pid: int,
        parsed_range: tuple[datetime, datetime, str, str],
        metrics: list[str],
        keyword: str,
    ) -> list[Result]:
        start, end, _label, range_token = parsed_range
        try:
            answer = await self._call(
                ctx,
                "get_process_history",
                {
                    "pid": pid,
                    "metrics": metrics,
                    "from": start.isoformat(timespec="seconds"),
                    "to": end.isoformat(timespec="seconds"),
                    "points": PROCESS_HISTORY_POINTS,
                },
                cache_ttl=30.0,
            )
        except ArgusError as exc:
            mapped = await self._process_history_error_result(tr, executable, exc, keyword)
            if mapped is not None:
                return [mapped]
            raise
        rows = [row for row in answer.get("processes") or [] if isinstance(row, dict)]
        open_argus = await self._open_argus_action(tr, executable)
        if not rows:
            title = await tr.text("pid.history.no_history_title")
            subtitle = await tr.text("pid.history.no_history_subtitle")
            preview = await tr.text(
                "error.preview_raw",
                title=md_escape(title),
                subtitle=md_escape(subtitle),
                message=md_escape(subtitle),
            )
            return [
                Result(
                    title=title,
                    sub_title=subtitle,
                    icon=icon(),
                    score=1000,
                    preview=markdown_preview(preview, hidden=True),
                    actions=[open_argus],
                )
            ]
        at = [str(value) for value in answer.get("at") or []]
        group = await tr.text("group.process_history_pid", pid=pid)
        copy_pid = await tr.text("action.copy_pid")
        search_same_name = await tr.text("action.search_same_name")
        view_history_processes = await tr.text("action.view_history_processes")
        results: list[Result] = []
        score = 1000.0
        for row in rows:
            name = str(row.get("name") or await tr.text("generic.unknown_program"))
            row_pid = row.get("pid") if row.get("pid") is not None else pid
            results.append(
                Result(
                    title=name,
                    sub_title=await tr.text(
                        "history.process.subtitle",
                        pid=row_pid,
                        range=fmt_time_range(row.get("firstSeen"), row.get("lastSeen")),
                    ),
                    icon=icon(),
                    score=score,
                    group=group,
                    group_score=100,
                    tails=await self._history_process_tails(tr, row, metrics[0]),
                    preview=markdown_preview(
                        await self._process_history_preview(tr, row, metrics, at, answer),
                        hidden=False,
                    ),
                    actions=[
                        open_argus,
                        self._copy_action("copy_pid", copy_pid, str(row_pid)),
                        self._change_query_action("search_same_name", search_same_name, trigger_query(keyword, name)),
                        self._change_query_action(
                            "view_history_processes",
                            view_history_processes,
                            trigger_query(keyword, f"history {range_token}"),
                        ),
                    ],
                )
            )
            score -= 1
        return results

    async def _pid_results(self, ctx: Context, tr: Translator, argument: str, keyword: str) -> list[Result]:
        executable = await self._executable(ctx)
        text = argument.strip()
        tokens = text.split()
        if len(tokens) >= 2 and tokens[0].isdigit() and tokens[1].lower() in ("history", "hist", "历史"):
            pid = int(tokens[0])
            parsed_range, metrics, valid = parse_process_history_argument(" ".join(tokens[2:]))
            if not valid or parsed_range is None:
                open_argus = await self._open_argus_action(tr, executable)
                return [
                    Result(
                        title=await tr.text("pid.history.invalid_title"),
                        sub_title=await tr.text("pid.history.invalid_subtitle"),
                        icon=icon(),
                        score=1000,
                        actions=[
                            open_argus,
                            self._change_query_action(
                                "try_it",
                                await tr.text("action.try_it"),
                                trigger_query(keyword, f"pid {pid} history"),
                            ),
                        ],
                    )
                ]
            return await self._process_history_results(ctx, tr, executable, pid, parsed_range, metrics, keyword)
        if not text.isdigit():
            sort_cpu = await tr.text("action.sort_processes", resource=await tr.text("resource.cpu"))
            return [
                Result(
                    title=await tr.text("pid.prompt_title"),
                    sub_title=await tr.text("pid.prompt_subtitle"),
                    icon=icon(),
                    score=1000,
                    actions=[self._change_query_action("sort_cpu", sort_cpu, trigger_query(keyword, "cpu"))],
                )
            ]
        pid = int(text)
        detail = await self._call(ctx, "get_process", {"pid": pid}, cache_ttl=2.0)
        confirm = await self._confirm_end(ctx)
        row = {
            "pid": detail.get("pid"),
            "name": detail.get("name"),
            "description": detail.get("description"),
            "startedAt": detail.get("startedAt"),
            "cpuPercent": detail.get("cpuPercent"),
            "memoryMiB": detail.get("privateMemoryMiB"),
            "diskReadKiBps": detail.get("diskReadKiBps"),
            "diskWriteKiBps": detail.get("diskWriteKiBps"),
            "networkKiBps": None,
            "gpuPercent": detail.get("gpuPercent"),
            "gpuMemoryMiB": detail.get("gpuDedicatedMiB"),
            "npuPercent": detail.get("npuPercent"),
            "npuEngine": detail.get("npuEngine"),
        }
        if detail.get("networkReceiveKiBps") is not None or detail.get("networkSendKiBps") is not None:
            row["networkKiBps"] = (_num(detail.get("networkReceiveKiBps")) or 0) + (_num(detail.get("networkSendKiBps")) or 0)
        result = await self._process_result(
            tr,
            row,
            detail=detail,
            executable=executable,
            confirm=confirm,
            keyword=keyword,
            tail_mode="none",
            preview_hidden=False,
        )
        result.score = 1000
        # The detail action would point at this same query; drop it.
        result.actions = [action for action in result.actions if action.id != "details"]
        return [result]

    # -- history -------------------------------------------------------------

    async def _history_process_tails(self, tr: Translator, row: dict[str, Any], sort_by: str) -> list[ResultTail]:
        tails: list[ResultTail] = []
        cpu_avg = _num(row.get("cpuAveragePercent"))
        cpu_peak = _num(row.get("cpuPeakPercent"))
        gpu_avg = _num(row.get("gpuAveragePercent"))
        npu_avg = _num(row.get("npuAveragePercent"))
        memory_peak = _num(row.get("memoryPeakMiB"))
        disk_read = _num(row.get("diskReadMiB"))
        disk_write = _num(row.get("diskWriteMiB"))
        network = _num(row.get("networkMiB"))

        async def add_cpu() -> None:
            if len(tails) < 2 and (cpu_avg is not None or cpu_peak is not None):
                tails.append(
                    tail(
                        await tr.text(
                            "history.process.tail_cpu",
                            average=fmt_percent(row.get("cpuAveragePercent")),
                            peak=fmt_percent(row.get("cpuPeakPercent")),
                        )
                    )
                )

        if sort_by == "cpu":
            await add_cpu()
            if len(tails) < 2 and gpu_avg is not None and gpu_avg > 0:
                tails.append(tail(await tr.text("history.process.tail_gpu_avg", value=fmt_percent(gpu_avg))))
            if len(tails) < 2 and npu_avg is not None and npu_avg > 0:
                tails.append(tail(await tr.text("history.process.tail_npu_avg", value=fmt_percent(npu_avg))))
        elif sort_by == "cpuPeak":
            if cpu_avg is not None or cpu_peak is not None:
                tails.append(
                    tail(
                        await tr.text(
                            "history.process.tail_cpu_peak",
                            peak=fmt_percent(row.get("cpuPeakPercent")),
                            average=fmt_percent(row.get("cpuAveragePercent")),
                        )
                    )
                )
            if len(tails) < 2 and gpu_avg is not None and gpu_avg > 0:
                tails.append(tail(await tr.text("history.process.tail_gpu_avg", value=fmt_percent(gpu_avg))))
            if len(tails) < 2 and npu_avg is not None and npu_avg > 0:
                tails.append(tail(await tr.text("history.process.tail_npu_avg", value=fmt_percent(npu_avg))))
        elif sort_by == "memory":
            if memory_peak is not None:
                tails.append(
                    tail(
                        await tr.text("history.process.tail_memory_peak", value=fmt_mib_compact(memory_peak)),
                        tooltip=await tr.text("history.process.tail_memory_peak", value=fmt_mib(memory_peak)),
                    )
                )
            await add_cpu()
        elif sort_by == "disk":
            if disk_read is not None or disk_write is not None:
                tails.append(
                    tail(
                        await tr.text(
                            "history.process.tail_disk",
                            read=fmt_mib_compact(row.get("diskReadMiB")),
                            write=fmt_mib_compact(row.get("diskWriteMiB")),
                        ),
                        tooltip=await tr.text(
                            "history.process.tail_disk",
                            read=fmt_mib(row.get("diskReadMiB")),
                            write=fmt_mib(row.get("diskWriteMiB")),
                        ),
                    )
                )
            await add_cpu()
        elif sort_by == "network":
            if network is not None:
                tails.append(
                    tail(
                        await tr.text("history.process.tail_network", value=fmt_mib_compact(network)),
                        tooltip=await tr.text("history.process.tail_network", value=fmt_mib(network)),
                    )
                )
            await add_cpu()
        elif sort_by == "gpu":
            if gpu_avg is not None:
                tails.append(tail(await tr.text("history.process.tail_gpu_avg", value=fmt_percent(gpu_avg))))
            await add_cpu()
        elif sort_by == "npu":
            if npu_avg is not None:
                tails.append(tail(await tr.text("history.process.tail_npu_avg", value=fmt_percent(npu_avg))))
            await add_cpu()
        else:
            await add_cpu()
        return tails

    async def _history_process_preview(self, tr: Translator, row: dict[str, Any]) -> str:
        name = str(row.get("name") or await tr.text("generic.unknown_program"))
        lines = [
            await tr.text(
                "history.process.preview.title",
                name=md_escape(name),
                pid=row.get("pid") or "—",
            )
        ]
        cpu_avg = _num(row.get("cpuAveragePercent"))
        cpu_peak = _num(row.get("cpuPeakPercent"))
        if cpu_avg is not None or cpu_peak is not None:
            lines.append(
                await tr.text(
                    "history.process.preview.cpu",
                    average=fmt_percent(row.get("cpuAveragePercent")),
                    peak=fmt_percent(row.get("cpuPeakPercent")),
                )
            )
        gpu_avg = _num(row.get("gpuAveragePercent"))
        if gpu_avg is not None and gpu_avg > 0:
            lines.append(await tr.text("history.process.preview.gpu", value=fmt_percent(gpu_avg)))
        npu_avg = _num(row.get("npuAveragePercent"))
        if npu_avg is not None and npu_avg > 0:
            lines.append(await tr.text("history.process.preview.npu", value=fmt_percent(npu_avg)))
        if _num(row.get("memoryPeakMiB")) is not None:
            lines.append(await tr.text("history.process.preview.memory", value=fmt_mib(row.get("memoryPeakMiB"))))
        if _num(row.get("diskReadMiB")) is not None or _num(row.get("diskWriteMiB")) is not None:
            lines.append(
                await tr.text(
                    "history.process.preview.disk",
                    read=fmt_mib(row.get("diskReadMiB")),
                    write=fmt_mib(row.get("diskWriteMiB")),
                )
            )
        if _num(row.get("networkMiB")) is not None:
            lines.append(await tr.text("history.process.preview.network", value=fmt_mib(row.get("networkMiB"))))
        first_seen = str(row.get("firstSeen") or "")
        last_seen = str(row.get("lastSeen") or "")
        if first_seen or last_seen:
            lines.append(await tr.text("history.process.preview.range", range=fmt_time_range(first_seen, last_seen)))
        return "\n".join(lines)

    async def _history_results(self, ctx: Context, tr: Translator, argument: str, keyword: str) -> list[Result]:
        executable = await self._executable(ctx)
        kind, moment, parsed_range, sort_by = parse_history_argument(argument)
        if kind == "moment" and moment is not None:
            return await self._history_moment_results(ctx, tr, executable, moment, keyword)
        if kind != "range" or parsed_range is None:
            return [
                Result(
                    title=await tr.text("history.invalid_title"),
                    sub_title=await tr.text("history.invalid_subtitle"),
                    icon=icon(),
                    score=1000,
                    actions=[
                        self._change_query_action(
                            "history_yesterday",
                            await tr.text("action.view_yesterday"),
                            trigger_query(keyword, "history yesterday"),
                        )
                    ],
                )
            ]
        start, end, label, range_token = parsed_range
        if label.startswith("history.range."):
            label = await tr.text(label)
        limit = await self._limit(ctx)
        top = await self._call(
            ctx,
            "get_history_processes",
            {"from": start.isoformat(timespec="seconds"), "to": end.isoformat(timespec="seconds"), "sortBy": sort_by, "limit": limit},
            cache_ttl=30.0,
        )
        events = await self._call(
            ctx,
            "find_history_events",
            {"from": start.isoformat(timespec="seconds"), "to": end.isoformat(timespec="seconds"), "limit": 10},
            cache_ttl=30.0,
        )
        results: list[Result] = []
        score = 1000.0
        open_argus = await self._open_argus_action(tr, executable)
        sort_resource_label = await tr.text(HISTORY_SORT_RESOURCE_KEYS.get(sort_by, "resource.cpu"))

        recorded = _num(top.get("recordedSeconds")) or 0
        recorded_text = await format_duration_text(tr, recorded)
        summary_subtitle = await tr.text(
            "history.summary.subtitle",
            start=f"{start:%Y-%m-%d %H:%M}",
            end=f"{end:%Y-%m-%d %H:%M}",
            recorded=recorded_text,
            count=top.get("listed") or 0,
        )
        summary_subtitle += await tr.text("history.summary.sort_suffix", resource=sort_resource_label)
        summary_actions: list[ResultAction] = [open_argus]
        for sort_key in ("cpu", "cpuPeak", "memory", "disk", "network", "gpu", "npu"):
            sort_label = await tr.text(HISTORY_SORT_RESOURCE_KEYS[sort_key])
            summary_actions.append(
                self._change_query_action(
                    f"history_sort_{sort_key}",
                    await tr.text("action.history_sort", resource=sort_label),
                    trigger_query(keyword, f"history {range_token} {HISTORY_SORT_QUERY_TOKENS[sort_key]}"),
                )
            )
        summary_actions.extend(
            [
                self._change_query_action(
                    "history_today",
                    await tr.text("action.view_today"),
                    trigger_query(keyword, "history today"),
                ),
                self._change_query_action(
                    "history_7d",
                    await tr.text("action.view_last_7_days"),
                    trigger_query(keyword, "history 7d"),
                ),
            ]
        )
        results.append(
            Result(
                title=await tr.text("history.summary.title", label=label),
                sub_title=summary_subtitle,
                icon=icon(),
                score=score,
                group=await tr.text("group.history"),
                group_score=100,
                preview=markdown_preview(await tr.text("history.note_preview"), hidden=True),
                actions=summary_actions,
            )
        )
        score -= 1
        search_same_name = await tr.text("action.search_same_name")
        copy_program_name = await tr.text("action.copy_program_name")
        view_process_history = await tr.text("action.view_process_history")
        group_top_programs = await tr.text("group.history_top_sorted", resource=sort_resource_label)
        unknown_program = await tr.text("generic.unknown_program")

        for row in top.get("processes") or []:
            name = str(row.get("name") or unknown_program)
            history_tails = await self._history_process_tails(tr, row, sort_by)
            actions: list[ResultAction] = [
                self._change_query_action("search_same_name", search_same_name, trigger_query(keyword, name)),
                self._copy_action("copy_program_name", copy_program_name, name),
            ]
            row_pid = row.get("pid")
            if row_pid is not None:
                actions.append(
                    self._change_query_action(
                        "view_process_history",
                        view_process_history,
                        trigger_query(keyword, f"pid {row_pid} history {range_token}"),
                    )
                )
            actions.append(open_argus)
            results.append(
                Result(
                    title=name,
                    sub_title=await tr.text(
                        "history.process.subtitle",
                        pid=row.get("pid") or "—",
                        range=fmt_time_range(row.get("firstSeen"), row.get("lastSeen")),
                    ),
                    icon=icon(),
                    score=score,
                    group=group_top_programs,
                    group_score=90,
                    tails=history_tails,
                    preview=markdown_preview(await self._history_process_preview(tr, row), hidden=True),
                    actions=actions,
                )
            )
            score -= 1

        resource_keys = {
            "cpu": "resource.cpu",
            "cpuTemperature": "resource.cpu_temperature",
            "memory": "resource.memory",
            "gpu": "resource.gpu",
            "npu": "resource.npu",
            "network": "resource.network",
            "disk": "resource.disk",
        }
        group_events = await tr.text("group.history_events")
        for event in events.get("events") or []:
            event_range = fmt_time_range(event.get("from"), event.get("to"))
            if event.get("kind") == "notRecorded":
                title = await tr.text("history.event.not_recorded")
                subtitle = await tr.text(
                    "history.event.not_recorded_subtitle",
                    range=event_range,
                    reason=event.get("reason") or "",
                )
                tails: list[ResultTail] = []
            else:
                resource = str(event.get("resource") or "")
                resource_key = resource_keys.get(resource)
                resource_label = await tr.text(resource_key) if resource_key else resource
                top_program = event.get("topProgram") or {}
                title = await tr.text("history.event.high_usage_title", resource=resource_label)
                subtitle = event_range
                if top_program.get("name"):
                    subtitle += await tr.text(
                        "history.event.top_program",
                        name=top_program.get("name"),
                        share=fmt_percent(top_program.get("sharePercent")),
                    )
                tails = [
                    tail(
                        await tr.text(
                            "history.event.peak",
                            value=fmt_quantity_with_unit(event.get("peak"), event.get("unit")),
                        ),
                        ResultTailTextCategory.WARNING,
                    )
                ]
            results.append(
                Result(
                    title=title,
                    sub_title=subtitle,
                    icon=icon(),
                    score=score,
                    group=group_events,
                    group_score=80,
                    tails=tails,
                    actions=[open_argus],
                )
            )
            score -= 1
        return results

    async def _trend_results(self, ctx: Context, tr: Translator, argument: str, keyword: str) -> list[Result]:
        executable = await self._executable(ctx)
        open_argus = await self._open_argus_action(tr, executable)
        parsed, metric_input, valid = parse_trend_argument(argument)
        if not valid or parsed is None:
            return [
                Result(
                    title=await tr.text("history.trend.invalid_title"),
                    sub_title=await tr.text("history.trend.invalid_subtitle"),
                    icon=icon(),
                    score=1000,
                    actions=[
                        open_argus,
                        self._change_query_action("trend_default", await tr.text("action.try_it"), trigger_query(keyword, "trend")),
                    ],
                )
            ]
        start, end, label, range_token = parsed
        if label.startswith("history.range."):
            label = await tr.text(label)
        metrics = await self._history_metrics(ctx)
        metric_lookup = metric_input.lower()
        preset_name = TREND_METRIC_ALIASES.get(metric_lookup)
        if preset_name:
            present_keys = [key for key in TREND_METRIC_PRESETS[preset_name] if key in metrics]
            metric_label = await tr.text(TREND_METRIC_LABEL_KEYS[preset_name])
        else:
            present_keys = [metric_input] if metric_input in metrics else []
            raw_label = str((metrics.get(metric_input) or {}).get("label") or "")
            metric_label = raw_label or metric_input
            preset_name = ""
        if not present_keys:
            return [
                Result(
                    title=await tr.text("history.trend.unavailable_title"),
                    sub_title=await tr.text("history.trend.unavailable_subtitle", metric=metric_input),
                    icon=icon(),
                    score=1000,
                    actions=[
                        open_argus,
                        self._change_query_action("trend_default", await tr.text("action.try_it"), trigger_query(keyword, "trend cpu")),
                    ],
                )
            ]

        answer = await self._call(
            ctx,
            "get_history_series",
            {
                "keys": present_keys,
                "from": start.isoformat(timespec="seconds"),
                "to": end.isoformat(timespec="seconds"),
                "points": 24,
            },
            cache_ttl=30.0,
        )
        at = [str(value) for value in answer.get("at") or []]
        series = answer.get("series") or {}
        active_keys = [key for key in present_keys if series_has_values(series.get(key))]
        if not active_keys:
            return [
                Result(
                    title=await tr.text("history.trend.unavailable_title"),
                    sub_title=await tr.text("history.trend.unavailable_subtitle", metric=metric_input),
                    icon=icon(),
                    score=1000,
                    actions=[open_argus],
                )
            ]

        key_labels: dict[str, str] = {}
        for key in active_keys:
            if len(active_keys) > 1 and key in TREND_KEY_LABEL_KEYS:
                key_labels[key] = await tr.text(TREND_KEY_LABEL_KEYS[key])
            elif len(active_keys) > 1:
                key_labels[key] = str((metrics.get(key) or {}).get("label") or key)
            else:
                key_labels[key] = metric_label

        bucket_text = await format_duration_text(tr, answer.get("bucketSeconds"))

        preview_lines = [await tr.text("history.trend.preview_title", label=md_escape(metric_label))]
        for key in active_keys:
            info = series.get(key) or {}
            unit = str(info.get("unit") or (metrics.get(key) or {}).get("unit") or "")
            means = info.get("mean") or []
            peaks = info.get("max") or []
            preview_lines.append("")
            unit_text = unit_symbol(unit)
            unit_suffix = f" ({unit_text})" if unit_text else ""
            preview_lines.append(f"**{md_escape(key_labels[key])}**{unit_suffix}")
            numeric_peaks = [abs(number) for value in peaks if (number := _num(value)) is not None]
            scale = max(numeric_peaks, default=0) or 1
            chart_lines: list[str] = []
            for index, at_text in enumerate(at):
                mean_value = means[index] if index < len(means) else None
                peak_value = peaks[index] if index < len(peaks) else None
                peak_number = _num(peak_value)
                bar_length = max(0, min(10, round(10 * (abs(peak_number) / scale)))) if peak_number is not None else 0
                bar = "█" * bar_length + "░" * (10 - bar_length)
                mean_text = await tr.text("history.trend.mean_short", value=fmt_quantity(mean_value, unit))
                max_text = await tr.text("history.trend.max_short", value=fmt_quantity(peak_value, unit))
                chart_lines.append(f"{fmt_iso_time(at_text)} {bar} {mean_text} {max_text}")
            preview_lines.append("```text")
            preview_lines.extend(chart_lines or ["—"])
            preview_lines.append("```")

        gaps = [gap for gap in answer.get("gaps") or [] if isinstance(gap, dict)]
        if gaps:
            unknown = await tr.text("generic.unknown")
            gaps_title = await tr.text("history.trend.gaps_title")
            preview_lines.extend(["", f"**{gaps_title}**"])
            for gap in gaps:
                preview_lines.append(
                    await tr.text(
                        "history.trend.gap_line",
                        start=fmt_iso_time(gap.get("from")),
                        end=fmt_iso_time(gap.get("to")),
                        reason=gap.get("reason") or unknown,
                    )
                )

        summary_subtitle = await tr.text(
            "history.trend.subtitle",
            start=f"{start:%Y-%m-%d %H:%M}",
            end=f"{end:%Y-%m-%d %H:%M}",
            bucket=bucket_text,
        )
        results: list[Result] = [
            Result(
                title=await tr.text("history.trend.title", metric=metric_label, label=label),
                sub_title=summary_subtitle,
                icon=icon(),
                score=1000,
                group=await tr.text("group.history_trend"),
                group_score=100,
                preview=markdown_preview("\n".join(preview_lines), hidden=False),
                actions=[
                    open_argus,
                    self._change_query_action(
                        "view_history_processes",
                        await tr.text("action.view_history_processes"),
                        trigger_query(keyword, f"history {range_token}"),
                    ),
                ],
            )
        ]

        limit = await self._limit(ctx)
        bucket_slots = max(0, limit - 1)
        group_trend = await tr.text("group.history_trend")
        score = 999.0
        for index, at_text in enumerate(at[:bucket_slots]):
            parts: list[str] = []
            tails: list[ResultTail] = []
            for key in active_keys:
                info = series.get(key) or {}
                unit = str(info.get("unit") or (metrics.get(key) or {}).get("unit") or "")
                means = info.get("mean") or []
                peaks = info.get("max") or []
                mean_value = means[index] if index < len(means) else None
                peak_value = peaks[index] if index < len(peaks) else None
                label_prefix = f"{key_labels[key]} " if len(active_keys) > 1 else ""
                parts.append(
                    await tr.text(
                        "history.trend.bucket_mean",
                        label=label_prefix,
                        mean=fmt_quantity(mean_value, unit),
                    )
                )
                if len(tails) < 2:
                    tails.append(
                        tail(
                            await tr.text(
                                "history.trend.tail_peak",
                                label=label_prefix,
                                value=fmt_quantity(peak_value, unit),
                            )
                        )
                    )
            results.append(
                Result(
                    title=f"{fmt_iso_time(at_text)}",
                    sub_title=" · ".join(part for part in parts if part) or "—",
                    icon=icon(),
                    score=score,
                    group=group_trend,
                    group_score=90,
                    tails=tails[:2],
                    actions=[open_argus],
                )
            )
            score -= 1

        unknown = await tr.text("generic.unknown")
        for gap in gaps:
            results.append(
                Result(
                    title=await tr.text("history.trend.gap_title"),
                    sub_title=await tr.text(
                        "history.trend.gap_subtitle",
                        start=fmt_iso_time(gap.get("from")),
                        end=fmt_iso_time(gap.get("to")),
                        reason=gap.get("reason") or unknown,
                    ),
                    icon=icon(),
                    score=score,
                    group=group_trend,
                    group_score=80,
                    tails=[tail(await tr.text("history.trend.gap_tail"), ResultTailTextCategory.WARNING)],
                    actions=[open_argus],
                )
            )
            score -= 1
        return results

    async def _history_moment_process_preview(self, tr: Translator, row: dict[str, Any]) -> str:
        name = str(row.get("name") or await tr.text("generic.unknown_program"))
        lines = [
            await tr.text(
                "history.process.preview.title",
                name=md_escape(name),
                pid=row.get("pid") or "—",
            )
        ]
        if _num(row.get("cpuPercent")) is not None:
            lines.append(await tr.text("history.moment.process.preview.cpu", value=fmt_percent(row.get("cpuPercent"))))
        gpu = _num(row.get("gpuPercent"))
        if gpu is not None and gpu > 0:
            lines.append(await tr.text("history.moment.process.preview.gpu", value=fmt_percent(gpu)))
        npu = _num(row.get("npuPercent"))
        if npu is not None and npu > 0:
            lines.append(await tr.text("history.moment.process.preview.npu", value=fmt_percent(npu)))
        if _num(row.get("memoryMiB")) is not None:
            lines.append(await tr.text("history.moment.process.preview.memory", value=fmt_mib(row.get("memoryMiB"))))
        if _num(row.get("diskReadKiBps")) is not None or _num(row.get("diskWriteKiBps")) is not None:
            lines.append(
                await tr.text(
                    "history.process.preview.disk",
                    read=fmt_kibps(row.get("diskReadKiBps")),
                    write=fmt_kibps(row.get("diskWriteKiBps")),
                )
            )
        if _num(row.get("networkKiBps")) is not None:
            lines.append(await tr.text("history.process.preview.network", value=fmt_kibps(row.get("networkKiBps"))))
        return "\n".join(lines)

    async def _history_moment_results(
        self,
        ctx: Context,
        tr: Translator,
        executable: str,
        moment: datetime,
        keyword: str,
    ) -> list[Result]:
        limit = await self._limit(ctx)
        answer = await self._call(
            ctx,
            "get_history_moment",
            {"at": moment.isoformat(timespec="seconds"), "limit": limit},
            cache_ttl=30.0,
        )
        system = answer.get("system") or {}
        open_argus = await self._open_argus_action(tr, executable)
        summary_parts: list[str] = []
        if _num(system.get("cpu")) is not None:
            summary_parts.append(f"CPU {fmt_quantity(system.get('cpu'), 'percent')}")
        if _num(system.get("memUsed")) is not None or _num(system.get("memTotal")) is not None:
            summary_parts.append(
                await tr.text(
                    "history.moment.memory_summary",
                    used=fmt_quantity(system.get("memUsed"), "bytes"),
                    total=fmt_quantity(system.get("memTotal"), "bytes"),
                )
            )
        if _num(system.get("gpu")) is not None:
            summary_parts.append(f"GPU {fmt_quantity(system.get('gpu'), 'percent')}")
        if _num(system.get("npu")) is not None:
            summary_parts.append(f"NPU {fmt_quantity(system.get('npu'), 'percent')}")
        system_text = " · ".join(summary_parts) or await tr.text("history.moment.subtitle_default", count=answer.get("programCount") or 0)

        preview_lines = [await tr.text("history.moment.preview.title", time=f"{moment:%Y-%m-%d %H:%M}")]
        span_seconds = _num(answer.get("spanSeconds"))
        if span_seconds is not None:
            preview_lines.append(
                await tr.text(
                    "history.moment.preview.span",
                    value=await format_duration_text(
                        tr,
                        span_seconds,
                        seconds_decimals=1,
                        minutes_decimals=1,
                    ),
                )
            )
        if any(_num(system.get(key)) is not None for key in ("cpu", "cpuTemp", "cpuPower")):
            preview_lines.append(
                await tr.text(
                    "history.moment.preview.cpu",
                    usage=fmt_quantity(system.get("cpu"), "percent"),
                    temp=fmt_quantity(system.get("cpuTemp"), "celsius"),
                    power=fmt_quantity(system.get("cpuPower"), "watts"),
                )
            )
        if _num(system.get("memUsed")) is not None or _num(system.get("memTotal")) is not None:
            preview_lines.append(
                await tr.text(
                    "history.moment.preview.memory",
                    used=fmt_quantity(system.get("memUsed"), "bytes"),
                    total=fmt_quantity(system.get("memTotal"), "bytes"),
                )
            )
        if _num(system.get("gpu")) is not None:
            preview_lines.append(await tr.text("history.moment.preview.gpu", usage=fmt_quantity(system.get("gpu"), "percent")))
        if _num(system.get("npu")) is not None:
            preview_lines.append(await tr.text("history.moment.preview.npu", usage=fmt_quantity(system.get("npu"), "percent")))
        if _num(system.get("diskRead")) is not None or _num(system.get("diskWrite")) is not None:
            preview_lines.append(
                await tr.text(
                    "history.moment.preview.disk",
                    read=fmt_quantity(system.get("diskRead"), "bytesPerSecond"),
                    write=fmt_quantity(system.get("diskWrite"), "bytesPerSecond"),
                )
            )
        if _num(system.get("netReceive")) is not None or _num(system.get("netSend")) is not None:
            preview_lines.append(
                await tr.text(
                    "history.moment.preview.network",
                    receive=fmt_quantity(system.get("netReceive"), "bytesPerSecond"),
                    send=fmt_quantity(system.get("netSend"), "bytesPerSecond"),
                )
            )
        results = [
            Result(
                title=await tr.text("history.moment.title", time=f"{moment:%Y-%m-%d %H:%M}"),
                sub_title=system_text,
                icon=icon(),
                score=1000,
                group=await tr.text("group.history_moment"),
                group_score=100,
                preview=markdown_preview("\n".join(preview_lines), hidden=True),
                actions=[open_argus],
            )
        ]
        search_same_name = await tr.text("action.search_same_name")
        group_top_at_time = await tr.text("group.top_processes_at_time")
        unknown_program = await tr.text("generic.unknown_program")
        for index, row in enumerate(answer.get("processes") or []):
            name = str(row.get("name") or unknown_program)
            moment_tails: list[ResultTail] = []
            if _num(row.get("cpuPercent")) is not None:
                moment_tails.append(tail(await tr.text("process.tail_cpu", value=fmt_percent(row.get("cpuPercent")))))
            gpu = _num(row.get("gpuPercent"))
            if gpu is not None and gpu > 0:
                moment_tails.append(tail(await tr.text("process.tail_gpu", value=fmt_percent(gpu))))
            npu = _num(row.get("npuPercent"))
            if npu is not None and npu > 0:
                moment_tails.append(tail(await tr.text("process.tail_npu", value=fmt_percent(npu))))
            results.append(
                Result(
                    title=name,
                    sub_title=await tr.text(
                        "history.moment.process.subtitle",
                        pid=row.get("pid") or "—",
                    ),
                    icon=icon(),
                    score=999 - index,
                    group=group_top_at_time,
                    group_score=90,
                    tails=moment_tails,
                    preview=markdown_preview(await self._history_moment_process_preview(tr, row), hidden=True),
                    actions=[
                        self._change_query_action("search_same_name", search_same_name, trigger_query(keyword, name)),
                        open_argus,
                    ],
                )
            )

        most_processes = [row for row in answer.get("mostProcesses") or [] if isinstance(row, dict)]
        if most_processes:
            group_most = await tr.text("group.history_most_processes")
            most_score = 800.0
            for row in most_processes[:limit]:
                most_name = str(row.get("name") or unknown_program)
                count = row.get("processes")
                count_text = count if count is not None else "—"
                results.append(
                    Result(
                        title=most_name,
                        sub_title=await tr.text("history.moment.most_processes_subtitle", count=count_text),
                        icon=icon(),
                        score=most_score,
                        group=group_most,
                        group_score=70,
                        actions=[
                            self._change_query_action("search_same_name", search_same_name, trigger_query(keyword, most_name)),
                            open_argus,
                        ],
                    )
                )
                most_score -= 1
        return results

    # -- services and startup items ------------------------------------------

    async def _service_results(self, ctx: Context, tr: Translator, argument: str, keyword: str) -> list[Result]:
        executable = await self._executable(ctx)
        state_filter, name_filter = parse_service_argument(argument)
        limit_setting = await self._limit(ctx)
        limit = 300 if (state_filter != "all" or name_filter) else min(100, limit_setting * 2)
        arguments: dict[str, Any] = {"state": state_filter, "limit": limit}
        if name_filter:
            arguments["nameContains"] = name_filter
        answer = await self._call(ctx, "list_services", arguments, cache_ttl=5.0)
        rows = answer.get("services") or []
        open_argus = await self._open_argus_action(tr, executable)
        if not rows:
            title = await tr.text("service.no_match_title", name=name_filter) if name_filter else await tr.text("service.no_data_title")
            return [
                Result(
                    title=title,
                    sub_title=await tr.text(
                        "service.empty_subtitle",
                        total=answer.get("total") or 0,
                        running=answer.get("running") or 0,
                    ),
                    icon=icon(),
                    score=1000,
                    actions=[open_argus],
                )
            ]
        state_keys = {"running": "service.state.running", "stopped": "service.state.stopped"}
        start_keys = {
            "auto": "service.start.auto",
            "automatic": "service.start.automatic",
            "manual": "service.start.manual",
            "demand": "service.start.demand",
            "disabled": "service.start.disabled",
            "boot": "service.start.boot",
            "system": "service.start.system",
        }
        unknown = await tr.text("generic.unknown")
        results: list[Result] = []
        copy_service_name = await tr.text("action.copy_service_name")
        view_host_process = await tr.text("action.view_host_process")
        copy_path = await tr.text("action.copy_path")
        distance = " · "
        for index, row in enumerate(rows):
            name = str(row.get("name") or "")
            display_name = str(row.get("displayName") or name)
            state = str(row.get("state") or "")
            start_type = str(row.get("startType") or "")
            pid = row.get("pid")
            path = service_image_path(name)
            state_key = state_keys.get(state)
            state_label = await tr.text(state_key) if state_key else (state or unknown)
            start_key = start_keys.get(start_type.lower())
            start_label = await tr.text(start_key) if start_key else (start_type or unknown)
            subtitle = await tr.text(
                "service.subtitle_base",
                name=name,
                start_type=start_label,
            )
            if pid:
                subtitle += f"{distance}PID {pid}"
            if row.get("sharedProcess"):
                subtitle += f"{distance}{await tr.text('service.shared_process')}"
            actions: list[ResultAction] = [open_argus]
            actions.append(self._copy_action("copy_service_name", copy_service_name, name))
            if pid:
                actions.append(self._change_query_action("view_host_process", view_host_process, trigger_query(keyword, f"pid {pid}")))
            if path:
                actions.append(self._copy_action("copy_path", copy_path, path))
                if path_is_openable(path):
                    actions.append(await self._open_folder_action(tr, path))
            results.append(
                Result(
                    title=display_name,
                    sub_title=subtitle,
                    icon=(WoxImage(image_type=WoxImageType.FILE_ICON, image_data=path) if path_is_openable(path) else icon()),
                    score=1000 - index,
                    group=await tr.text(
                        "group.services",
                        total=answer.get("total") or 0,
                        running=answer.get("running") or 0,
                    ),
                    group_score=100,
                    tails=[
                        tail(
                            state_label,
                            ResultTailTextCategory.SUCCESS if state == "running" else ResultTailTextCategory.DEFAULT,
                        )
                    ],
                    actions=actions,
                )
            )
        return results

    async def _group_results(self, ctx: Context, tr: Translator, argument: str, keyword: str) -> list[Result]:
        executable = await self._executable(ctx)
        sort_by, name_filter = parse_group_argument(argument)
        limit = await self._limit(ctx)
        arguments: dict[str, Any] = {"sortBy": sort_by, "limit": limit, "byName": True}
        if name_filter:
            arguments["nameContains"] = name_filter
        answer = await self._call(ctx, "list_processes", arguments, cache_ttl=1.0)
        programs = [row for row in answer.get("programs") or [] if isinstance(row, dict)]
        open_argus = await self._open_argus_action(tr, executable)
        if not programs:
            title = await tr.text("group.no_match_title", name=name_filter) if name_filter else await tr.text("group.no_data_title")
            return [
                Result(
                    title=title,
                    sub_title=await tr.text("group.empty_subtitle"),
                    icon=icon(),
                    score=1000,
                    actions=[open_argus],
                )
            ]
        sort_token = HISTORY_SORT_QUERY_TOKENS.get(sort_by, "cpu")
        group_title = await tr.text(
            "group.grouped",
            groups=answer.get("groups") or len(programs),
            matched=answer.get("matched") if answer.get("matched") is not None else (answer.get("groups") or len(programs)),
        )
        search_same_name = await tr.text("action.search_same_name")
        copy_program_name = await tr.text("action.copy_program_name")
        unknown_program = await tr.text("generic.unknown_program")
        disk_read = await tr.text("label.disk_read")
        disk_write = await tr.text("label.disk_write")
        results: list[Result] = []
        for index, row in enumerate(programs):
            name = str(row.get("name") or unknown_program)
            count = row.get("processes")
            count_text = f"{count}" if count is not None else "—"
            preview_lines = [
                await tr.text("group.preview_title", name=md_escape(name), count=count_text),
                "",
                await tr.text(
                    "process.preview.stats",
                    cpu=fmt_percent(row.get("cpuPercent")),
                    memory=fmt_mib(row.get("memoryMiB")),
                    gpu=fmt_percent(row.get("gpuPercent")),
                    vram=fmt_mib(row.get("gpuMemoryMiB")),
                ),
                "- " + fmt_pair(row.get("diskReadKiBps"), row.get("diskWriteKiBps"), disk_read, disk_write),
            ]
            if row.get("networkKiBps") is not None:
                preview_lines.append(await tr.text("process.preview.network", value=fmt_kibps(row.get("networkKiBps"))))
            group_npu = _num(row.get("npuPercent"))
            if group_npu is not None and group_npu > 0:
                preview_lines.append(await tr.text("process.preview.npu", value=fmt_percent(group_npu)))
            preview_lines.extend(["", await tr.text("group.preview_hint")])
            query_text = trigger_query(keyword, name if sort_by == "cpu" else f"{sort_token} {name}")
            results.append(
                Result(
                    title=name,
                    sub_title=await tr.text("group.item_subtitle", count=count_text),
                    icon=icon(),
                    score=1000 - index,
                    group=group_title,
                    group_score=100,
                    tails=await self._process_tails(tr, row, sort_by),
                    preview=markdown_preview("\n".join(preview_lines), hidden=True),
                    actions=[
                        open_argus,
                        self._change_query_action("search_same_name", search_same_name, query_text),
                        self._copy_action("copy_program_name", copy_program_name, name),
                    ],
                )
            )
        return results

    async def _startup_results(self, ctx: Context, tr: Translator, name_filter: str) -> list[Result]:
        executable = await self._executable(ctx)
        answer = await self._call(ctx, "list_startup_items", {}, cache_ttl=5.0)
        items = answer.get("items") or []
        needle = name_filter.strip().lower()
        if needle:
            items = [
                item
                for item in items
                if needle in str(item.get("name") or "").lower()
                or needle in str(item.get("publisher") or "").lower()
                or needle in str(item.get("program") or "").lower()
            ]
        limit = min(50, (await self._limit(ctx)) * 2)
        items = items[:limit]
        open_argus = await self._open_argus_action(tr, executable)
        if not items:
            title = await tr.text("startup.no_match_title", name=name_filter) if name_filter else await tr.text("startup.no_data_title")
            return [
                Result(
                    title=title,
                    sub_title=await tr.text("startup.empty_subtitle"),
                    icon=icon(),
                    score=1000,
                    actions=[open_argus],
                )
            ]
        results: list[Result] = []
        copy_startup_name = await tr.text("action.copy_startup_name")
        copy_path = await tr.text("action.copy_path")
        unnamed_startup = await tr.text("generic.unnamed_startup")
        publisher_unknown = await tr.text("generic.publisher_unknown")
        needs_admin = await tr.text("startup.needs_admin")
        program_missing = await tr.text("startup.program_missing")
        enabled_label = await tr.text("startup.enabled")
        disabled_label = await tr.text("startup.disabled")
        trigger_separator = await tr.text("list.separator")
        for index, item in enumerate(items):
            name = str(item.get("name") or unnamed_startup)
            program = expand_path(str(item.get("program") or ""))
            enabled = bool(item.get("enabled"))
            subtitle_parts = [str(item.get("publisher") or publisher_unknown)]
            if item.get("location"):
                subtitle_parts.append(str(item["location"]))
            if item.get("needsAdmin"):
                subtitle_parts.append(needs_admin)
            if item.get("programExists") is False:
                subtitle_parts.append(program_missing)
            actions: list[ResultAction] = [open_argus]
            actions.append(self._copy_action("copy_startup_name", copy_startup_name, name))
            if program:
                actions.append(self._copy_action("copy_path", copy_path, program))
                if path_is_openable(program):
                    actions.append(await self._open_folder_action(tr, program))
            raw_triggers = item.get("triggers")
            trigger_labels: list[str] = []
            if isinstance(raw_triggers, list):
                seen_triggers: set[str] = set()
                for raw_trigger in raw_triggers:
                    if not isinstance(raw_trigger, str) or not raw_trigger.strip():
                        continue
                    normalized = raw_trigger.strip().lower()
                    if normalized in seen_triggers:
                        continue
                    seen_triggers.add(normalized)
                    label_key = STARTUP_TRIGGER_KEYS.get(normalized)
                    trigger_labels.append(await tr.text(label_key) if label_key else raw_trigger.strip())
            tails: list[ResultTail] = [
                tail(
                    enabled_label if enabled else disabled_label,
                    ResultTailTextCategory.SUCCESS if enabled else ResultTailTextCategory.DEFAULT,
                )
            ]
            if trigger_labels:
                tails.append(tail(await tr.text("startup.trigger_summary", triggers=trigger_separator.join(trigger_labels))))
            results.append(
                Result(
                    title=name,
                    sub_title=" · ".join(subtitle_parts),
                    icon=(WoxImage(image_type=WoxImageType.FILE_ICON, image_data=program) if path_is_openable(program) else icon()),
                    score=1000 - index,
                    group=await tr.text("group.startup"),
                    group_score=100,
                    tails=tails,
                    actions=actions,
                )
            )
        return results


plugin = ArgusPlugin()
