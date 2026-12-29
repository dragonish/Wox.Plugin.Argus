import asyncio
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest import mock

from wox_plugin import (
    ActionContext,
    Context,
    GetTriggerKeywordsResult,
    Query,
    QueryEnv,
    QueryType,
    ResultTailTextCategory,
    Selection,
)

from src.main import (
    ArgusError,
    ArgusMcpClient,
    ArgusPlugin,
    Translator,
    clean_window_titles,
    find_argus_executable,
    fmt_count,
    fmt_duration_seconds,
    fmt_kibps,
    fmt_mib,
    fmt_mib_compact,
    fmt_pair,
    fmt_quantity,
    fmt_quantity_with_unit,
    fmt_time_range,
    format_duration_text,
    history_moment,
    history_range,
    iso_to_millis,
    launch_detached,
    md_escape_inline,
    parse_group_argument,
    parse_history_argument,
    parse_process_history_argument,
    parse_query,
    parse_service_argument,
    parse_trend_argument,
    series_has_values,
    split_kibps,
    split_mib,
    split_quantity,
    sum_known,
    truncate_window_title,
    unit_symbol,
)

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_TRANSLATIONS: dict[str, dict[str, str]] = {}


def load_translations(locale: str) -> dict[str, str]:
    if locale not in _TRANSLATIONS:
        path = _PROJECT_ROOT / "lang" / f"{locale}.json"
        _TRANSLATIONS[locale] = json.loads(path.read_text(encoding="utf-8"))
    return _TRANSLATIONS[locale]


def _load_dotenv(path: Path) -> None:
    """Load simple KEY=VALUE pairs without overriding real environment variables."""
    if not path.is_file():
        return
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except OSError:
        return
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if text.startswith("export "):
            text = text[7:].lstrip()
        key, separator, value = text.partition("=")
        key = key.strip()
        if not separator or not key:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        os.environ.setdefault(key, value)


_load_dotenv(_PROJECT_ROOT / ".env")

OVERVIEW = {
    "cpu": {
        "name": "Ryzen 7 5700X",
        "cores": 8,
        "logicalProcessors": 16,
        "usagePercent": 23.4,
        "kernelPercent": 5.1,
        "busiestLogicalProcessorPercent": 61.0,
        "clockMHz": 4600,
        "packageCelsius": 55.0,
        "packageWatts": 65.0,
        "thermalThrottling": False,
    },
    "memory": {
        "totalMiB": 65536,
        "usedMiB": 32768,
        "availableMiB": 32768,
        "usedPercent": 50.0,
        "committedMiB": 40960,
        "commitLimitMiB": 73728,
        "cachedMiB": 8192,
    },
    "gpus": [
        {
            "name": "RTX 4070",
            "usagePercent": 12.0,
            "dedicatedUsedMiB": 4096,
            "dedicatedTotalMiB": 12288,
            "sharedUsedMiB": 512,
            "celsius": 48.0,
            "watts": 90.0,
        }
    ],
    "npus": [
        {
            "index": 0,
            "name": "Ryzen AI NPU",
            "utilizationPercent": 18.0,
        }
    ],
    "disks": [
        {
            "model": "WD_BLACK SN850X",
            "volumes": ["C:"],
            "ssd": True,
            "sizeGiB": 1863.0,
            "activePercent": 3.0,
            "readKiBps": 2048,
            "writeKiBps": 1024,
            "responseMs": 0.1,
            "celsius": 29.0,
        }
    ],
    "networkAdapters": [
        {
            "name": "Ethernet",
            "description": "Realtek Gaming 2.5GbE",
            "kind": "ethernet",
            "linkMbps": 1000,
            "receiveKiBps": 5120,
            "sendKiBps": 640,
        }
    ],
    "processes": {"count": 320, "threads": 5400, "handles": 180000},
    "uptimeHours": 26.5,
    "history": {"recording": True, "from": "2026-12-13T16:14:10+08:00", "to": "2026-12-14T21:56:45+08:00"},
}

HISTORY_METRICS = {
    "metrics": [
        {"key": "cpu", "label": "", "unit": "percent", "group": "cpu", "device": None},
        {"key": "cpuTemp", "label": "", "unit": "celsius", "group": "cpu", "device": None},
        {"key": "cpuPower", "label": "", "unit": "watts", "group": "cpu", "device": None},
        {"key": "memUsed", "label": "", "unit": "bytes", "group": "memory", "device": None},
        {"key": "gpu", "label": "", "unit": "percent", "group": "gpu", "device": None},
        {"key": "npu", "label": "", "unit": "percent", "group": "npu", "device": None},
        {"key": "diskRead", "label": "", "unit": "bytesPerSecond", "group": "disk", "device": None},
        {"key": "diskWrite", "label": "", "unit": "bytesPerSecond", "group": "disk", "device": None},
        {"key": "netReceive", "label": "", "unit": "bytesPerSecond", "group": "network", "device": None},
        {"key": "netSend", "label": "", "unit": "bytesPerSecond", "group": "network", "device": None},
    ]
}
METRIC_UNITS = {metric["key"]: metric["unit"] for metric in HISTORY_METRICS["metrics"]}
SERIES_VALUES = {
    "percent": ([7.2, 6.6, 6.2], [42.9, 66.2, 57.0]),
    "celsius": ([41.0, 43.5, 44.2], [55.0, 60.0, 62.0]),
    "watts": ([35.0, 40.0, 38.0], [60.0, 70.0, 65.0]),
    "bytes": ([21.0 * 1024**3, 20.5 * 1024**3, 20.0 * 1024**3], [23.0 * 1024**3, 22.0 * 1024**3, 21.5 * 1024**3]),
    "bytesPerSecond": ([1024.0, 2048.0, 4096.0], [10240.0, 20480.0, 40960.0]),
}

GROUPED_PROGRAMS = {
    "sampledAt": "2026-12-14T21:57:01+08:00",
    "sortedBy": "cpu",
    "matched": 16,
    "groups": 4,
    "shown": 1,
    "programs": [
        {
            "name": "chrome.exe",
            "processes": 12,
            "cpuPercent": 12.5,
            "memoryMiB": 2048,
            "diskReadKiBps": 128,
            "diskWriteKiBps": 64,
            "networkKiBps": 512,
            "gpuPercent": 3.0,
            "gpuMemoryMiB": 512,
            "npuPercent": 6.0,
        }
    ],
}

PROCESS_ROW = {
    "pid": 4242,
    "name": "chrome.exe",
    "description": "Google Chrome",
    "startedAt": "2026-12-14T09:00:00+08:00",
    "cpuPercent": 18.2,
    "memoryMiB": 1536,
    "diskReadKiBps": 128,
    "diskWriteKiBps": 64,
    "networkKiBps": 2048,
    "gpuPercent": 4.5,
    "gpuMemoryMiB": 768,
    "npuPercent": 12.5,
    "npuEngine": "NPU Compute",
}

PROCESS_DETAIL = {
    "pid": 4242,
    "name": "chrome.exe",
    "description": "Google Chrome",
    "company": "Google LLC",
    "version": "143.0.0.0",
    "path": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "signature": "embedded",
    "signer": "Google LLC",
    "startedAt": "2026-12-14T09:00:00+08:00",
    "parent": {"pid": 1000, "name": "explorer.exe"},
    "children": {"count": 12, "names": ["chrome.exe"]},
    "windows": ["Example - Google Chrome"],
    "cpuPercent": 18.2,
    "privateMemoryMiB": 1536,
    "diskReadKiBps": 128,
    "diskWriteKiBps": 64,
    "networkReceiveKiBps": 1536,
    "networkSendKiBps": 512,
    "gpuPercent": 4.5,
    "gpuDedicatedMiB": 768,
    "npuPercent": 12.5,
    "npuEngine": "NPU Compute",
    "threads": 48,
    "handles": 1200,
    "elevated": False,
    "suspended": False,
    "efficiencyMode": False,
}

PROCESS_HISTORY = {
    "recordedSeconds": 68000,
    "bucketSeconds": 3600,
    "at": [
        "2026-12-13T08:00:00+08:00",
        "2026-12-13T09:00:00+08:00",
        "2026-12-13T10:00:00+08:00",
    ],
    "found": 1,
    "processes": [
        {
            "name": "chrome.exe",
            "pid": 4242,
            "startedAt": "2026-12-13T08:00:00+08:00",
            "cpuAveragePercent": 9.5,
            "cpuPeakPercent": 88.0,
            "memoryPeakMiB": 4096,
            "diskReadMiB": 1024,
            "diskWriteMiB": 512,
            "networkMiB": 2048,
            "gpuAveragePercent": 3.0,
            "npuAveragePercent": 8.0,
            "gpuMemoryPeakMiB": 768,
            "firstSeen": "2026-12-13T08:00:00+08:00",
            "lastSeen": "2026-12-13T23:00:00+08:00",
            "series": {
                "cpuPercent": [12.0, 48.0, 24.0],
                "memoryMiB": [2048.0, 4096.0, 3072.0],
                "diskKiBps": [64.0, 128.0, 32.0],
                "networkKiBps": [512.0, 2048.0, 1024.0],
                "gpuPercent": [2.0, 6.0, 3.0],
                "npuPercent": [4.0, 16.0, 8.0],
            },
        }
    ],
}


class FakeApi:
    def __init__(self, locale: str = "en_US") -> None:
        self.locale = locale
        self.translations = load_translations(locale)
        self.settings = {
            "argus_path": "",
            "result_limit": "15",
            "detail_limit": "15",
            "confirm_end_process": "true",
        }
        self.copied: list[str] = []
        self.toasts: list[str] = []
        self.changed_queries: list[str] = []
        self.trigger_keywords: list[str] = ["argus"]

    def tr(self, key: str, **params: Any) -> str:
        text = self.translations.get(key, key)
        return text.format(**params) if params else text

    async def get_translation(self, ctx: Any, key: str) -> str:
        return self.translations.get(key, key)

    async def get_setting(self, ctx: Any, key: str) -> str:
        return self.settings.get(key, "")

    async def on_setting_changed(self, ctx: Any, callback: Any) -> None:
        return None

    async def copy(self, ctx: Any, params: Any) -> None:
        self.copied.append(params.text)

    async def show_toast_msg(self, ctx: Any, option: Any) -> None:
        self.toasts.append(option.message)

    async def get_trigger_keywords(self, ctx: Any, option: Any) -> GetTriggerKeywordsResult:
        return GetTriggerKeywordsResult(trigger_keywords=list(self.trigger_keywords))

    async def change_query(self, ctx: Any, param: Any) -> None:
        self.changed_queries.append(param.query_text or "")

    async def refresh_query(self, ctx: Any, param: Any) -> None:
        return None

    async def log(self, ctx: Any, level: Any, message: str) -> None:
        return None


def make_plugin(locale: str = "en_US") -> tuple[ArgusPlugin, FakeApi, list[tuple[str, dict[str, Any]]]]:
    plugin = ArgusPlugin()
    api = FakeApi(locale)
    plugin.api = api  # type: ignore[assignment]
    plugin.executable_override = find_argus_executable() or "argus.exe"
    calls: list[tuple[str, dict[str, Any]]] = []

    async def fake_call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        calls.append((tool, arguments))
        if tool == "get_overview":
            return OVERVIEW
        if tool == "list_processes":
            if arguments.get("byName"):
                return GROUPED_PROGRAMS
            return {"matched": 1, "shown": 1, "processes": [PROCESS_ROW]}
        if tool == "list_history_metrics":
            return HISTORY_METRICS
        if tool == "get_history_series":
            keys = [str(key) for key in arguments.get("keys") or []]
            at = [
                "2026-12-14T00:00:00+08:00",
                "2026-12-14T01:00:00+08:00",
                "2026-12-14T02:00:00+08:00",
            ]
            series: dict[str, Any] = {}
            for key in keys:
                unit = METRIC_UNITS.get(key, "percent")
                means, peaks = SERIES_VALUES[unit]
                series[key] = {"unit": unit, "mean": list(means), "max": list(peaks)}
            return {
                "bucketSeconds": 3600,
                "at": at,
                "series": series,
                "gaps": [
                    {
                        "from": "2026-12-14T02:30:00+08:00",
                        "to": "2026-12-14T03:00:00+08:00",
                        "reason": "shutdown",
                    }
                ],
            }
        if tool == "get_process":
            if arguments.get("pid") == 4242:
                return PROCESS_DETAIL
            raise ArgusError("query_rejected", raw_message="No process was running at the latest sample.")
        if tool == "get_process_history":
            return PROCESS_HISTORY
        if tool == "get_history_processes":
            return {
                "recordedSeconds": 72000,
                "listed": 2,
                "processes": [
                    {
                        "name": "chrome.exe",
                        "pid": 4242,
                        "cpuAveragePercent": 9.5,
                        "cpuPeakPercent": 88.0,
                        "memoryPeakMiB": 4096,
                        "diskReadMiB": 1024,
                        "diskWriteMiB": 512,
                        "networkMiB": 2048,
                        "gpuAveragePercent": 3.0,
                        "npuAveragePercent": 8.0,
                        "firstSeen": "2026-12-13T08:00:00+08:00",
                        "lastSeen": "2026-12-13T23:00:00+08:00",
                    }
                ],
            }
        if tool == "find_history_events":
            return {
                "found": 2,
                "events": [
                    {
                        "kind": "highUsage",
                        "resource": "cpu",
                        "from": "2026-12-13T14:00:00+08:00",
                        "to": "2026-12-13T14:20:00+08:00",
                        "peak": 97.0,
                        "unit": "%",
                        "topProgram": {"name": "ffmpeg.exe", "sharePercent": 71.0},
                    },
                    {
                        "kind": "highUsage",
                        "resource": "disk",
                        "from": "2026-12-13T15:00:00+08:00",
                        "to": "2026-12-13T15:10:00+08:00",
                        "peak": 318468.2,
                        "unit": "KiB/s",
                        "topProgram": {"name": "chrome.exe", "sharePercent": 40.0},
                    },
                    {
                        "kind": "highUsage",
                        "resource": "npu",
                        "from": "2026-12-13T16:00:00+08:00",
                        "to": "2026-12-13T16:10:00+08:00",
                        "peak": 88.0,
                        "unit": "%",
                        "topProgram": {"name": "python.exe", "sharePercent": 90.0},
                    },
                ],
            }
        if tool == "get_history_moment":
            return {
                "at": arguments["at"],
                "spanSeconds": 5.0,
                "system": {
                    "cpu": 80.0,
                    "cpuTemp": 62.5,
                    "cpuPower": 45.2,
                    "gpu": 12.0,
                    "npu": 7.5,
                    "memUsed": 21.5 * 1024**3,
                    "memTotal": 63.9 * 1024**3,
                    "diskRead": 13054.0,
                    "diskWrite": 565484.2,
                    "netReceive": 442518.0,
                    "netSend": 2453.6,
                    "disk.deadbeef.read": 13054.0,
                    "nic.deadbeef.receive": 442518.0,
                },
                "programCount": 90,
                "processes": [PROCESS_ROW],
                "mostProcesses": [
                    {"name": "svchost.exe", "processes": 85},
                    {"name": "chrome.exe", "processes": 27},
                ],
            }
        if tool == "list_services":
            return {
                "total": 240,
                "running": 120,
                "matched": 1,
                "services": [
                    {
                        "name": "Spooler",
                        "displayName": "Print Spooler",
                        "state": "running",
                        "startType": "auto",
                        "pid": 3000,
                        "sharedProcess": True,
                    }
                ],
            }
        if tool == "list_startup_items":
            return {
                "items": [
                    {
                        "name": "Argus",
                        "publisher": "Ray-lea",
                        "enabled": True,
                        "location": "HKCU Run",
                        "needsAdmin": False,
                        "programExists": True,
                        "program": r"C:\Program Files\Argus\argus.exe",
                    },
                    {
                        "name": "OldTool",
                        "publisher": "Example",
                        "enabled": False,
                        "location": "Startup folder",
                        "needsAdmin": False,
                        "programExists": False,
                        "program": r"C:\Old\tool.exe",
                    },
                    {
                        "name": "ScheduledBackup",
                        "publisher": "Contoso",
                        "enabled": True,
                        "location": "Task Scheduler",
                        "needsAdmin": True,
                        "programExists": True,
                        "program": r"C:\Contoso\backup.exe",
                        "triggers": ["logon", "daily"],
                    },
                ]
            }
        raise AssertionError(f"unexpected tool {tool}")

    plugin.call_override = fake_call
    return plugin, api, calls


def run_query(plugin: ArgusPlugin, search: str, command: str = "", trigger_keyword: str = "argus") -> Any:
    query = Query(
        id="test",
        type=QueryType.INPUT,
        env=QueryEnv(),
        raw_query=f"{trigger_keyword} {command} {search}".strip(),
        selection=Selection(),
        trigger_keyword=trigger_keyword,
        command=command,
        search=search,
    )
    return asyncio.run(plugin.query(Context.new(), query))


class TestParsing(unittest.TestCase):
    def test_parse_query(self) -> None:
        self.assertEqual(parse_query("", ""), ("overview", ""))
        self.assertEqual(parse_query("", "chrome"), ("search", "chrome"))
        self.assertEqual(parse_query("cpu", ""), ("sort:cpu", ""))
        self.assertEqual(parse_query("", "mem chrome"), ("sort:memory", "chrome"))
        self.assertEqual(parse_query("history", "yesterday"), ("history", "yesterday"))
        self.assertEqual(parse_query("", "services spool"), ("services", "spool"))
        self.assertEqual(parse_query("", "pid 4242"), ("pid", "4242"))
        self.assertEqual(parse_query("", "trend 7d cpu"), ("trend", "7d cpu"))
        self.assertEqual(parse_query("group", "mem chrome"), ("group", "mem chrome"))

    def test_trend_service_group_parsing(self) -> None:
        now = datetime(2026, 12, 14, 18, 0, tzinfo=timezone(timedelta(hours=8)))
        parsed, metric, valid = parse_trend_argument("7d disk", now)
        self.assertTrue(valid)
        self.assertEqual(metric, "disk")
        self.assertEqual(parsed[3], "7d")  # type: ignore[index]
        parsed, metric, valid = parse_trend_argument("cpu 24h", now)
        self.assertTrue(valid)
        self.assertEqual(metric, "cpu")
        self.assertEqual(parsed[3], "24h")  # type: ignore[index]
        parsed, metric, valid = parse_trend_argument("", now)
        self.assertTrue(valid)
        self.assertEqual(metric, "cpu")
        self.assertEqual(parsed[3], "24h")  # type: ignore[index]
        self.assertFalse(parse_trend_argument("7d cpu extra", now)[2])
        self.assertEqual(parse_service_argument("running docker"), ("running", "docker"))
        self.assertEqual(parse_service_argument("stopped"), ("stopped", ""))
        self.assertEqual(parse_service_argument("spool"), ("all", "spool"))
        self.assertEqual(parse_service_argument("运行中 网络"), ("running", "网络"))
        self.assertEqual(parse_group_argument("mem chrome"), ("memory", "chrome"))
        self.assertEqual(parse_group_argument("chrome"), ("cpu", "chrome"))
        self.assertEqual(parse_group_argument("net"), ("network", ""))
        self.assertEqual(parse_query("npu", ""), ("sort:npu", ""))
        self.assertEqual(parse_query("", "npu chrome"), ("sort:npu", "chrome"))
        self.assertEqual(parse_group_argument("npu chrome"), ("npu", "chrome"))
        parsed, metric, valid = parse_trend_argument("7d npu", now)
        self.assertTrue(valid)
        self.assertEqual(metric, "npu")
        self.assertEqual(parsed[3], "7d")  # type: ignore[index]

    def test_history_sort_parsing(self) -> None:
        now = datetime(2026, 12, 14, 18, 0, tzinfo=timezone(timedelta(hours=8)))
        kind, _moment, parsed, sort_by = parse_history_argument("7d mem", now)
        self.assertEqual(kind, "range")
        self.assertEqual(sort_by, "memory")
        self.assertEqual(parsed[3], "7d")  # type: ignore[index]
        kind, _moment, _parsed, sort_by = parse_history_argument("2026-12-13 14:30", now)
        self.assertEqual(kind, "moment")
        self.assertEqual(sort_by, "cpu")
        self.assertEqual(parse_history_argument("7d foo", now)[0], "invalid")
        self.assertEqual(parse_history_argument("mem", now)[0], "range")
        kind, _moment, parsed, sort_by = parse_history_argument("7d npu", now)
        self.assertEqual(kind, "range")
        self.assertEqual(sort_by, "npu")
        self.assertEqual(parsed[3], "7d")  # type: ignore[index]

    def test_process_history_parsing(self) -> None:
        now = datetime(2026, 12, 14, 18, 0, tzinfo=timezone(timedelta(hours=8)))
        parsed, metrics, valid = parse_process_history_argument("", now)
        self.assertTrue(valid)
        assert parsed is not None
        self.assertEqual(parsed[3], "24h")
        self.assertEqual(metrics, ["cpu", "memory"])

        parsed, metrics, valid = parse_process_history_argument("7d gpu npu mem", now)
        self.assertTrue(valid)
        assert parsed is not None
        self.assertEqual(parsed[3], "7d")
        self.assertEqual(metrics, ["gpu", "npu", "memory"])

        parsed, metrics, valid = parse_process_history_argument("cpu 7d cpu net", now)
        self.assertTrue(valid)
        assert parsed is not None
        self.assertEqual(parsed[3], "7d")
        self.assertEqual(metrics, ["cpu", "network"])

        parsed, metrics, valid = parse_process_history_argument("2026-12-13", now)
        self.assertTrue(valid)
        assert parsed is not None
        self.assertEqual(parsed[2], "2026-12-13")
        self.assertEqual(metrics, ["cpu", "memory"])

        self.assertFalse(parse_process_history_argument("7d bogus", now)[2])
        self.assertFalse(parse_process_history_argument("7d 30d", now)[2])
        self.assertFalse(parse_process_history_argument("7d 7d", now)[2])

    def test_history_range(self) -> None:
        now = datetime(2026, 12, 14, 18, 0, tzinfo=timezone(timedelta(hours=8)))
        start, end, label = history_range("", now)  # type: ignore[misc]
        self.assertEqual(label, "history.range.yesterday")
        self.assertEqual(start.day, 13)
        self.assertEqual(end.day, 14)
        self.assertEqual(history_range("yesterday", now)[2], "history.range.yesterday")  # type: ignore[index]
        self.assertEqual(history_range("2026-12-13", now)[2], "2026-12-13")  # type: ignore[index]
        self.assertIsNone(history_range("2026-12-13 14:30", now))
        moment = history_moment("2026-12-13 14:30", now)
        self.assertIsNotNone(moment)
        self.assertEqual(moment.hour, 14)  # type: ignore[union-attr]

    def test_formatting(self) -> None:
        self.assertEqual(fmt_mib(512), "512 MiB")
        self.assertEqual(fmt_mib(1536), "1.5 GiB")
        self.assertEqual(fmt_mib(1024 * 1024), "1.0 TiB")
        self.assertEqual(fmt_kibps(512), "512 KiB/s")
        self.assertEqual(fmt_kibps(2048), "2.0 MiB/s")
        self.assertEqual(fmt_kibps(318468.2), "311.0 MiB/s")
        self.assertEqual(fmt_kibps(1024**2 * 1.5), "1.5 GiB/s")
        self.assertEqual(fmt_kibps(1024**2 - 0.04), "1.0 GiB/s")
        self.assertEqual(split_kibps(512), ("512", "KiB/s"))
        self.assertEqual(split_kibps(2048), ("2.0", "MiB/s"))
        self.assertEqual(split_kibps(318468.2), ("311.0", "MiB/s"))
        self.assertEqual(split_kibps(None), ("—", ""))
        self.assertEqual(split_mib(4096), ("4.0", "GiB"))
        self.assertEqual(split_mib(512), ("512", "MiB"))
        self.assertEqual(split_mib(None), ("—", ""))
        self.assertEqual(fmt_mib(None), "—")
        self.assertEqual(fmt_mib_compact(512), "512M")
        self.assertEqual(fmt_mib_compact(1536), "1.5G")
        self.assertEqual(fmt_mib_compact(1024 * 1024), "1.0T")
        self.assertEqual(fmt_mib_compact(None), "—")
        self.assertEqual(fmt_pair(None, None, "Read", "Write"), "—")
        self.assertEqual(fmt_pair(512, None, "Read", "Write"), "Read 512 KiB/s · Write —")
        self.assertIsNone(sum_known([None, None]))
        self.assertEqual(sum_known([None, 0, 1024]), 1024)
        self.assertEqual(fmt_count(None), "—")
        self.assertEqual(fmt_count(0), "0")
        self.assertTrue(series_has_values({"mean": [None, 4.0]}))
        self.assertFalse(series_has_values({"mean": [None], "max": [None]}))
        self.assertFalse(series_has_values(None))
        self.assertEqual(
            fmt_time_range("2026-12-13T08:00:00+08:00", "2026-12-13T23:00:00+08:00"),
            "12-13 08:00–23:00",
        )
        self.assertEqual(
            fmt_time_range("2026-12-13T23:00:00+08:00", "2026-12-14T01:00:00+08:00"),
            "12-13 23:00–12-14 01:00",
        )
        self.assertEqual(fmt_quantity(0.25, "percent"), "0.2%")
        self.assertEqual(fmt_quantity(64 * 1024**3, "bytes"), "64.0 GiB")
        self.assertEqual(fmt_quantity(1024**4, "bytes"), "1.0 TiB")
        self.assertEqual(fmt_quantity(2048, "bytesPerSecond"), "2.0 KiB/s")
        self.assertEqual(fmt_quantity(1024**3, "bytesPerSecond"), "1.0 GiB/s")
        self.assertEqual(fmt_quantity(318468.2, "KiB/s"), "311.0 MiB/s")
        self.assertEqual(fmt_quantity(1536, "MiB"), "1.5 GiB")
        self.assertEqual(fmt_quantity(65.4, "celsius"), "65.4 °C")
        self.assertEqual(fmt_quantity(4139, "megahertz"), "4.1 GHz")
        self.assertEqual(fmt_quantity(1500, "watts"), "1.5 kW")
        self.assertEqual(fmt_quantity(999.96, "watts"), "1.0 kW")
        self.assertEqual(fmt_quantity(1500, "mW"), "1.5 W")
        self.assertEqual(fmt_quantity(1500, "ms"), "1.5 s")
        self.assertEqual(fmt_quantity(1000, "Mbps"), "1.0 Gbps")
        self.assertEqual(fmt_quantity_with_unit(318468.2, "KiB/s"), "311.0 MiB/s")
        self.assertEqual(fmt_quantity_with_unit(97.0, "%"), "97.0%")
        self.assertEqual(fmt_quantity_with_unit(123.4, "customUnit"), "123.4 customUnit")
        self.assertEqual(fmt_quantity_with_unit(None, "KiB/s"), "—")
        self.assertEqual(split_quantity(1499, "watts"), ("1.5", "kW"))
        self.assertEqual(split_quantity(65, "watts"), ("65.0", "W"))
        self.assertEqual(fmt_quantity(None, "percent"), "—")
        self.assertEqual(fmt_duration_seconds(5), ("seconds", 5))
        self.assertEqual(fmt_duration_seconds(90)[0], "minutes")
        self.assertEqual(fmt_duration_seconds(3599)[0], "hours")
        self.assertEqual(fmt_duration_seconds(7200)[0], "hours")
        self.assertEqual(fmt_duration_seconds(95400)[0], "days")
        self.assertTrue(any(key.startswith("duration.") for key in load_translations("en_US")))
        zh = Translator(FakeApi("zh_CN"), Context.new())
        en = Translator(FakeApi("en_US"), Context.new())
        self.assertEqual(asyncio.run(format_duration_text(zh, 95400)), "1.1 天")
        self.assertEqual(asyncio.run(format_duration_text(en, 95400)), "1.1 d")
        self.assertEqual(asyncio.run(format_duration_text(en, 5, seconds_decimals=1)), "5.0 s")
        self.assertEqual(unit_symbol("percent"), "%")
        self.assertEqual(unit_symbol("celsius"), "°C")
        self.assertEqual(unit_symbol("watts"), "W")
        self.assertEqual(unit_symbol("bytes"), "B")
        self.assertEqual(unit_symbol("bytesPerSecond"), "B/s")
        self.assertEqual(unit_symbol("megahertz"), "MHz")
        self.assertEqual(unit_symbol("milliseconds"), "ms")
        self.assertEqual(unit_symbol("count"), "")
        self.assertEqual(unit_symbol(""), "")
        self.assertEqual(unit_symbol("customUnit"), "customUnit")

    def test_find_executable_configured_missing(self) -> None:
        self.assertIsNone(find_argus_executable(r"C:\definitely\missing\argus.exe"))


class TestWindowTitles(unittest.TestCase):
    def test_clean_window_titles(self) -> None:
        self.assertEqual(clean_window_titles(None), [])
        self.assertEqual(clean_window_titles({}), [])
        self.assertEqual(clean_window_titles({"windows": None}), [])
        self.assertEqual(clean_window_titles({"windows": "not a list"}), [])
        self.assertEqual(clean_window_titles({"windows": {"title": "x"}}), [])
        self.assertEqual(
            clean_window_titles({"windows": ["One\tTab\r\nNext", 3, None, "  ", "Two"]}),
            ["One Tab Next", "Two"],
        )
        self.assertEqual(
            clean_window_titles({"windows": ["Valid", {"title": "bad"}, True, ["nested"]]}),
            ["Valid"],
        )
        self.assertEqual(clean_window_titles({"windows": ["A\u202eB\u2066C\u200fD"]}), ["ABCD"])
        self.assertEqual(clean_window_titles({"windows": ["A\x00B"]}), ["AB"])
        self.assertEqual(
            clean_window_titles({"windows": ["Emoji 👨‍👩‍👧‍👦"]}),
            ["Emoji 👨‍👩‍👧‍👦"],
        )

    def test_md_escape_inline(self) -> None:
        source = "*bold* _u_ `code` [link](url) <b>x</b> a|b ~~del~~ &copy; {x}"
        expected = r"\*bold\* \_u\_ \`code\` \[link\](url) \<b\>x\</b\> a\|b \~\~del\~\~ \&copy; \{x\}"
        self.assertEqual(md_escape_inline(source), expected)

    def test_truncate_window_title(self) -> None:
        self.assertEqual(truncate_window_title("short", 10), "short")
        truncated = truncate_window_title("A" * 100, 10)
        self.assertEqual(truncated, "A" * 9 + "…")
        self.assertEqual(len(truncated), 10)
        self.assertEqual(truncate_window_title("abc   defghij", 6), "abc…")


class TestQueries(unittest.TestCase):
    def test_overview(self) -> None:
        plugin, api, calls = make_plugin()
        response = run_query(plugin, "")
        self.assertEqual(response.layout.result_preview_width_ratio, 0.45)
        titles = [result.title for result in response.results]
        self.assertTrue(any(title.startswith("CPU 23.4%") for title in titles))
        self.assertTrue(any("RTX 4070" in title for title in titles))
        self.assertTrue(any(title == "chrome.exe" for title in titles))
        cpu_result = next(result for result in response.results if result.title.startswith("CPU 23.4%"))
        gpu_result = next(result for result in response.results if "RTX 4070" in result.title)
        memory_result = next(result for result in response.results if result.title == api.tr("overview.memory.title", percent="50.0%"))
        self.assertEqual(cpu_result.tails, [])
        self.assertEqual(gpu_result.tails, [])
        self.assertTrue(cpu_result.preview.default_hidden)
        self.assertEqual(len(memory_result.tails), 1)
        self.assertEqual(memory_result.tails[0].text, api.tr("overview.memory.tail_cache", value="8.0G"))
        self.assertEqual(memory_result.tails[0].tooltip, api.tr("overview.memory.tail_cache", value="8.0 GiB"))
        top_process = next(result for result in response.results if result.title == "chrome.exe")
        self.assertTrue(top_process.preview.default_hidden)
        self.assertNotIn("copy_window_titles", {action.id for action in top_process.actions})
        self.assertEqual(
            [item.text for item in top_process.tails],
            [
                api.tr("process.tail_cpu", value="18.2%"),
                api.tr("process.tail_memory", value="1.5G"),
            ],
        )
        self.assertEqual([tool for tool, _ in calls], ["get_overview", "list_processes"])

    def _detail_list_override(
        self,
        rows: list[dict[str, Any]],
        calls: list[tuple[str, dict[str, Any]]],
    ) -> Any:
        async def fake_call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            calls.append((tool, arguments))
            if tool == "list_processes":
                limit = int(arguments.get("limit") or len(rows))
                return {"matched": len(rows), "shown": min(limit, len(rows)), "processes": rows[:limit]}
            if tool == "get_process":
                pid = int(arguments["pid"])
                return {
                    **PROCESS_DETAIL,
                    "pid": pid,
                    "name": f"proc{pid}.exe",
                    "path": rf"C:\Programs\proc{pid}.exe",
                }
            raise AssertionError(f"unexpected tool {tool}")

        return fake_call

    def _detail_rows(self, count: int) -> list[dict[str, Any]]:
        return [
            {**PROCESS_ROW, "pid": 5000 + index, "name": f"proc{5000 + index}.exe"}
            for index in range(count)
        ]

    def test_detail_limit_defaults_to_result_limit(self) -> None:
        plugin, api, calls = make_plugin()
        rows = self._detail_rows(15)
        plugin.call_override = self._detail_list_override(rows, calls)

        response = run_query(plugin, "", command="cpu")

        self.assertEqual(len(response.results), 15)
        detail_pids = [arguments["pid"] for tool, arguments in calls if tool == "get_process"]
        self.assertEqual(detail_pids, [row["pid"] for row in rows])
        for result in response.results:
            self.assertIn("copy_path", {action.id for action in result.actions})
            self.assertNotIn(api.tr("process.preview.hint"), result.preview.preview_data)

    def test_detail_limit_controls_preloaded_details(self) -> None:
        plugin, api, calls = make_plugin()
        api.settings["result_limit"] = "10"
        api.settings["detail_limit"] = "3"
        rows = self._detail_rows(10)
        plugin.call_override = self._detail_list_override(rows, calls)

        response = run_query(plugin, "", command="cpu")

        list_calls = [arguments for tool, arguments in calls if tool == "list_processes"]
        self.assertEqual(list_calls[0]["limit"], 10)
        detail_pids = [arguments["pid"] for tool, arguments in calls if tool == "get_process"]
        self.assertEqual(detail_pids, [row["pid"] for row in rows[:3]])
        self.assertEqual(len(response.results), 10)
        for result in response.results[:3]:
            action_ids = {action.id for action in result.actions}
            self.assertIn("copy_path", action_ids)
            self.assertIn("open_folder", action_ids)
            self.assertNotIn(api.tr("process.preview.hint"), result.preview.preview_data)
        for result in response.results[3:]:
            action_ids = {action.id for action in result.actions}
            self.assertNotIn("copy_path", action_ids)
            self.assertNotIn("open_folder", action_ids)
            self.assertIn(api.tr("process.preview.hint"), result.preview.preview_data)

    def test_detail_limit_greater_than_result_limit_fetches_returned_rows(self) -> None:
        plugin, api, calls = make_plugin()
        api.settings["result_limit"] = "5"
        api.settings["detail_limit"] = "30"
        rows = self._detail_rows(5)
        plugin.call_override = self._detail_list_override(rows, calls)

        response = run_query(plugin, "", command="cpu")

        self.assertEqual(len(response.results), 5)
        detail_pids = [arguments["pid"] for tool, arguments in calls if tool == "get_process"]
        self.assertEqual(detail_pids, [row["pid"] for row in rows])

    def test_detail_limit_boundaries_and_fallback(self) -> None:
        rows = self._detail_rows(50)
        for raw, expected in (("0", 0), ("-3", 0), ("999", 50), ("bad", 15), ("", 15)):
            with self.subTest(detail_limit=raw):
                plugin, api, calls = make_plugin()
                api.settings["result_limit"] = "50"
                api.settings["detail_limit"] = raw
                plugin.call_override = self._detail_list_override(rows, calls)

                response = run_query(plugin, "", command="cpu")

                self.assertEqual(len(response.results), 50)
                detail_pids = [arguments["pid"] for tool, arguments in calls if tool == "get_process"]
                self.assertEqual(detail_pids, [row["pid"] for row in rows[:expected]])

    def test_search_process_with_detail_preview(self) -> None:
        plugin, api, _ = make_plugin()
        response = run_query(plugin, "chrome")
        self.assertEqual(response.layout.result_preview_width_ratio, 0.45)
        result = response.results[0]
        self.assertEqual(result.title, "chrome.exe")
        self.assertIn("PID 4242", result.sub_title)
        self.assertIn("Google Chrome", result.sub_title)
        self.assertNotIn(api.tr("label.disk_read"), result.sub_title)
        self.assertEqual(
            [item.text for item in result.tails],
            [
                api.tr("process.tail_cpu", value="18.2%"),
                api.tr("process.tail_memory", value="1.5G"),
            ],
        )
        self.assertEqual(result.tails[1].tooltip, api.tr("process.tail_memory", value="1.5 GiB"))
        self.assertTrue(result.preview.default_hidden)
        self.assertIn("explorer.exe", result.preview.preview_data)
        self.assertIn("Example - Google Chrome", result.preview.preview_data)
        actions = {action.id: action.name for action in result.actions}
        self.assertEqual(actions["open_argus"], api.tr("action.open_argus"))
        self.assertEqual(actions["details"], api.tr("action.view_details"))
        self.assertEqual(actions["copy_pid"], api.tr("action.copy_pid"))
        self.assertEqual(actions["copy_path"], api.tr("action.copy_path"))
        self.assertEqual(actions["copy_window_titles"], api.tr("action.copy_window_titles"))
        self.assertEqual(actions["open_folder"], api.tr("action.open_containing_folder"))
        self.assertEqual(actions["end_process"], api.tr("action.end_process_ellipsis"))
        self.assertIn(api.tr("process.preview.parent", name="explorer.exe", pid=1000), result.preview.preview_data)

    def test_window_titles_are_sanitized_and_limited(self) -> None:
        plugin, api, _ = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None
        titles = [
            "First\tTab\nTitle\n- injected",
            "*Emphasis* [link](https://example.com) <b>html</b> a|b",
            "\u202eSpoof\u2066",
            "x" * 120,
            "Fifth",
            "Sixth",
            "Seventh",
        ]

        async def window_call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "get_process":
                return {**PROCESS_DETAIL, "windows": titles}
            return await base_call(tool, arguments)

        plugin.call_override = window_call
        response = run_query(plugin, "4242", command="pid")
        preview = response.results[0].preview.preview_data
        self.assertIn("First Tab Title - injected", preview)
        self.assertNotIn("\n- injected", preview)
        self.assertIn(r"\*Emphasis\*", preview)
        self.assertIn(r"\[link\](https://example.com)", preview)
        self.assertIn(r"\<b\>html\</b\>", preview)
        self.assertIn(r"a\|b", preview)
        self.assertIn("Spoof", preview)
        self.assertNotIn("\u202e", preview)
        self.assertNotIn("\u2066", preview)
        self.assertIn("x" * 79 + "…", preview)
        self.assertNotIn("x" * 80, preview)
        self.assertIn("Fifth", preview)
        self.assertNotIn("Sixth", preview)
        self.assertNotIn("Seventh", preview)
        self.assertIn(api.tr("process.preview.windows_more", count=2), preview)
        result = response.results[0]
        copy_action = next(action for action in result.actions if action.id == "copy_window_titles")
        self.assertEqual(copy_action.name, api.tr("action.copy_window_titles"))
        assert copy_action.action is not None
        asyncio.run(copy_action.action(Context.new(), ActionContext()))
        self.assertEqual(
            api.copied,
            [
                "\n".join(
                    [
                        "First Tab Title - injected",
                        "*Emphasis* [link](https://example.com) <b>html</b> a|b",
                        "Spoof",
                        "x" * 120,
                        "Fifth",
                        "Sixth",
                        "Seventh",
                    ]
                )
            ],
        )

    def test_missing_or_invalid_windows_are_omitted(self) -> None:
        plugin, api, _ = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None
        windows_prefix = api.tr("process.preview.windows", titles="").rstrip()
        for detail in (
            {key: value for key, value in PROCESS_DETAIL.items() if key != "windows"},
            {**PROCESS_DETAIL, "windows": None},
            {**PROCESS_DETAIL, "windows": "not a list"},
            {**PROCESS_DETAIL, "windows": []},
            {**PROCESS_DETAIL, "windows": [123, "   "]},
        ):

            async def custom_call(
                tool: str,
                arguments: dict[str, Any],
                detail: dict[str, Any] = detail,
            ) -> dict[str, Any]:
                if tool == "get_process":
                    return detail
                return await base_call(tool, arguments)

            plugin.call_override = custom_call
            response = run_query(plugin, "4242", command="pid")
            result = response.results[0]
            self.assertNotIn(windows_prefix, result.preview.preview_data)
            self.assertIn(PROCESS_DETAIL["path"], result.preview.preview_data)
            self.assertIn(api.tr("process.preview.parent", name="explorer.exe", pid=1000), result.preview.preview_data)
            action_ids = {action.id for action in result.actions}
            self.assertNotIn("copy_window_titles", action_ids)
            self.assertIn("copy_pid", action_ids)
            self.assertIn("copy_path", action_ids)

    def test_process_tail_profiles(self) -> None:
        plugin, api, _ = make_plugin()
        response = run_query(plugin, "", command="mem")
        self.assertEqual(
            [item.text for item in response.results[0].tails],
            [
                api.tr("process.tail_memory", value="1.5G"),
                api.tr("process.tail_cpu", value="18.2%"),
            ],
        )

        plugin, api, _ = make_plugin()
        response = run_query(plugin, "", command="gpu")
        self.assertEqual(
            [item.text for item in response.results[0].tails],
            [
                api.tr("process.tail_gpu", value="4.5%"),
                api.tr("process.tail_vram", value="768M"),
            ],
        )

        plugin, api, _ = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None

        async def zero_gpu_call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            answer = await base_call(tool, arguments)
            if tool == "list_processes":
                return {"processes": [{**PROCESS_ROW, "gpuPercent": 0.0, "gpuMemoryMiB": 0}]}
            return answer

        plugin.call_override = zero_gpu_call
        response = run_query(plugin, "", command="gpu")
        self.assertEqual(
            [item.text for item in response.results[0].tails],
            [
                api.tr("process.tail_cpu", value="18.2%"),
                api.tr("process.tail_memory", value="1.5G"),
            ],
        )

    def test_sort_command(self) -> None:
        plugin, _, calls = make_plugin()
        run_query(plugin, "", command="gpu")
        self.assertEqual(calls[0][0], "list_processes")
        self.assertEqual(calls[0][1]["sortBy"], "gpu")

    def test_pid_detail(self) -> None:
        plugin, _, _ = make_plugin()
        response = run_query(plugin, "4242", command="pid")
        self.assertEqual(response.layout.result_preview_width_ratio, 0.4)
        self.assertEqual(len(response.results), 1)
        result = response.results[0]
        self.assertIn("Google LLC", result.preview.preview_data)
        self.assertFalse(result.preview.default_hidden)
        self.assertEqual(result.tails, [])

    def test_history_yesterday(self) -> None:
        plugin, api, calls = make_plugin()
        response = run_query(plugin, "yesterday", command="history")
        self.assertEqual(response.layout.result_preview_width_ratio, 0.45)
        titles = [result.title for result in response.results]
        summary_title = api.tr("history.summary.title", label=api.tr("history.range.yesterday"))
        self.assertIn(summary_title, titles)
        self.assertIn("chrome.exe", titles)
        self.assertIn(api.tr("history.event.high_usage_title", resource=api.tr("resource.cpu")), titles)
        summary = next(result for result in response.results if result.title == summary_title)
        self.assertTrue(summary.preview.default_hidden)
        program = next(result for result in response.results if result.title == "chrome.exe")
        self.assertEqual(program.sub_title, api.tr("history.process.subtitle", pid=4242, range="12-13 08:00–23:00"))
        self.assertEqual(
            [item.text for item in program.tails],
            [
                api.tr("history.process.tail_cpu", average="9.5%", peak="88.0%"),
                api.tr("history.process.tail_gpu_avg", value="3.0%"),
            ],
        )
        self.assertTrue(program.preview.default_hidden)
        self.assertIn("**chrome.exe** · PID 4242", program.preview.preview_data)
        self.assertIn(api.tr("history.process.preview.cpu", average="9.5%", peak="88.0%"), program.preview.preview_data)
        self.assertIn(api.tr("history.process.preview.gpu", value="3.0%"), program.preview.preview_data)
        self.assertIn(api.tr("history.process.preview.memory", value="4.0 GiB"), program.preview.preview_data)
        self.assertIn(api.tr("history.process.preview.disk", read="1.0 GiB", write="512 MiB"), program.preview.preview_data)
        self.assertIn(api.tr("history.process.preview.network", value="2.0 GiB"), program.preview.preview_data)
        self.assertIn(api.tr("history.process.preview.range", range="12-13 08:00–23:00"), program.preview.preview_data)
        event = next(
            result
            for result in response.results
            if result.title == api.tr("history.event.high_usage_title", resource=api.tr("resource.cpu"))
        )
        self.assertIn("12-13 14:00–14:20", event.sub_title)
        self.assertNotIn("2026-12-13T14:00:00", event.sub_title)
        self.assertEqual(event.tails[0].text, api.tr("history.event.peak", value="97.0%"))
        disk_event = next(
            result
            for result in response.results
            if result.title == api.tr("history.event.high_usage_title", resource=api.tr("resource.disk"))
        )
        self.assertEqual(disk_event.tails[0].text, api.tr("history.event.peak", value="311.0 MiB/s"))
        self.assertNotIn("KiB/s", disk_event.tails[0].text)
        self.assertEqual([tool for tool, _ in calls], ["get_history_processes", "find_history_events"])

    def test_history_moment(self) -> None:
        plugin, api, calls = make_plugin()
        response = run_query(plugin, "2026-12-13 14:30", command="history")
        self.assertEqual(response.results[0].title, api.tr("history.moment.title", time="2026-12-13 14:30"))
        self.assertEqual([tool for tool, _ in calls], ["get_history_moment"])

    def test_history_invalid_inputs(self) -> None:
        now = datetime(2026, 12, 14, 18, 0, tzinfo=timezone(timedelta(hours=8)))
        self.assertIsNone(history_range("2026-02-30", now))
        self.assertIsNone(history_moment("25:99", now))

    def test_services_and_startup(self) -> None:
        plugin, api, calls = make_plugin()
        response = run_query(plugin, "spool", command="services")
        self.assertEqual(response.layout.result_preview_width_ratio, 0.45)
        self.assertEqual(response.results[0].title, "Print Spooler")
        self.assertNotIn(api.tr("service.state.running"), response.results[0].sub_title)
        self.assertEqual(response.results[0].tails[0].text, api.tr("service.state.running"))
        self.assertEqual(response.results[0].preview.preview_data, "")
        self.assertEqual(
            response.results[0].group,
            api.tr("group.services", total=240, running=120),
        )
        self.assertEqual(calls[0][0], "list_services")
        self.assertEqual(calls[0][1], {"state": "all", "limit": 300, "nameContains": "spool"})

        plugin, api, calls = make_plugin()
        response = run_query(plugin, "running", command="services")
        self.assertEqual(response.results[0].title, "Print Spooler")
        self.assertEqual(calls[0][1], {"state": "running", "limit": 300})

        plugin, api, calls = make_plugin()
        run_query(plugin, "stopped docker", command="services")
        self.assertEqual(calls[0][1], {"state": "stopped", "limit": 300, "nameContains": "docker"})

        plugin, api, _ = make_plugin()
        response = run_query(plugin, "argus", command="startup")
        self.assertEqual(len(response.results), 1)
        self.assertEqual(response.results[0].title, "Argus")
        self.assertEqual(response.results[0].group, api.tr("group.startup"))
        self.assertEqual(response.results[0].tails[0].text, api.tr("startup.enabled"))
        self.assertEqual(response.results[0].preview.preview_data, "")

    def test_trend(self) -> None:
        plugin, api, calls = make_plugin()
        response = run_query(plugin, "", command="trend")
        self.assertEqual(response.layout.result_preview_width_ratio, 0.5)
        self.assertEqual([tool for tool, _ in calls], ["list_history_metrics", "get_history_series"])
        self.assertEqual(calls[1][1]["keys"], ["cpu"])
        self.assertEqual(calls[1][1]["points"], 24)
        summary = response.results[0]
        self.assertEqual(
            summary.title,
            api.tr("history.trend.title", metric=api.tr("resource.cpu"), label=api.tr("history.range.24h")),
        )
        self.assertFalse(summary.preview.default_hidden)
        self.assertIn("█", summary.preview.preview_data)
        self.assertIn(f"**{api.tr('resource.cpu')}** (%)", summary.preview.preview_data)
        self.assertNotIn("(percent)", summary.preview.preview_data)
        self.assertIn("shutdown", summary.preview.preview_data)
        self.assertEqual(summary.group, api.tr("group.history_trend"))
        self.assertEqual(summary.actions[1].id, "view_history_processes")
        bucket = next(result for result in response.results if result.title.startswith("12-14 00:00"))
        self.assertEqual(bucket.sub_title, api.tr("history.trend.bucket_mean", label="", mean="7.2%"))
        self.assertEqual(
            [tail.text for tail in bucket.tails],
            [api.tr("history.trend.tail_peak", label="", value="42.9%")],
        )
        gap_results = [result for result in response.results if result.title == api.tr("history.trend.gap_title")]
        self.assertEqual(len(gap_results), 1)
        self.assertIn("shutdown", gap_results[0].sub_title)

    def test_trend_multi_key_and_unavailable(self) -> None:
        plugin, api, calls = make_plugin()
        response = run_query(plugin, "7d disk", command="trend")
        self.assertEqual(calls[1][1]["keys"], ["diskRead", "diskWrite"])
        self.assertEqual(
            response.results[0].title, api.tr("history.trend.title", metric=api.tr("resource.disk"), label=api.tr("history.range.7d"))
        )
        self.assertIn(f"**{api.tr('history.trend.key.read')}** (B/s)", response.results[0].preview.preview_data)
        self.assertIn(f"**{api.tr('history.trend.key.write')}** (B/s)", response.results[0].preview.preview_data)
        self.assertNotIn("bytesPerSecond", response.results[0].preview.preview_data)
        bucket = next(result for result in response.results if result.title.startswith("12-14 00:00"))
        read_label = f"{api.tr('history.trend.key.read')} "
        write_label = f"{api.tr('history.trend.key.write')} "
        self.assertEqual(
            bucket.sub_title,
            " · ".join(
                [
                    api.tr("history.trend.bucket_mean", label=read_label, mean="1.0 KiB/s"),
                    api.tr("history.trend.bucket_mean", label=write_label, mean="1.0 KiB/s"),
                ]
            ),
        )
        self.assertEqual(
            [tail.text for tail in bucket.tails],
            [
                api.tr("history.trend.tail_peak", label=read_label, value="10.0 KiB/s"),
                api.tr("history.trend.tail_peak", label=write_label, value="10.0 KiB/s"),
            ],
        )

        plugin, api, calls = make_plugin()
        response = run_query(plugin, "7d net", command="trend")
        self.assertEqual(calls[1][1]["keys"], ["netReceive", "netSend"])
        bucket = next(result for result in response.results if result.title.startswith("12-14 00:00"))
        receive_label = f"{api.tr('label.receive')} "
        send_label = f"{api.tr('label.send')} "
        self.assertEqual(
            bucket.sub_title,
            " · ".join(
                [
                    api.tr("history.trend.bucket_mean", label=receive_label, mean="1.0 KiB/s"),
                    api.tr("history.trend.bucket_mean", label=send_label, mean="1.0 KiB/s"),
                ]
            ),
        )
        self.assertEqual(
            [tail.text for tail in bucket.tails],
            [
                api.tr("history.trend.tail_peak", label=receive_label, value="10.0 KiB/s"),
                api.tr("history.trend.tail_peak", label=send_label, value="10.0 KiB/s"),
            ],
        )

        plugin, api, calls = make_plugin()
        response = run_query(plugin, "battery", command="trend")
        self.assertEqual(response.results[0].title, api.tr("history.trend.unavailable_title"))
        self.assertEqual([tool for tool, _ in calls], ["list_history_metrics"])

        plugin, api, _ = make_plugin()
        response = run_query(plugin, "7d cpu extra", command="trend")
        self.assertEqual(response.results[0].title, api.tr("history.trend.invalid_title"))

    def test_history_sort(self) -> None:
        plugin, api, calls = make_plugin()
        response = run_query(plugin, "7d mem", command="history")
        self.assertEqual([tool for tool, _ in calls], ["get_history_processes", "find_history_events"])
        self.assertEqual(calls[0][1]["sortBy"], "memory")
        summary = response.results[0]
        self.assertIn(
            api.tr("history.summary.sort_suffix", resource=api.tr("resource.memory")),
            summary.sub_title,
        )
        action_ids = [action.id for action in summary.actions]
        self.assertIn("history_sort_memory", action_ids)
        memory_action = next(action for action in summary.actions if action.id == "history_sort_disk")
        self.assertEqual(memory_action.name, api.tr("action.history_sort", resource=api.tr("resource.disk")))
        program = next(result for result in response.results if result.title == "chrome.exe")
        self.assertEqual(program.sub_title, api.tr("history.process.subtitle", pid=4242, range="12-13 08:00–23:00"))
        self.assertEqual(program.tails[0].text, api.tr("history.process.tail_memory_peak", value="4.0G"))
        self.assertEqual(program.tails[0].tooltip, api.tr("history.process.tail_memory_peak", value="4.0 GiB"))
        self.assertEqual(
            program.group,
            api.tr("group.history_top_sorted", resource=api.tr("resource.memory")),
        )

        plugin, api, calls = make_plugin()
        response = run_query(plugin, "disk", command="history")
        self.assertEqual(calls[0][1]["sortBy"], "disk")
        program = next(result for result in response.results if result.title == "chrome.exe")
        self.assertEqual(
            program.tails[0].text,
            api.tr("history.process.tail_disk", read="1.0G", write="512M"),
        )
        self.assertEqual(
            program.tails[0].tooltip,
            api.tr("history.process.tail_disk", read="1.0 GiB", write="512 MiB"),
        )

        plugin, api, _ = make_plugin()
        response = run_query(plugin, "7d foo", command="history")
        self.assertEqual(response.results[0].title, api.tr("history.invalid_title"))

    def test_group_processes(self) -> None:
        plugin, api, calls = make_plugin()
        response = run_query(plugin, "", command="group")
        self.assertEqual(calls[0], ("list_processes", {"sortBy": "cpu", "limit": 15, "byName": True}))
        result = response.results[0]
        self.assertEqual(result.title, "chrome.exe")
        self.assertEqual(result.sub_title, api.tr("group.item_subtitle", count=12))
        self.assertEqual(result.group, api.tr("group.grouped", groups=4, matched=16))
        self.assertEqual(
            [item.text for item in result.tails],
            [api.tr("process.tail_cpu", value="12.5%"), api.tr("process.tail_memory", value="2.0G")],
        )
        self.assertEqual([action.id for action in result.actions], ["open_argus", "search_same_name", "copy_program_name"])
        self.assertIn("12", result.preview.preview_data)

        plugin, api, calls = make_plugin()
        run_query(plugin, "mem chrome", command="group")
        self.assertEqual(
            calls[0],
            ("list_processes", {"sortBy": "memory", "limit": 15, "byName": True, "nameContains": "chrome"}),
        )

    def test_history_moment_curated_fields_and_most_processes(self) -> None:
        plugin, api, calls = make_plugin()
        response = run_query(plugin, "2026-12-13 14:30", command="history")
        self.assertEqual([tool for tool, _ in calls], ["get_history_moment"])
        summary = response.results[0]
        self.assertEqual(
            summary.sub_title,
            "CPU 80.0% · " + api.tr("history.moment.memory_summary", used="21.5 GiB", total="63.9 GiB") + " · GPU 12.0% · NPU 7.5%",
        )
        self.assertNotIn("disk.deadbeef.read", summary.sub_title)
        self.assertNotIn("nic.deadbeef.receive", summary.sub_title)
        self.assertIn("62.5 °C", summary.preview.preview_data)
        self.assertIn("552.2 KiB/s", summary.preview.preview_data)
        self.assertIn(api.tr("history.moment.preview.span", value="5.0 s"), summary.preview.preview_data)
        moment_group = api.tr("group.top_processes_at_time")
        moment_process = next(result for result in response.results if result.group == moment_group)
        self.assertEqual(moment_process.sub_title, api.tr("history.moment.process.subtitle", pid=4242))
        self.assertTrue(moment_process.preview.default_hidden)
        self.assertIn("**chrome.exe** · PID 4242", moment_process.preview.preview_data)
        self.assertIn(api.tr("history.moment.process.preview.cpu", value="18.2%"), moment_process.preview.preview_data)
        self.assertIn(api.tr("history.moment.process.preview.gpu", value="4.5%"), moment_process.preview.preview_data)
        self.assertIn(api.tr("history.moment.process.preview.memory", value="1.5 GiB"), moment_process.preview.preview_data)
        self.assertIn(
            api.tr("history.process.preview.disk", read="128 KiB/s", write="64 KiB/s"),
            moment_process.preview.preview_data,
        )
        self.assertIn(
            api.tr("history.process.preview.network", value="2.0 MiB/s"),
            moment_process.preview.preview_data,
        )
        most_group = api.tr("group.history_most_processes")
        most_results = [result for result in response.results if result.group == most_group]
        self.assertEqual([result.title for result in most_results], ["svchost.exe", "chrome.exe"])
        self.assertEqual(most_results[0].sub_title, api.tr("history.moment.most_processes_subtitle", count=85))
        self.assertEqual(most_results[0].tails, [])

    def test_npu_overview_process_detail_and_group(self) -> None:
        plugin, api, _calls = make_plugin()
        response = run_query(plugin, "")
        npu_result = next(result for result in response.results if result.title == "Ryzen AI NPU 18.0%")
        self.assertEqual(npu_result.sub_title, api.tr("resource.npu"))
        sort_action = next(action for action in npu_result.actions if action.id == "sort_npu")
        self.assertEqual(sort_action.name, api.tr("action.sort_processes", resource=api.tr("resource.npu")))
        assert sort_action.action is not None
        asyncio.run(sort_action.action(Context.new(), ActionContext()))
        self.assertEqual(api.changed_queries[-1], "argus npu")

        plugin, api, calls = make_plugin()
        response = run_query(plugin, "", command="npu")
        self.assertEqual(calls[0], ("list_processes", {"sortBy": "npu", "limit": 15}))
        result = response.results[0]
        self.assertEqual(
            [item.text for item in result.tails],
            [api.tr("process.tail_npu", value="12.5%"), api.tr("process.tail_cpu", value="18.2%")],
        )
        self.assertIn(api.tr("process.preview.npu", value="12.5%"), result.preview.preview_data)
        self.assertIn("NPU Compute", result.preview.preview_data)

        plugin, api, _calls = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None

        async def zero_npu_call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            answer = await base_call(tool, arguments)
            if tool == "list_processes":
                return {"processes": [{**PROCESS_ROW, "npuPercent": 0.0, "npuEngine": None}]}
            if tool == "get_process":
                return {**PROCESS_DETAIL, "npuPercent": 0.0, "npuEngine": None}
            return answer

        plugin.call_override = zero_npu_call
        response = run_query(plugin, "", command="npu")
        result = response.results[0]
        self.assertEqual(
            [item.text for item in result.tails],
            [api.tr("process.tail_cpu", value="18.2%"), api.tr("process.tail_memory", value="1.5G")],
        )
        self.assertNotIn(api.tr("process.preview.npu", value="0.0%"), result.preview.preview_data)

        plugin, api, _calls = make_plugin()
        response = run_query(plugin, "4242", command="pid")
        preview = response.results[0].preview.preview_data
        self.assertIn(api.tr("process.preview.npu", value="12.5%"), preview)
        self.assertIn("NPU Compute", preview)

        plugin, api, calls = make_plugin()
        response = run_query(plugin, "npu", command="group")
        self.assertEqual(
            calls[0],
            ("list_processes", {"sortBy": "npu", "limit": 15, "byName": True}),
        )
        result = response.results[0]
        self.assertEqual(
            [item.text for item in result.tails],
            [api.tr("process.tail_npu", value="6.0%"), api.tr("process.tail_cpu", value="12.5%")],
        )
        self.assertIn(api.tr("process.preview.npu", value="6.0%"), result.preview.preview_data)

    def test_npu_history_trend_and_moment(self) -> None:
        plugin, api, calls = make_plugin()
        response = run_query(plugin, "7d npu", command="history")
        self.assertEqual(calls[0][0], "get_history_processes")
        self.assertEqual(calls[0][1]["sortBy"], "npu")
        summary = response.results[0]
        self.assertIn("history_sort_npu", [action.id for action in summary.actions])
        program = next(result for result in response.results if result.title == "chrome.exe")
        self.assertEqual(
            [item.text for item in program.tails],
            [
                api.tr("history.process.tail_npu_avg", value="8.0%"),
                api.tr("history.process.tail_cpu", average="9.5%", peak="88.0%"),
            ],
        )
        self.assertIn(api.tr("history.process.preview.npu", value="8.0%"), program.preview.preview_data)
        npu_event = next(
            result
            for result in response.results
            if result.title == api.tr("history.event.high_usage_title", resource=api.tr("resource.npu"))
        )
        self.assertEqual(npu_event.tails[0].text, api.tr("history.event.peak", value="88.0%"))

        plugin, api, calls = make_plugin()
        response = run_query(plugin, "7d npu", command="trend")
        self.assertEqual(calls[1][1]["keys"], ["npu"])
        self.assertEqual(
            response.results[0].title,
            api.tr("history.trend.title", metric=api.tr("resource.npu"), label=api.tr("history.range.7d")),
        )

        plugin, api, _calls = make_plugin()
        response = run_query(plugin, "2026-12-13 14:30", command="history")
        summary = response.results[0]
        self.assertIn("NPU 7.5%", summary.sub_title)
        self.assertIn(api.tr("history.moment.preview.npu", usage="7.5%"), summary.preview.preview_data)
        moment_process = next(result for result in response.results if result.group == api.tr("group.top_processes_at_time"))
        self.assertIn(api.tr("process.tail_npu", value="12.5%"), [tail.text for tail in moment_process.tails])
        self.assertIn(
            api.tr("history.moment.process.preview.npu", value="12.5%"),
            moment_process.preview.preview_data,
        )

    def test_null_process_rows_and_details(self) -> None:
        plugin, api, _calls = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None
        null_row = {
            "pid": 5000,
            "name": "new.exe",
            "description": None,
            "startedAt": None,
            "cpuPercent": None,
            "memoryMiB": None,
            "diskReadKiBps": None,
            "diskWriteKiBps": None,
            "networkKiBps": None,
            "gpuPercent": None,
            "gpuMemoryMiB": None,
            "npuPercent": None,
            "npuEngine": None,
        }
        null_detail = {
            "pid": 5000,
            "name": "new.exe",
            "description": None,
            "company": None,
            "version": None,
            "path": None,
            "startedAt": None,
            "parent": None,
            "children": None,
            "windows": [],
            "cpuPercent": None,
            "privateMemoryMiB": None,
            "diskReadKiBps": None,
            "diskWriteKiBps": None,
            "networkReceiveKiBps": None,
            "networkSendKiBps": None,
            "gpuPercent": None,
            "gpuDedicatedMiB": None,
            "npuPercent": None,
            "npuEngine": None,
            "threads": None,
            "handles": None,
            "elevated": None,
            "suspended": None,
            "efficiencyMode": None,
        }

        async def null_process_call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "list_processes":
                return {"matched": 1, "shown": 1, "processes": [null_row]}
            if tool == "get_process" and arguments.get("pid") == 5000:
                return null_detail
            return await base_call(tool, arguments)

        plugin.call_override = null_process_call
        runtime_line = api.tr("process.preview.runtime", threads="—", handles="—", started="—")
        response = run_query(plugin, "", command="cpu")
        result = response.results[0]
        self.assertEqual(result.title, "new.exe")
        self.assertEqual(result.tails, [])
        self.assertIn(runtime_line, result.preview.preview_data)
        self.assertNotIn("0.0%", result.preview.preview_data)
        response = run_query(plugin, "", command="npu")
        self.assertEqual(response.results[0].tails, [])
        response = run_query(plugin, "5000", command="pid")
        result = response.results[0]
        self.assertIn(runtime_line, result.preview.preview_data)
        action_ids = {action.id for action in result.actions}
        self.assertNotIn("copy_path", action_ids)
        self.assertNotIn("open_folder", action_ids)
        self.assertNotIn(api.tr("process.state.elevated"), result.preview.preview_data)

    def test_null_group_history_and_moment_rows(self) -> None:
        plugin, api, _calls = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None
        null_row = {
            "pid": 5000,
            "name": "new.exe",
            "description": None,
            "startedAt": None,
            "cpuPercent": None,
            "memoryMiB": None,
            "diskReadKiBps": None,
            "diskWriteKiBps": None,
            "networkKiBps": None,
            "gpuPercent": None,
            "gpuMemoryMiB": None,
            "npuPercent": None,
            "npuEngine": None,
        }

        async def null_call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "list_processes" and arguments.get("byName"):
                return {
                    "matched": 3,
                    "groups": 1,
                    "programs": [
                        {
                            "name": "new.exe",
                            "processes": 3,
                            "cpuPercent": None,
                            "memoryMiB": None,
                            "diskReadKiBps": None,
                            "diskWriteKiBps": None,
                            "networkKiBps": None,
                            "gpuPercent": None,
                            "gpuMemoryMiB": None,
                            "npuPercent": None,
                        }
                    ],
                }
            if tool == "get_history_processes":
                return {
                    "recordedSeconds": None,
                    "listed": 1,
                    "processes": [
                        {
                            "name": "new.exe",
                            "pid": 5000,
                            "cpuAveragePercent": None,
                            "cpuPeakPercent": None,
                            "memoryPeakMiB": None,
                            "diskReadMiB": None,
                            "diskWriteMiB": None,
                            "networkMiB": None,
                            "gpuAveragePercent": None,
                            "npuAveragePercent": None,
                            "firstSeen": None,
                            "lastSeen": None,
                        }
                    ],
                }
            if tool == "get_history_moment":
                return {
                    "at": arguments["at"],
                    "spanSeconds": None,
                    "system": {
                        "cpu": None,
                        "cpuTemp": None,
                        "cpuPower": None,
                        "gpu": None,
                        "npu": None,
                        "memUsed": None,
                        "memTotal": None,
                        "diskRead": None,
                        "diskWrite": None,
                        "netReceive": None,
                        "netSend": None,
                    },
                    "programCount": 0,
                    "processes": [null_row],
                    "mostProcesses": [{"name": "x.exe", "processes": None}],
                }
            return await base_call(tool, arguments)

        plugin.call_override = null_call
        response = run_query(plugin, "", command="group")
        result = response.results[0]
        self.assertEqual(result.tails, [])
        self.assertIn(
            api.tr("process.preview.stats", cpu="—", memory="—", gpu="—", vram="—"),
            result.preview.preview_data,
        )
        self.assertNotIn("0.0%", result.preview.preview_data)

        response = run_query(plugin, "7d npu", command="history")
        program = next(result for result in response.results if result.title == "new.exe")
        self.assertEqual(program.tails, [])
        self.assertEqual(program.sub_title, api.tr("history.process.subtitle", pid=5000, range="—"))
        self.assertNotIn("None", program.preview.preview_data)

        response = run_query(plugin, "2026-12-13 14:30", command="history")
        summary = response.results[0]
        self.assertEqual(summary.sub_title, api.tr("history.moment.subtitle_default", count=0))
        self.assertNotIn("None", summary.preview.preview_data)
        moment_process = next(result for result in response.results if result.group == api.tr("group.top_processes_at_time"))
        self.assertEqual(moment_process.tails, [])
        self.assertNotIn("None", moment_process.preview.preview_data)
        most = next(result for result in response.results if result.title == "x.exe")
        self.assertEqual(most.sub_title, api.tr("history.moment.most_processes_subtitle", count="—"))

    def test_null_trend_series(self) -> None:
        plugin, api, _calls = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None

        async def null_series(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "get_history_series":
                keys = [str(key) for key in arguments.get("keys") or []]
                at = [
                    "2026-12-14T00:00:00+08:00",
                    "2026-12-14T01:00:00+08:00",
                    "2026-12-14T02:00:00+08:00",
                ]
                if keys == ["cpu"]:
                    return {
                        "bucketSeconds": 3600,
                        "at": at,
                        "series": {
                            "cpu": {
                                "unit": "percent",
                                "mean": [None, 4.0, None],
                                "max": [None, 8.0, None],
                            }
                        },
                        "gaps": [],
                    }
                if keys == ["npu"]:
                    return {
                        "bucketSeconds": 3600,
                        "at": at,
                        "series": {
                            "npu": {
                                "unit": "percent",
                                "mean": [None, None, None],
                                "max": [None, None, None],
                            }
                        },
                        "gaps": [],
                    }
            return await base_call(tool, arguments)

        plugin.call_override = null_series
        response = run_query(plugin, "7d cpu", command="trend")
        summary = response.results[0]
        self.assertIn("░░░░░░░░░░ avg — max —", summary.preview.preview_data)
        first = next(result for result in response.results if result.title.startswith("12-14 00:00"))
        self.assertEqual(first.sub_title, api.tr("history.trend.bucket_mean", label="", mean="—"))
        self.assertEqual(first.tails[0].text, api.tr("history.trend.tail_peak", label="", value="—"))
        second = next(result for result in response.results if result.title.startswith("12-14 01:00"))
        self.assertEqual(second.sub_title, api.tr("history.trend.bucket_mean", label="", mean="4.0%"))
        self.assertEqual(second.tails[0].text, api.tr("history.trend.tail_peak", label="", value="8.0%"))

        response = run_query(plugin, "7d npu", command="trend")
        self.assertEqual(response.results[0].title, api.tr("history.trend.unavailable_title"))

    def test_null_service_pid_and_startup_program(self) -> None:
        plugin, api, _calls = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None

        async def null_call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "list_services":
                return {
                    "total": 1,
                    "running": 1,
                    "matched": 1,
                    "services": [
                        {
                            "name": "Svc",
                            "displayName": "Service X",
                            "state": "running",
                            "startType": "auto",
                            "pid": None,
                            "sharedProcess": False,
                        }
                    ],
                }
            if tool == "list_startup_items":
                return {
                    "items": [
                        {
                            "name": "Thing",
                            "publisher": None,
                            "enabled": True,
                            "location": None,
                            "needsAdmin": False,
                            "programExists": False,
                            "program": None,
                        }
                    ]
                }
            return await base_call(tool, arguments)

        plugin.call_override = null_call
        response = run_query(plugin, "svc", command="services")
        result = response.results[0]
        self.assertEqual(result.title, "Service X")
        self.assertNotIn("PID", result.sub_title)
        self.assertNotIn("view_host_process", {action.id for action in result.actions})

        response = run_query(plugin, "thing", command="startup")
        result = response.results[0]
        action_ids = {action.id for action in result.actions}
        self.assertNotIn("copy_path", action_ids)
        self.assertNotIn("open_folder", action_ids)
        self.assertIn(api.tr("startup.program_missing"), result.sub_title)

    def test_process_signature_states(self) -> None:
        def run_with_signature(state: Any, signer: Any, *, search: bool = False) -> tuple[Any, Any]:
            plugin, api, _calls = make_plugin()
            base_call = plugin.call_override
            assert base_call is not None

            async def signature_call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
                if tool == "get_process" and arguments.get("pid") == 4242:
                    return {**PROCESS_DETAIL, "signature": state, "signer": signer}
                return await base_call(tool, arguments)

            plugin.call_override = signature_call
            response = run_query(plugin, "chrome" if search else "4242", command="" if search else "pid")
            return response, api

        response, api = run_with_signature("embedded", "Google LLC")
        result = response.results[0]
        self.assertIn(
            api.tr("process.preview.signature", state=api.tr("process.signature.embedded")),
            result.preview.preview_data,
        )
        self.assertIn(api.tr("process.preview.signer", signer="Google LLC"), result.preview.preview_data)
        self.assertEqual(result.tails, [])

        for state, signer in [
            ("catalog", None),
            ("package", None),
            ("unsigned", None),
            ("unconfirmed", None),
            ("unknown", None),
        ]:
            with self.subTest(state=state):
                response, api = run_with_signature(state, signer)
                result = response.results[0]
                self.assertIn(
                    api.tr("process.preview.signature", state=api.tr(f"process.signature.{state}")),
                    result.preview.preview_data,
                )
                self.assertNotIn(api.tr("process.preview.signer", signer="X"), result.preview.preview_data)
                self.assertEqual(result.tails, [])

        for state in ("modified", "untrusted", "expired", "invalid"):
            with self.subTest(state=state):
                response, api = run_with_signature(state, None)
                result = response.results[0]
                state_label = api.tr(f"process.signature.{state}")
                self.assertIn(api.tr("process.preview.signature", state=state_label), result.preview.preview_data)
                self.assertEqual(len(result.tails), 1)
                self.assertEqual(result.tails[0].text, state_label)
                self.assertEqual(result.tails[0].text_category, ResultTailTextCategory.WARNING)

        response, api = run_with_signature("modified", None, search=True)
        result = response.results[0]
        self.assertEqual(len(result.tails), 2)
        self.assertEqual(result.tails[0].text, api.tr("process.signature.modified"))
        self.assertEqual(result.tails[0].text_category, ResultTailTextCategory.WARNING)
        self.assertEqual(result.tails[1].text, api.tr("process.tail_cpu", value="18.2%"))

        missing_signature = {key: value for key, value in PROCESS_DETAIL.items() if key not in ("signature", "signer")}
        for detail_override in (missing_signature, {**PROCESS_DETAIL, "signature": None, "signer": None}):
            plugin, api, _calls = make_plugin()
            base_call = plugin.call_override
            assert base_call is not None

            async def no_signature(
                tool: str,
                arguments: dict[str, Any],
                detail_override: dict[str, Any] = detail_override,
            ) -> dict[str, Any]:
                if tool == "get_process" and arguments.get("pid") == 4242:
                    return detail_override
                return await base_call(tool, arguments)

            plugin.call_override = no_signature
            response = run_query(plugin, "4242", command="pid")
            result = response.results[0]
            self.assertNotIn(api.tr("process.preview.signature", state="X"), result.preview.preview_data)
            self.assertEqual(result.tails, [])

        response, api = run_with_signature("futureState", None)
        result = response.results[0]
        self.assertIn(api.tr("process.preview.signature", state="futureState"), result.preview.preview_data)
        self.assertEqual(result.tails, [])

    def test_startup_triggers(self) -> None:
        plugin, api, _calls = make_plugin()
        response = run_query(plugin, "backup", command="startup")
        result = response.results[0]
        self.assertEqual(result.title, "ScheduledBackup")
        self.assertIn(api.tr("startup.needs_admin"), result.sub_title)
        separator = api.tr("list.separator")
        expected_triggers = separator.join([api.tr("startup.trigger.logon"), api.tr("startup.trigger.daily")])
        self.assertEqual(
            [item.text for item in result.tails],
            [api.tr("startup.enabled"), api.tr("startup.trigger_summary", triggers=expected_triggers)],
        )
        response = run_query(plugin, "argus", command="startup")
        self.assertEqual(len(response.results[0].tails), 1)

        plugin, api, _calls = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None

        async def weird_startup(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "list_startup_items":
                return {
                    "items": [
                        {
                            "name": "NoTriggers",
                            "publisher": "P",
                            "enabled": True,
                            "location": "Run",
                            "needsAdmin": False,
                            "programExists": True,
                            "program": None,
                            "triggers": None,
                        },
                        {
                            "name": "WeirdTask",
                            "publisher": "P",
                            "enabled": True,
                            "location": "Task Scheduler",
                            "needsAdmin": False,
                            "programExists": True,
                            "program": None,
                            "triggers": ["daily", "DAILY", "custom_trigger", "", None],
                        },
                    ]
                }
            return await base_call(tool, arguments)

        plugin.call_override = weird_startup
        response = run_query(plugin, "", command="startup")
        results = {result.title: result for result in response.results}
        self.assertEqual(len(results["NoTriggers"].tails), 1)
        expected = f"{api.tr('startup.trigger.daily')}{api.tr('list.separator')}custom_trigger"
        self.assertEqual(results["WeirdTask"].tails[1].text, api.tr("startup.trigger_summary", triggers=expected))

    def test_process_history_command(self) -> None:
        plugin, api, calls = make_plugin()
        response = run_query(plugin, "4242 history", command="pid")
        self.assertEqual(calls[0][0], "get_process_history")
        arguments = calls[0][1]
        self.assertEqual(arguments["pid"], 4242)
        self.assertEqual(arguments["metrics"], ["cpu", "memory"])
        self.assertEqual(arguments["points"], 24)
        self.assertIn("from", arguments)
        self.assertIn("to", arguments)
        result = response.results[0]
        self.assertEqual(result.title, "chrome.exe")
        self.assertEqual(
            result.sub_title,
            api.tr("history.process.subtitle", pid=4242, range="12-13 08:00–23:00"),
        )
        self.assertEqual(result.group, api.tr("group.process_history_pid", pid=4242))
        self.assertFalse(result.preview.default_hidden)
        preview = result.preview.preview_data
        self.assertIn(api.tr("history.process.preview.title", name="chrome.exe", pid=4242), preview)
        self.assertIn(api.tr("history.process.preview.cpu", average="9.5%", peak="88.0%"), preview)
        self.assertIn(api.tr("history.process.preview.memory", value="4.0 GiB"), preview)
        self.assertIn(
            api.tr("history.process.preview.started", started="2026-12-13T08:00:00+08:00"),
            preview,
        )
        self.assertIn(
            api.tr("process.history.preview.bucket", value=api.tr("duration.hours", value="1.0")),
            preview,
        )
        self.assertIn("**CPU** (%)", preview)
        self.assertIn(f"**{api.tr('resource.memory')}**", preview)
        self.assertIn("48.0%", preview)
        self.assertIn("2.0 GiB", preview)
        self.assertIn("█", preview)
        self.assertEqual(
            [item.text for item in result.tails],
            [
                api.tr("history.process.tail_cpu", average="9.5%", peak="88.0%"),
                api.tr("history.process.tail_gpu_avg", value="3.0%"),
            ],
        )
        actions = {action.id: action for action in result.actions}
        self.assertIn("open_argus", actions)
        self.assertIn("copy_pid", actions)
        search_action = actions["search_same_name"]
        assert search_action.action is not None
        asyncio.run(search_action.action(Context.new(), ActionContext()))
        self.assertEqual(api.changed_queries[-1], "argus chrome.exe")
        history_action = actions["view_history_processes"]
        assert history_action.action is not None
        asyncio.run(history_action.action(Context.new(), ActionContext()))
        self.assertEqual(api.changed_queries[-1], "argus history 24h")

    def test_process_history_custom_range_metrics_and_invalid(self) -> None:
        plugin, api, calls = make_plugin()
        response = run_query(plugin, "4242 history 7d gpu npu memory", command="pid")
        arguments = calls[0][1]
        self.assertEqual(arguments["metrics"], ["gpu", "npu", "memory"])
        start = datetime.fromisoformat(arguments["from"])
        end = datetime.fromisoformat(arguments["to"])
        self.assertEqual(end - start, timedelta(days=7))
        result = response.results[0]
        preview = result.preview.preview_data
        self.assertIn("**GPU** (%)", preview)
        self.assertIn("**NPU** (%)", preview)
        self.assertIn(f"**{api.tr('resource.memory')}**", preview)
        self.assertIn("16.0%", preview)
        self.assertIn(api.tr("history.process.preview.gpu", value="3.0%"), preview)
        self.assertIn(api.tr("history.process.preview.npu", value="8.0%"), preview)
        self.assertEqual(result.tails[0].text, api.tr("history.process.tail_gpu_avg", value="3.0%"))

        plugin, api, calls = make_plugin()
        response = run_query(plugin, "4242 history 7d bogus", command="pid")
        self.assertEqual(calls, [])
        result = response.results[0]
        self.assertEqual(result.title, api.tr("pid.history.invalid_title"))
        self.assertEqual(result.sub_title, api.tr("pid.history.invalid_subtitle"))
        try_it = next(action for action in result.actions if action.id == "try_it")
        assert try_it.action is not None
        asyncio.run(try_it.action(Context.new(), ActionContext()))
        self.assertEqual(api.changed_queries[-1], "argus pid 4242 history")

    def test_process_history_multiple_instances(self) -> None:
        plugin, api, _calls = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None
        row = PROCESS_HISTORY["processes"][0]
        second_row = {
            **row,
            "startedAt": "2026-12-14T09:00:00+08:00",
            "firstSeen": "2026-12-14T09:00:00+08:00",
            "lastSeen": "2026-12-14T12:00:00+08:00",
            "cpuAveragePercent": 2.0,
            "cpuPeakPercent": 20.0,
        }

        async def two_instances(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "get_process_history":
                return {**PROCESS_HISTORY, "found": 2, "processes": [second_row, row]}
            return await base_call(tool, arguments)

        plugin.call_override = two_instances
        response = run_query(plugin, "4242 history", command="pid")
        self.assertEqual(len(response.results), 2)
        self.assertEqual(response.results[0].group, response.results[1].group)
        self.assertNotEqual(response.results[0].sub_title, response.results[1].sub_title)
        self.assertFalse(response.results[0].preview.default_hidden)
        self.assertFalse(response.results[1].preview.default_hidden)
        self.assertIn(
            api.tr("history.process.subtitle", pid=4242, range="12-14 09:00–12:00"),
            response.results[0].sub_title,
        )

    def test_process_history_null_series_and_errors(self) -> None:
        plugin, api, _calls = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None
        row = PROCESS_HISTORY["processes"][0]
        null_row = {
            **row,
            "series": {
                "cpuPercent": [None, 50.0, None],
                "memoryMiB": [None, None, None],
            },
        }

        async def null_history(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "get_process_history":
                return {**PROCESS_HISTORY, "processes": [null_row]}
            return await base_call(tool, arguments)

        plugin.call_override = null_history
        response = run_query(plugin, "4242 history", command="pid")
        preview = response.results[0].preview.preview_data
        self.assertIn("██████████ 50.0%", preview)
        self.assertIn("░░░░░░░░░░ —", preview)
        self.assertIn(f"**{api.tr('resource.memory')}**", preview)

        cases = [
            ("query_rejected", "Nothing was recorded in this range.", "pid.history.no_history_title"),
            (
                "query_rejected",
                "Process 4242 is not in the history of this range: it was not running, or used too little to be recorded.",
                "pid.history.not_recorded_title",
            ),
            ("rpc_error", "Unknown tool: get_process_history", "pid.history.unsupported_title"),
            ("query_rejected", "Argus is not running.", "error.title.argus_not_running"),
        ]
        for code, raw_message, expected_title_key in cases:
            with self.subTest(raw_message=raw_message):
                plugin, api, _calls = make_plugin()

                async def failing(tool: str, arguments: dict[str, Any], code: str = code, raw_message: str = raw_message) -> dict[str, Any]:
                    raise ArgusError(code, raw_message=raw_message)

                plugin.call_override = failing
                response = run_query(plugin, "4242 history", command="pid")
                self.assertEqual(response.results[0].title, api.tr(expected_title_key))

        plugin, api, _calls = make_plugin()

        async def no_processes(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "get_process_history":
                return {**PROCESS_HISTORY, "processes": []}
            raise AssertionError(f"unexpected tool {tool}")

        plugin.call_override = no_processes
        response = run_query(plugin, "4242 history", command="pid")
        self.assertEqual(response.results[0].title, api.tr("pid.history.no_history_title"))
        self.assertEqual(response.results[0].sub_title, api.tr("pid.history.no_history_subtitle"))

    def test_view_process_history_actions(self) -> None:
        plugin, api, _calls = make_plugin()
        response = run_query(plugin, "chrome")
        result = response.results[0]
        action = next(action for action in result.actions if action.id == "view_process_history")
        self.assertEqual(action.name, api.tr("action.view_process_history"))
        assert action.action is not None
        asyncio.run(action.action(Context.new(), ActionContext()))
        self.assertEqual(api.changed_queries[-1], "argus pid 4242 history")

        plugin, api, _calls = make_plugin()
        response = run_query(plugin, "4242", command="pid")
        result = response.results[0]
        action = next(action for action in result.actions if action.id == "view_process_history")
        assert action.action is not None
        asyncio.run(action.action(Context.new(), ActionContext()))
        self.assertEqual(api.changed_queries[-1], "argus pid 4242 history")

        plugin, api, _calls = make_plugin()
        response = run_query(plugin, "7d", command="history")
        program = next(result for result in response.results if result.title == "chrome.exe")
        action = next(action for action in program.actions if action.id == "view_process_history")
        self.assertEqual(action.name, api.tr("action.view_process_history"))
        assert action.action is not None
        asyncio.run(action.action(Context.new(), ActionContext()))
        self.assertEqual(api.changed_queries[-1], "argus pid 4242 history 7d")

    def test_overview_extended_fields(self) -> None:
        plugin, api, _ = make_plugin()
        response = run_query(plugin, "")
        cpu_result = next(result for result in response.results if result.title.startswith("CPU "))
        disk_result = next(result for result in response.results if result.title.startswith("Disk "))
        network_result = next(result for result in response.results if result.title.startswith("Network "))
        processes_result = next(result for result in response.results if result.title == api.tr("overview.processes.title", count=320))
        self.assertIn(api.tr("overview.cpu.throttling", state=api.tr("generic.no")), cpu_result.preview.preview_data)
        self.assertIn("SSD", disk_result.preview.preview_data)
        self.assertIn("1.8 TiB", disk_result.preview.preview_data)
        self.assertIn("Response 0.1 ms", disk_result.preview.preview_data)
        self.assertIn("Temp 29.0 °C", disk_result.preview.preview_data)
        self.assertIn("Ethernet", network_result.preview.preview_data)
        self.assertIn("Link 1.0 Gbps", network_result.preview.preview_data)
        self.assertIn("4.6 GHz", cpu_result.preview.preview_data)
        self.assertIn("65.0 W", cpu_result.preview.preview_data)
        self.assertIn("Uptime 1.1 d", processes_result.sub_title)
        self.assertIn("12-13 16:14", processes_result.preview.preview_data)
        self.assertIn("12-14 21:56", processes_result.preview.preview_data)

    def test_argus_not_running_error(self) -> None:
        plugin, api, _ = make_plugin()

        async def failing(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            raise ArgusError("query_rejected", raw_message="Argus is not running.")

        plugin.call_override = failing
        response = run_query(plugin, "")
        self.assertEqual(response.results[0].title, api.tr("error.title.argus_not_running"))
        self.assertEqual(response.results[0].sub_title, api.tr("error.subtitle.argus_not_running"))
        self.assertEqual(response.results[0].actions[-1].name, api.tr("action.view_help"))

    def test_friendly_error_messages(self) -> None:
        cases = [
            (
                "query_rejected",
                "Argus has not taken its first sample yet. Try again shortly.",
                "error.title.argus_starting",
                "error.subtitle.argus_starting",
            ),
            (
                "query_rejected",
                "Argus did not answer: it answers only programs of the same Windows user that are not sandboxed. "
                "Start the AI client as that user, outside any sandbox.",
                "error.title.same_user_sandbox",
                "error.subtitle.same_user_sandbox",
            ),
            (
                "query_rejected",
                "Argus answered in a form this program cannot read: the two are different versions. Restart Argus.",
                "error.title.version_mismatch",
                "error.subtitle.version_mismatch",
            ),
            (
                "query_rejected",
                "This Argus speaks protocol 3; the program the AI client started is another version. "
                "Restart Argus, or point the client at the Argus that is running.",
                "error.title.version_mismatch",
                "error.subtitle.version_mismatch",
            ),
            (
                "rpc_error",
                "Unknown tool: get_overview",
                "error.title.unsupported_tool",
                "error.subtitle.unsupported_tool",
            ),
            (
                "query_rejected",
                "AI access is turned off in Argus. Turn it on in Argus under Settings > AI access, then try again.",
                "error.title.ai_access_off",
                "error.subtitle.ai_access_off",
            ),
            (
                "query_rejected",
                "Argus is busy answering another request. Try again.",
                "error.title.argus_busy",
                "error.subtitle.argus_busy",
            ),
        ]
        for code, raw_message, title_key, subtitle_key in cases:
            with self.subTest(raw_message=raw_message):
                plugin, api, _calls = make_plugin()

                async def failing(
                    tool: str,
                    arguments: dict[str, Any],
                    code: str = code,
                    raw_message: str = raw_message,
                ) -> dict[str, Any]:
                    raise ArgusError(code, raw_message=raw_message)

                plugin.call_override = failing
                response = run_query(plugin, "")
                self.assertEqual(response.results[0].title, api.tr(title_key))
                self.assertEqual(response.results[0].sub_title, api.tr(subtitle_key))

        plugin, api, _calls = make_plugin()

        async def updating(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            raise ArgusError(
                "argus_updating",
                raw_message="argus --mcp: Argus is being updated; connect again once the update is done",
            )

        plugin.call_override = updating
        response = run_query(plugin, "")
        result = response.results[0]
        self.assertEqual(result.title, api.tr("error.title.argus_updating"))
        self.assertEqual(result.sub_title, api.tr("error.subtitle.argus_updating"))
        self.assertIn(api.tr("error.argus_updating"), result.preview.preview_data)

        plugin, api, _calls = make_plugin()

        async def bridge_failed(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            raise ArgusError("bridge_exited", raw_message="argus --mcp: the pipe could not be named (error 5)")

        plugin.call_override = bridge_failed
        response = run_query(plugin, "")
        result = response.results[0]
        self.assertEqual(result.title, api.tr("error.title.query_failed"))
        self.assertIn(
            api.tr("error.bridge_exited_detail", detail="argus --mcp: the pipe could not be named (error 5)"),
            result.preview.preview_data,
        )

    def test_missing_executable_error_uses_structured_code(self) -> None:
        plugin, api, _ = make_plugin()
        plugin.executable_override = None
        api.settings["argus_path"] = ""

        async def failing(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            raise ArgusError("executable_missing")

        plugin.call_override = failing
        response = run_query(plugin, "chrome")
        self.assertEqual(response.results[0].title, api.tr("error.title.executable_missing"))
        self.assertEqual(response.results[0].sub_title, api.tr("error.subtitle.executable_missing"))
        self.assertIn(api.tr("error.executable_missing_message"), response.results[0].preview.preview_data)

    def test_help_try_it_queries(self) -> None:
        plugin, api, _ = make_plugin()
        response = run_query(plugin, "", command="help")
        expected = [
            "argus ",
            "argus chrome",
            "argus cpu",
            "argus cpu",
            "argus history",
            "argus trend",
            "argus services",
            "argus group",
            "argus startup",
        ]
        self.assertEqual(len(response.results), len(expected))
        for result, query_text in zip(response.results, expected):
            action = result.actions[0]
            assert action.action is not None
            asyncio.run(action.action(Context.new(), ActionContext()))
            self.assertEqual(api.changed_queries[-1], query_text)

    def test_custom_trigger_keyword_queries(self) -> None:
        plugin, api, _ = make_plugin()
        keyword = "au"
        api.trigger_keywords = [keyword]

        def run_action(result: Any, action_id: str | None = None) -> str:
            action = next(action for action in result.actions if action_id is None or action.id == action_id)
            assert action.action is not None
            asyncio.run(action.action(Context.new(), ActionContext()))
            return api.changed_queries[-1]

        help_response = run_query(plugin, "", command="help", trigger_keyword=keyword)
        self.assertEqual(
            [result.title for result in help_response.results],
            [
                keyword,
                f"{keyword} chrome",
                f"{keyword} cpu / mem / gpu / npu / disk / net",
                f"{keyword} pid 1234",
                f"{keyword} history",
                f"{keyword} trend",
                f"{keyword} services",
                f"{keyword} group",
                f"{keyword} startup",
            ],
        )
        self.assertEqual(run_action(help_response.results[0]), f"{keyword} ")

        overview = run_query(plugin, "", trigger_keyword=keyword)
        self.assertEqual(run_action(overview.results[0], "sort_cpu"), f"{keyword} cpu")
        history_result = next(result for result in overview.results if any(action.id == "history_yesterday" for action in result.actions))
        self.assertEqual(run_action(history_result, "history_yesterday"), f"{keyword} history")

        search = run_query(plugin, "chrome", trigger_keyword=keyword)
        self.assertEqual(run_action(search.results[0], "details"), f"{keyword} pid 4242")

        pid_prompt = run_query(plugin, "bad", command="pid", trigger_keyword=keyword)
        self.assertEqual(run_action(pid_prompt.results[0]), f"{keyword} cpu")

        invalid_history = run_query(plugin, "foo", command="history", trigger_keyword=keyword)
        self.assertEqual(run_action(invalid_history.results[0]), f"{keyword} history yesterday")

        invalid_trend = run_query(plugin, "7d cpu extra", command="trend", trigger_keyword=keyword)
        self.assertEqual(run_action(invalid_trend.results[0], "trend_default"), f"{keyword} trend")

        grouped = run_query(plugin, "", command="group", trigger_keyword=keyword)
        self.assertEqual(run_action(grouped.results[0], "search_same_name"), f"{keyword} chrome.exe")

        async def failing(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            raise ArgusError("query_rejected", raw_message="Argus is not running.")

        plugin.call_override = failing
        plugin._cache.clear()
        failure = run_query(plugin, "", trigger_keyword=keyword)
        self.assertEqual(run_action(failure.results[0], "view_help"), f"{keyword} help")

    def test_queries_localize_in_both_locales(self) -> None:
        for locale in ("en_US", "zh_CN"):
            with self.subTest(locale=locale):
                plugin, api, _ = make_plugin(locale)
                help_response = run_query(plugin, "", command="help")
                self.assertEqual(help_response.results[0].title, "argus")
                self.assertEqual(help_response.results[0].sub_title, api.tr("help.overview"))
                self.assertEqual(help_response.results[0].actions[0].name, api.tr("action.try_it"))

                overview = run_query(plugin, "")
                self.assertEqual(overview.results[0].group, api.tr("group.system_overview"))
                self.assertEqual(overview.results[0].tails, [])
                memory = next(result for result in overview.results if result.title == api.tr("overview.memory.title", percent="50.0%"))
                self.assertEqual(memory.tails[0].text, api.tr("overview.memory.tail_cache", value="8.0G"))

                search = run_query(plugin, "chrome")
                result = search.results[0]
                self.assertEqual(result.group, api.tr("group.search_results"))
                self.assertIn(
                    api.tr("process.preview.path", path=PROCESS_DETAIL["path"]),
                    result.preview.preview_data,
                )

                services = run_query(plugin, "spool", command="services")
                self.assertEqual(services.results[0].tails[0].text, api.tr("service.state.running"))

                startup = run_query(plugin, "argus", command="startup")
                self.assertEqual(startup.results[0].group, api.tr("group.startup"))

                history = run_query(plugin, "yesterday", command="history")
                self.assertEqual(history.results[0].group, api.tr("group.history"))
                self.assertTrue(any("311.0 MiB/s" in tail.text for result in history.results for tail in result.tails))

                trend = run_query(plugin, "7d cpu", command="trend")
                self.assertEqual(trend.results[0].group, api.tr("group.history_trend"))

                grouped = run_query(plugin, "", command="group")
                self.assertEqual(grouped.results[0].title, "chrome.exe")
                self.assertEqual(grouped.results[0].group, api.tr("group.grouped", groups=4, matched=16))


FAKE_BRIDGE = """#!/usr/bin/env python3
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg["method"] == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "argus", "version": "0.8.0"}}
    elif msg["method"] == "tools/call":
        name = msg["params"]["name"]
        if name == "get_overview":
            result = {"content": [{"type": "text", "text": json.dumps({"cpu": {"usagePercent": 12.5}})}], "isError": False}
        else:
            result = {"content": [{"type": "text", "text": "Argus is not running."}], "isError": True}
    else:
        result = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}) + "\\n")
    sys.stdout.flush()
"""


UPDATING_BRIDGE = """import sys
sys.stderr.write("argus --mcp: Argus is being updated; connect again once the update is done\\n")
sys.stderr.flush()
sys.exit(1)
"""

PIPE_FAILED_BRIDGE = """import sys
sys.stderr.write("argus --mcp: the pipe could not be named (error 5)\\n")
sys.stderr.flush()
sys.exit(1)
"""

SILENT_BRIDGE = """import sys
sys.exit(1)
"""


class TestMcpClient(unittest.TestCase):
    def test_bridge_stderr_reports_update_and_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cases = [
                ("updating", UPDATING_BRIDGE, "argus_updating", "being updated"),
                ("pipe", PIPE_FAILED_BRIDGE, "bridge_exited", "could not be named"),
                ("silent", SILENT_BRIDGE, "bridge_exited", ""),
            ]
            for case_name, script_text, expected_code, expected_fragment in cases:
                with self.subTest(case=case_name):
                    bridge = Path(tmp) / f"{case_name}.py"
                    bridge.write_text(script_text, encoding="utf-8")

                    async def scenario() -> None:
                        client = ArgusMcpClient([sys.executable, str(bridge)])
                        try:
                            with self.assertRaises(ArgusError) as raised:
                                await client.call("get_overview", {})
                            self.assertEqual(raised.exception.code, expected_code)
                            if expected_fragment:
                                self.assertIn(expected_fragment, raised.exception.raw_message)
                            else:
                                self.assertEqual(raised.exception.raw_message, "")
                        finally:
                            await client.close()

                    asyncio.run(scenario())

    def test_stdio_round_trip_and_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bridge = Path(tmp) / "fake-argus.py"
            bridge.write_text(FAKE_BRIDGE, encoding="utf-8")

            async def scenario() -> None:
                # Windows cannot execute a shebang script directly, so run
                # the fake bridge through the current Python interpreter.
                client = ArgusMcpClient([sys.executable, str(bridge)])
                try:
                    answer = await client.call("get_overview", {})
                    self.assertEqual(answer["cpu"]["usagePercent"], 12.5)
                    with self.assertRaises(ArgusError) as raised:
                        await client.call("list_processes", {})
                    self.assertEqual(raised.exception.code, "query_rejected")
                    self.assertEqual(raised.exception.raw_message, "Argus is not running.")
                finally:
                    await client.close()

            asyncio.run(scenario())


class TestWidgets(unittest.TestCase):
    def _snapshots(self, plugin: ArgusPlugin, instances: list[dict[str, Any]]) -> dict[str, Any]:
        return asyncio.run(
            plugin.get_widget_snapshots(Context.new(), {"Reason": "open", "Instances": instances})  # type: ignore[arg-type]
        )

    def _action(self, plugin: ArgusPlugin, action_id: str, widget_id: str = "argus-overview") -> dict[str, Any]:
        return asyncio.run(
            plugin.run_widget_action(
                Context.new(),
                {"InstanceId": "i1", "WidgetId": widget_id, "Settings": {}, "ActionId": action_id},  # type: ignore[arg-type]
            )
        )

    def test_manifest_settings(self) -> None:
        manifest = json.loads((_PROJECT_ROOT / "plugin.json").read_text(encoding="utf-8"))
        definitions = {definition["Value"]["Key"]: definition for definition in manifest["SettingDefinitions"]}
        self.assertEqual(list(definitions), ["argus_path", "result_limit", "detail_limit", "confirm_end_process"])
        detail = definitions["detail_limit"]
        self.assertEqual(detail["Type"], "textbox")
        self.assertEqual(detail["Value"]["DefaultValue"], "15")
        self.assertEqual(
            detail["Value"]["Validators"],
            [{"Type": "is_number", "Value": {"IsInteger": True, "IsFloat": False}}],
        )
        en = manifest["I18n"]["en_US"]
        zh = manifest["I18n"]["zh_CN"]
        for definition in manifest["SettingDefinitions"]:
            value = definition["Value"]
            for field in ("Label", "Tooltip"):
                reference = value.get(field)
                if not reference:
                    continue
                self.assertTrue(reference.startswith("i18n:"))
                key = reference[len("i18n:") :]
                self.assertIn(key, en)
                self.assertIn(key, zh)

    def test_manifest_widgets(self) -> None:
        manifest = json.loads((_PROJECT_ROOT / "plugin.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["MinWoxVersion"], "2.5.3")
        widgets = {widget["Id"]: widget for widget in manifest["Widgets"]}
        self.assertEqual(
            set(widgets),
            {"argus-overview", "argus-stats", "argus-top-processes", "argus-history"},
        )
        expected_templates = {
            "argus-overview": "gauges",
            "argus-stats": "stats",
            "argus-top-processes": "list",
            "argus-history": "charts",
        }
        for widget_id, template in expected_templates.items():
            widget = widgets[widget_id]
            self.assertEqual(widget["Template"], template)
            self.assertGreaterEqual(int(widget.get("RefreshIntervalSeconds") or 0), 10)
            self.assertTrue(widget["Name"].startswith("i18n:"))
            self.assertTrue(widget["Title"].startswith("i18n:"))
        self.assertEqual(
            [setting["Value"]["Key"] for setting in widgets["argus-top-processes"]["SettingDefinitions"]],
            ["sortBy", "limit"],
        )
        limit_setting = widgets["argus-top-processes"]["SettingDefinitions"][1]["Value"]
        self.assertEqual(limit_setting["DefaultValue"], "6")
        self.assertEqual(
            [option["Value"] for option in limit_setting["Options"]],
            ["3", "6", "9", "12"],
        )
        self.assertEqual(
            [setting["Value"]["Key"] for setting in widgets["argus-history"]["SettingDefinitions"]],
            ["range", "metric"],
        )
        stats_settings = {setting["Value"]["Key"]: setting["Value"] for setting in widgets["argus-stats"]["SettingDefinitions"]}
        self.assertEqual(list(stats_settings), ["metrics", "limit", "order"])
        self.assertTrue(stats_settings["metrics"]["IsMulti"])
        self.assertEqual(
            stats_settings["metrics"]["DefaultValue"],
            "cpu,cpu_temp,cpu_power,memory,gpu,gpu_temp,gpu_power,disk_read,disk_write,network_receive,network_send,processes",
        )
        self.assertEqual(
            [option["Value"] for option in stats_settings["metrics"]["Options"]],
            [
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
            ],
        )
        self.assertEqual(stats_settings["limit"]["DefaultValue"], "12")
        self.assertEqual([option["Value"] for option in stats_settings["limit"]["Options"]], ["4", "6", "8", "10", "12"])
        self.assertEqual(stats_settings["order"]["DefaultValue"], "")
        en = manifest["I18n"]["en_US"]
        zh = manifest["I18n"]["zh_CN"]
        self.assertEqual(set(en), set(zh))

        def i18n_values(node: Any) -> list[str]:
            if isinstance(node, str):
                return [node[len("i18n:") :]] if node.startswith("i18n:") else []
            if isinstance(node, dict):
                return [key for value in node.values() for key in i18n_values(value)]
            if isinstance(node, list):
                return [key for value in node for key in i18n_values(value)]
            return []

        for key in i18n_values(manifest["Widgets"]):
            self.assertIn(key, en)
            self.assertIn(key, zh)

    def test_overview_and_stats_snapshots(self) -> None:
        plugin, api, _calls = make_plugin()
        result = self._snapshots(
            plugin,
            [
                {"InstanceId": "ov", "WidgetId": "argus-overview", "Settings": {}, "Width": 6},
                {"InstanceId": "wide", "WidgetId": "argus-stats", "Settings": {}, "Width": 6},
                {"InstanceId": "narrow", "WidgetId": "argus-stats", "Settings": {}, "Width": 3},
                {"InstanceId": "missing", "WidgetId": "argus-nope", "Settings": {}},
            ],
        )
        snapshots = result["Snapshots"]
        self.assertEqual([snapshot["InstanceId"] for snapshot in snapshots], ["ov", "wide", "narrow", "missing"])

        overview = snapshots[0]
        self.assertEqual(overview["Title"], api.tr("widget.overview.title"))
        self.assertEqual([gauge["Id"] for gauge in overview["Gauges"]], ["cpu", "memory", "gpu_0", "npu_0"])
        cpu_gauge = overview["Gauges"][0]
        self.assertEqual(cpu_gauge["Value"], "23.4")
        self.assertEqual(cpu_gauge["Unit"], "%")
        self.assertAlmostEqual(cpu_gauge["Fraction"], 0.234)
        self.assertEqual(overview["Gauges"][1]["Fraction"], 0.5)
        self.assertTrue(all(0.0 <= gauge["Fraction"] <= 1.0 for gauge in overview["Gauges"]))
        overview_action_ids = {action["Id"] for action in overview["Actions"]}
        self.assertTrue(set(overview["CardActionIds"]).issubset(overview_action_ids))
        self.assertIn("open_argus", overview_action_ids)
        self.assertIn("open_query:argus ", overview_action_ids)

        wide = snapshots[1]
        wide_ids = [metric["Id"] for metric in wide["Stats"]]
        self.assertEqual(
            wide_ids,
            [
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
            ],
        )
        stats_by_id = {metric["Id"]: metric for metric in wide["Stats"]}
        self.assertEqual((stats_by_id["cpu_temp"]["Value"], stats_by_id["cpu_temp"]["Unit"]), ("55.0", "°C"))
        self.assertEqual((stats_by_id["cpu_power"]["Value"], stats_by_id["cpu_power"]["Unit"]), ("65.0", "W"))
        self.assertEqual((stats_by_id["gpu_temp"]["Value"], stats_by_id["gpu_temp"]["Unit"]), ("48.0", "°C"))
        self.assertEqual((stats_by_id["gpu_power"]["Value"], stats_by_id["gpu_power"]["Unit"]), ("90.0", "W"))
        self.assertEqual((stats_by_id["disk_read"]["Value"], stats_by_id["disk_read"]["Unit"]), ("2.0", "MiB/s"))
        self.assertEqual((stats_by_id["disk_write"]["Value"], stats_by_id["disk_write"]["Unit"]), ("1.0", "MiB/s"))
        self.assertEqual((stats_by_id["network_receive"]["Value"], stats_by_id["network_receive"]["Unit"]), ("5.0", "MiB/s"))
        self.assertEqual((stats_by_id["network_send"]["Value"], stats_by_id["network_send"]["Unit"]), ("640", "KiB/s"))
        self.assertEqual(stats_by_id["disk_read"]["Label"], api.tr("widget.stats.disk_read"))
        self.assertEqual(stats_by_id["disk_write"]["Label"], api.tr("widget.stats.disk_write"))
        self.assertEqual(stats_by_id["network_receive"]["Label"], api.tr("widget.stats.network_receive"))
        self.assertEqual(stats_by_id["network_send"]["Label"], api.tr("widget.stats.network_send"))
        self.assertEqual(stats_by_id["disk_read"]["ActionIds"], stats_by_id["disk_write"]["ActionIds"])
        self.assertEqual(stats_by_id["network_receive"]["ActionIds"], stats_by_id["network_send"]["ActionIds"])
        wide_actions = {action["Id"] for action in wide["Actions"]}
        for metric in wide["Stats"]:
            for action_id in metric.get("ActionIds") or []:
                self.assertIn(action_id, wide_actions)
        self.assertTrue(set(wide["CardActionIds"]).issubset(wide_actions))

        narrow = snapshots[2]
        self.assertEqual([metric["Id"] for metric in narrow["Stats"]], wide_ids)

        missing = snapshots[3]
        self.assertIn("Error", missing)
        self.assertEqual(missing["Title"], api.tr("widget.unknown"))

    def test_stats_snapshot_settings_and_new_metrics(self) -> None:
        plugin, api, _calls = make_plugin()
        result = self._snapshots(
            plugin,
            [
                {
                    "InstanceId": "new",
                    "WidgetId": "argus-stats",
                    "Settings": {
                        "metrics": "cpu_clock,memory_available,gpu_vram,threads,handles,uptime,gpu_temp,gpu_power",
                        "order": "uptime, cpu_clock, gpu_temp",
                        "limit": "12",
                    },
                },
                {
                    "InstanceId": "limit",
                    "WidgetId": "argus-stats",
                    "Settings": {
                        "metrics": "all",
                        "order": "cpu,cpu_temp,cpu_power,cpu_clock,memory,memory_available,gpu,gpu_temp,gpu_power,gpu_vram,disk_read,disk_write",
                        "limit": "4",
                    },
                },
                {
                    "InstanceId": "bad",
                    "WidgetId": "argus-stats",
                    "Settings": {"metrics": "bogus", "order": "bogus", "limit": "nope"},
                },
            ],
        )
        snapshots = {snapshot["InstanceId"]: snapshot for snapshot in result["Snapshots"]}

        new_snapshot = snapshots["new"]
        new_ids = [metric["Id"] for metric in new_snapshot["Stats"]]
        self.assertEqual(
            new_ids,
            ["uptime", "cpu_clock", "gpu_temp", "memory_available", "gpu_power", "gpu_vram", "threads", "handles"],
        )
        new_by_id = {metric["Id"]: metric for metric in new_snapshot["Stats"]}
        self.assertEqual((new_by_id["uptime"]["Value"], new_by_id["uptime"].get("Unit")), ("1.1 d", None))
        self.assertEqual(new_by_id["uptime"]["Label"], api.tr("widget.stats.uptime"))
        self.assertIn("1.1 d", new_by_id["uptime"]["Tooltip"])
        self.assertEqual((new_by_id["cpu_clock"]["Value"], new_by_id["cpu_clock"]["Unit"]), ("4.6", "GHz"))
        self.assertEqual(new_by_id["cpu_clock"]["Label"], api.tr("widget.stats.cpu_clock"))
        self.assertEqual((new_by_id["gpu_temp"]["Value"], new_by_id["gpu_temp"]["Unit"]), ("48.0", "°C"))
        self.assertEqual((new_by_id["gpu_power"]["Value"], new_by_id["gpu_power"]["Unit"]), ("90.0", "W"))
        self.assertEqual((new_by_id["memory_available"]["Value"], new_by_id["memory_available"]["Unit"]), ("32.0", "GiB"))
        self.assertEqual(new_by_id["memory_available"]["Label"], api.tr("widget.stats.memory_available"))
        self.assertEqual((new_by_id["gpu_vram"]["Value"], new_by_id["gpu_vram"]["Unit"]), ("4.0", "GiB"))
        self.assertEqual(new_by_id["gpu_vram"]["Label"], api.tr("widget.stats.gpu_vram"))
        self.assertIn("4.0 GiB / 12.0 GiB", new_by_id["gpu_vram"]["Tooltip"])
        self.assertEqual(new_by_id["threads"]["Value"], "5400")
        self.assertEqual(new_by_id["handles"]["Value"], "180000")
        self.assertEqual(new_by_id["threads"]["Label"], api.tr("widget.stats.threads"))
        self.assertEqual(new_by_id["handles"]["Label"], api.tr("widget.stats.handles"))
        new_actions = {action["Id"] for action in new_snapshot["Actions"]}
        for metric in new_snapshot["Stats"]:
            for action_id in metric.get("ActionIds") or []:
                self.assertIn(action_id, new_actions)
        self.assertIn("open_query:argus cpu", new_by_id["cpu_clock"]["ActionIds"])
        self.assertIn("open_query:argus gpu", new_by_id["gpu_temp"]["ActionIds"])
        self.assertIn("open_query:argus mem", new_by_id["memory_available"]["ActionIds"])
        self.assertTrue(set(new_snapshot["CardActionIds"]).issubset(new_actions))

        limit_snapshot = snapshots["limit"]
        self.assertEqual([metric["Id"] for metric in limit_snapshot["Stats"]], ["cpu", "cpu_temp", "cpu_power", "cpu_clock"])

        bad_snapshot = snapshots["bad"]
        self.assertEqual(
            [metric["Id"] for metric in bad_snapshot["Stats"]],
            [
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
            ],
        )

    def test_stats_snapshot_hides_missing_and_expands_multiple_gpus(self) -> None:
        plugin, api, _calls = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None

        async def partial_overview(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "get_overview":
                return {
                    **OVERVIEW,
                    "cpu": {
                        key: value for key, value in OVERVIEW["cpu"].items() if key not in ("packageCelsius", "packageWatts", "clockMHz")
                    },
                    "memory": {key: value for key, value in OVERVIEW["memory"].items() if key != "availableMiB"},
                    "gpus": [
                        {"name": "RTX 4070", "usagePercent": 12.0, "dedicatedTotalMiB": 12288},
                        {
                            "name": "iGPU",
                            "usagePercent": 5.0,
                            "dedicatedUsedMiB": 512,
                            "dedicatedTotalMiB": 1024,
                            "celsius": 40.0,
                            "watts": 10.0,
                        },
                    ],
                    "processes": {"count": 320},
                    "uptimeHours": None,
                }
            return await base_call(tool, arguments)

        plugin.call_override = partial_overview
        result = self._snapshots(
            plugin,
            [
                {
                    "InstanceId": "partial",
                    "WidgetId": "argus-stats",
                    "Settings": {
                        "metrics": (
                            "cpu,cpu_temp,cpu_power,cpu_clock,memory,memory_available,"
                            "gpu,gpu_temp,gpu_power,gpu_vram,threads,handles,uptime"
                        ),
                        "order": "",
                        "limit": "12",
                    },
                }
            ],
        )
        snapshot = result["Snapshots"][0]
        ids = [metric["Id"] for metric in snapshot["Stats"]]
        self.assertEqual(ids, ["cpu", "memory", "gpu", "gpu_1", "gpu_temp_1", "gpu_power_1", "gpu_vram_1"])
        by_id = {metric["Id"]: metric for metric in snapshot["Stats"]}
        self.assertEqual(by_id["gpu_temp_1"]["Label"], f"{api.tr('widget.stats.gpu_temp')} 2")
        self.assertEqual((by_id["gpu_temp_1"]["Value"], by_id["gpu_temp_1"]["Unit"]), ("40.0", "°C"))
        self.assertIn("iGPU", by_id["gpu_temp_1"]["Tooltip"])
        self.assertEqual((by_id["gpu_power_1"]["Value"], by_id["gpu_power_1"]["Unit"]), ("10.0", "W"))
        self.assertEqual((by_id["gpu_vram_1"]["Value"], by_id["gpu_vram_1"]["Unit"]), ("512", "MiB"))
        self.assertIn("512 MiB / 1.0 GiB", by_id["gpu_vram_1"]["Tooltip"])

    def test_npu_widgets(self) -> None:
        plugin, api, calls = make_plugin()
        result = self._snapshots(
            plugin,
            [
                {"InstanceId": "ov", "WidgetId": "argus-overview", "Settings": {}},
                {"InstanceId": "st", "WidgetId": "argus-stats", "Settings": {"metrics": "npu", "limit": "12"}},
                {"InstanceId": "tp", "WidgetId": "argus-top-processes", "Settings": {"sortBy": "npu", "limit": "6"}},
                {"InstanceId": "hi", "WidgetId": "argus-history", "Settings": {"range": "24h", "metric": "npu"}},
            ],
        )
        snapshots = {snapshot["InstanceId"]: snapshot for snapshot in result["Snapshots"]}

        gauges = {gauge["Id"]: gauge for gauge in snapshots["ov"]["Gauges"]}
        self.assertEqual(gauges["npu_0"]["Label"], api.tr("resource.npu"))
        self.assertEqual((gauges["npu_0"]["Value"], gauges["npu_0"]["Unit"]), ("18.0", "%"))
        self.assertAlmostEqual(gauges["npu_0"]["Fraction"], 0.18)
        self.assertEqual(gauges["npu_0"]["Subtitle"], "Ryzen AI NPU")

        stats = snapshots["st"]
        self.assertEqual([metric["Id"] for metric in stats["Stats"]], ["npu"])
        npu_metric = stats["Stats"][0]
        self.assertEqual(npu_metric["Label"], "Ryzen AI NPU")
        self.assertEqual((npu_metric["Value"], npu_metric["Unit"]), ("18.0", "%"))
        self.assertEqual(npu_metric["ActionIds"], ["open_query:argus npu"])
        self.assertIn("open_query:argus npu", {action["Id"] for action in stats["Actions"]})

        top = snapshots["tp"]
        self.assertEqual(top["Items"][0]["Accessory"], "12.5%")
        self.assertEqual(top["TitleAccessory"], [{"Text": api.tr("resource.npu")}])
        self.assertIn("open_query:argus npu", {action["Id"] for action in top["Actions"]})
        process_calls = [arguments for tool, arguments in calls if tool == "list_processes"]
        self.assertIn({"sortBy": "npu", "limit": 6}, process_calls)

        history = snapshots["hi"]
        self.assertEqual([chart["Id"] for chart in history["Charts"]], ["chart-npu"])
        self.assertEqual(history["Charts"][0]["Title"], "NPU (%)")
        self.assertEqual(history["Charts"][0]["Series"]["Min"], 0.0)
        self.assertEqual(history["Charts"][0]["Series"]["Max"], 100.0)
        self.assertIn("open_query:argus trend 24h npu", {action["Id"] for action in history["Actions"]})
        series_calls = [arguments for tool, arguments in calls if tool == "get_history_series"]
        self.assertEqual(series_calls[-1]["keys"], ["npu"])

    def test_npu_widget_skips_missing_and_expands_multiple(self) -> None:
        plugin, _api, _calls = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None

        async def partial_overview(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "get_overview":
                return {
                    **OVERVIEW,
                    "npus": [
                        {"index": 0, "name": "NPU A", "utilizationPercent": None},
                        {"index": 1, "name": "NPU B", "utilizationPercent": 10.0},
                        {"index": 2, "name": "NPU C", "utilizationPercent": 20.0},
                    ],
                }
            return await base_call(tool, arguments)

        plugin.call_override = partial_overview
        result = self._snapshots(
            plugin,
            [
                {"InstanceId": "ov", "WidgetId": "argus-overview", "Settings": {}},
                {"InstanceId": "st", "WidgetId": "argus-stats", "Settings": {"metrics": "npu", "limit": "12"}},
            ],
        )
        snapshots = {snapshot["InstanceId"]: snapshot for snapshot in result["Snapshots"]}
        self.assertEqual(
            [gauge["Id"] for gauge in snapshots["ov"]["Gauges"] if gauge["Id"].startswith("npu")],
            ["npu_0", "npu_1"],
        )
        stats = snapshots["st"]["Stats"]
        self.assertEqual([metric["Id"] for metric in stats], ["npu", "npu_1"])
        self.assertEqual([metric["Label"] for metric in stats], ["NPU B 1", "NPU C 2"])

        plugin_no_npu, _api_no_npu, _calls_no_npu = make_plugin()
        base_no_npu = plugin_no_npu.call_override
        assert base_no_npu is not None

        async def no_npu(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "get_overview":
                return {key: value for key, value in OVERVIEW.items() if key != "npus"}
            return await base_no_npu(tool, arguments)

        plugin_no_npu.call_override = no_npu
        result = self._snapshots(
            plugin_no_npu,
            [
                {"InstanceId": "ov", "WidgetId": "argus-overview", "Settings": {}},
                {"InstanceId": "st", "WidgetId": "argus-stats", "Settings": {"metrics": "npu", "limit": "12"}},
            ],
        )
        snapshots = {snapshot["InstanceId"]: snapshot for snapshot in result["Snapshots"]}
        self.assertFalse([gauge["Id"] for gauge in snapshots["ov"]["Gauges"] if gauge["Id"].startswith("npu")])
        self.assertEqual(snapshots["st"]["Stats"], [])

    def test_null_history_series_widget(self) -> None:
        plugin, api, _calls = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None

        async def null_series(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "get_history_series":
                keys = [str(key) for key in arguments.get("keys") or []]
                at = [
                    "2026-12-14T00:00:00+08:00",
                    "2026-12-14T01:00:00+08:00",
                    "2026-12-14T02:00:00+08:00",
                ]
                if keys == ["cpu"]:
                    return {
                        "bucketSeconds": 3600,
                        "at": at,
                        "series": {
                            "cpu": {
                                "unit": "percent",
                                "mean": [None, 4.0, None],
                                "max": [None, 8.0, None],
                            }
                        },
                        "gaps": [],
                    }
                if keys == ["npu"]:
                    return {
                        "bucketSeconds": 3600,
                        "at": at,
                        "series": {
                            "npu": {
                                "unit": "percent",
                                "mean": [None, None, None],
                                "max": [None, None, None],
                            }
                        },
                        "gaps": [],
                    }
            return await base_call(tool, arguments)

        plugin.call_override = null_series
        result = self._snapshots(
            plugin,
            [
                {"InstanceId": "cpu", "WidgetId": "argus-history", "Settings": {}},
                {"InstanceId": "npu", "WidgetId": "argus-history", "Settings": {"metric": "npu"}},
            ],
        )
        snapshots = {snapshot["InstanceId"]: snapshot for snapshot in result["Snapshots"]}
        cpu_snapshot = snapshots["cpu"]
        self.assertEqual([chart["Id"] for chart in cpu_snapshot["Charts"]], ["chart-cpu"])
        chart = cpu_snapshot["Charts"][0]
        self.assertEqual(chart["Title"], "CPU (%)")
        self.assertEqual([point["Value"] for point in chart["Series"]["Points"]], [None, 4.0, None])
        self.assertEqual((chart["Series"]["Min"], chart["Series"]["Max"]), (0.0, 100.0))
        npu_snapshot = snapshots["npu"]
        self.assertEqual(npu_snapshot["Charts"], [])
        self.assertEqual(npu_snapshot["EmptyState"]["Title"], api.tr("widget.history.empty_title"))

    def test_null_overview_and_stats_widget(self) -> None:
        plugin, api, _calls = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None
        null_overview = {
            **OVERVIEW,
            "cpu": {**OVERVIEW["cpu"], "clockMHz": None, "packageCelsius": None, "packageWatts": None},
            "memory": {**OVERVIEW["memory"], "availableMiB": None},
            "gpus": [
                {
                    "name": "RTX 4070",
                    "usagePercent": 12.0,
                    "dedicatedUsedMiB": None,
                    "dedicatedTotalMiB": None,
                    "sharedUsedMiB": None,
                    "celsius": None,
                    "watts": None,
                }
            ],
            "npus": [{"index": 0, "name": "NPU X", "utilizationPercent": None}],
            "disks": [
                {
                    "model": "Disk X",
                    "volumes": [],
                    "ssd": None,
                    "sizeGiB": None,
                    "activePercent": None,
                    "readKiBps": None,
                    "writeKiBps": None,
                    "responseMs": None,
                    "celsius": None,
                }
            ],
            "networkAdapters": [
                {
                    "name": "Ethernet",
                    "description": "NIC X",
                    "kind": None,
                    "receiveKiBps": None,
                    "sendKiBps": None,
                    "linkMbps": None,
                }
            ],
            "processes": {"count": None, "threads": None, "handles": None},
            "uptimeHours": None,
            "history": {"recording": True, "from": None, "to": None},
        }

        async def null_overview_call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "get_overview":
                return null_overview
            return await base_call(tool, arguments)

        plugin.call_override = null_overview_call
        response = run_query(plugin, "")
        disk_result = next(result for result in response.results if result.title.startswith("Disk "))
        self.assertEqual(disk_result.title, api.tr("overview.disk.title", traffic="—"))
        network_result = next(result for result in response.results if result.title.startswith("Network "))
        self.assertEqual(network_result.title, api.tr("overview.network.title", traffic="—"))
        self.assertNotIn("0 B/s", disk_result.title + network_result.title)
        self.assertNotIn("0 B/s", disk_result.preview.preview_data + network_result.preview.preview_data)
        npu_result = next(result for result in response.results if result.title == "NPU X —")
        self.assertEqual(npu_result.sub_title, api.tr("resource.npu"))
        processes_result = next(result for result in response.results if result.title == api.tr("overview.processes.title", count="—"))
        self.assertIn("Threads —", processes_result.sub_title)
        self.assertIn("Handles —", processes_result.sub_title)

        result = self._snapshots(
            plugin,
            [
                {"InstanceId": "ov", "WidgetId": "argus-overview", "Settings": {}},
                {
                    "InstanceId": "st",
                    "WidgetId": "argus-stats",
                    "Settings": {
                        "metrics": (
                            "cpu,memory,gpu,disk_read,disk_write,network_receive," "network_send,npu,threads,handles,uptime,processes"
                        ),
                        "limit": "12",
                    },
                },
            ],
        )
        snapshots = {snapshot["InstanceId"]: snapshot for snapshot in result["Snapshots"]}
        self.assertEqual([gauge["Id"] for gauge in snapshots["ov"]["Gauges"]], ["cpu", "memory", "gpu_0"])
        self.assertEqual(
            [metric["Id"] for metric in snapshots["st"]["Stats"]],
            ["cpu", "memory", "gpu", "processes"],
        )

    def test_partial_null_disk_and_network_rates(self) -> None:
        plugin, api, _calls = make_plugin()
        base_call = plugin.call_override
        assert base_call is not None
        partial_overview = {
            **OVERVIEW,
            "disks": [{**OVERVIEW["disks"][0], "readKiBps": 100.0, "writeKiBps": None}],
            "networkAdapters": [],
        }

        async def partial_call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "get_overview":
                return partial_overview
            return await base_call(tool, arguments)

        plugin.call_override = partial_call
        response = run_query(plugin, "")
        disk_result = next(result for result in response.results if result.title.startswith("Disk "))
        self.assertIn(f"{api.tr('label.read')} 100 KiB/s", disk_result.title)
        self.assertIn(f"{api.tr('label.write')} —", disk_result.title)
        network_result = next(result for result in response.results if result.title.startswith("Network "))
        self.assertEqual(network_result.title, api.tr("overview.network.title", traffic="—"))
        result = self._snapshots(
            plugin,
            [
                {
                    "InstanceId": "st",
                    "WidgetId": "argus-stats",
                    "Settings": {"metrics": "disk_read,disk_write,network_receive,network_send", "limit": "12"},
                }
            ],
        )
        stats = result["Snapshots"][0]["Stats"]
        self.assertEqual([metric["Id"] for metric in stats], ["disk_read"])
        self.assertEqual((stats[0]["Value"], stats[0]["Unit"]), ("100", "KiB/s"))

    def test_processes_snapshot_settings(self) -> None:
        plugin, api, calls = make_plugin()
        result = self._snapshots(
            plugin,
            [
                {"InstanceId": "cpu", "WidgetId": "argus-top-processes", "Settings": {"sortBy": "cpu", "limit": "6"}},
                {"InstanceId": "mem", "WidgetId": "argus-top-processes", "Settings": {"sortBy": "mem", "limit": "9"}},
                {"InstanceId": "bad", "WidgetId": "argus-top-processes", "Settings": {"sortBy": "bogus", "limit": "nope"}},
                {"InstanceId": "clamped", "WidgetId": "argus-top-processes", "Settings": {"sortBy": "gpu", "limit": "50"}},
            ],
        )
        snapshots = {snapshot["InstanceId"]: snapshot for snapshot in result["Snapshots"]}
        process_calls = [arguments for tool, arguments in calls if tool == "list_processes"]
        # The "bad" instance falls back to the same (cpu, 6) inputs as "cpu" and reuses its cache.
        self.assertEqual(
            process_calls,
            [
                {"sortBy": "cpu", "limit": 6},
                {"sortBy": "memory", "limit": 9},
                {"sortBy": "gpu", "limit": 12},
            ],
        )
        cpu_snapshot = snapshots["cpu"]
        self.assertEqual(cpu_snapshot["ListLayout"], "rows")
        self.assertEqual(cpu_snapshot["TitleAccessory"], [{"Text": api.tr("resource.cpu")}])
        item = cpu_snapshot["Items"][0]
        self.assertEqual(item["Id"], "4242")
        self.assertEqual(item["Title"], "chrome.exe")
        self.assertEqual(item["Accessory"], "18.2%")
        self.assertEqual(item["ActionId"], "open_query:argus pid 4242")
        action_ids = {action["Id"] for action in cpu_snapshot["Actions"]}
        self.assertIn(item["ActionId"], action_ids)
        self.assertIn("open_query:argus cpu", action_ids)
        self.assertTrue(set(cpu_snapshot["CardActionIds"]).issubset(action_ids))
        self.assertEqual(snapshots["mem"]["Items"][0]["Accessory"], "1.5G")
        self.assertEqual(snapshots["mem"]["Items"][0]["ActionId"], "open_query:argus pid 4242")
        self.assertIn("open_query:argus mem", {action["Id"] for action in snapshots["mem"]["Actions"]})
        self.assertEqual(snapshots["bad"]["TitleAccessory"], [{"Text": api.tr("resource.cpu")}])

    def test_history_snapshot(self) -> None:
        plugin, api, calls = make_plugin()
        result = self._snapshots(
            plugin,
            [
                {"InstanceId": "cpu", "WidgetId": "argus-history", "Settings": {}},
                {"InstanceId": "disk", "WidgetId": "argus-history", "Settings": {"range": "7d", "metric": "disk"}},
                {"InstanceId": "bad", "WidgetId": "argus-history", "Settings": {"range": "1y", "metric": "bogus"}},
            ],
        )
        snapshots = {snapshot["InstanceId"]: snapshot for snapshot in result["Snapshots"]}
        cpu_snapshot = snapshots["cpu"]
        self.assertEqual(len(cpu_snapshot["Charts"]), 1)
        chart = cpu_snapshot["Charts"][0]
        self.assertEqual(chart["type"], "line-chart")
        self.assertEqual(chart["Title"], "CPU (%)")
        points = chart["Series"]["Points"]
        self.assertEqual(len(points), 3)
        self.assertEqual(points[0]["Time"], iso_to_millis("2026-12-14T00:00:00+08:00"))
        self.assertEqual(points[0]["Value"], 7.2)
        self.assertEqual(chart["Series"]["Min"], 0.0)
        self.assertEqual(chart["Series"]["Max"], 100.0)
        self.assertEqual(cpu_snapshot["TitleAccessory"], [{"Text": api.tr("history.range.24h")}, {"Text": api.tr("resource.cpu")}])
        cpu_actions = {action["Id"] for action in cpu_snapshot["Actions"]}
        self.assertIn("open_query:argus trend 24h cpu", cpu_actions)
        self.assertTrue(set(cpu_snapshot["CardActionIds"]).issubset(cpu_actions))

        disk_snapshot = snapshots["disk"]
        self.assertEqual([chart["Id"] for chart in disk_snapshot["Charts"]], ["chart-diskRead", "chart-diskWrite"])
        self.assertEqual(
            [chart["Title"] for chart in disk_snapshot["Charts"]],
            [f"{api.tr('history.trend.key.read')} (B/s)", f"{api.tr('history.trend.key.write')} (B/s)"],
        )
        self.assertNotIn("Min", disk_snapshot["Charts"][0]["Series"])
        series_calls = [arguments for tool, arguments in calls if tool == "get_history_series"]
        self.assertEqual(series_calls[-1]["keys"], ["diskRead", "diskWrite"])
        self.assertIn("open_query:argus trend 7d disk", {action["Id"] for action in disk_snapshot["Actions"]})

        bad_snapshot = snapshots["bad"]
        self.assertEqual(bad_snapshot["TitleAccessory"], [{"Text": api.tr("history.range.24h")}, {"Text": api.tr("resource.cpu")}])
        self.assertIn("open_query:argus trend 24h cpu", {action["Id"] for action in bad_snapshot["Actions"]})

    def test_history_snapshot_empty_state(self) -> None:
        plugin, api, _calls = make_plugin()

        async def empty_metrics(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            if tool == "list_history_metrics":
                return {"metrics": []}
            raise AssertionError(f"unexpected tool {tool}")

        plugin.call_override = empty_metrics
        result = self._snapshots(plugin, [{"InstanceId": "h", "WidgetId": "argus-history", "Settings": {"metric": "battery"}}])
        snapshot = result["Snapshots"][0]
        self.assertEqual(snapshot["Charts"], [])
        self.assertEqual(snapshot["EmptyState"]["Title"], api.tr("widget.history.empty_title"))
        self.assertIn("open_query:argus trend 24h battery", {action["Id"] for action in snapshot["Actions"]})

    def test_error_snapshot_and_actions(self) -> None:
        plugin, api, _calls = make_plugin()

        async def failing_call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
            raise ArgusError("timeout")

        plugin.call_override = failing_call
        result = self._snapshots(
            plugin,
            [
                {"InstanceId": "ov", "WidgetId": "argus-overview", "Settings": {}},
                {"InstanceId": "tp", "WidgetId": "argus-top-processes", "Settings": {}},
                {"InstanceId": "hi", "WidgetId": "argus-history", "Settings": {}},
            ],
        )
        for snapshot in result["Snapshots"]:
            self.assertEqual(snapshot["Error"], api.tr("error.timeout"))
            self.assertIn("open_argus", {action["Id"] for action in snapshot["Actions"]})
            self.assertEqual(snapshot["CardActionIds"], ["open_argus"])

        action = self._action(plugin, "open_query:argus cpu", "argus-stats")
        self.assertTrue(action["Success"])
        self.assertEqual(api.changed_queries, ["argus cpu"])
        self.assertFalse(self._action(plugin, "nope")["Success"])
        self.assertFalse(self._action(plugin, "open_query:")["Success"])

    def test_error_snapshot_known_conditions(self) -> None:
        cases = [
            (
                ArgusError(
                    "argus_updating",
                    raw_message="argus --mcp: Argus is being updated; connect again once the update is done",
                ),
                "error.subtitle.argus_updating",
            ),
            (
                ArgusError("query_rejected", raw_message="Argus has not taken its first sample yet. Try again shortly."),
                "error.subtitle.argus_starting",
            ),
            (
                ArgusError(
                    "query_rejected",
                    raw_message="Argus answered in a form this program cannot read: the two are different versions. Restart Argus.",
                ),
                "error.subtitle.version_mismatch",
            ),
        ]
        for err, expected_key in cases:
            with self.subTest(code=err.code, raw_message=err.raw_message):
                plugin, api, _calls = make_plugin()

                async def failing(tool: str, arguments: dict[str, Any], err: ArgusError = err) -> dict[str, Any]:
                    raise ArgusError(err.code, raw_message=err.raw_message)

                plugin.call_override = failing
                result = self._snapshots(
                    plugin,
                    [{"InstanceId": "ov", "WidgetId": "argus-overview", "Settings": {}}],
                )
                self.assertEqual(result["Snapshots"][0]["Error"], api.tr(expected_key))

    def test_widget_actions_use_effective_trigger_keyword(self) -> None:
        plugin, api, _calls = make_plugin()
        keyword = "au"
        api.trigger_keywords = ["*", keyword]
        result = self._snapshots(
            plugin,
            [
                {"InstanceId": "ov", "WidgetId": "argus-overview", "Settings": {}},
                {"InstanceId": "st", "WidgetId": "argus-stats", "Settings": {}},
                {"InstanceId": "tp", "WidgetId": "argus-top-processes", "Settings": {}},
                {"InstanceId": "hi", "WidgetId": "argus-history", "Settings": {"range": "7d", "metric": "disk"}},
            ],
        )
        snapshots = {snapshot["InstanceId"]: snapshot for snapshot in result["Snapshots"]}
        self.assertIn(f"open_query:{keyword} ", {action["Id"] for action in snapshots["ov"]["Actions"]})
        stats_ids = {action["Id"] for action in snapshots["st"]["Actions"]}
        for suffix in ("", "cpu", "mem", "gpu", "disk", "net"):
            expected = f"open_query:{keyword} " if not suffix else f"open_query:{keyword} {suffix}"
            self.assertIn(expected, stats_ids)
        self.assertIn(f"open_query:{keyword} pid 4242", {action["Id"] for action in snapshots["tp"]["Actions"]})
        self.assertIn(
            f"open_query:{keyword} trend 7d disk",
            {action["Id"] for action in snapshots["hi"]["Actions"]},
        )

        self.assertTrue(self._action(plugin, f"open_query:{keyword} ", "argus-overview")["Success"])
        self.assertEqual(api.changed_queries, [f"{keyword} "])

    def test_open_argus_launches_detached(self) -> None:
        plugin, api, _calls = make_plugin()
        captured: list[tuple[list[str], dict[str, Any]]] = []

        def fake_popen(args: list[str], **kwargs: Any) -> Any:
            captured.append((list(args), kwargs))
            return mock.Mock()

        with mock.patch.object(subprocess, "Popen", side_effect=fake_popen):
            widget_result = self._action(plugin, "open_argus", "argus-overview")
            self.assertTrue(widget_result["Success"])
            self.assertEqual(captured[-1][0], [plugin.executable_override])
            self.assertTrue(captured[-1][1]["close_fds"])
            self.assertEqual(captured[-1][1]["creationflags"], subprocess.DETACHED_PROCESS)

            launch_detached(r"C:\Program Files\Argus\argus.exe")
            self.assertEqual(captured[-1][0], [r"C:\Program Files\Argus\argus.exe"])
            self.assertEqual(captured[-1][1]["creationflags"], subprocess.DETACHED_PROCESS)

            launch_detached(["explorer.exe", "/select,C:\\Temp"])
            self.assertEqual(captured[-1][0], ["explorer.exe", "/select,C:\\Temp"])
            self.assertEqual(captured[-1][1]["creationflags"], subprocess.DETACHED_PROCESS)

            # Query result actions use the same detached launcher.
            action = asyncio.run(plugin._open_argus_action(Translator(api, Context.new()), plugin.executable_override or ""))
            assert action.action is not None
            asyncio.run(action.action(Context.new(), ActionContext()))
            self.assertEqual(captured[-1][0], [plugin.executable_override])
            self.assertEqual(captured[-1][1]["creationflags"], subprocess.DETACHED_PROCESS)

    def test_open_argus_failure_reports_toast(self) -> None:
        plugin, api, _calls = make_plugin()
        plugin.executable_override = None
        api.settings["argus_path"] = r"C:\definitely\missing\argus.exe"
        result = self._action(plugin, "open_argus", "argus-overview")
        self.assertFalse(result["Success"])
        self.assertEqual(api.toasts, [api.tr("error.configured_path_missing", path=r"C:\definitely\missing\argus.exe")])

    def test_widget_i18n_keys(self) -> None:
        plugin, _api, _calls = make_plugin("zh_CN")
        instances = [
            {"InstanceId": "ov", "WidgetId": "argus-overview", "Settings": {}},
            {"InstanceId": "st", "WidgetId": "argus-stats", "Settings": {}},
            {"InstanceId": "tp", "WidgetId": "argus-top-processes", "Settings": {}},
            {"InstanceId": "hi", "WidgetId": "argus-history", "Settings": {}},
        ]
        result = self._snapshots(plugin, instances)
        catalogs = {locale: load_translations(locale) for locale in ("en_US", "zh_CN")}
        for snapshot in result["Snapshots"]:
            for action in snapshot["Actions"]:
                self.assertTrue(action["Title"].startswith("i18n:"))
                key = action["Title"][len("i18n:") :]
                for locale, catalog in catalogs.items():
                    with self.subTest(locale=locale, key=key):
                        self.assertIn(key, catalog)


class TestI18n(unittest.TestCase):
    KEY_PATTERN = re.compile(
        r'"((?:action|error|terminate|toast|form|help|overview|process|pid|history|duration|'
        r'service|startup|resource|group|label|list|generic|widget)\.[a-z0-9_]+(?:\.[a-z0-9_]+)*)"'
    )

    def test_catalogs_have_same_keys_and_non_empty_values(self) -> None:
        en = load_translations("en_US")
        zh = load_translations("zh_CN")
        self.assertEqual(set(en), set(zh))
        self.assertTrue(all(value.strip() for value in en.values()))
        self.assertTrue(all(value.strip() for value in zh.values()))

    def test_all_literal_keys_used_in_code_exist(self) -> None:
        source = (_PROJECT_ROOT / "src" / "main.py").read_text(encoding="utf-8")
        keys = set(self.KEY_PATTERN.findall(source))
        self.assertTrue(keys)
        for locale in ("en_US", "zh_CN"):
            with self.subTest(locale=locale):
                catalog = load_translations(locale)
                missing = sorted(keys - set(catalog))
                self.assertEqual(missing, [])

    def test_catalog_templates_format_without_leftover_braces(self) -> None:
        for locale in ("en_US", "zh_CN"):
            with self.subTest(locale=locale):
                plugin, _api, _ = make_plugin(locale)
                responses = [
                    ("", ""),
                    ("chrome", ""),
                    ("4242", "pid"),
                    ("4242 history", "pid"),
                    ("yesterday", "history"),
                    ("7d mem", "history"),
                    ("2026-12-13 14:30", "history"),
                    ("", "trend"),
                    ("7d disk", "trend"),
                    ("spool", "services"),
                    ("running", "services"),
                    ("", "group"),
                    ("mem chrome", "group"),
                    ("argus", "startup"),
                    ("backup", "startup"),
                    ("", "help"),
                ]
                for search, command in responses:
                    response = run_query(plugin, search, command)
                    self.assertTrue(response.results)
                    for result in response.results:
                        for text in (result.title, result.sub_title, result.preview.preview_data):
                            self.assertNotIn("{", text)
                            self.assertNotIn("}", text)
                        for action in result.actions:
                            self.assertNotIn("{", action.name)
                            self.assertNotIn("}", action.name)


if __name__ == "__main__":
    unittest.main()
