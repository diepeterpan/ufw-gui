"""In-memory API performance metrics collector gated by UFW_GUI_ENABLE_METRICS."""

from __future__ import annotations

import os
import resource
import threading
import time
from collections import deque
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone

_TRUTHY = {"1", "true", "yes", "on"}
_START_MONOTONIC = time.monotonic()
_START_WALL_ISO = datetime.now(timezone.utc).isoformat()
_LOCK = threading.Lock()
_MAX_LATENCY_SAMPLES = 500
_MAX_TIMESTAMPS = 5000


def is_metrics_enabled() -> bool:
    return os.getenv("UFW_GUI_ENABLE_METRICS", "").strip().lower() in _TRUTHY


def read_proc_io() -> dict[str, int]:
    """Read Linux /proc/self/io counters; returns zeros if unavailable."""
    counters = {
        "rchar": 0,
        "wchar": 0,
        "syscr": 0,
        "syscw": 0,
        "read_bytes": 0,
        "write_bytes": 0,
    }
    try:
        with open("/proc/self/io", "r", encoding="utf-8") as fh:
            for line in fh:
                if ":" not in line:
                    continue
                key, raw_val = line.split(":", 1)
                key = key.strip()
                if key in counters:
                    counters[key] = int(raw_val.strip())
    except OSError:
        pass
    return counters


def read_cpu_usage() -> tuple[float, float, int]:
    """Return (self_cpu_seconds, children_cpu_seconds, max_rss_kb)."""
    self_ru = resource.getrusage(resource.RUSAGE_SELF)
    child_ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    self_cpu = float(self_ru.ru_utime + self_ru.ru_stime)
    child_cpu = float(child_ru.ru_utime + child_ru.ru_stime)
    return self_cpu, child_cpu, int(self_ru.ru_maxrss)


@dataclass
class EndpointMetrics:
    method: str
    path: str
    calls: int = 0
    errors_4xx: int = 0
    errors_5xx: int = 0
    total_elapsed_ms: float = 0.0
    min_elapsed_ms: float = float("inf")
    max_elapsed_ms: float = 0.0
    total_cpu_ms: float = 0.0
    total_children_cpu_ms: float = 0.0
    total_rchar: int = 0
    total_wchar: int = 0
    total_read_bytes: int = 0
    total_write_bytes: int = 0
    last_called_at: str | None = None
    recent_elapsed_ms: deque[float] = field(
        default_factory=lambda: deque(maxlen=_MAX_LATENCY_SAMPLES)
    )
    recent_timestamps: deque[float] = field(
        default_factory=lambda: deque(maxlen=_MAX_TIMESTAMPS)
    )

    def record(
        self,
        *,
        status_code: int,
        elapsed_ms: float,
        cpu_ms: float,
        children_cpu_ms: float,
        rchar_delta: int,
        wchar_delta: int,
        read_bytes_delta: int,
        write_bytes_delta: int,
        now_mono: float,
        now_iso: str,
    ) -> None:
        self.calls += 1
        if 400 <= status_code < 500:
            self.errors_4xx += 1
        elif status_code >= 500:
            self.errors_5xx += 1

        self.total_elapsed_ms += elapsed_ms
        if elapsed_ms < self.min_elapsed_ms:
            self.min_elapsed_ms = elapsed_ms
        if elapsed_ms > self.max_elapsed_ms:
            self.max_elapsed_ms = elapsed_ms

        self.total_cpu_ms += max(0.0, cpu_ms)
        self.total_children_cpu_ms += max(0.0, children_cpu_ms)
        self.total_rchar += max(0, rchar_delta)
        self.total_wchar += max(0, wchar_delta)
        self.total_read_bytes += max(0, read_bytes_delta)
        self.total_write_bytes += max(0, write_bytes_delta)
        self.last_called_at = now_iso
        self.recent_elapsed_ms.append(elapsed_ms)
        self.recent_timestamps.append(now_mono)

    def to_dict(self, now_mono: float) -> dict:
        cutoff_1m = now_mono - 60.0
        cutoff_5m = now_mono - 300.0
        calls_1m = sum(1 for ts in self.recent_timestamps if ts >= cutoff_1m)
        calls_5m = sum(1 for ts in self.recent_timestamps if ts >= cutoff_5m)

        sorted_lat = sorted(self.recent_elapsed_ms)
        if sorted_lat:
            p95_idx = min(len(sorted_lat) - 1, int(0.95 * (len(sorted_lat) - 1)))
            p95_ms = sorted_lat[p95_idx]
        else:
            p95_ms = 0.0

        avg_ms = self.total_elapsed_ms / self.calls if self.calls else 0.0
        avg_cpu_ms = self.total_cpu_ms / self.calls if self.calls else 0.0
        min_ms = 0.0 if self.min_elapsed_ms == float("inf") else self.min_elapsed_ms

        return {
            "method": self.method,
            "path": self.path,
            "calls": self.calls,
            "rpm_1m": calls_1m,
            "rpm_5m": round(calls_5m / 5.0, 2),
            "errors_4xx": self.errors_4xx,
            "errors_5xx": self.errors_5xx,
            "avg_elapsed_ms": round(avg_ms, 2),
            "min_elapsed_ms": round(min_ms, 2),
            "p95_elapsed_ms": round(p95_ms, 2),
            "max_elapsed_ms": round(self.max_elapsed_ms, 2),
            "total_elapsed_ms": round(self.total_elapsed_ms, 2),
            "total_cpu_ms": round(self.total_cpu_ms, 2),
            "avg_cpu_ms": round(avg_cpu_ms, 2),
            "total_children_cpu_ms": round(self.total_children_cpu_ms, 2),
            "total_rchar": self.total_rchar,
            "total_wchar": self.total_wchar,
            "total_read_bytes": self.total_read_bytes,
            "total_write_bytes": self.total_write_bytes,
            "last_called_at": self.last_called_at,
        }


@dataclass
class SubprocessMetrics:
    binary: str
    calls: int = 0
    errors: int = 0
    total_elapsed_ms: float = 0.0
    max_elapsed_ms: float = 0.0
    last_called_at: str | None = None

    def record(self, elapsed_ms: float, failed: bool, now_iso: str) -> None:
        self.calls += 1
        if failed:
            self.errors += 1
        self.total_elapsed_ms += max(0.0, elapsed_ms)
        if elapsed_ms > self.max_elapsed_ms:
            self.max_elapsed_ms = elapsed_ms
        self.last_called_at = now_iso

    def to_dict(self) -> dict:
        avg_ms = self.total_elapsed_ms / self.calls if self.calls else 0.0
        return {
            "binary": self.binary,
            "calls": self.calls,
            "errors": self.errors,
            "avg_elapsed_ms": round(avg_ms, 2),
            "max_elapsed_ms": round(self.max_elapsed_ms, 2),
            "total_elapsed_ms": round(self.total_elapsed_ms, 2),
            "last_called_at": self.last_called_at,
        }


_ENDPOINTS: dict[tuple[str, str], EndpointMetrics] = {}
_KNOWN_ROUTES: list[tuple[str, str]] = []
_SUBPROCESSES: dict[str, SubprocessMetrics] = {}
_RESET_MONOTONIC = _START_MONOTONIC


def register_known_routes(routes: list[tuple[str, str]]) -> None:
    """Pre-seed known (method, path) routes with 0 calls so uncalled APIs appear."""
    normalized = sorted({(m.upper(), p) for m, p in routes})
    with _LOCK:
        _KNOWN_ROUTES.clear()
        _KNOWN_ROUTES.extend(normalized)
        for key in _KNOWN_ROUTES:
            if key not in _ENDPOINTS:
                _ENDPOINTS[key] = EndpointMetrics(method=key[0], path=key[1])


def record_subprocess(binary: str, elapsed_ms: float, failed: bool = False) -> None:
    if not is_metrics_enabled():
        return
    name = os.path.basename(binary) or binary
    now_iso = datetime.now(timezone.utc).isoformat()
    with _LOCK:
        entry = _SUBPROCESSES.get(name)
        if entry is None:
            entry = SubprocessMetrics(binary=name)
            _SUBPROCESSES[name] = entry
        entry.record(elapsed_ms=elapsed_ms, failed=failed, now_iso=now_iso)


def record_request(
    *,
    method: str,
    path: str,
    status_code: int,
    elapsed_ms: float,
    cpu_ms: float,
    children_cpu_ms: float,
    rchar_delta: int,
    wchar_delta: int,
    read_bytes_delta: int,
    write_bytes_delta: int,
) -> None:
    now_mono = time.monotonic()
    now_iso = datetime.now(timezone.utc).isoformat()
    key = (method.upper(), path)
    with _LOCK:
        entry = _ENDPOINTS.get(key)
        if entry is None:
            entry = EndpointMetrics(method=key[0], path=key[1])
            _ENDPOINTS[key] = entry
        entry.record(
            status_code=status_code,
            elapsed_ms=elapsed_ms,
            cpu_ms=cpu_ms,
            children_cpu_ms=children_cpu_ms,
            rchar_delta=rchar_delta,
            wchar_delta=wchar_delta,
            read_bytes_delta=read_bytes_delta,
            write_bytes_delta=write_bytes_delta,
            now_mono=now_mono,
            now_iso=now_iso,
        )


def reset_metrics() -> None:
    global _RESET_MONOTONIC
    with _LOCK:
        _ENDPOINTS.clear()
        _SUBPROCESSES.clear()
        for key in _KNOWN_ROUTES:
            _ENDPOINTS[key] = EndpointMetrics(method=key[0], path=key[1])
        _RESET_MONOTONIC = time.monotonic()


@asynccontextmanager
async def track_background_task(name: str):
    """Record elapsed, CPU, and I/O deltas for a background task iteration when metrics are enabled."""
    if not is_metrics_enabled():
        yield
        return

    t0 = time.perf_counter()
    cpu0, child0, _ = read_cpu_usage()
    io0 = read_proc_io()
    status_code = 200
    try:
        yield
    except Exception:
        status_code = 500
        raise
    finally:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        cpu1, child1, _ = read_cpu_usage()
        io1 = read_proc_io()
        record_request(
            method="BG_TASK",
            path=name,
            status_code=status_code,
            elapsed_ms=elapsed_ms,
            cpu_ms=(cpu1 - cpu0) * 1000.0,
            children_cpu_ms=(child1 - child0) * 1000.0,
            rchar_delta=io1["rchar"] - io0["rchar"],
            wchar_delta=io1["wchar"] - io0["wchar"],
            read_bytes_delta=io1["read_bytes"] - io0["read_bytes"],
            write_bytes_delta=io1["write_bytes"] - io0["write_bytes"],
        )


def get_metrics_snapshot() -> dict:
    now_mono = time.monotonic()
    uptime_seconds = max(0.0, now_mono - _START_MONOTONIC)
    self_cpu, child_cpu, max_rss_kb = read_cpu_usage()
    proc_io = read_proc_io()
    cpu_pct = ((self_cpu + child_cpu) / uptime_seconds * 100.0) if uptime_seconds > 0 else 0.0

    with _LOCK:
        endpoints = [entry.to_dict(now_mono) for entry in _ENDPOINTS.values()]
        subprocesses = [entry.to_dict() for entry in _SUBPROCESSES.values()]
        window_seconds = max(0.0, now_mono - _RESET_MONOTONIC)

    endpoints.sort(key=lambda item: (item["total_cpu_ms"], item["calls"]), reverse=True)
    subprocesses.sort(key=lambda item: item["total_elapsed_ms"], reverse=True)
    total_calls = sum(e["calls"] for e in endpoints)

    return {
        "enabled": True,
        "started_at": _START_WALL_ISO,
        "uptime_seconds": round(uptime_seconds, 1),
        "window_seconds": round(window_seconds, 1),
        "total_calls": total_calls,
        "process": {
            "self_cpu_seconds": round(self_cpu, 3),
            "children_cpu_seconds": round(child_cpu, 3),
            "avg_total_cpu_pct": round(cpu_pct, 2),
            "max_rss_mb": round(max_rss_kb / 1024.0, 2),
            "io": proc_io,
        },
        "endpoints": endpoints,
        "subprocesses": subprocesses,
    }
