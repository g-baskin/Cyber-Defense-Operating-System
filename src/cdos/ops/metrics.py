"""In-process metrics rendered in the Prometheus text exposition format (ENG-025).

Labels are bounded: route templates (never raw paths or IDs), HTTP method and status class.
No tenant, actor, request or resource identifiers are recorded.
"""

from __future__ import annotations

import resource
import sys
import threading
import time
from collections.abc import Callable, Mapping

LATENCY_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)
MAX_ROUTE_SERIES = 200
# Hard ceiling on (route, method, status) request series; beyond it, new combinations fold into
# route="other", method="other" (status class kept, at most 6 more series) so memory and
# output stay bounded.
MAX_REQUEST_SERIES = 2000
ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_OTHER_METHOD = "other"
_OTHER_ROUTE = "other"


class Metrics:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._lock = threading.Lock()
        self._clock = clock
        self._started = clock()
        self._requests: dict[tuple[str, str, str], int] = {}
        self._buckets: dict[tuple[str, str], list[int]] = {}
        self._sums: dict[tuple[str, str], float] = {}
        self._counts: dict[tuple[str, str], int] = {}

    def observe(self, route: str, method: str, status: int, seconds: float) -> None:
        status_class = f"{status // 100}xx" if 100 <= status <= 599 else "other"
        method = method if method in ALLOWED_METHODS else _OTHER_METHOD
        with self._lock:
            routes = {key[0] for key in self._counts}
            if route not in routes and len(routes) >= MAX_ROUTE_SERIES:
                route = _OTHER_ROUTE
            if (route, method, status_class) not in self._requests and len(
                self._requests
            ) >= MAX_REQUEST_SERIES:
                route, method = _OTHER_ROUTE, _OTHER_METHOD
            key = (route, method)
            self._requests[(route, method, status_class)] = (
                self._requests.get((route, method, status_class), 0) + 1
            )
            buckets = self._buckets.setdefault(key, [0] * len(LATENCY_BUCKETS))
            for index, bound in enumerate(LATENCY_BUCKETS):
                if seconds <= bound:
                    buckets[index] += 1
            self._sums[key] = self._sums.get(key, 0.0) + max(seconds, 0.0)
            self._counts[key] = self._counts.get(key, 0) + 1

    def render(self, queue_depth: Mapping[str, int] | None = None) -> str:
        lines: list[str] = []
        usage = resource.getrusage(resource.RUSAGE_SELF)
        # ru_maxrss is bytes on macOS and KiB on Linux.
        rss = usage.ru_maxrss if sys.platform == "darwin" else usage.ru_maxrss * 1024
        lines += [
            "# HELP cdos_process_uptime_seconds Seconds since the metrics registry started.",
            "# TYPE cdos_process_uptime_seconds gauge",
            f"cdos_process_uptime_seconds {self._clock() - self._started:.3f}",
            "# HELP cdos_process_cpu_seconds_total User plus system CPU time.",
            "# TYPE cdos_process_cpu_seconds_total counter",
            f"cdos_process_cpu_seconds_total {usage.ru_utime + usage.ru_stime:.3f}",
            "# HELP cdos_process_max_resident_memory_bytes Peak resident set size.",
            "# TYPE cdos_process_max_resident_memory_bytes gauge",
            f"cdos_process_max_resident_memory_bytes {int(rss)}",
            "# HELP cdos_process_threads Live Python threads.",
            "# TYPE cdos_process_threads gauge",
            f"cdos_process_threads {threading.active_count()}",
        ]
        with self._lock:
            lines += [
                "# HELP cdos_http_requests_total HTTP requests by route template and status.",
                "# TYPE cdos_http_requests_total counter",
            ]
            for (route, method, status_class), value in sorted(self._requests.items()):
                lines.append(
                    f'cdos_http_requests_total{{route="{_label(route)}",method="{method}",'
                    f'status="{status_class}"}} {value}'
                )
            lines += [
                "# HELP cdos_http_request_duration_seconds Request latency.",
                "# TYPE cdos_http_request_duration_seconds histogram",
            ]
            for key in sorted(self._counts):
                route, method = _label(key[0]), key[1]
                for bound, value in zip(LATENCY_BUCKETS, self._buckets[key], strict=True):
                    lines.append(
                        f'cdos_http_request_duration_seconds_bucket{{route="{route}",'
                        f'method="{method}",le="{bound}"}} {value}'
                    )
                lines += [
                    f'cdos_http_request_duration_seconds_bucket{{route="{route}",'
                    f'method="{method}",le="+Inf"}} {self._counts[key]}',
                    f'cdos_http_request_duration_seconds_sum{{route="{route}",'
                    f'method="{method}"}} {self._sums[key]:.6f}',
                    f'cdos_http_request_duration_seconds_count{{route="{route}",'
                    f'method="{method}"}} {self._counts[key]}',
                ]
        if queue_depth is not None:
            lines += [
                "# HELP cdos_job_queue_depth Jobs by status across configured tenants.",
                "# TYPE cdos_job_queue_depth gauge",
            ]
            for status, value in sorted(queue_depth.items()):
                lines.append(f'cdos_job_queue_depth{{status="{_label(status)}"}} {int(value)}')
        return "\n".join(lines) + "\n"


def _label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")[:120]
