"""Live telemetry collector for dnsdist, Unbound, and host system metrics."""

from __future__ import annotations

import base64
import json
import re
import shutil
import time
import urllib.request
from collections import deque
from datetime import datetime, timezone
from typing import Any

from dns_private.engine import DNSDIST_CONF_PATH, UNBOUND_CONF_PATH, get_stack_status
from dns_private.system import get_system_metrics, run_cmd

_TOP_LINE_RE = re.compile(r"^\s*\d+\s+(\S+)\s+(\d+)\s+([\d.]+)%")
_GREPQ_LINE_RE = re.compile(
    r"^(?P<time>-?[\d.]+)\s+(?P<client>\S+)\s+(?:(?P<server>\d+\.\d+\.\d+\.\d+:\d+|\[[^\]]+\]:\d+)\s+)?(?P<id>\d+)\s+(?P<name>\S+)\s+(?P<qtype>[A-Z0-9]+)\s+(?:(?P<lat>[\d.]+)\s+)?(?P<rest>.*)$"
)


def parse_top_list(output: str) -> list[dict[str, Any]]:
    """Parse dnsdist topQueries / topClients console output."""
    items: list[dict[str, Any]] = []
    for line in output.splitlines():
        m = _TOP_LINE_RE.match(line)
        if not m:
            continue
        label = m.group(1).rstrip(".")
        if label.lower() == "rest":
            continue
        items.append(
            {
                "label": label,
                "count": int(m.group(2)),
                "share": float(m.group(3)),
            }
        )
    return items


def parse_grepq_output(output: str) -> list[dict[str, Any]]:
    """Parse dnsdist grepq('', N) ringbuffer output into structured query events."""
    events: list[dict[str, Any]] = []
    now_ts = time.time()
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("Time "):
            continue
        m = _GREPQ_LINE_RE.match(stripped)
        if not m:
            continue
        rest = m.group("rest").strip()
        # Skip raw Question lines when a corresponding response exists, or mark as Question
        if rest.endswith("Question") and not m.group("lat"):
            continue

        offset_sec = float(m.group("time"))
        ts_str = datetime.fromtimestamp(now_ts + offset_sec, tz=timezone.utc).strftime("%H:%M:%S")
        client_raw = m.group("client")
        client_ip = client_raw.rsplit(":", 1)[0] if ":" in client_raw and not client_raw.startswith("[") else client_raw
        server = m.group("server") or "cache"
        lat_ms = float(m.group("lat")) if m.group("lat") else 0.0

        rcode = "NOERROR"
        upper_rest = rest.upper()
        if "NON-EXISTENT" in upper_rest or "NXDOMAIN" in upper_rest:
            rcode = "NXDOMAIN"
        elif "REFUSED" in upper_rest:
            rcode = "REFUSED"
        elif "SERVFAIL" in upper_rest:
            rcode = "SERVFAIL"
        elif "DROP" in upper_rest:
            rcode = "DROP"

        status = "cached" if server == "cache" else ("blocked" if rcode in ("REFUSED", "DROP") else "forwarded")
        events.append(
            {
                "time": ts_str,
                "offset_s": offset_sec,
                "client": client_ip,
                "server": server,
                "id": int(m.group("id")),
                "domain": m.group("name").rstrip("."),
                "qtype": m.group("qtype"),
                "latency_ms": round(lat_ms, 2),
                "rcode": rcode,
                "status": status,
            }
        )
    events.reverse()
    return events


def _local_http_json(url: str, headers: dict[str, str], timeout: float = 1.5) -> Any:
    """Fetch JSON from localhost bypassing any HTTP_PROXY environment variables."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers=headers)
    with opener.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


class TelemetryCollector:
    """Collects live DNS + system telemetry and maintains a rolling 60-tick history."""

    def __init__(self, max_history: int = 60) -> None:
        self.history: deque[dict[str, Any]] = deque(maxlen=max_history)
        self.manual_queries: deque[dict[str, Any]] = deque(maxlen=100)
        self._prev_queries: int | None = None
        self._prev_ts: float | None = None

    def record_probe_query(
        self,
        domain: str,
        qtype: str,
        latency_ms: float,
        rcode: str,
        server: str = "local-probe",
        client: str = "panel-test",
    ) -> None:
        """Record a live DNS test query executed from the panel or CLI."""
        self.manual_queries.appendleft(
            {
                "time": datetime.now(timezone.utc).strftime("%H:%M:%S"),
                "offset_s": 0.0,
                "client": client,
                "server": server,
                "id": 0,
                "domain": domain.rstrip("."),
                "qtype": qtype.upper(),
                "latency_ms": round(latency_ms, 2),
                "rcode": rcode,
                "status": "forwarded" if rcode == "NOERROR" else "blocked",
            }
        )

    def _fetch_dnsdist_stats(self, config: dict[str, Any]) -> dict[str, Any] | None:
        web_port = int(config.get("dnsdist_web_port", 8083))
        api_key = str(config.get("dnsdist_api_key", ""))
        web_pass = str(config.get("dnsdist_web_password", ""))
        auth = base64.b64encode(f"admin:{web_pass}".encode("utf-8")).decode("ascii")
        headers = {"X-API-Key": api_key, "Authorization": f"Basic {auth}"}
        try:
            stats = _local_http_json(f"http://127.0.0.1:{web_port}/jsonstat?command=stats", headers)
            server_info = _local_http_json(f"http://127.0.0.1:{web_port}/api/v1/servers/localhost", headers)
            return {"stats": stats, "server": server_info}
        except Exception:
            return None

    def _fetch_dnsdist_console(self) -> dict[str, Any]:
        if not shutil.which("dnsdist") or not DNSDIST_CONF_PATH.exists():
            return {"queries": [], "top_domains": [], "top_clients": []}
        out: dict[str, Any] = {"queries": [], "top_domains": [], "top_clients": []}
        q_res = run_cmd(["dnsdist", "-C", str(DNSDIST_CONF_PATH), "-c", "-e", "grepq('', 60)"], timeout=3)
        if q_res.ok:
            out["queries"] = parse_grepq_output(q_res.stdout)
        td_res = run_cmd(["dnsdist", "-C", str(DNSDIST_CONF_PATH), "-c", "-e", "topQueries(8)"], timeout=3)
        if td_res.ok:
            out["top_domains"] = parse_top_list(td_res.stdout)
        tc_res = run_cmd(["dnsdist", "-C", str(DNSDIST_CONF_PATH), "-c", "-e", "topClients(8)"], timeout=3)
        if tc_res.ok:
            out["top_clients"] = parse_top_list(tc_res.stdout)
        return out

    def _fetch_unbound_stats(self) -> dict[str, Any]:
        if not shutil.which("unbound-control") or not UNBOUND_CONF_PATH.exists():
            return {}
        res = run_cmd(["unbound-control", "-c", str(UNBOUND_CONF_PATH), "stats_noreset"], timeout=3)
        if not res.ok:
            return {}
        parsed: dict[str, float] = {}
        for line in res.stdout.splitlines():
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            try:
                parsed[k.strip()] = float(v.strip())
            except ValueError:
                continue
        return {
            "queries": int(parsed.get("total.num.queries", 0)),
            "cache_hits": int(parsed.get("total.num.cachehits", 0)),
            "cache_misses": int(parsed.get("total.num.cachemiss", 0)),
            "prefetch": int(parsed.get("total.num.prefetch", 0)),
            "expired_served": int(parsed.get("total.num.expired", 0)),
            "recursion_avg_ms": round(parsed.get("total.recursion.time.avg", 0.0) * 1000.0, 2),
        }

    def collect_snapshot(self, config: dict[str, Any], include_console: bool = True) -> dict[str, Any]:
        """Collect a complete live snapshot of DNS, upstreams, queries, and system health."""
        now = time.time()
        ts_label = datetime.now(timezone.utc).strftime("%H:%M:%S")
        stack = get_stack_status(config)
        sys_metrics = get_system_metrics()
        dd = self._fetch_dnsdist_stats(config)
        ub = self._fetch_unbound_stats()

        total_queries = 0
        cache_hits = 0
        cache_misses = 0
        blocked = 0
        avg_latency_ms = 0.0
        qps = 0.0
        latency_buckets = {"lt1": 0, "1_10": 0, "10_50": 0, "50_100": 0, "100p": 0}
        upstream_states: list[dict[str, Any]] = []

        if dd is not None:
            st = dd["stats"]
            srv = dd["server"]
            total_queries = int(st.get("queries", 0))
            cache_hits = int(st.get("cache-hits", 0)) + int(st.get("packetcache-hits", 0))
            cache_misses = int(st.get("cache-misses", 0)) + int(st.get("packetcache-misses", 0))
            blocked = (
                int(st.get("acl-drops", 0))
                + int(st.get("rule-drop", 0))
                + int(st.get("dyn-blocked", 0))
                + int(st.get("rule-refused", 0))
            )
            # dnsdist latency-avg100 is in microseconds
            avg_latency_ms = round(float(st.get("latency-avg100", 0.0)) / 1000.0, 2)
            latency_buckets = {
                "lt1": int(st.get("latency0-1", 0)),
                "1_10": int(st.get("latency1-10", 0)),
                "10_50": int(st.get("latency10-50", 0)),
                "50_100": int(st.get("latency50-100", 0)),
                "100p": int(st.get("latency100-1000", 0)) + int(st.get("latency-slow", 0)),
            }
            for s in srv.get("servers", []):
                upstream_states.append(
                    {
                        "name": s.get("name", ""),
                        "address": s.get("address", ""),
                        "state": s.get("state", "unknown"),
                        "queries": int(s.get("queries", 0)),
                        "drops": int(s.get("drops", 0)),
                        "latency_ms": round(float(s.get("latency", 0.0)) / 1000.0, 2),
                        "pools": s.get("pools", []),
                    }
                )
        elif ub:
            total_queries = ub.get("queries", 0)
            cache_hits = ub.get("cache_hits", 0)
            cache_misses = ub.get("cache_misses", 0)
            avg_latency_ms = ub.get("recursion_avg_ms", 0.0)

        if self._prev_queries is not None and self._prev_ts is not None:
            dt = max(0.2, now - self._prev_ts)
            dq = max(0, total_queries - self._prev_queries)
            qps = round(dq / dt, 2)
        self._prev_queries = total_queries
        self._prev_ts = now

        denom = cache_hits + cache_misses
        cache_hit_rate = round((cache_hits / denom) * 100.0, 1) if denom > 0 else 0.0

        console_data = self._fetch_dnsdist_console() if (dd is not None and include_console) else {
            "queries": [],
            "top_domains": [],
            "top_clients": [],
        }
        recent_queries = console_data["queries"] or list(self.manual_queries)

        point = {
            "time": ts_label,
            "qps": qps,
            "latency_ms": avg_latency_ms,
            "cache_hit_rate": cache_hit_rate,
            "blocked": blocked,
            "queries": total_queries,
        }
        self.history.append(point)

        return {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "time_label": ts_label,
            "stack": stack,
            "system": sys_metrics,
            "dns": {
                "running": stack["overall_running"],
                "qps": qps,
                "total_queries": total_queries,
                "cache_hits": cache_hits,
                "cache_misses": cache_misses,
                "cache_hit_rate": cache_hit_rate,
                "blocked": blocked,
                "avg_latency_ms": avg_latency_ms,
                "latency_buckets": latency_buckets,
                "unbound": ub,
                "upstream_states": upstream_states,
            },
            "recent_queries": recent_queries[:60],
            "top_domains": console_data["top_domains"],
            "top_clients": console_data["top_clients"],
            "history": list(self.history),
        }
