"""Dynamic DNS (DDNS) hostname resolver for automatic client IP whitelist updates."""

from __future__ import annotations

import ipaddress
import socket
from datetime import datetime, timezone
from typing import Any

from dns_private.config import validate_domain


def resolve_hostname_ipv4(hostname: str) -> str:
    """Resolve a DDNS hostname to its current IPv4 address."""
    clean = validate_domain(hostname)
    infos = socket.getaddrinfo(clean, None, socket.AF_INET, socket.SOCK_DGRAM)
    for info in infos:
        ip = str(info[4][0])
        ipaddress.IPv4Address(ip)
        return ip
    raise ValueError(f"No IPv4 A record found for {clean}")


def sync_ddns_clients(config: dict[str, Any]) -> dict[str, Any]:
    """Resolve all enabled DDNS hostnames and report whether any IP changed."""
    clients = config.get("ddns_clients", [])
    changed = False
    results: list[dict[str, Any]] = []
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    for client in clients:
        if not client.get("enabled", True):
            continue
        hostname = client.get("hostname", "")
        prev_ip = client.get("resolved_ip", "")
        try:
            new_ip = resolve_hostname_ipv4(hostname)
            if new_ip != prev_ip:
                client["resolved_ip"] = new_ip
                changed = True
            client["last_sync"] = now_iso
            client["last_error"] = ""
            results.append(
                {
                    "id": client.get("id", hostname),
                    "hostname": hostname,
                    "ip": new_ip,
                    "changed": new_ip != prev_ip,
                    "ok": True,
                }
            )
        except Exception as exc:
            client["last_sync"] = now_iso
            client["last_error"] = str(exc)
            results.append(
                {
                    "id": client.get("id", hostname),
                    "hostname": hostname,
                    "ip": prev_ip,
                    "changed": False,
                    "ok": False,
                    "error": str(exc),
                }
            )

    return {"changed": changed, "results": results, "timestamp": now_iso}
