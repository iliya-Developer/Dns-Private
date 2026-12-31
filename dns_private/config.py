"""Persistent configuration store, validation, and gaming presets for Dns-Private."""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_DIR = Path(os.environ.get("DNS_PRIVATE_DIR", "/etc/dns-private"))
DEFAULT_CONFIG_PATH = DEFAULT_CONFIG_DIR / "config.json"

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$"
)
_LOCAL_LABEL_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)

DEFAULT_UPSTREAMS: list[dict[str, Any]] = [
    {
        "id": "google-1",
        "name": "Google Primary (ECS)",
        "address": "8.8.8.8",
        "port": 53,
        "doh_url": "https://dns.google/dns-query",
        "pool": "fast",
        "category": "global",
        "ecs": True,
        "enabled": True,
    },
    {
        "id": "google-2",
        "name": "Google Secondary (ECS)",
        "address": "8.8.4.4",
        "port": 53,
        "doh_url": "https://8.8.4.4/dns-query",
        "pool": "fast",
        "category": "global",
        "ecs": True,
        "enabled": True,
    },
    {
        "id": "cloudflare-1",
        "name": "Cloudflare Primary",
        "address": "1.1.1.1",
        "port": 53,
        "doh_url": "https://cloudflare-dns.com/dns-query",
        "pool": "privacy",
        "category": "global",
        "ecs": False,
        "enabled": True,
    },
    {
        "id": "cloudflare-2",
        "name": "Cloudflare Secondary",
        "address": "1.0.0.1",
        "port": 53,
        "doh_url": "https://1.0.0.1/dns-query",
        "pool": "privacy",
        "category": "global",
        "ecs": False,
        "enabled": True,
    },
    {
        "id": "quad9",
        "name": "Quad9 Security",
        "address": "9.9.9.9",
        "port": 53,
        "doh_url": "https://dns.quad9.net/dns-query",
        "pool": "privacy",
        "category": "privacy",
        "ecs": False,
        "enabled": True,
    },
    {
        "id": "controld",
        "name": "ControlD Unfiltered",
        "address": "76.76.2.0",
        "port": 53,
        "doh_url": "https://freedns.controld.com/p0",
        "pool": "gaming",
        "category": "gaming",
        "ecs": False,
        "enabled": False,
    },
    {
        "id": "adguard",
        "name": "AdGuard DNS",
        "address": "94.140.14.14",
        "port": 53,
        "doh_url": "https://dns.adguard-dns.com/dns-query",
        "pool": "privacy",
        "category": "adblock",
        "ecs": False,
        "enabled": False,
    },
    {
        "id": "shecan-1",
        "name": "Shecan Primary",
        "address": "178.22.122.100",
        "port": 53,
        "doh_url": "https://free.shecan.ir/dns-query",
        "pool": "anti-sanction",
        "category": "anti-sanction",
        "ecs": False,
        "enabled": False,
    },
    {
        "id": "shecan-2",
        "name": "Shecan Secondary",
        "address": "185.51.200.2",
        "port": 53,
        "doh_url": "",
        "pool": "anti-sanction",
        "category": "anti-sanction",
        "ecs": False,
        "enabled": False,
    },
    {
        "id": "electro-1",
        "name": "Electro Primary",
        "address": "78.157.42.100",
        "port": 53,
        "doh_url": "",
        "pool": "anti-sanction",
        "category": "anti-sanction",
        "ecs": False,
        "enabled": False,
    },
    {
        "id": "radar-game",
        "name": "Radar Game",
        "address": "10.202.10.10",
        "port": 53,
        "doh_url": "",
        "pool": "anti-sanction",
        "category": "gaming",
        "ecs": False,
        "enabled": False,
    },
]

DEFAULT_GAME_PACKS: list[dict[str, Any]] = [
    {
        "id": "riot",
        "name": "Riot Games / Valorant / LoL",
        "domains": [
            "riotgames.com",
            "pvp.net",
            "riotcdn.net",
            "playvalorant.com",
            "leagueoflegends.com",
            "rgpub.io",
        ],
        "enabled": True,
        "target_pool": "fast",
        "override_ip": "",
    },
    {
        "id": "activision",
        "name": "Activision / Call of Duty / Battle.net",
        "domains": [
            "activision.com",
            "callofduty.com",
            "codmwest.com",
            "demonware.net",
            "blizzard.com",
            "battle.net",
        ],
        "enabled": True,
        "target_pool": "fast",
        "override_ip": "",
    },
    {
        "id": "codm_tencent",
        "name": "CODM / PUBG Mobile / Tencent & Garena SDKs",
        "domains": [
            "itopsdk.com",
            "wetest.net",
            "listdl.com",
            "myqcloud.com",
            "qcloudcdn.com",
            "proximabeta.com",
            "intlgame.com",
            "gcloudsdk.com",
            "igamecj.com",
            "garena.com",
            "tencent.com",
            "pubgmobile.com",
            "cloudfront.net",
            "unity3d.com",
        ],
        "enabled": True,
        "target_pool": "fast",
        "override_ip": "",
    },
    {
        "id": "epic",
        "name": "Epic Games / Fortnite",
        "domains": [
            "epicgames.com",
            "unrealengine.com",
            "ol.epicgames.com",
            "easyanticheat.net",
        ],
        "enabled": True,
        "target_pool": "fast",
        "override_ip": "",
    },
    {
        "id": "steam",
        "name": "Steam / Valve / CS2",
        "domains": [
            "steampowered.com",
            "steamcommunity.com",
            "steamstatic.com",
            "steamcontent.com",
            "valvesoftware.com",
        ],
        "enabled": True,
        "target_pool": "fast",
        "override_ip": "",
    },
    {
        "id": "psn",
        "name": "PlayStation Network",
        "domains": [
            "playstation.com",
            "playstation.net",
            "sonyentertainmentnetwork.com",
        ],
        "enabled": False,
        "target_pool": "fast",
        "override_ip": "",
    },
    {
        "id": "xbox",
        "name": "Xbox Live",
        "domains": [
            "xboxlive.com",
            "xbox.com",
            "msgamestudios.com",
        ],
        "enabled": False,
        "target_pool": "fast",
        "override_ip": "",
    },
    {
        "id": "ea",
        "name": "EA / Apex Legends / FC",
        "domains": [
            "ea.com",
            "origin.com",
            "tnt-ea.com",
        ],
        "enabled": False,
        "target_pool": "fast",
        "override_ip": "",
    },
    {
        "id": "discord",
        "name": "Discord Voice & Gateway",
        "domains": [
            "discord.com",
            "discord.gg",
            "discordapp.com",
            "discord.media",
            "discordstatus.com",
        ],
        "enabled": True,
        "target_pool": "fast",
        "override_ip": "",
    },
    {
        "id": "supercell",
        "name": "Supercell Mobile",
        "domains": [
            "supercell.com",
            "clashroyale.com",
            "brawlstars.com",
            "clashofclans.com",
        ],
        "enabled": False,
        "target_pool": "fast",
        "override_ip": "",
    },
]

GAMING_PROFILES: dict[str, dict[str, Any]] = {
    "competitive": {
        "label": "Competitive Gaming",
        "block_ipv6_aaaa": True,
        "prefetch": True,
        "serve_expired": True,
        "edns_buffer_size": 1232,
        "routing_policy": "leastOutstanding",
        "kernel_tuning": True,
    },
    "balanced": {
        "label": "Balanced Low-Latency",
        "block_ipv6_aaaa": False,
        "prefetch": True,
        "serve_expired": True,
        "edns_buffer_size": 1232,
        "routing_policy": "leastOutstanding",
        "kernel_tuning": True,
    },
    "anti-sanction": {
        "label": "Anti-Sanction Split-DNS",
        "block_ipv6_aaaa": True,
        "prefetch": True,
        "serve_expired": True,
        "edns_buffer_size": 1232,
        "routing_policy": "firstAvailable",
        "kernel_tuning": True,
    },
}


def validate_domain(domain: str, allow_single_label: bool = False) -> str:
    """Validate and normalize a DNS domain or hostname."""
    cleaned = (domain or "").strip().rstrip(".").lower()
    if not cleaned:
        raise ValueError("Domain cannot be empty")
    pattern = _LOCAL_LABEL_RE if allow_single_label else _DOMAIN_RE
    if not pattern.match(cleaned):
        raise ValueError(f"Invalid domain name: {domain!r}")
    return cleaned


def validate_ip(value: str) -> str:
    """Validate an IPv4 or IPv6 address."""
    cleaned = (value or "").strip()
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {value!r}") from exc


def validate_ip_or_cidr(value: str) -> str:
    """Validate an IP address or CIDR subnet and return canonical CIDR notation."""
    cleaned = (value or "").strip()
    try:
        net = ipaddress.ip_network(cleaned, strict=False)
        return str(net)
    except ValueError as exc:
        raise ValueError(f"Invalid IP or CIDR: {value!r}") from exc


def validate_port(port: int | str) -> int:
    """Validate a TCP/UDP port number."""
    try:
        num = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid port: {port!r}") from exc
    if not 1 <= num <= 65535:
        raise ValueError(f"Port out of range (1-65535): {num}")
    return num


def hash_password(password: str, iterations: int = 200_000) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256."""
    if not password or len(password) < 4:
        raise ValueError("Password must be at least 4 characters")
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations
    ).hex()
    return f"pbkdf2_sha256${iterations}${salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2 hash."""
    try:
        algo, iter_str, salt, expected = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations
        ).hex()
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def generate_dnsdist_console_key() -> str:
    """Generate a valid 32-byte base64 key for dnsdist controlSocket."""
    return base64.b64encode(os.urandom(32)).decode("ascii")


def build_default_config(initial_password: str | None = None) -> dict[str, Any]:
    """Create a fresh default configuration dictionary with secure random secrets."""
    raw_password = initial_password or secrets.token_urlsafe(12)
    return {
        "version": 2,
        "domain": "",
        "server_ip": "",
        "dns_port": 53,
        "unbound_port": 5335,
        "unbound_control_port": 8953,
        "dot_port": 853,
        "doh_port": 443,
        "doh_enabled": True,
        "dot_enabled": True,
        "doh_secret_path": secrets.token_urlsafe(16),
        "require_doh_secret": True,
        "tls_mode": "self-signed",
        "tls_cert_path": "/etc/dns-private/certs/fullchain.pem",
        "tls_key_path": "/etc/dns-private/certs/privkey.pem",
        "dnsdist_web_port": 8083,
        "dnsdist_web_password": secrets.token_urlsafe(16),
        "dnsdist_api_key": secrets.token_urlsafe(24),
        "dnsdist_console_port": 5199,
        "dnsdist_console_key": generate_dnsdist_console_key(),
        "panel": {
            "host": "0.0.0.0",
            "port": 8080,
            "username": "admin",
            "password_hash": hash_password(raw_password),
            "initial_password_hint": raw_password if initial_password is None else "",
            "session_secret": secrets.token_hex(32),
            "api_token": secrets.token_urlsafe(24),
            "language": "en",
        },
        "gaming": {
            "profile": "competitive",
            "block_ipv6_aaaa": True,
            "block_https_svcb": True,
            "refuse_chaos": True,
            "truncate_udp_txt": True,
            "prefetch": True,
            "serve_expired": True,
            "qname_minimisation": False,
            "ecs_enabled": True,
            "ecs_prefix_v4": 24,
            "ecs_prefix_v6": 56,
            "edns_buffer_size": 1232,
            "packet_cache_size": 100000,
            # Keep dnsdist newPacketCache minTTL at 0: dnsdist drops answers with TTL < minTTL
            # instead of flooring them. Use packet_cache_ttl_floor to clamp A/CNAME TTLs safely.
            "packet_cache_min_ttl": 0,
            "packet_cache_ttl_floor": 120,
            "packet_cache_stale_ttl": 3600,
            "routing_policy": "leastOutstanding",
            "drop_any": True,
            "drop_root_qname": True,
            "max_qps_per_ip": 80,
            "dyn_block_qps": 160,
            "kernel_tuning": True,
            "use_unbound_cache": True,
            "route_default_to_fast": True,
        },
        "whitelist": ["127.0.0.1/32"],
        "ddns_clients": [],
        "upstreams": copy.deepcopy(DEFAULT_UPSTREAMS),
        "game_packs": copy.deepcopy(DEFAULT_GAME_PACKS),
        "custom_routes": [],
        "local_records": [],
        "last_benchmark": {"timestamp": "", "results": []},
    }


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


class ConfigStore:
    """Thread-safe atomic JSON configuration manager."""

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path else DEFAULT_CONFIG_PATH

    def exists(self) -> bool:
        return self.path.exists()

    def load(self) -> dict[str, Any]:
        if not self.path.exists():
            cfg = build_default_config()
            self.save(cfg)
            return cfg
        with self.path.open("r", encoding="utf-8") as fh:
            raw = json.load(fh)
        defaults = build_default_config()
        # Preserve existing secrets rather than regenerating defaults unnecessarily
        merged = _deep_merge(defaults, raw)
        return merged

    def save(self, config: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.path.with_suffix(".tmp")
        with tmp_path.open("w", encoding="utf-8") as fh:
            json.dump(config, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, self.path)
