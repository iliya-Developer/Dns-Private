"""FastAPI backend for Dns-Private live web control panel."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import secrets
import shutil
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from dns_private import __version__
from dns_private.benchmark import benchmark_upstreams, probe_udp_dns
from dns_private.client_profiles import (
    build_endpoints,
    generate_apple_mobileconfig,
    generate_client_guides,
    generate_windows_ps1,
)
from dns_private.config import (
    GAMING_PROFILES,
    ConfigStore,
    hash_password,
    validate_domain,
    validate_ip,
    validate_ip_or_cidr,
    validate_port,
    verify_password,
)
from dns_private.ddns import resolve_hostname_ipv4, sync_ddns_clients
from dns_private.engine import (
    apply_configs,
    install_stack,
    render_dnsdist_config,
    render_unbound_config,
    validate_rendered_configs,
)
from dns_private.system import (
    apply_kernel_tuning,
    check_service_status,
    get_server_info,
    is_root,
    run_cmd,
    sync_firewall_rules,
)
from dns_private.telemetry import TelemetryCollector

STATIC_DIR = Path(__file__).resolve().parent / "static"
SESSION_COOKIE = "dns_private_session"
SESSION_TTL_SECONDS = 86400 * 7


class LoginRequest(BaseModel):
    username: str
    password: str


class UpstreamCreate(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    address: str
    port: int = 53
    pool: str = "fast"
    category: str = "custom"
    doh_url: str = ""
    enabled: bool = True


class UpstreamPatch(BaseModel):
    enabled: bool | None = None
    pool: str | None = None
    name: str | None = None


class BenchmarkRequest(BaseModel):
    rounds: int = Field(default=3, ge=1, le=10)
    domains: list[str] | None = None


class GamePackPatch(BaseModel):
    enabled: bool | None = None
    target_pool: str | None = None
    override_ip: str | None = None


class CustomRouteCreate(BaseModel):
    domain: str
    action: str = "pool"
    target: str = "fast"
    enabled: bool = True


class LocalRecordCreate(BaseModel):
    name: str
    rtype: str = "A"
    value: str
    ttl: int = Field(default=300, ge=10, le=86400)
    enabled: bool = True


class GamingSettingsPatch(BaseModel):
    profile: str | None = None
    block_ipv6_aaaa: bool | None = None
    block_https_svcb: bool | None = None
    refuse_chaos: bool | None = None
    truncate_udp_txt: bool | None = None
    prefetch: bool | None = None
    serve_expired: bool | None = None
    edns_buffer_size: int | None = None
    packet_cache_size: int | None = None
    packet_cache_ttl_floor: int | None = None
    routing_policy: str | None = None
    drop_any: bool | None = None
    max_qps_per_ip: int | None = None
    dyn_block_qps: int | None = None
    kernel_tuning: bool | None = None
    use_unbound_cache: bool | None = None
    route_default_to_fast: bool | None = None


class WhitelistAdd(BaseModel):
    cidr: str


class DdnsAdd(BaseModel):
    hostname: str
    label: str = ""


class DnsTestRequest(BaseModel):
    domain: str = "riotgames.com"
    qtype: str = "A"
    target: str = "local"


class SettingsPatch(BaseModel):
    domain: str | None = None
    server_ip: str | None = None
    dns_port: int | None = None
    dot_port: int | None = None
    doh_port: int | None = None
    doh_enabled: bool | None = None
    dot_enabled: bool | None = None
    require_doh_secret: bool | None = None
    language: str | None = None
    new_password: str | None = None


def _sign_session(username: str, secret: str, ttl: int = SESSION_TTL_SECONDS) -> str:
    exp = int(time.time()) + ttl
    payload = base64.urlsafe_b64encode(f"{username}:{exp}".encode("utf-8")).decode("ascii")
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _verify_session(token: str, secret: str) -> str | None:
    try:
        payload, sig = token.split(".", 1)
        expected = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        decoded = base64.urlsafe_b64decode(payload.encode("ascii")).decode("utf-8")
        username, exp_str = decoded.split(":", 1)
        if int(exp_str) < int(time.time()):
            return None
        return username
    except Exception:
        return None


def _extract_client_ip(request: Request) -> str:
    for header in ("cf-connecting-ip", "x-real-ip", "x-forwarded-for"):
        val = request.headers.get(header, "").strip()
        if val:
            first = val.split(",")[0].strip()
            try:
                return validate_ip(first)
            except ValueError:
                continue
    if request.client and request.client.host:
        return request.client.host
    return "127.0.0.1"


def _sanitize_config_for_ui(cfg: dict[str, Any]) -> dict[str, Any]:
    """Return config safe for frontend consumption (strips password hashes and internal keys)."""
    return {
        "version": cfg.get("version", 2),
        "domain": cfg.get("domain", ""),
        "server_ip": cfg.get("server_ip", ""),
        "dns_port": cfg.get("dns_port", 53),
        "dot_port": cfg.get("dot_port", 853),
        "doh_port": cfg.get("doh_port", 443),
        "doh_enabled": cfg.get("doh_enabled", True),
        "dot_enabled": cfg.get("dot_enabled", True),
        "doh_secret_path": cfg.get("doh_secret_path", ""),
        "require_doh_secret": cfg.get("require_doh_secret", True),
        "tls_mode": cfg.get("tls_mode", "self-signed"),
        "panel": {
            "host": cfg.get("panel", {}).get("host", "0.0.0.0"),
            "port": cfg.get("panel", {}).get("port", 8080),
            "username": cfg.get("panel", {}).get("username", "admin"),
            "language": cfg.get("panel", {}).get("language", "en"),
        },
        "gaming": cfg.get("gaming", {}),
        "whitelist": cfg.get("whitelist", []),
        "ddns_clients": cfg.get("ddns_clients", []),
        "upstreams": cfg.get("upstreams", []),
        "game_packs": cfg.get("game_packs", []),
        "custom_routes": cfg.get("custom_routes", []),
        "local_records": cfg.get("local_records", []),
        "last_benchmark": cfg.get("last_benchmark", {"timestamp": "", "results": []}),
    }


def _try_apply_live(cfg: dict[str, Any]) -> dict[str, Any]:
    """Apply configs to live services when running as root with DNS binaries installed."""
    if not is_root():
        return {"applied": False, "reason": "saved-only (non-root)"}
    if not (shutil.which("dnsdist") or shutil.which("unbound")):
        return {"applied": False, "reason": "saved-only (dns stack not installed)"}
    dd_active = check_service_status("dnsdist")["active"]
    ub_active = check_service_status("unbound")["active"]
    if not (dd_active or ub_active):
        return {"applied": False, "reason": "saved-only (services inactive)"}
    try:
        res = apply_configs(cfg, restart=True)
        sync_firewall_rules(cfg)
        return {"applied": True, "restarted": res["restarted"]}
    except Exception as exc:
        return {"applied": False, "reason": str(exc)}


def create_app(
    config_path: Path | str | None = None,
    enable_background_tasks: bool = True,
) -> FastAPI:
    """Create and configure the FastAPI web panel application."""
    store = ConfigStore(config_path)
    telemetry = TelemetryCollector(max_history=60)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        stop_event = asyncio.Event()
        ddns_task = None

        async def _ddns_loop() -> None:
            while not stop_event.is_set():
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=300)
                except asyncio.TimeoutError:
                    try:
                        cfg = store.load()
                        if cfg.get("ddns_clients"):
                            res = sync_ddns_clients(cfg)
                            if res["changed"]:
                                store.save(cfg)
                                _try_apply_live(cfg)
                    except Exception:
                        pass

        if enable_background_tasks:
            ddns_task = asyncio.create_task(_ddns_loop())
        try:
            yield
        finally:
            stop_event.set()
            if ddns_task is not None:
                ddns_task.cancel()

    app = FastAPI(title="Dns-Private Control Panel", version=__version__, lifespan=lifespan)
    app.state.store = store
    app.state.telemetry = telemetry

    def require_auth(request: Request) -> str:
        cfg = store.load()
        panel = cfg.get("panel", {})
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
            expected = str(panel.get("api_token", ""))
            if expected and hmac.compare_digest(token, expected):
                return str(panel.get("username", "admin"))

        cookie_val = request.cookies.get(SESSION_COOKIE, "")
        if cookie_val:
            user = _verify_session(cookie_val, str(panel.get("session_secret", "")))
            if user:
                return user

        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {"ok": True, "version": __version__}

    @app.post("/api/auth/login")
    async def login(body: LoginRequest, response: Response) -> dict[str, Any]:
        cfg = store.load()
        panel = cfg.get("panel", {})
        expected_user = str(panel.get("username", "admin"))
        if not hmac.compare_digest(body.username.strip(), expected_user) or not verify_password(
            body.password, str(panel.get("password_hash", ""))
        ):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

        token = _sign_session(expected_user, str(panel.get("session_secret", "")))
        response.set_cookie(
            key=SESSION_COOKIE,
            value=token,
            httponly=True,
            samesite="lax",
            max_age=SESSION_TTL_SECONDS,
        )
        return {"ok": True, "username": expected_user, "language": panel.get("language", "en")}

    @app.post("/api/auth/logout")
    async def logout(response: Response) -> dict[str, Any]:
        response.delete_cookie(SESSION_COOKIE)
        return {"ok": True}

    @app.get("/api/auth/me")
    async def auth_me(request: Request) -> dict[str, Any]:
        cfg = store.load()
        panel = cfg.get("panel", {})
        client_ip = _extract_client_ip(request)
        try:
            user = require_auth(request)
            return {
                "authenticated": True,
                "username": user,
                "language": panel.get("language", "en"),
                "client_ip": client_ip,
                "version": __version__,
            }
        except HTTPException:
            return {
                "authenticated": False,
                "username": "",
                "language": panel.get("language", "en"),
                "client_ip": client_ip,
                "version": __version__,
            }

    @app.get("/api/overview")
    async def overview(request: Request, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        if not cfg.get("server_ip"):
            try:
                info = get_server_info()
                cfg["server_ip"] = info["ip"]
                store.save(cfg)
            except Exception:
                info = {"ip": "127.0.0.1", "country": "Unknown", "isp": "Unknown", "os": "Linux", "cpu_cores": 1}
        else:
            info = get_server_info()

        snap = telemetry.collect_snapshot(cfg, include_console=True)
        return {
            "version": __version__,
            "server": info,
            "client_ip": _extract_client_ip(request),
            "endpoints": build_endpoints(cfg),
            "config": _sanitize_config_for_ui(cfg),
            "telemetry": snap,
        }

    @app.get("/api/stream")
    async def stream(request: Request, _user: str = Depends(require_auth)) -> StreamingResponse:
        async def event_generator():
            tick = 0
            while True:
                if await request.is_disconnected():
                    break
                cfg = store.load()
                # Query console ringbuffer every 2nd tick to keep overhead minimal
                snap = telemetry.collect_snapshot(cfg, include_console=(tick % 2 == 0))
                payload = json.dumps(snap, ensure_ascii=False)
                yield f"event: telemetry\ndata: {payload}\n\n"
                tick += 1
                await asyncio.sleep(1.5)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/api/upstreams")
    async def get_upstreams(_user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        return {
            "upstreams": cfg.get("upstreams", []),
            "last_benchmark": cfg.get("last_benchmark", {"timestamp": "", "results": []}),
            "routing_policy": cfg.get("gaming", {}).get("routing_policy", "leastOutstanding"),
        }

    @app.post("/api/upstreams")
    async def add_upstream(body: UpstreamCreate, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        try:
            addr = validate_ip(body.address)
            port = validate_port(body.port)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        uid = f"custom-{secrets.token_hex(4)}"
        item = {
            "id": uid,
            "name": body.name.strip(),
            "address": addr,
            "port": port,
            "doh_url": body.doh_url.strip(),
            "pool": body.pool.strip() or "fast",
            "category": body.category.strip() or "custom",
            "enabled": body.enabled,
        }
        cfg["upstreams"].append(item)
        store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "upstream": item, "apply": apply_res}

    @app.patch("/api/upstreams/{uid}")
    async def patch_upstream(uid: str, body: UpstreamPatch, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        target = next((u for u in cfg["upstreams"] if u["id"] == uid), None)
        if target is None:
            raise HTTPException(status_code=404, detail="Upstream not found")
        if body.enabled is not None:
            target["enabled"] = body.enabled
        if body.pool is not None:
            target["pool"] = body.pool.strip() or "fast"
        if body.name is not None:
            target["name"] = body.name.strip()
        store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "upstream": target, "apply": apply_res}

    @app.delete("/api/upstreams/{uid}")
    async def delete_upstream(uid: str, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        before = len(cfg["upstreams"])
        cfg["upstreams"] = [u for u in cfg["upstreams"] if u["id"] != uid]
        if len(cfg["upstreams"]) == before:
            raise HTTPException(status_code=404, detail="Upstream not found")
        store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "apply": apply_res}

    @app.post("/api/benchmark")
    async def run_benchmark(body: BenchmarkRequest, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        results = await benchmark_upstreams(
            cfg.get("upstreams", []),
            domains=body.domains,
            rounds=body.rounds,
            timeout=2.0,
        )
        from datetime import datetime, timezone

        bench = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "results": results,
        }
        cfg["last_benchmark"] = bench
        store.save(cfg)
        return {"ok": True, "benchmark": bench}

    @app.post("/api/upstreams/apply-fastest")
    async def apply_fastest(_user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        results = cfg.get("last_benchmark", {}).get("results", [])
        if not results:
            results = await benchmark_upstreams(cfg.get("upstreams", []), rounds=2, timeout=2.0)
        reachable_ids = [r["id"] for r in results if r.get("reachable")][:3]
        if not reachable_ids:
            raise HTTPException(status_code=400, detail="No reachable upstreams found")
        for u in cfg["upstreams"]:
            if u["id"] in reachable_ids:
                u["enabled"] = True
                u["pool"] = "fast"
            elif u.get("pool") == "fast":
                u["enabled"] = False
        store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "selected": reachable_ids, "apply": apply_res}

    @app.get("/api/routing")
    async def get_routing(_user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        return {
            "gaming": cfg.get("gaming", {}),
            "profiles": GAMING_PROFILES,
            "game_packs": cfg.get("game_packs", []),
            "custom_routes": cfg.get("custom_routes", []),
            "local_records": cfg.get("local_records", []),
        }

    @app.patch("/api/routing/packs/{pack_id}")
    async def patch_game_pack(pack_id: str, body: GamePackPatch, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        pack = next((p for p in cfg["game_packs"] if p["id"] == pack_id), None)
        if pack is None:
            raise HTTPException(status_code=404, detail="Game pack not found")
        if body.enabled is not None:
            pack["enabled"] = body.enabled
        if body.target_pool is not None:
            pack["target_pool"] = body.target_pool.strip() or "fast"
        if body.override_ip is not None:
            val = body.override_ip.strip()
            if val:
                try:
                    val = validate_ip(val)
                except ValueError as exc:
                    raise HTTPException(status_code=400, detail=str(exc)) from exc
            pack["override_ip"] = val
        store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "pack": pack, "apply": apply_res}

    @app.post("/api/routing/custom")
    async def add_custom_route(body: CustomRouteCreate, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        try:
            dom = validate_domain(body.domain)
            action = body.action.strip().lower()
            if action not in ("pool", "spoof", "block"):
                raise ValueError("Action must be pool, spoof, or block")
            target = body.target.strip()
            if action == "spoof":
                target = validate_ip(target)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        item = {
            "id": f"route-{secrets.token_hex(4)}",
            "domain": dom,
            "action": action,
            "target": target,
            "enabled": body.enabled,
        }
        cfg["custom_routes"].append(item)
        store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "route": item, "apply": apply_res}

    @app.delete("/api/routing/custom/{rid}")
    async def delete_custom_route(rid: str, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        before = len(cfg["custom_routes"])
        cfg["custom_routes"] = [r for r in cfg["custom_routes"] if r["id"] != rid]
        if len(cfg["custom_routes"]) == before:
            raise HTTPException(status_code=404, detail="Route not found")
        store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "apply": apply_res}

    @app.post("/api/routing/records")
    async def add_local_record(body: LocalRecordCreate, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        try:
            name = validate_domain(body.name, allow_single_label=True)
            rtype = body.rtype.strip().upper()
            if rtype not in ("A", "AAAA", "CNAME", "TXT"):
                raise ValueError("Record type must be A, AAAA, CNAME, or TXT")
            val = body.value.strip()
            if rtype in ("A", "AAAA"):
                val = validate_ip(val)
            elif rtype == "CNAME":
                val = validate_domain(val)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        item = {
            "id": f"rec-{secrets.token_hex(4)}",
            "name": name,
            "rtype": rtype,
            "value": val,
            "ttl": body.ttl,
            "enabled": body.enabled,
        }
        cfg["local_records"].append(item)
        store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "record": item, "apply": apply_res}

    @app.delete("/api/routing/records/{rid}")
    async def delete_local_record(rid: str, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        before = len(cfg["local_records"])
        cfg["local_records"] = [r for r in cfg["local_records"] if r["id"] != rid]
        if len(cfg["local_records"]) == before:
            raise HTTPException(status_code=404, detail="Record not found")
        store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "apply": apply_res}

    @app.patch("/api/routing/gaming")
    async def patch_gaming(body: GamingSettingsPatch, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        gaming = cfg["gaming"]
        if body.profile and body.profile in GAMING_PROFILES:
            preset = GAMING_PROFILES[body.profile]
            gaming["profile"] = body.profile
            for k in ("block_ipv6_aaaa", "prefetch", "serve_expired", "edns_buffer_size", "routing_policy", "kernel_tuning"):
                gaming[k] = preset[k]

        for field in (
            "block_ipv6_aaaa",
            "block_https_svcb",
            "refuse_chaos",
            "truncate_udp_txt",
            "prefetch",
            "serve_expired",
            "edns_buffer_size",
            "packet_cache_size",
            "packet_cache_ttl_floor",
            "routing_policy",
            "drop_any",
            "max_qps_per_ip",
            "dyn_block_qps",
            "kernel_tuning",
            "use_unbound_cache",
            "route_default_to_fast",
        ):
            val = getattr(body, field)
            if val is not None:
                gaming[field] = val

        store.save(cfg)
        if is_root() and body.kernel_tuning is not None:
            apply_kernel_tuning(bool(gaming["kernel_tuning"]))
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "gaming": gaming, "apply": apply_res}

    @app.get("/api/access")
    async def get_access(request: Request, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        return {
            "whitelist": cfg.get("whitelist", []),
            "ddns_clients": cfg.get("ddns_clients", []),
            "client_ip": _extract_client_ip(request),
            "gaming": {
                "drop_any": cfg.get("gaming", {}).get("drop_any", True),
                "max_qps_per_ip": cfg.get("gaming", {}).get("max_qps_per_ip", 150),
                "dyn_block_qps": cfg.get("gaming", {}).get("dyn_block_qps", 300),
            },
        }

    @app.post("/api/access/whitelist")
    async def add_whitelist(body: WhitelistAdd, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        try:
            cidr = validate_ip_or_cidr(body.cidr)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if cidr not in cfg["whitelist"]:
            cfg["whitelist"].append(cidr)
            store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "whitelist": cfg["whitelist"], "apply": apply_res}

    @app.delete("/api/access/whitelist")
    async def remove_whitelist(cidr: str = Query(...), _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        try:
            norm = validate_ip_or_cidr(cidr)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if norm == "127.0.0.1/32":
            raise HTTPException(status_code=400, detail="Cannot remove loopback 127.0.0.1/32")
        cfg["whitelist"] = [c for c in cfg["whitelist"] if c != norm]
        store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "whitelist": cfg["whitelist"], "apply": apply_res}

    @app.post("/api/access/ddns")
    async def add_ddns(body: DdnsAdd, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        try:
            host = validate_domain(body.hostname)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        resolved_ip = ""
        err = ""
        try:
            resolved_ip = resolve_hostname_ipv4(host)
        except Exception as exc:
            err = str(exc)

        item = {
            "id": f"ddns-{secrets.token_hex(4)}",
            "hostname": host,
            "label": body.label.strip() or host,
            "resolved_ip": resolved_ip,
            "last_sync": "",
            "last_error": err,
            "enabled": True,
        }
        cfg["ddns_clients"].append(item)
        store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "client": item, "apply": apply_res}

    @app.delete("/api/access/ddns/{cid}")
    async def delete_ddns(cid: str, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        before = len(cfg["ddns_clients"])
        cfg["ddns_clients"] = [c for c in cfg["ddns_clients"] if c["id"] != cid]
        if len(cfg["ddns_clients"]) == before:
            raise HTTPException(status_code=404, detail="DDNS client not found")
        store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "apply": apply_res}

    @app.post("/api/access/ddns/sync")
    async def sync_ddns(_user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        res = sync_ddns_clients(cfg)
        store.save(cfg)
        apply_res = _try_apply_live(cfg) if res["changed"] else {"applied": False, "reason": "no-ip-change"}
        return {"ok": True, "sync": res, "apply": apply_res}

    @app.get("/api/clients")
    async def get_clients(_user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        return generate_client_guides(cfg)

    @app.post("/api/clients/rotate-secret")
    async def rotate_doh_secret(_user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        cfg["doh_secret_path"] = secrets.token_urlsafe(16)
        store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "endpoints": build_endpoints(cfg), "apply": apply_res}

    @app.get("/api/clients/mobileconfig")
    async def download_mobileconfig(
        mode: str = Query(default="doh"),
        _user: str = Depends(require_auth),
    ) -> Response:
        cfg = store.load()
        xml_body = generate_apple_mobileconfig(cfg, mode="dot" if mode == "dot" else "doh")
        return Response(
            content=xml_body,
            media_type="application/x-apple-aspen-config",
            headers={"Content-Disposition": f'attachment; filename="dns-private-{mode}.mobileconfig"'},
        )

    @app.get("/api/clients/windows.ps1")
    async def download_windows_ps1(_user: str = Depends(require_auth)) -> PlainTextResponse:
        cfg = store.load()
        script = generate_windows_ps1(cfg)
        return PlainTextResponse(
            content=script,
            headers={"Content-Disposition": 'attachment; filename="dns-private-setup.ps1"'},
        )

    @app.post("/api/tools/dns-test")
    async def dns_test(body: DnsTestRequest, request: Request, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        try:
            dom = validate_domain(body.domain, allow_single_label=True)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        qtype = body.qtype.strip().upper()
        if qtype not in ("A", "AAAA", "CNAME", "TXT", "NS", "MX"):
            raise HTTPException(status_code=400, detail="Unsupported record type")

        if body.target == "local":
            dd_active = check_service_status("dnsdist")["active"]
            ub_active = check_service_status("unbound")["active"]
            if dd_active:
                target_ip, target_port = "127.0.0.1", int(cfg.get("dns_port", 53))
            elif ub_active:
                target_ip, target_port = "127.0.0.1", int(cfg.get("unbound_port", 5335))
            else:
                enabled = [u for u in cfg.get("upstreams", []) if u.get("enabled", True)]
                target_ip = enabled[0]["address"] if enabled else "1.1.1.1"
                target_port = int(enabled[0].get("port", 53)) if enabled else 53
        else:
            try:
                target_ip = validate_ip(body.target)
                target_port = 53
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc

        res = await probe_udp_dns(target_ip, port=target_port, domain=dom, qtype=qtype, timeout=2.5)
        telemetry.record_probe_query(
            domain=dom,
            qtype=qtype,
            latency_ms=res["latency_ms"],
            rcode=res["rcode"],
            server=f"{target_ip}:{target_port}",
            client=_extract_client_ip(request),
        )
        return {"ok": res["ok"], "target": f"{target_ip}:{target_port}", "result": res}

    @app.get("/api/settings")
    async def get_settings(_user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        return {
            "config": _sanitize_config_for_ui(cfg),
            "previews": {
                "unbound": render_unbound_config(cfg),
                "dnsdist": render_dnsdist_config(cfg, include_tls=True),
            },
        }

    @app.patch("/api/settings")
    async def patch_settings(body: SettingsPatch, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        try:
            if body.domain is not None:
                d = body.domain.strip()
                cfg["domain"] = validate_domain(d) if d else ""
            if body.server_ip is not None:
                ip_s = body.server_ip.strip()
                cfg["server_ip"] = validate_ip(ip_s) if ip_s else ""
            if body.dns_port is not None:
                cfg["dns_port"] = validate_port(body.dns_port)
            if body.dot_port is not None:
                cfg["dot_port"] = validate_port(body.dot_port)
            if body.doh_port is not None:
                cfg["doh_port"] = validate_port(body.doh_port)
            if body.doh_enabled is not None:
                cfg["doh_enabled"] = body.doh_enabled
            if body.dot_enabled is not None:
                cfg["dot_enabled"] = body.dot_enabled
            if body.require_doh_secret is not None:
                cfg["require_doh_secret"] = body.require_doh_secret
            if body.language is not None and body.language in ("en", "fa"):
                cfg["panel"]["language"] = body.language
            if body.new_password is not None and body.new_password.strip():
                cfg["panel"]["password_hash"] = hash_password(body.new_password.strip())
                cfg["panel"]["initial_password_hint"] = ""
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        store.save(cfg)
        apply_res = _try_apply_live(cfg)
        return {"ok": True, "config": _sanitize_config_for_ui(cfg), "apply": apply_res}

    @app.post("/api/system/service/{action}")
    async def service_action(action: str, _user: str = Depends(require_auth)) -> dict[str, Any]:
        cfg = store.load()
        if action == "validate":
            u_txt = render_unbound_config(cfg)
            d_txt = render_dnsdist_config(cfg, include_tls=True)
            return {"ok": True, "validation": validate_rendered_configs(u_txt, d_txt)}

        if not is_root():
            raise HTTPException(status_code=403, detail="Root privileges required for system service actions")

        if action == "install":
            res = install_stack(cfg)
            store.save(cfg)
            return res
        if action == "apply":
            res = apply_configs(cfg, restart=True)
            store.save(cfg)
            return res
        if action in ("start", "stop", "restart"):
            for svc in ("unbound", "dnsdist"):
                if check_service_status(svc)["installed"]:
                    run_cmd(["systemctl", action, svc])
            return {"ok": True, "action": action}
        if action == "tune-kernel":
            return apply_kernel_tuning(True)
        raise HTTPException(status_code=400, detail=f"Unknown action: {action}")

    @app.get("/api/system/backup")
    async def export_backup(_user: str = Depends(require_auth)) -> JSONResponse:
        cfg = store.load()
        return JSONResponse(
            content=_sanitize_config_for_ui(cfg),
            headers={"Content-Disposition": 'attachment; filename="dns-private-backup.json"'},
        )

    return app
