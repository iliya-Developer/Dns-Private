"""Responsive ANSI CLI and systemd panel service manager for Dns-Private."""

from __future__ import annotations

import argparse
import asyncio
import os
import shutil
import sys
from pathlib import Path
from typing import Any

from dns_private import __version__
from dns_private.benchmark import benchmark_upstreams, probe_udp_dns
from dns_private.client_profiles import build_endpoints
from dns_private.config import (
    GAMING_PROFILES,
    ConfigStore,
    hash_password,
    validate_domain,
    validate_ip,
    validate_ip_or_cidr,
    validate_port,
)
from dns_private.ddns import sync_ddns_clients
from dns_private.engine import (
    apply_configs,
    get_stack_status,
    install_stack,
    uninstall_stack,
)
from dns_private.system import (
    check_port_available,
    check_service_status,
    get_server_info,
    is_root,
    run_cmd,
)

PANEL_SERVICE_PATH = Path("/etc/systemd/system/dns-private-panel.service")


def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


class _Ansi:
    def __init__(self) -> None:
        on = _supports_color()
        self.reset = "\033[0m" if on else ""
        self.bold = "\033[1m" if on else ""
        self.dim = "\033[2m" if on else ""
        self.blue = "\033[38;5;75m" if on else ""
        self.green = "\033[38;5;78m" if on else ""
        self.red = "\033[38;5;203m" if on else ""
        self.yellow = "\033[38;5;221m" if on else ""
        self.gray = "\033[38;5;245m" if on else ""


C = _Ansi()


def clear_screen() -> None:
    if sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


def box_width() -> int:
    cols = shutil.get_terminal_size((80, 24)).columns
    return max(52, min(84, cols - 2))


def render_banner(info: dict[str, Any], status: dict[str, Any], cfg: dict[str, Any]) -> str:
    """Render a dynamically sized, alignment-safe terminal banner."""
    w = box_width()
    inner = w - 4
    border = f"{C.gray}+{'-' * (w - 2)}+{C.reset}"

    def row(text: str, color: str = "") -> str:
        clipped = text[:inner]
        pad = " " * max(0, inner - len(clipped))
        return f"{C.gray}|{C.reset} {color}{clipped}{C.reset}{pad} {C.gray}|{C.reset}"

    dns_state = "RUNNING" if status.get("overall_running") else "STANDBY"
    dns_col = C.green if status.get("overall_running") else C.yellow
    panel_active = status.get("panel", {}).get("active", False)
    panel_state = "RUNNING" if panel_active else "STOPPED"
    panel_port = cfg.get("panel", {}).get("port", 8080)
    profile = cfg.get("gaming", {}).get("profile", "competitive")

    lines = [
        border,
        row(f"DNS-PRIVATE v{__version__}  |  Gaming DNS & Live Web Panel", C.bold + C.blue),
        row("GitHub: github.com/iliya-Developer/Dns-Private", C.dim),
        border,
        row(f"Server IP : {info.get('ip', '-')} ({info.get('country', '-')})"),
        row(f"ISP / OS  : {info.get('isp', '-')} | {info.get('os', 'Linux')}"),
        row(f"DNS Stack : {dns_state}   |   Profile: {profile}", dns_col),
        row(f"Web Panel : {panel_state} (http://{info.get('ip', '127.0.0.1')}:{panel_port})"),
        border,
        row("1. Install / Configure Gaming DNS + Web Panel"),
        row("2. Status & Live DNS Diagnostics"),
        row("3. Benchmark Gaming Upstreams"),
        row("4. Manage IP Whitelist & DDNS"),
        row("5. Manage Game Packs & Local DNS Records"),
        row("6. Web Panel Service & Password"),
        row("7. Uninstall Cleanly"),
        row("0. Exit"),
        border,
    ]
    return "\n".join(lines)


def install_panel_service(config_path: Path | None = None) -> dict[str, Any]:
    """Create and start the systemd unit for the Dns-Private web panel."""
    repo_root = Path(__file__).resolve().parent.parent
    entrypoint = repo_root / "Private-DNS.py"
    py_exec = sys.executable
    cfg_arg = f" --config {config_path}" if config_path else ""

    unit = "\n".join(
        [
            "[Unit]",
            "Description=Dns-Private Live Web Control Panel",
            "After=network-online.target",
            "Wants=network-online.target",
            "",
            "[Service]",
            "Type=simple",
            f"WorkingDirectory={repo_root}",
            f"ExecStart={py_exec} {entrypoint} --panel{cfg_arg}",
            "Restart=always",
            "RestartSec=3",
            "Environment=PYTHONUNBUFFERED=1",
            "",
            "[Install]",
            "WantedBy=multi-user.target",
            "",
        ]
    )
    PANEL_SERVICE_PATH.write_text(unit, encoding="utf-8")
    run_cmd(["systemctl", "daemon-reload"], check=True)
    run_cmd(["systemctl", "enable", "dns-private-panel"], check=True)
    run_cmd(["systemctl", "restart", "dns-private-panel"], check=True)
    return {"ok": True, "service": "dns-private-panel"}


def run_web_panel(
    config_path: Path | None = None,
    host: str | None = None,
    port: int | None = None,
) -> None:
    """Start the FastAPI/Uvicorn web panel server in the foreground."""
    try:
        import uvicorn  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "uvicorn/fastapi not installed. Run: pip install -r requirements.txt"
        ) from exc

    from dns_private.web.app import create_app

    store = ConfigStore(config_path)
    cfg = store.load()
    bind_host = host or cfg.get("panel", {}).get("host", "0.0.0.0")
    bind_port = int(port or cfg.get("panel", {}).get("port", 8080))
    app = create_app(config_path=store.path)
    uvicorn.run(app, host=bind_host, port=bind_port, log_level="info")


def _pause() -> None:
    try:
        input(f"\n{C.gray}Press Enter to continue...{C.reset}")
    except (EOFError, KeyboardInterrupt):
        pass


def _print_status(store: ConfigStore) -> None:
    cfg = store.load()
    info = get_server_info()
    st = get_stack_status(cfg)
    ep = build_endpoints(cfg)

    print(f"\n{C.bold}Service Status{C.reset}")
    for key in ("dnsdist", "unbound", "panel", "systemd_resolved"):
        svc = st[key]
        badge = f"{C.green}ACTIVE{C.reset}" if svc["active"] else f"{C.red}INACTIVE{C.reset}"
        print(f"  {svc['name']:20} {badge}  (installed={svc['installed']}, mem={svc['memory_mb']} MB)")

    print(f"\n{C.bold}Endpoints{C.reset}")
    print(f"  DNS IPv4 : {ep['dns_address']}")
    print(f"  DoH URL  : {ep['doh_url']}")
    print(f"  DoT Host : {ep['dot_hostname']}")
    print(f"  Web Panel: http://{info['ip']}:{cfg['panel']['port']} (user: {cfg['panel']['username']})")

    target_ip = "127.0.0.1" if st["dnsdist"]["active"] else (cfg["upstreams"][0]["address"] if cfg["upstreams"] else "1.1.1.1")
    target_port = int(cfg.get("dns_port", 53)) if st["dnsdist"]["active"] else 53
    probe = asyncio.run(probe_udp_dns(target_ip, port=target_port, domain="riotgames.com", timeout=2.0))
    print(f"\n{C.bold}Live DNS Probe (riotgames.com -> {target_ip}:{target_port}){C.reset}")
    if probe["ok"]:
        ans = ", ".join(a["value"] for a in probe["answers"]) or "no records"
        print(f"  {C.green}OK{C.reset} {probe['rcode']} in {probe['latency_ms']} ms -> {ans}")
    else:
        print(f"  {C.red}FAIL{C.reset} {probe['rcode']} ({probe['error']})")


def _run_benchmark_cli(store: ConfigStore, apply_fastest: bool = False) -> None:
    cfg = store.load()
    print(f"\n{C.blue}Benchmarking {len(cfg['upstreams'])} upstreams (3 rounds each)...{C.reset}")
    results = asyncio.run(benchmark_upstreams(cfg["upstreams"], rounds=3, timeout=2.0))
    from datetime import datetime, timezone

    cfg["last_benchmark"] = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "results": results,
    }
    store.save(cfg)

    print(f"\n{'Resolver':24} {'Address':16} {'Pool':14} {'Avg':>8} {'Jitter':>8} {'Loss':>7}")
    print("-" * 82)
    for r in results:
        avg_s = f"{r['avg_ms']} ms" if r["reachable"] else "TIMEOUT"
        jit_s = f"{r['jitter_ms']} ms" if r["reachable"] else "-"
        col = C.green if r["reachable"] and r["avg_ms"] < 30 else (C.yellow if r["reachable"] else C.red)
        print(f"{r['name'][:23]:24} {r['address']:16} {r['pool']:14} {col}{avg_s:>8}{C.reset} {jit_s:>8} {r['loss_pct']:>6}%")

    if apply_fastest:
        top3 = [r["id"] for r in results if r["reachable"]][:3]
        if top3:
            for u in cfg["upstreams"]:
                if u["id"] in top3:
                    u["enabled"] = True
                    u["pool"] = "fast"
            store.save(cfg)
            if is_root() and check_service_status("dnsdist")["active"]:
                apply_configs(cfg, restart=True)
            print(f"\n{C.green}Enabled fastest 3 upstreams: {', '.join(top3)}{C.reset}")


def _interactive_install(store: ConfigStore) -> None:
    if not is_root():
        print(f"{C.red}Root privileges required for installation. Run with sudo.{C.reset}")
        return

    cfg = store.load()
    info = get_server_info()
    cfg["server_ip"] = info["ip"]

    print(f"\n{C.bold}Gaming DNS + Web Panel Setup{C.reset}")
    dom_in = input(f"Domain for DoH/DoT (optional, Enter to skip) [{cfg.get('domain', '')}]: ").strip()
    if dom_in:
        cfg["domain"] = validate_domain(dom_in)

    print("\nGaming Profiles:")
    for idx, (pid, pdata) in enumerate(GAMING_PROFILES.items(), 1):
        print(f"  {idx}. {pdata['label']} ({pid})")
    prof_choice = input("Choose profile [1]: ").strip() or "1"
    prof_keys = list(GAMING_PROFILES.keys())
    if prof_choice.isdigit() and 1 <= int(prof_choice) <= len(prof_keys):
        chosen = prof_keys[int(prof_choice) - 1]
        cfg["gaming"]["profile"] = chosen
        for k in ("block_ipv6_aaaa", "prefetch", "serve_expired", "edns_buffer_size", "routing_policy", "kernel_tuning"):
            cfg["gaming"][k] = GAMING_PROFILES[chosen][k]

    panel_port_in = input(f"Web Panel port [{cfg['panel']['port']}]: ").strip()
    if panel_port_in:
        cfg["panel"]["port"] = validate_port(panel_port_in)

    doh_port_in = input(f"DoH HTTPS port [{cfg['doh_port']}]: ").strip()
    if doh_port_in:
        cfg["doh_port"] = validate_port(doh_port_in)
    elif not check_port_available(int(cfg["doh_port"]), "tcp"):
        print(f"{C.yellow}Port {cfg['doh_port']} is already in use; switching DoH port to 8443.{C.reset}")
        cfg["doh_port"] = 8443

    pw_in = input("Set Web Panel admin password (Enter to keep/auto-generate): ").strip()
    if pw_in:
        cfg["panel"]["password_hash"] = hash_password(pw_in)
        cfg["panel"]["initial_password_hint"] = ""

    store.save(cfg)
    print(f"\n{C.blue}Installing Unbound + dnsdist and configuring gaming stack...{C.reset}")
    res = install_stack(cfg)
    store.save(cfg)
    for step in res["steps"]:
        print(f"  {C.green}+{C.reset} {step}")

    if shutil.which("systemctl"):
        install_panel_service(store.path)
        print(f"  {C.green}+{C.reset} Started dns-private-panel.service")

    ep = build_endpoints(cfg)
    print(f"\n{C.green}{C.bold}Setup Complete!{C.reset}")
    print(f"  Web Panel : http://{info['ip']}:{cfg['panel']['port']}")
    print(f"  Username  : {cfg['panel']['username']}")
    if pw_in:
        print("  Password  : (the password you entered)")
    elif cfg["panel"].get("initial_password_hint"):
        print(f"  Password  : {cfg['panel']['initial_password_hint']}")
    print(f"  DNS IPv4  : {ep['dns_address']}")
    print(f"  DoH URL   : {ep['doh_url']}")
    print(f"  DoT Host  : {ep['dot_hostname']}")


def _manage_access_cli(store: ConfigStore) -> None:
    cfg = store.load()
    print(f"\n{C.bold}Whitelisted CIDRs:{C.reset} {', '.join(cfg['whitelist'])}")
    print(f"{C.bold}DDNS Clients:{C.reset} {len(cfg['ddns_clients'])}")
    print("\n  1. Add IP / CIDR to whitelist")
    print("  2. Remove IP / CIDR from whitelist")
    print("  3. Add DDNS hostname")
    print("  4. Sync DDNS now")
    print("  0. Back")
    ch = input("Select: ").strip()
    if ch == "1":
        cidr = validate_ip_or_cidr(input("Enter IP or CIDR: ").strip())
        if cidr not in cfg["whitelist"]:
            cfg["whitelist"].append(cidr)
            store.save(cfg)
            if is_root() and check_service_status("dnsdist")["active"]:
                apply_configs(cfg, restart=True)
        print(f"{C.green}Added {cidr}{C.reset}")
    elif ch == "2":
        cidr = validate_ip_or_cidr(input("Enter IP or CIDR to remove: ").strip())
        if cidr == "127.0.0.1/32":
            print(f"{C.red}Cannot remove loopback.{C.reset}")
            return
        cfg["whitelist"] = [c for c in cfg["whitelist"] if c != cidr]
        store.save(cfg)
        if is_root() and check_service_status("dnsdist")["active"]:
            apply_configs(cfg, restart=True)
        print(f"{C.green}Removed {cidr}{C.reset}")
    elif ch == "3":
        host = validate_domain(input("Enter DDNS hostname: ").strip())
        cfg["ddns_clients"].append({"id": host, "hostname": host, "label": host, "resolved_ip": "", "enabled": True})
        sync_ddns_clients(cfg)
        store.save(cfg)
        if is_root() and check_service_status("dnsdist")["active"]:
            apply_configs(cfg, restart=True)
        print(f"{C.green}Added and synced {host}{C.reset}")
    elif ch == "4":
        res = sync_ddns_clients(cfg)
        store.save(cfg)
        if res["changed"] and is_root() and check_service_status("dnsdist")["active"]:
            apply_configs(cfg, restart=True)
        print(f"{C.green}DDNS sync complete (changed={res['changed']}){C.reset}")


def _manage_routing_cli(store: ConfigStore) -> None:
    cfg = store.load()
    print(f"\n{C.bold}Game Packs & Local Records{C.reset}")
    for idx, p in enumerate(cfg["game_packs"], 1):
        mark = f"{C.green}ON{C.reset}" if p["enabled"] else f"{C.gray}OFF{C.reset}"
        print(f"  {idx}. {p['name']:38} [{mark}] -> {p['target_pool']}")
    print("\n  a. Toggle IPv6 AAAA filter (currently: " + ("ON" if cfg["gaming"]["block_ipv6_aaaa"] else "OFF") + ")")
    print("  r. Add local DNS A record")
    print("  0. Back")
    ch = input("Enter pack number to toggle, or option: ").strip().lower()
    if ch == "a":
        cfg["gaming"]["block_ipv6_aaaa"] = not cfg["gaming"]["block_ipv6_aaaa"]
        store.save(cfg)
        if is_root() and check_service_status("dnsdist")["active"]:
            apply_configs(cfg, restart=True)
        print(f"{C.green}Updated AAAA filter{C.reset}")
    elif ch == "r":
        name = validate_domain(input("Hostname (e.g. play.mydns.net): ").strip(), allow_single_label=True)
        ip_val = validate_ip(input("IPv4 address: ").strip())
        cfg["local_records"].append({"id": name, "name": name, "rtype": "A", "value": ip_val, "ttl": 300, "enabled": True})
        store.save(cfg)
        if is_root() and check_service_status("dnsdist")["active"]:
            apply_configs(cfg, restart=True)
        print(f"{C.green}Added {name} -> {ip_val}{C.reset}")
    elif ch.isdigit() and 1 <= int(ch) <= len(cfg["game_packs"]):
        pack = cfg["game_packs"][int(ch) - 1]
        pack["enabled"] = not pack["enabled"]
        store.save(cfg)
        if is_root() and check_service_status("dnsdist")["active"]:
            apply_configs(cfg, restart=True)
        print(f"{C.green}Toggled {pack['name']} -> {pack['enabled']}{C.reset}")


def _manage_panel_cli(store: ConfigStore) -> None:
    cfg = store.load()
    info = get_server_info()
    print(f"\n{C.bold}Web Panel Management{C.reset}")
    print(f"  URL      : http://{info['ip']}:{cfg['panel']['port']}")
    print(f"  Username : {cfg['panel']['username']}")
    if cfg["panel"].get("initial_password_hint"):
        print(f"  Init Pass: {cfg['panel']['initial_password_hint']}")
    print("\n  1. Start / Restart Web Panel service")
    print("  2. Stop Web Panel service")
    print("  3. Reset admin password")
    print("  4. Run Web Panel in foreground")
    print("  0. Back")
    ch = input("Select: ").strip()
    if ch == "1":
        if not is_root():
            print(f"{C.red}Root required for systemd service.{C.reset}")
            return
        install_panel_service(store.path)
        print(f"{C.green}Web Panel service started.{C.reset}")
    elif ch == "2":
        if is_root():
            run_cmd(["systemctl", "stop", "dns-private-panel"])
            print(f"{C.yellow}Web Panel service stopped.{C.reset}")
    elif ch == "3":
        pw = input("New admin password (min 4 chars): ").strip()
        cfg["panel"]["password_hash"] = hash_password(pw)
        cfg["panel"]["initial_password_hint"] = ""
        store.save(cfg)
        print(f"{C.green}Password updated.{C.reset}")
    elif ch == "4":
        run_web_panel(store.path)


def _interactive_uninstall(store: ConfigStore) -> None:
    if not is_root():
        print(f"{C.red}Root privileges required for uninstall.{C.reset}")
        return
    confirm = input("Stop DNS services, restore systemd-resolved, and remove configs? [y/N]: ").strip().lower()
    if confirm != "y":
        return
    purge = input("Also purge unbound & dnsdist apt packages? [y/N]: ").strip().lower() == "y"
    if check_service_status("dns-private-panel")["installed"]:
        run_cmd(["systemctl", "stop", "dns-private-panel"])
        run_cmd(["systemctl", "disable", "dns-private-panel"])
        PANEL_SERVICE_PATH.unlink(missing_ok=True)
        run_cmd(["systemctl", "daemon-reload"])
    res = uninstall_stack(purge_packages=purge)
    for step in res["steps"]:
        print(f"  {C.green}-{C.reset} {step}")
    print(f"{C.green}Uninstall complete.{C.reset}")


def interactive_menu(store: ConfigStore) -> int:
    while True:
        try:
            clear_screen()
            cfg = store.load()
            info = get_server_info()
            status = get_stack_status(cfg)
            print(render_banner(info, status, cfg))
            choice = input(f"\n{C.bold}Choose an option:{C.reset} ").strip()

            if choice == "1":
                _interactive_install(store)
                _pause()
            elif choice == "2":
                _print_status(store)
                _pause()
            elif choice == "3":
                _run_benchmark_cli(store, apply_fastest=True)
                _pause()
            elif choice == "4":
                _manage_access_cli(store)
                _pause()
            elif choice == "5":
                _manage_routing_cli(store)
                _pause()
            elif choice == "6":
                _manage_panel_cli(store)
                _pause()
            elif choice == "7":
                _interactive_uninstall(store)
                _pause()
            elif choice == "0":
                return 0
            else:
                print(f"{C.red}Invalid option: {choice!r}{C.reset}")
                _pause()
        except (KeyboardInterrupt, EOFError):
            print("\nExiting.")
            return 0
        except Exception as exc:
            print(f"{C.red}Error: {exc}{C.reset}")
            _pause()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="Private-DNS.py",
        description="Dns-Private v2.0 — Gaming-optimized private DNS stack & live web panel",
    )
    parser.add_argument("--config", type=Path, default=None, help="Path to config.json")
    parser.add_argument("--status", action="store_true", help="Show service status and run live DNS probe")
    parser.add_argument("--benchmark", action="store_true", help="Benchmark gaming DNS upstreams")
    parser.add_argument("--apply-fastest", action="store_true", help="Enable top 3 fastest upstreams after benchmark")
    parser.add_argument("--panel", action="store_true", help="Run the live web control panel in foreground")
    parser.add_argument("--panel-host", default=None, help="Web panel bind host")
    parser.add_argument("--panel-port", type=int, default=None, help="Web panel bind port")
    parser.add_argument("--allow-ip", default=None, help="Add an IP or CIDR to the whitelist")
    parser.add_argument("--set-password", default=None, help="Set web panel admin password")
    parser.add_argument("--install", action="store_true", help="Non-interactive install of DNS stack + panel service")
    parser.add_argument("--uninstall", action="store_true", help="Cleanly uninstall DNS stack and restore systemd-resolved")
    parser.add_argument("--relay", action="store_true", help="Run reverse-initiated TLS 1.3 DNS tunnel relay listener")
    parser.add_argument("--exit", dest="exit_mode", action="store_true", help="Run reverse-initiated TLS 1.3 DNS tunnel exit client")
    parser.add_argument("--listen-host", default="0.0.0.0", help="Relay TLS listen host (default: 0.0.0.0)")
    parser.add_argument("--tunnel-port", type=int, default=8443, help="Relay/Exit TLS tunnel port (default: 8443)")
    parser.add_argument("--dns-host", default="127.0.0.1", help="Local DNS bind/target host (default: 127.0.0.1)")
    parser.add_argument("--dns-port", type=int, default=None, help="Relay UDP/TCP DNS listen port (5354) or Exit target port (53)")
    parser.add_argument("--remote", default=None, help="Exit mode: relay server IP/host to connect to")
    parser.add_argument("--psk-file", type=Path, default=None, help="Path to pre-shared key file for tunnel auth")
    parser.add_argument("--cert", type=Path, default=None, help="Relay mode: TLS certificate PEM path")
    parser.add_argument("--key", type=Path, default=None, help="Relay mode: TLS private key PEM path")
    parser.add_argument("--pin-sha256", default=None, help="Exit mode: expected SHA-256 fingerprint of relay TLS cert")
    parser.add_argument("--allow-peer", action="append", default=None, help="Relay mode: allowed exit peer IP (repeatable)")
    parser.add_argument("--lanes", type=int, default=4, help="Exit mode: persistent TLS tunnel lanes (default: 4)")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    store = ConfigStore(args.config)

    if args.set_password:
        cfg = store.load()
        cfg["panel"]["password_hash"] = hash_password(args.set_password)
        cfg["panel"]["initial_password_hint"] = ""
        store.save(cfg)
        print("Web panel password updated.")
        return 0

    if args.allow_ip:
        cfg = store.load()
        cidr = validate_ip_or_cidr(args.allow_ip)
        if cidr not in cfg["whitelist"]:
            cfg["whitelist"].append(cidr)
            store.save(cfg)
            if is_root() and check_service_status("dnsdist")["active"]:
                apply_configs(cfg, restart=True)
        print(f"Whitelisted {cidr}")
        return 0

    if args.status:
        _print_status(store)
        return 0

    if args.benchmark:
        _run_benchmark_cli(store, apply_fastest=args.apply_fastest)
        return 0

    if args.panel:
        run_web_panel(store.path, host=args.panel_host, port=args.panel_port)
        return 0

    if args.install:
        if not is_root():
            print("Root privileges required for --install.", file=sys.stderr)
            return 1
        cfg = store.load()
        res = install_stack(cfg)
        store.save(cfg)
        if shutil.which("systemctl"):
            install_panel_service(store.path)
        print("Install complete:", ", ".join(res["steps"]))
        return 0

    if args.uninstall:
        if not is_root():
            print("Root privileges required for --uninstall.", file=sys.stderr)
            return 1
        uninstall_stack(purge_packages=False)
        print("Uninstall complete.")
        return 0

    if args.relay:
        from dns_private.relay import run_relay_blocking

        if not args.psk_file or not args.cert or not args.key:
            print("--relay requires --psk-file, --cert, and --key.", file=sys.stderr)
            return 1
        psk = args.psk_file.read_text(encoding="utf-8").strip()
        run_relay_blocking(
            listen_host=args.listen_host,
            listen_port=args.tunnel_port,
            dns_host=args.dns_host,
            dns_port=args.dns_port if args.dns_port is not None else 5354,
            cert_path=args.cert,
            key_path=args.key,
            psk=psk,
            allowed_peers=set(args.allow_peer) if args.allow_peer else None,
        )
        return 0

    if args.exit_mode:
        from dns_private.relay import run_exit_blocking

        if not args.remote or not args.psk_file or not args.pin_sha256:
            print("--exit requires --remote, --psk-file, and --pin-sha256.", file=sys.stderr)
            return 1
        psk = args.psk_file.read_text(encoding="utf-8").strip()
        run_exit_blocking(
            remote_host=args.remote,
            remote_port=args.tunnel_port,
            local_dns_host=args.dns_host,
            local_dns_port=args.dns_port if args.dns_port is not None else 53,
            psk=psk,
            pin_sha256=args.pin_sha256,
            lanes=args.lanes,
        )
        return 0

    return interactive_menu(store)
