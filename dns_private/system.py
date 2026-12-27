"""System utilities: safe command execution, IP/Geo lookup, firewall, systemd-resolved, and kernel tuning."""

from __future__ import annotations

import asyncio
import grp
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import psutil  # type: ignore
except ImportError:  # pragma: no cover
    psutil = None

_SERVER_INFO_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
_SYSCTL_PATH = Path("/etc/sysctl.d/99-dns-private-gaming.conf")
_RESOLVED_DROPIN_DIR = Path("/etc/systemd/resolved.conf.d")
_RESOLVED_DROPIN_FILE = _RESOLVED_DROPIN_DIR / "99-dns-private.conf"


class CommandError(RuntimeError):
    """Raised when a system command fails."""

    def __init__(self, cmd: str, returncode: int, stderr: str) -> None:
        self.cmd = cmd
        self.returncode = returncode
        self.stderr = stderr
        super().__init__(f"Command failed ({returncode}): {cmd}\n{stderr}".strip())


@dataclass
class CommandResult:
    cmd: str
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


def is_root() -> bool:
    return os.geteuid() == 0


def run_cmd(
    args: list[str] | str,
    *,
    check: bool = False,
    timeout: int = 120,
    env: dict[str, str] | None = None,
) -> CommandResult:
    """Run a command synchronously with explicit returncode checking."""
    shell = isinstance(args, str)
    cmd_str = args if shell else " ".join(args)
    merged_env = os.environ.copy()
    merged_env.setdefault("DEBIAN_FRONTEND", "noninteractive")
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        args,
        shell=shell,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=merged_env,
    )
    res = CommandResult(
        cmd=cmd_str,
        returncode=proc.returncode,
        stdout=proc.stdout.strip(),
        stderr=proc.stderr.strip(),
    )
    if check and not res.ok:
        raise CommandError(cmd_str, res.returncode, res.stderr or res.stdout)
    return res


async def async_run_cmd(
    args: list[str] | str,
    *,
    check: bool = False,
    timeout: int = 120,
    env: dict[str, str] | None = None,
) -> CommandResult:
    """Run a command asynchronously with explicit returncode checking."""
    merged_env = os.environ.copy()
    merged_env.setdefault("DEBIAN_FRONTEND", "noninteractive")
    if env:
        merged_env.update(env)

    if isinstance(args, str):
        cmd_str = args
        proc = await asyncio.create_subprocess_shell(
            args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=merged_env,
        )
    else:
        cmd_str = " ".join(args)
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=merged_env,
        )

    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise CommandError(cmd_str, -1, f"Timed out after {timeout}s") from exc

    res = CommandResult(
        cmd=cmd_str,
        returncode=proc.returncode or 0,
        stdout=stdout_b.decode("utf-8", errors="replace").strip(),
        stderr=stderr_b.decode("utf-8", errors="replace").strip(),
    )
    if check and not res.ok:
        raise CommandError(cmd_str, res.returncode, res.stderr or res.stdout)
    return res


def detect_os() -> dict[str, str]:
    """Read /etc/os-release safely."""
    info = {"id": "linux", "name": "Linux", "version": "", "codename": ""}
    os_release = Path("/etc/os-release")
    if not os_release.exists():
        return info
    for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip().strip('"')
        if k == "ID":
            info["id"] = v
        elif k == "PRETTY_NAME":
            info["name"] = v
        elif k == "VERSION_ID":
            info["version"] = v
        elif k == "VERSION_CODENAME":
            info["codename"] = v
    return info


def detect_ssh_client_ip() -> str:
    """Extract the current SSH client IP if running inside an SSH session."""
    for var in ("SSH_CLIENT", "SSH_CONNECTION"):
        raw = os.environ.get(var, "").strip()
        if raw:
            candidate = raw.split()[0]
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                continue
    return ""


def _local_primary_ip() -> str:
    """Determine primary outbound local IP without external network calls."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1.0)
            sock.connect(("1.1.1.1", 53))
            return sock.getsockname()[0]
    except OSError:
        pass
    res = run_cmd(["hostname", "-I"])
    if res.ok and res.stdout:
        for token in res.stdout.split():
            try:
                ip_obj = ipaddress.ip_address(token)
                if ip_obj.version == 4 and not ip_obj.is_loopback:
                    return str(ip_obj)
            except ValueError:
                continue
    return "127.0.0.1"


def _fetch_url_text(url: str, timeout: float = 3.0, bypass_proxy: bool = False) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "Dns-Private/2.0"})
    if bypass_proxy:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace").strip()
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace").strip()


def get_public_ip() -> str:
    """Detect public IPv4 address with fallback to local interface IP."""
    endpoints = (
        "https://api.ipify.org",
        "https://icanhazip.com",
        "https://ifconfig.me/ip",
    )
    for url in endpoints:
        try:
            candidate = _fetch_url_text(url, timeout=2.5, bypass_proxy=True)
            ip_obj = ipaddress.ip_address(candidate)
            if ip_obj.version == 4 and not ip_obj.is_private:
                return str(ip_obj)
        except Exception:
            continue
    return _local_primary_ip()


def get_server_info(force_refresh: bool = False, cache_ttl: int = 300) -> dict[str, Any]:
    """Return cached server IP, country, ISP, OS, and CPU/RAM summary."""
    now = time.time()
    if (
        not force_refresh
        and _SERVER_INFO_CACHE["data"] is not None
        and (now - _SERVER_INFO_CACHE["ts"]) < cache_ttl
    ):
        return dict(_SERVER_INFO_CACHE["data"])

    ip = get_public_ip()
    country = "Unknown"
    isp = "Unknown"
    asn = ""

    try:
        ip_obj = ipaddress.ip_address(ip)
        if not ip_obj.is_private and not ip_obj.is_loopback:
            raw = _fetch_url_text(
                f"http://ip-api.com/json/{ip}?fields=status,country,isp,as,message",
                timeout=3.5,
                bypass_proxy=True,
            )
            payload = json.loads(raw)
            if payload.get("status") == "success":
                country = payload.get("country") or "Unknown"
                isp = payload.get("isp") or "Unknown"
                asn = payload.get("as") or ""
            else:
                country = payload.get("message") or "Lookup failed"
        else:
            country = "Private Network"
            isp = "Local Interface"
    except Exception:
        country = "Offline / Timeout"
        isp = "Unavailable"

    os_info = detect_os()
    data = {
        "ip": ip,
        "local_ip": _local_primary_ip(),
        "country": country,
        "isp": isp,
        "asn": asn,
        "os": os_info["name"],
        "os_id": os_info["id"],
        "cpu_cores": os.cpu_count() or 1,
        "ssh_client_ip": detect_ssh_client_ip(),
    }
    _SERVER_INFO_CACHE["ts"] = now
    _SERVER_INFO_CACHE["data"] = data
    return dict(data)


def check_service_status(service: str) -> dict[str, Any]:
    """Inspect a systemd service safely without raising on inactive units."""
    if not shutil.which("systemctl"):
        return {
            "name": service,
            "installed": bool(shutil.which(service)),
            "active": False,
            "enabled": False,
            "state": "no-systemd",
            "pid": 0,
            "memory_mb": 0.0,
        }

    show = run_cmd(
        [
            "systemctl",
            "show",
            service,
            "--property=LoadState,ActiveState,SubState,UnitFileState,MainPID,MemoryCurrent",
        ]
    )
    props: dict[str, str] = {}
    for line in show.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k] = v

    load_state = props.get("LoadState", "not-found")
    active_state = props.get("ActiveState", "inactive")
    unit_file_state = props.get("UnitFileState", "disabled")
    pid = int(props.get("MainPID", "0") or 0) if props.get("MainPID", "0").isdigit() else 0
    mem_raw = props.get("MemoryCurrent", "0")
    mem_mb = 0.0
    if mem_raw.isdigit():
        mem_val = int(mem_raw)
        if mem_val < 1 << 60:
            mem_mb = round(mem_val / (1024 * 1024), 1)

    return {
        "name": service,
        "installed": load_state != "not-found",
        "active": active_state == "active",
        "enabled": unit_file_state in ("enabled", "enabled-runtime", "static"),
        "state": active_state,
        "substate": props.get("SubState", ""),
        "pid": pid,
        "memory_mb": mem_mb,
    }


def list_port_listeners(port: int, proto: str | None = None) -> list[str]:
    """Return ss listener lines matching a local port across all interfaces."""
    if not shutil.which("ss"):
        return []
    flag = "-ulnp" if proto == "udp" else ("-tlnp" if proto == "tcp" else "-tulnp")
    res = run_cmd(["ss", flag])
    if not res.ok:
        return []
    pat = re.compile(rf":{int(port)}\b")
    matches: list[str] = []
    for line in res.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 5 and pat.search(parts[4]):
            matches.append(line)
    return matches


def check_port_available(port: int, proto: str = "tcp", host: str = "0.0.0.0") -> bool:
    """Check whether a local port is free across all local addresses."""
    if host == "0.0.0.0" and list_port_listeners(port, proto=proto):
        return False
    sock_type = socket.SOCK_DGRAM if proto.lower() == "udp" else socket.SOCK_STREAM
    try:
        with socket.socket(socket.AF_INET, sock_type) as sock:
            sock.bind((host, port))
        return True
    except OSError:
        return False


def get_system_metrics() -> dict[str, Any]:
    """Collect live CPU, RAM, load average, and uptime metrics."""
    cpu_cores = os.cpu_count() or 1
    load_1, load_5, load_15 = (0.0, 0.0, 0.0)
    try:
        load_1, load_5, load_15 = os.getloadavg()
    except OSError:
        pass

    if psutil is not None:
        vm = psutil.virtual_memory()
        cpu_pct = psutil.cpu_percent(interval=None)
        uptime_sec = int(time.time() - psutil.boot_time())
        net = psutil.net_io_counters()
        return {
            "cpu_percent": round(cpu_pct, 1),
            "cpu_cores": cpu_cores,
            "ram_used_mb": round(vm.used / (1024 * 1024), 1),
            "ram_total_mb": round(vm.total / (1024 * 1024), 1),
            "ram_percent": round(vm.percent, 1),
            "load_1m": round(load_1, 2),
            "load_5m": round(load_5, 2),
            "load_15m": round(load_15, 2),
            "uptime_seconds": uptime_sec,
            "net_bytes_sent": net.bytes_sent,
            "net_bytes_recv": net.bytes_recv,
        }

    # Fallback via /proc
    mem_total_kb = 0
    mem_avail_kb = 0
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("MemTotal:"):
                mem_total_kb = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                mem_avail_kb = int(line.split()[1])
    used_kb = max(0, mem_total_kb - mem_avail_kb)
    ram_pct = round((used_kb / mem_total_kb) * 100, 1) if mem_total_kb else 0.0
    uptime_sec = 0
    uptime_file = Path("/proc/uptime")
    if uptime_file.exists():
        uptime_sec = int(float(uptime_file.read_text(encoding="utf-8").split()[0]))
    return {
        "cpu_percent": round(min(100.0, (load_1 / cpu_cores) * 100), 1),
        "cpu_cores": cpu_cores,
        "ram_used_mb": round(used_kb / 1024, 1),
        "ram_total_mb": round(mem_total_kb / 1024, 1),
        "ram_percent": ram_pct,
        "load_1m": round(load_1, 2),
        "load_5m": round(load_5, 2),
        "load_15m": round(load_15, 2),
        "uptime_seconds": uptime_sec,
        "net_bytes_sent": 0,
        "net_bytes_recv": 0,
    }


def disable_systemd_resolved_stub() -> list[str]:
    """Free port 53 from systemd-resolved cleanly using a drop-in config."""
    notes: list[str] = []
    status = check_service_status("systemd-resolved")
    if not status["installed"]:
        return ["systemd-resolved not installed"]

    _RESOLVED_DROPIN_DIR.mkdir(parents=True, exist_ok=True)
    _RESOLVED_DROPIN_FILE.write_text(
        "[Resolve]\nDNSStubListener=no\nDNS=1.1.1.1 8.8.8.8\n",
        encoding="utf-8",
    )
    run_cmd(["systemctl", "restart", "systemd-resolved"])
    notes.append("Disabled systemd-resolved stub listener via drop-in")

    resolv = Path("/etc/resolv.conf")
    backup = Path("/etc/resolv.conf.dns-private.bak")
    if resolv.exists() and not backup.exists():
        try:
            if resolv.is_symlink():
                backup.write_text(f"SYMLINK:{os.readlink(resolv)}\n", encoding="utf-8")
            else:
                shutil.copy2(resolv, backup)
        except OSError:
            pass

    try:
        if resolv.is_symlink() or resolv.exists():
            resolv.unlink()
        resolv.write_text("nameserver 127.0.0.1\nnameserver 1.1.1.1\n", encoding="utf-8")
        notes.append("Updated /etc/resolv.conf to 127.0.0.1")
    except OSError as exc:
        notes.append(f"Could not update /etc/resolv.conf: {exc}")
    return notes


def restore_systemd_resolved_stub() -> list[str]:
    """Restore systemd-resolved stub listener and /etc/resolv.conf on uninstall."""
    notes: list[str] = []
    if _RESOLVED_DROPIN_FILE.exists():
        _RESOLVED_DROPIN_FILE.unlink()
        notes.append("Removed systemd-resolved drop-in")

    resolv = Path("/etc/resolv.conf")
    backup = Path("/etc/resolv.conf.dns-private.bak")
    stub_target = Path("/run/systemd/resolve/stub-resolv.conf")

    if backup.exists():
        content = backup.read_text(encoding="utf-8", errors="replace").strip()
        try:
            if resolv.exists() or resolv.is_symlink():
                resolv.unlink()
            if content.startswith("SYMLINK:"):
                os.symlink(content.split(":", 1)[1], resolv)
            else:
                shutil.copy2(backup, resolv)
            backup.unlink()
            notes.append("Restored original /etc/resolv.conf")
        except OSError as exc:
            notes.append(f"Failed restoring /etc/resolv.conf: {exc}")
    elif stub_target.exists():
        try:
            if resolv.exists() or resolv.is_symlink():
                resolv.unlink()
            os.symlink(stub_target, resolv)
            notes.append("Restored /etc/resolv.conf symlink to systemd-resolved")
        except OSError:
            pass

    if check_service_status("systemd-resolved")["installed"]:
        run_cmd(["systemctl", "restart", "systemd-resolved"])
        notes.append("Restarted systemd-resolved")
    return notes


def apply_kernel_tuning(enabled: bool = True) -> dict[str, Any]:
    """Apply or remove sysctl UDP buffer and BBR gaming network optimizations."""
    if not enabled:
        if _SYSCTL_PATH.exists():
            _SYSCTL_PATH.unlink()
            run_cmd(["sysctl", "--system"])
        return {"applied": False, "message": "Removed gaming sysctl tuning"}

    content = "\n".join(
        [
            "# Dns-Private Gaming Network Tuning",
            "net.core.rmem_max = 16777216",
            "net.core.wmem_max = 16777216",
            "net.core.rmem_default = 2097152",
            "net.core.wmem_default = 2097152",
            "net.core.netdev_max_backlog = 16384",
            "net.ipv4.udp_rmem_min = 16384",
            "net.ipv4.udp_wmem_min = 16384",
            "net.core.default_qdisc = fq",
            "net.ipv4.tcp_congestion_control = bbr",
            "",
        ]
    )
    _SYSCTL_PATH.parent.mkdir(parents=True, exist_ok=True)
    _SYSCTL_PATH.write_text(content, encoding="utf-8")
    res = run_cmd(["sysctl", "-p", str(_SYSCTL_PATH)])
    return {
        "applied": True,
        "ok": res.ok,
        "output": res.stdout or res.stderr,
    }


def sync_firewall_rules(config: dict[str, Any]) -> dict[str, Any]:
    """Configure UFW rules for DNS, DoT, DoH, and Web Panel if UFW is active."""
    if not shutil.which("ufw"):
        return {"ufw": "not-installed", "rules": []}

    status = run_cmd(["ufw", "status"])
    if not status.ok or "inactive" in status.stdout.lower():
        return {"ufw": "inactive", "rules": []}

    applied: list[str] = []
    dns_port = int(config.get("dns_port", 53))
    dot_port = int(config.get("dot_port", 853))
    doh_port = int(config.get("doh_port", 443))
    panel_port = int(config.get("panel", {}).get("port", 8080))

    # Always allow panel, DoH, DoT (protected by auth / secret path / TLS)
    for port, proto, comment in [
        (panel_port, "tcp", "dns-private-panel"),
        (doh_port, "tcp", "dns-private-doh"),
        (dot_port, "tcp", "dns-private-dot"),
    ]:
        run_cmd(["ufw", "allow", f"{port}/{proto}", "comment", comment])
        applied.append(f"{port}/{proto}")

    # Port 53: allow whitelisted CIDRs (or open if 0.0.0.0/0 is explicitly whitelisted)
    whitelist = config.get("whitelist", [])
    for cidr in whitelist:
        if cidr.startswith("127.") or cidr == "::1/128":
            continue
        run_cmd(["ufw", "allow", "from", cidr, "to", "any", "port", str(dns_port), "comment", "dns-private-acl"])
        applied.append(f"{dns_port}<-{cidr}")

    return {"ufw": "active", "rules": applied}


def ensure_dnsdist_cert_permissions(cert_path: str | Path, key_path: str | Path) -> None:
    """Ensure _dnsdist service user can read TLS certificates when present."""
    cert = Path(cert_path)
    key = Path(key_path)
    try:
        gid = grp.getgrnam("_dnsdist").gr_gid
    except KeyError:
        gid = -1

    if cert.parent.exists():
        try:
            os.chmod(cert.parent, 0o750)
            if gid != -1 and is_root():
                os.chown(cert.parent, 0, gid)
        except OSError:
            pass
    if cert.exists():
        try:
            os.chmod(cert, 0o644)
        except OSError:
            pass
    if key.exists():
        try:
            if gid != -1 and is_root():
                os.chown(key, 0, gid)
                os.chmod(key, 0o640)
            else:
                os.chmod(key, 0o600)
        except OSError:
            pass


def ensure_self_signed_cert(
    cert_path: str | Path,
    key_path: str | Path,
    domain: str = "",
    server_ip: str = "",
) -> dict[str, Any]:
    """Generate a SAN self-signed TLS certificate for DoH/DoT if missing."""
    cert = Path(cert_path)
    key = Path(key_path)
    if cert.exists() and key.exists():
        ensure_dnsdist_cert_permissions(cert, key)
        return {"created": False, "cert": str(cert), "key": str(key)}

    cert.parent.mkdir(parents=True, exist_ok=True)
    key.parent.mkdir(parents=True, exist_ok=True)

    san_entries = ["DNS:localhost", "IP:127.0.0.1"]
    if domain:
        san_entries.append(f"DNS:{domain}")
    if server_ip:
        try:
            ipaddress.ip_address(server_ip)
            san_entries.append(f"IP:{server_ip}")
        except ValueError:
            pass

    cn = domain or server_ip or "dns-private.local"
    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-sha256",
        "-days",
        "825",
        "-nodes",
        "-keyout",
        str(key),
        "-out",
        str(cert),
        "-subj",
        f"/CN={cn}",
        "-addext",
        f"subjectAltName={','.join(san_entries)}",
    ]
    res = run_cmd(cmd, check=True)
    ensure_dnsdist_cert_permissions(cert, key)
    return {"created": True, "cert": str(cert), "key": str(key), "output": res.stdout}
