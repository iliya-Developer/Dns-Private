# Dns-Private

Gaming-optimized private DNS stack (`dnsdist` + `Unbound`) with a live web control panel, encrypted DoH/DoT endpoints, upstream latency racing, split-DNS game routing, and IP/DDNS access protection.

## Features

- **Low-Latency Gaming DNS Engine (`Unbound` + `dnsdist`)**
  - `dnsdist` packet cache + `Unbound` prefetch & serve-expired for 0 ms cache hits and zero timeout drops during upstream hiccups.
  - Optional **IPv6 (`AAAA`) filter** to prevent broken IPv6 matchmaking routes.
  - **EDNS0 1232B** buffer sizing and automated Linux `sysctl` UDP buffer + BBR tuning.
- **Live Web Control Panel (`FastAPI` + SSE)**
  - Real-time 1.5s Server-Sent Events (`SSE`) telemetry stream: QPS, average latency, cache hit ratio, latency buckets, CPU/RAM, and live query ringbuffer.
  - Interactive SVG charts, dark/light theme toggle, and bilingual **English (LTR) / Persian (RTL)** interface.
- **Upstream Latency Racing**
  - Concurrent UDP DNS benchmarker measuring Min / Avg / Jitter / Packet Loss across Cloudflare, Google, Quad9, ControlD, AdGuard, Shecan, Electro, Radar Game, and custom resolvers.
- **Game Domain Packs & Local Zones**
  - Built-in split-DNS packs for Riot/Valorant, Activision/CODM, Epic/Fortnite, Steam/CS2, PlayStation Network, Xbox Live, EA, Discord, and Supercell.
  - Custom split-DNS rules (`pool`, `spoof`, `block`) and local authoritative DNS records (`A`, `AAAA`, `CNAME`, `TXT`).
- **Anti-Abuse & Encrypted Endpoints**
  - Port 53 protected by IP/CIDR whitelist + automatic **DDNS** hostname sync + per-IP QPS rate limiting + `ANY` query drop (prevents Open Resolver abuse).
  - **DoH** with secret URL path (`https://host/<token>/dns-query`) and **DoT** (`host:853`).
  - One-click **Apple `.mobileconfig`** (iOS/macOS), **Windows 11 PowerShell (`.ps1`)**, Android Private DNS, and PS5/Xbox setup guides.

## Quick Install (Ubuntu / Debian)

```bash
curl -fsSL https://raw.githubusercontent.com/iliya-Developer/Dns-Private/main/install.sh | sudo bash
```

Or clone and run directly:

```bash
git clone https://github.com/iliya-Developer/Dns-Private.git
cd Dns-Private
pip3 install -r requirements.txt
sudo python3 Private-DNS.py
```

## CLI Usage

```bash
python3 Private-DNS.py                  # Interactive menu
python3 Private-DNS.py --install        # Unattended DNS stack + web panel service install
python3 Private-DNS.py --status         # Service status and live DNS probe
python3 Private-DNS.py --benchmark      # Benchmark gaming upstreams
python3 Private-DNS.py --panel          # Run web panel in foreground (default port 8080)
python3 Private-DNS.py --allow-ip 1.2.3.4
python3 Private-DNS.py --set-password "your-strong-password"
python3 Private-DNS.py --uninstall      # Cleanly remove configs and restore systemd-resolved
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).

- **USDT (TRC20):** `TJFzpTArQvGRo5QJ8vz8YX2F4bVeuKXv8k`
