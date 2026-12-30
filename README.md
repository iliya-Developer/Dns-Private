# Dns-Private

**Low-latency private gaming DNS stack (`dnsdist` + `Unbound`) with a responsive live web control panel, encrypted DoH/DoT endpoints, upstream latency racing, split-DNS game routing, and IP/DDNS access protection.**

Built for gamers, private networks, and anti-sanction split-DNS setups that need fast cache hits, clean IPv4 matchmaking routes, and zero open-resolver abuse.

---

## Architecture

```text
Client (UDP/TCP :53 · DoT :853 · DoH :443)
   │
   ▼
dnsdist (Edge Router & Guard)
   ├── IP/CIDR Whitelist + DDNS Sync + Per-IP QPS & DynBlock
   ├── Optional IPv6 (AAAA) Filter & ANY Drop
   ├── Packet Cache (0 ms hits) + SuffixMatchNode Game Packs
   └── Pools: fast / gaming / anti-sanction / privacy
          │
          ▼
Unbound (127.0.0.1:5335 Recursive Cache)
   └── Prefetch + Serve-Expired + Local Authoritative Zones
```

## Key Features

- **Low-Latency Gaming DNS Engine (`dnsdist` + `Unbound`)**
  - Two-tier caching (`dnsdist` packet cache attached to **every** pool with `parseECS=false` + `Unbound` prefetch, `serve-expired`, and `qname-minimisation: no`) for `0 ms` cache hits across all game packs.
  - **EDNS Client Subnet (ECS `/24` IPv4 / `/56` IPv6)** forwarded to ECS-honoring upstreams (`8.8.8.8` / `8.8.4.4`) with a private/loopback ECS guard to avoid Google `REFUSED (EDE 49152)` replies.
  - Optional **IPv6 (`AAAA`) filter** to prevent broken IPv6 matchmaking routes.
  - **EDNS0 1232B** buffer sizing, `QNameRule(".")` + `ANY` anti-amplification drops, loopback exemption for multiplexed relay traffic, and automated Linux `sysctl` UDP buffer + BBR tuning.
- **Reverse-Initiated TLS 1.3 Relay Tunnel (`--relay` / `--exit`)**
  - Multiplexed pool of persistent TLS 1.3 connections initiated from the **foreign exit** to the **relay** (ideal for filtered/asymmetric networks where outbound initiation from the relay or WireGuard handshakes are dropped).
  - Secured with exact **SHA-256 certificate pinning**, **PSK digest auth (`hmac.compare_digest`)**, optional peer IP allowlist, `TCP_NODELAY`, keepalives, and UDP-with-TCP-fallback forwarding preserving raw EDNS0/ECS bytes.
- **Responsive Live Web Control Panel (`FastAPI` + SSE)**
  - Real-time 1.5s Server-Sent Events (`SSE`) telemetry stream: QPS, average latency, cache hit ratio, latency buckets, CPU/RAM, and live query ringbuffer.
  - Responsive layout across **Desktop, Tablet, and Mobile** (sticky mobile header, 5-tab bottom bar, slide-over drawer), interactive SVG charts, dark/light theme toggle, and bilingual **English (LTR) / Persian (RTL)** UI.
- **Upstream Latency Racing**
  - Concurrent UDP DNS benchmarker measuring Min / Avg / Jitter / Packet Loss across Cloudflare, Google, Quad9, ControlD, AdGuard, Shecan, Electro, Radar Game, and custom resolvers, with one-click fastest-3 selection.
- **Game Domain Packs & Local Zones**
  - Built-in split-DNS packs for Riot/Valorant, Activision/CODM, PUBG Mobile / Tencent & Garena SDKs, Epic/Fortnite, Steam/CS2, PlayStation Network, Xbox Live, EA, Discord, and Supercell.
  - Custom split-DNS rules (`pool`, `spoof`, `block`) and qtype-scoped local authoritative DNS records (`A`, `AAAA`, `CNAME`, `TXT`).
- **Scope Note:** DNS optimizes lookup latency, caching, and CDN/matchmaking server selection. Actual in-match ping, jitter, and hit registration depend on direct UDP packet loss, route hops, Wi-Fi quality, and path MTU.
- **Anti-Abuse & Encrypted Endpoints**
  - Port 53 protected by IP/CIDR whitelist + automatic **DDNS** hostname sync + per-IP QPS rate limiting + `ANY` query drop.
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

# Reverse-initiated TLS 1.3 tunnel (Relay <-> Exit)
python3 Private-DNS.py --relay --tunnel-port 8443 --dns-port 5354 \
  --cert /etc/dns-rev-tunnel/tunnel.crt --key /etc/dns-rev-tunnel/tunnel.key \
  --psk-file /etc/dns-rev-tunnel/psk --allow-peer <EXIT_IP>

python3 Private-DNS.py --exit --remote <RELAY_IP> --tunnel-port 8443 --dns-port 53 \
  --psk-file /etc/dns-rev-tunnel/psk --pin-sha256 <CERT_SHA256> --lanes 4
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).

- **USDT (TRC20):** `TJFzpTArQvGRo5QJ8vz8YX2F4bVeuKXv8k`
