# ESP32 Game DNS Tester

An ESP32 firmware with a built-in web dashboard and serial CLI that benchmarks **500 gaming & public DNS resolvers** (sourced from [WhiteDNS/whitegame](https://github.com/WhiteDNS/whitegame)) against real game endpoints for **League of Legends**, **Mobile Legends: Bang Bang**, and **PUBG Mobile**.

## Features

- **500 Built-in Resolvers (`dns_list.h`)**: Stored in flash (`PROGMEM`-friendly constants) with provider name and region metadata.
- **Concurrent UDP/53 Queries**: Uses non-blocking lwIP BSD UDP sockets (`lwip/sockets.h`) to query all selected game domains simultaneously per resolver and avoid socket lockups on unreachable private IPs.
- **Real Game Endpoint Verification**:
  - **League of Legends (Auth)**: `authenticate.riotgames.com` (TCP 443)
  - **League of Legends (Main)**: `riotgames.com` (TCP 443)
  - **Mobile Legends**: `api.mobilelegends.com` (TCP 443)
  - **PUBG Mobile**: `pubgmobile.com` (TCP 443)
- **End-to-End TCP Latency**: Measures both DNS resolution RTT (`ms`) and TCP/443 handshake latency (`ms`) to the returned IP.
- **Sinkhole Detection**: Flags poisoned/sinkholed answers (`0.0.0.0`, `127.x.x.x`, `10.10.34.x`).
- **Live Web Dashboard & CSV Export**: Served directly from the ESP32 on port `80` with game filtering, IR-only filter, live sorted ranking, `/api/probe` single-resolver diagnostics, and `/api/csv` export.
- **Serial CLI (`115200` baud)**: `start all`, `start lol`, `start lolauth`, `start mlbb`, `start pubg`, `stop`, `top`.

## Hardware

- **ESP32** (2.4 GHz 802.11 b/g/n Wi-Fi — tested on `ESP32-D0WD-V3`)
- Built-in LED on `GPIO 2` blinks during Wi-Fi connect and active scans.

## Setup

1. Copy `secrets.h.example` to `secrets.h` and set your 2.4 GHz Wi-Fi credentials:
   ```cpp
   const char* WIFI_SSID = "YOUR_WIFI_SSID";
   const char* WIFI_PASS = "YOUR_WIFI_PASSWORD";
   ```
2. Open `ESP32_GameDNS_Tester.ino` in Arduino IDE (ESP32 core `2.0.17+`) or compile with `arduino-cli`:
   ```bash
   arduino-cli compile --fqbn esp32:esp32:esp32 .
   arduino-cli upload -p COM6 --fqbn esp32:esp32:esp32 .
   ```
3. Open Serial Monitor at `115200` baud to see the assigned `Dashboard URL: http://<ESP32_IP>`, then open it in your browser.

## API Endpoints

- `GET /` — Web dashboard
- `GET /api/start?game=4&ir=0` — Start scan (`game`: `0`=LoL-Auth, `1`=LoL, `2`=MLBB, `3`=PUBG, `4`=All; `ir`: `1` for IR-only)
- `GET /api/stop` — Stop active scan
- `GET /api/status?ok=1` — Live scan progress and sorted results JSON
- `GET /api/csv` — Download results as CSV
- `GET /api/probe?dns=1.1.1.1&host=pubgmobile.com` — Probe a single DNS resolver and host

## Credits

- Resolver catalog (`dns_list.h`) extracted from [WhiteDNS/whitegame](https://github.com/WhiteDNS/whitegame).
