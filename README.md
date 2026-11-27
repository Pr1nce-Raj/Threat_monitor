# Threat Monitor 🛡️

> Agent-assisted, concurrent Wi-Fi subnet and Bluetooth spectrum cybersecurity dashboard.

## What It Does

- 📡 **Deep Network Sniffing (Wi-Fi):** Advanced layer-2 packet sniffing on your local subnet using Scapy and Nmap.
- 📶 **Active Bluetooth Sweeping:** Concurrent background scans across the Bluetooth spectrum via Bleak to detect hidden devices and track RSSI.
- 📱 **Premium User Interface:** Highly polished, responsive Vanilla JS/CSS frontend with isolated Wi-Fi and Bluetooth databases.
- 📊 **Real-time Activity:** Live event logging, activity feeds, and historical signal strength tracking (sigBars).
- 🎨 **Dynamic Theming:** High-contrast Light Mode and sleek Dark Mode with micro-animations.
- ⚠️ **Intelligent Tooltips:** Instantly identifies dangerous open ports (e.g., Telnet, RDP) and alerts on ARP spoofing / gateway MAC shifts.
- 🔔 **Multi-Channel Alert Routing:** Rate-limited desktop notification worker (`plyer`) plus async Discord, Slack, Telegram, and custom JSON webhook routing with per-event toggles and cooldown deduplication.
- 🔒 **Local-First Security:** Binds to `127.0.0.1` by default (opt-in `--lan` exposure), enforces token/session-cookie authentication (`HttpOnly`, `SameSite=Strict`) with brute-force rate limiting and in-app token rotation, locks down CORS, escapes untrusted device strings against XSS, and validates SSDP/UPnP URLs against SSRF.
- 💾 **Persistent SQLite Storage & Rotating Logs:** Auto-migrates legacy JSON state into `%ProgramData%\ThreatMonitor` (or `%LOCALAPPDATA%\ThreatMonitor`) using SQLite WAL mode and rotating 2 MB log files.

## Tech Stack

| Layer | Technology |
|---|---|
| Wi-Fi Packet Sniffing | Scapy, Nmap, mDNS, NetBIOS |
| Bluetooth Scanning | Bleak |
| Backend API | Flask (Python) |
| Frontend | HTML5, Vanilla JS, CSS3 |
| Database & Logs | SQLite (WAL) + RotatingFileHandler |
| OS Notifications | Plyer (Windows Balloon-tips) |

## Requirements

- Python 3.8+
- Administrator/root privileges (required for raw packet sniffing and Nmap)
- Wi-Fi adapter (for network scanning)
- Bluetooth adapter (for BLE sweeping)

## Setup (First Time Only)

1. Clone the repo:
```bash
git clone https://github.com/Pr1nce-Raj/Threat_monitor.git
cd Threat_monitor
```

2. Run the setup script to install dependencies:
```bash
setup.bat
```
*That’s it. Setup only needs to be done once.*

## Running the System

### Start the Monitor (Admin Required)

Double-click `app_launcher.py` (ensure you run it as an Administrator)

- Starts the background scanning daemon for Wi-Fi and Bluetooth.
- Launches the local web server bound to `127.0.0.1:5000` (pass `--lan` or set `THREAT_MONITOR_LAN=1` to share on your local network).
- Automatically opens the tokenized dashboard URL, or authenticate with the access token printed in the console.

## Future Roadmap 🔮

As this project continues to evolve, the following features are planned:

| Feature | Description |
|---|---|
| **Background Daemonization** | Packaging the application to run as a silent Windows Service or Linux `systemd` daemon that starts automatically on boot. |
| **Signed Commercial Installer** | Bundling Nmap and Npcap OEM inside an Inno Setup / WiX installer for single-click customer onboarding. |
