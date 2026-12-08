# IT Tools (Clone of it-tools.khaisangcorp.vn)

Full-stack Flask + Tailwind CSS clone of **IT Tools** with all 12 tools, switch inventory management, real-time SSE MAC port tracer, DNS/MAC/SSL backend APIs, and PDF encryption/compression.

## Included Tools

1. **Port Tracer** (`/`) — Real-time SSE MAC address tracer across switch inventory (ICMP ping + SSH via Paramiko for Cisco IOS, H3C Comware, Cisco NX-OS, Arista EOS, Juniper Junos), plus Switch Inventory CRUD & YAML import.
2. **Switch Config** (`/config-template`) — Config generator for Cisco IOS, H3C Comware, and Aruba, plus Reverse Config Translator.
3. **DNS Lookup** (`/dns`) — Queries A, AAAA, CNAME, MX, NS, and TXT records via `dnspython` (`/api/dns`).
4. **MAC Vendor** (`/mac`) — IEEE OUI vendor lookup (`/api/mac`).
5. **SSL/TLS Check** (`/ssl`) — Live X.509 certificate inspector (`/api/ssl`).
6. **Subnet Calc** (`/subnet`) — Interactive IPv4 CIDR / subnet mask calculator.
7. **RAID Calc** (`/raid`) — RAID 0, 1, 5, 6, 10, 50, 60, Z1, Z2, Z3 capacity & efficiency calculator.
8. **Chmod Calc** (`/chmod`) — Linux octal & symbolic permissions calculator.
9. **Cron Helper** (`/cron`) — Interactive 5-field crontab builder & human-readable translator.
10. **Password Gen** (`/password`) — Cryptographically random password generator with strength meter.
11. **QR Generator** (`/qr`) — Text/URL & Wi-Fi QR code generator with PNG export.
12. **PDF Tools** (`/pdf`) — PDF password protection (`/api/pdf/encrypt`) and lossless compression (`/api/pdf/compress`).

## Setup & Run

```powershell
# Activate virtual environment and run server
& "d:\DUAN\IT TOOL\.venv\Scripts\python.exe" "d:\DUAN\IT TOOL\app.py"
```

Open `http://127.0.0.1:5000/` in your browser.

## Run Tests

```powershell
& "d:\DUAN\IT TOOL\.venv\Scripts\python.exe" "d:\DUAN\IT TOOL\tests\test_app.py"
```
