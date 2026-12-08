from __future__ import annotations

import datetime
import io
import json
import os
import platform
import re
import socket
import ssl
import subprocess
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import dns.exception
import dns.resolver
import paramiko
import yaml
from cryptography import x509
from cryptography.x509.oid import NameOID
from flask import (
    Flask,
    Response,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    stream_with_context,
    url_for,
)
from mac_vendor_lookup import AsyncMacLookup, BaseMacLookup
from pypdf import PdfReader, PdfWriter

BASE_DIR = Path(__file__).resolve().parent
DATA_FILE = BASE_DIR / "data" / "switches.json"

DEFAULT_ZONES = [
    "Access",
    "Branch",
    "Core",
    "Datacenter",
    "Default",
    "ENL SWITCH",
    "EVP SWITCH",
]

# Built-in quick OUI overrides / common enterprise network vendors
KNOWN_OUI_FALLBACK = {
    "001A2B": "Ayecom Technology Co., Ltd.",
    "005056": "VMware, Inc.",
    "000C29": "VMware, Inc.",
    "080027": "Oracle VirtualBox",
    "B827EB": "Raspberry Pi Foundation",
    "DC:A6:32".replace(":", ""): "Raspberry Pi Trading Ltd",
    "001B63": "Apple, Inc.",
    "3C22FB": "Apple, Inc.",
    "F4F5D8": "Google, Inc.",
}

app = Flask(__name__)
app.secret_key = os.environ.get("IT_TOOLS_SECRET_KEY", "it-tools-khaisangcorp-local-key")
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50MB max upload (PDF Tools)

_inventory_lock = threading.Lock()
_oui_cache: dict[str, str] | None = None
_mac_lock = threading.Lock()


def get_oui_map() -> dict[str, str]:
    global _oui_cache
    with _mac_lock:
        if _oui_cache is not None:
            return _oui_cache
        mapping: dict[str, str] = {}
        base = BaseMacLookup()
        vendors_file = base.find_vendors_list()
        if not vendors_file:
            try:
                import asyncio
                asyncio.run(AsyncMacLookup().update_vendors())
                vendors_file = base.find_vendors_list()
            except Exception:
                vendors_file = None
        if vendors_file and Path(vendors_file).exists():
            with open(vendors_file, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if ":" in line:
                        prefix, vendor = line.strip().split(":", 1)
                        mapping[prefix.upper()] = vendor.strip()
        _oui_cache = mapping
        return _oui_cache


def load_switches() -> list[dict]:
    with _inventory_lock:
        if not DATA_FILE.exists():
            return []
        with DATA_FILE.open("r", encoding="utf-8") as f:
            return json.load(f)


def save_switches(switches: list[dict]) -> None:
    with _inventory_lock:
        DATA_FILE.parent.mkdir(parents=True, exist_ok=True)
        with DATA_FILE.open("w", encoding="utf-8") as f:
            json.dump(switches, f, indent=2, ensure_ascii=False)


def get_zones(switches: list[dict]) -> list[str]:
    zones = set(DEFAULT_ZONES)
    for sw in switches:
        grp = (sw.get("group") or "").strip()
        if grp:
            zones.add(grp)
    return sorted(zones)


def normalize_mac_hex(raw: str) -> str:
    return re.sub(r"[^A-Fa-f0-9]", "", raw or "").upper()


def format_colon_mac(hex12: str) -> str:
    return ":".join(hex12[i : i + 2] for i in range(0, len(hex12), 2)).lower()


def format_cisco_mac(hex12: str) -> str:
    return ".".join(hex12[i : i + 4] for i in range(0, 12, 4)).lower()


def format_h3c_mac(hex12: str) -> str:
    return "-".join(hex12[i : i + 4] for i in range(0, 12, 4)).lower()


def lookup_mac_vendor(raw_mac: str) -> str | None:
    clean = normalize_mac_hex(raw_mac)
    if len(clean) < 6:
        return None
    oui = clean[:6]

    oui_map = get_oui_map()
    if oui in oui_map:
        return oui_map[oui]

    if oui in KNOWN_OUI_FALLBACK:
        return KNOWN_OUI_FALLBACK[oui]

    # Online fallback if local DB missed an entry
    try:
        colon_oui = ":".join(oui[i : i + 2] for i in range(0, 6, 2))
        req = urllib.request.Request(
            f"https://api.macvendors.com/{colon_oui}",
            headers={"User-Agent": "IT-Tools/1.0"},
        )
        with urllib.request.urlopen(req, timeout=2.5) as resp:
            if resp.status == 200:
                text = resp.read().decode("utf-8").strip()
                if text and "Not Found" not in text:
                    return text
    except Exception:
        pass

    return None


def icmp_ping(host: str, timeout_ms: int = 800) -> bool:
    is_win = platform.system().lower().startswith("win")
    cmd = (
        ["ping", "-n", "1", "-w", str(timeout_ms), host]
        if is_win
        else ["ping", "-c", "1", "-W", str(max(1, timeout_ms // 1000)), host]
    )
    try:
        kwargs = {}
        if is_win:
            kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
        res = subprocess.run(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=2,
            **kwargs,
        )
        return res.returncode == 0
    except Exception:
        return False


def check_tcp_port(host: str, port: int = 22, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def trace_mac_on_switch(sw: dict, hex_mac: str) -> dict:
    ip = sw["ip"]
    name = sw["name"]
    username = sw.get("username", "")
    password = sw.get("password", "")
    device_type = sw.get("device_type", "cisco_ios")

    ping_ok = icmp_ping(ip, timeout_ms=700)
    ssh_open = check_tcp_port(ip, 22, timeout=1.2)

    if not ping_ok and not ssh_open:
        return {
            "id": sw["id"],
            "switch": name,
            "ip": ip,
            "ping": "Offline",
            "status": "Error",
            "output": "ICMP timeout / Host unreachable",
        }

    ping_state = "Online" if ping_ok else "Offline"

    if not ssh_open:
        return {
            "id": sw["id"],
            "switch": name,
            "ip": ip,
            "ping": ping_state,
            "status": "Error",
            "output": "SSH port 22 closed or unreachable",
        }

    if not username or not password:
        return {
            "id": sw["id"],
            "switch": name,
            "ip": ip,
            "ping": ping_state,
            "status": "Error",
            "output": "Missing SSH password in inventory",
        }

    cisco_mac = format_cisco_mac(hex_mac)
    h3c_mac = format_h3c_mac(hex_mac)
    colon_mac = format_colon_mac(hex_mac)

    if device_type == "hp_comware":
        cmd = f"display mac-address {h3c_mac}"
        match_token = h3c_mac
    elif device_type == "juniper_junos":
        cmd = f"show ethernet-switching table | match {colon_mac}"
        match_token = colon_mac
    else:
        cmd = f"show mac address-table address {cisco_mac}"
        match_token = cisco_mac

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            hostname=ip,
            port=22,
            username=username,
            password=password,
            timeout=3.5,
            auth_timeout=3.5,
            banner_timeout=3.5,
            look_for_keys=False,
            allow_agent=False,
        )
        _, stdout, stderr = client.exec_command(cmd, timeout=5)
        out = stdout.read().decode("utf-8", errors="replace").strip()
        err = stderr.read().decode("utf-8", errors="replace").strip()
        combined = "\n".join(part for part in (out, err) if part)

        # Fallback older IOS syntax
        if (
            device_type == "cisco_ios"
            and ("Invalid input" in combined or "% " in combined)
        ):
            _, stdout2, _ = client.exec_command(
                f"show mac-address-table address {cisco_mac}", timeout=5
            )
            combined = stdout2.read().decode("utf-8", errors="replace").strip()

        matched_lines = [
            line.strip()
            for line in combined.splitlines()
            if match_token in line.lower()
            or colon_mac in line.lower()
            or h3c_mac in line.lower()
        ]
        if matched_lines:
            return {
                "id": sw["id"],
                "switch": name,
                "ip": ip,
                "ping": ping_state,
                "status": "Found",
                "output": "\n".join(matched_lines),
            }
        return {
            "id": sw["id"],
            "switch": name,
            "ip": ip,
            "ping": ping_state,
            "status": "Missing",
            "output": "MAC address not found in MAC table",
        }
    except Exception as exc:
        return {
            "id": sw["id"],
            "switch": name,
            "ip": ip,
            "ping": ping_state,
            "status": "Error",
            "output": f"SSH Error: {exc}",
        }
    finally:
        try:
            client.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Page Routes (12 Tools)
# ---------------------------------------------------------------------------


@app.route("/")
def index():
    switches = load_switches()
    zones = get_zones(switches)
    return render_template(
        "index.html",
        active_page="port_tracer",
        switches=switches,
        zones=zones,
    )


@app.route("/config-template")
def config_template():
    return render_template("config_template.html", active_page="config_template")


@app.route("/dns")
def dns_page():
    return render_template("dns.html", active_page="dns")


@app.route("/mac")
def mac_page():
    return render_template("mac.html", active_page="mac")


@app.route("/ssl")
def ssl_page():
    return render_template("ssl.html", active_page="ssl")


@app.route("/subnet")
def subnet_page():
    return render_template("subnet.html", active_page="subnet")


@app.route("/raid")
def raid_page():
    return render_template("raid.html", active_page="raid")


@app.route("/chmod")
def chmod_page():
    return render_template("chmod.html", active_page="chmod")


@app.route("/cron")
def cron_page():
    return render_template("cron.html", active_page="cron")


@app.route("/password")
def password_page():
    return render_template("password.html", active_page="password")


@app.route("/qr")
def qr_page():
    return render_template("qr.html", active_page="qr")


@app.route("/pdf")
def pdf_page():
    return render_template("pdf.html", active_page="pdf")


# ---------------------------------------------------------------------------
# Port Tracer Inventory CRUD + SSE Stream
# ---------------------------------------------------------------------------


@app.route("/inventory/add", methods=["POST"])
def inventory_add():
    name = (request.form.get("name") or "").strip()
    ip = (request.form.get("ip") or "").strip()
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    device_type = (request.form.get("device_type") or "cisco_ios").strip()
    group = (request.form.get("group") or "Default").strip()

    if not name or not ip or not username:
        flash("Hostname, IP, and Username are required.", "error")
        return redirect(url_for("index"))

    switches = load_switches()
    next_id = max((int(s["id"]) for s in switches), default=0) + 1
    switches.append(
        {
            "id": next_id,
            "name": name,
            "ip": ip,
            "username": username,
            "password": password,
            "device_type": device_type,
            "group": group or "Default",
        }
    )
    save_switches(switches)
    flash(f"Added switch '{name}' ({ip}) to inventory.", "success")
    return redirect(url_for("index"))


@app.route("/inventory/edit/<int:switch_id>", methods=["POST"])
def inventory_edit(switch_id: int):
    switches = load_switches()
    target = next((s for s in switches if int(s["id"]) == switch_id), None)
    if not target:
        flash(f"Switch #{switch_id} not found.", "error")
        return redirect(url_for("index"))

    target["name"] = (request.form.get("name") or target["name"]).strip()
    target["ip"] = (request.form.get("ip") or target["ip"]).strip()
    target["username"] = (request.form.get("username") or target["username"]).strip()
    new_pw = request.form.get("password")
    if new_pw:
        target["password"] = new_pw
    target["device_type"] = (request.form.get("device_type") or target["device_type"]).strip()
    target["group"] = (request.form.get("group") or "Default").strip()

    save_switches(switches)
    flash(f"Updated switch '{target['name']}'.", "success")
    return redirect(url_for("index"))


@app.route("/inventory/delete/<int:switch_id>", methods=["POST"])
def inventory_delete(switch_id: int):
    switches = load_switches()
    remaining = [s for s in switches if int(s["id"]) != switch_id]
    if len(remaining) == len(switches):
        flash(f"Switch #{switch_id} not found.", "error")
    else:
        save_switches(remaining)
        flash("Device removed from inventory.", "success")
    return redirect(url_for("index"))


@app.route("/inventory/import", methods=["POST"])
def inventory_import():
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        flash("Please select a YAML file to import.", "error")
        return redirect(url_for("index"))

    try:
        parsed = yaml.safe_load(uploaded.read().decode("utf-8"))
    except Exception as exc:
        flash(f"Invalid YAML file: {exc}", "error")
        return redirect(url_for("index"))

    items: list[dict] = []
    if isinstance(parsed, list):
        items = [x for x in parsed if isinstance(x, dict)]
    elif isinstance(parsed, dict):
        if isinstance(parsed.get("devices"), list):
            items = [x for x in parsed["devices"] if isinstance(x, dict)]
        elif isinstance(parsed.get("switches"), list):
            items = [x for x in parsed["switches"] if isinstance(x, dict)]
        else:
            for k, v in parsed.items():
                if isinstance(v, dict):
                    entry = dict(v)
                    entry.setdefault("name", str(k))
                    items.append(entry)

    if not items:
        flash("No valid device entries found in YAML.", "error")
        return redirect(url_for("index"))

    switches = load_switches()
    next_id = max((int(s["id"]) for s in switches), default=0) + 1
    added = 0

    for item in items:
        ip = str(item.get("host") or item.get("ip") or "").strip()
        name = str(item.get("name") or ip).strip()
        if not ip:
            continue
        switches.append(
            {
                "id": next_id,
                "name": name,
                "ip": ip,
                "username": str(item.get("username") or "readonly").strip(),
                "password": str(item.get("password") or ""),
                "device_type": str(item.get("device_type") or "cisco_ios").strip(),
                "group": str(item.get("group") or "Default").strip(),
            }
        )
        next_id += 1
        added += 1

    save_switches(switches)
    flash(f"Imported {added} device(s) from YAML.", "success")
    return redirect(url_for("index"))


@app.route("/stream_search")
def stream_search():
    raw_mac = request.args.get("mac", "")
    group = (request.args.get("group") or "All").strip()
    clean_hex = normalize_mac_hex(raw_mac)

    def sse(payload: dict) -> str:
        return f"data: {json.dumps(payload)}\n\n"

    def generate():
        if len(clean_hex) != 12:
            yield sse({"error": "Invalid MAC address format. Enter 12 hex characters (e.g. 00:11:22:33:44:55)."})
            return

        formatted_mac = format_colon_mac(clean_hex).upper()
        vendor = lookup_mac_vendor(clean_hex) or "Unknown"

        all_switches = load_switches()
        if group and group.lower() != "all":
            target_switches = [s for s in all_switches if (s.get("group") or "Default") == group]
        else:
            target_switches = all_switches

        yield sse(
            {
                "type": "init",
                "mac": formatted_mac,
                "vendor": vendor,
                "total": len(target_switches),
                "switches": [
                    {
                        "id": s["id"],
                        "name": s["name"],
                        "ip": s["ip"],
                        "group": s.get("group", "Default"),
                    }
                    for s in target_switches
                ],
            }
        )

        if not target_switches:
            yield sse({"type": "done"})
            return

        with ThreadPoolExecutor(max_workers=12) as pool:
            futures = [pool.submit(trace_mac_on_switch, sw, clean_hex) for sw in target_switches]
            for fut in as_completed(futures):
                try:
                    res = fut.result()
                except Exception as exc:
                    res = {
                        "id": 0,
                        "switch": "Unknown",
                        "ip": "",
                        "ping": "Offline",
                        "status": "Error",
                        "output": str(exc),
                    }
                yield sse({"type": "result", "data": res})

        yield sse({"type": "done"})

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


# ---------------------------------------------------------------------------
# JSON & Binary APIs
# ---------------------------------------------------------------------------


@app.route("/api/dns")
def api_dns():
    domain = (request.args.get("domain") or "").strip().lower()
    domain = re.sub(r"^https?://", "", domain).split("/")[0].split(":")[0]

    if not domain or "." not in domain:
        return jsonify({"error": "Please enter a valid domain name."}), 400

    resolver = dns.resolver.Resolver()
    resolver.timeout = 4.0
    resolver.lifetime = 6.0

    record_types = ["A", "AAAA", "CNAME", "MX", "NS", "TXT"]
    result: dict[str, list[str]] = {t: [] for t in record_types}

    for rtype in record_types:
        try:
            answers = resolver.resolve(domain, rtype)
            if rtype == "MX":
                result[rtype] = sorted(
                    [f"{r.preference} {r.exchange}" for r in answers],
                    key=lambda x: int(x.split()[0]),
                )
            elif rtype == "TXT":
                result[rtype] = [r.to_text() for r in answers]
            else:
                result[rtype] = [r.to_text() for r in answers]
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            result[rtype] = []
        except Exception:
            result[rtype] = []

    return jsonify(result)


@app.route("/api/mac")
def api_mac():
    raw_mac = request.args.get("mac", "")
    clean = normalize_mac_hex(raw_mac)
    if len(clean) < 6:
        return jsonify({"error": "Please enter at least 6 hex characters (OUI)."}), 400

    vendor = lookup_mac_vendor(clean)
    if vendor:
        return jsonify({"vendor": vendor})
    return jsonify({"error": "Vendor not found for this OUI."}), 404


@app.route("/api/ssl")
def api_ssl():
    raw_domain = (request.args.get("domain") or "").strip()
    clean = re.sub(r"^https?://", "", raw_domain, flags=re.IGNORECASE).split("/")[0]
    if not clean:
        return jsonify({"error": "Domain is required."}), 400

    if ":" in clean:
        host, port_str = clean.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            return jsonify({"error": "Invalid port number."}), 400
    else:
        host, port = clean, 443

    der_cert: bytes | None = None
    verified = True

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
    except ssl.SSLCertVerificationError:
        verified = False
        try:
            unverified_ctx = ssl._create_unverified_context()
            with socket.create_connection((host, port), timeout=5) as sock:
                with unverified_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    der_cert = ssock.getpeercert(binary_form=True)
        except Exception as exc:
            return jsonify({"error": "SSL Handshake Failed", "details": str(exc)}), 502
    except Exception as exc:
        return jsonify({"error": "Connection Failed", "details": str(exc)}), 502

    if not der_cert:
        return jsonify({"error": "No certificate presented by server."}), 502

    cert = x509.load_der_x509_certificate(der_cert)

    def get_attr(name_obj: x509.Name, oid) -> str | None:
        attrs = name_obj.get_attributes_for_oid(oid)
        return attrs[0].value if attrs else None

    subject = get_attr(cert.subject, NameOID.COMMON_NAME) or host
    organization = get_attr(cert.subject, NameOID.ORGANIZATION_NAME) or "N/A"
    issuer = (
        get_attr(cert.issuer, NameOID.ORGANIZATION_NAME)
        or get_attr(cert.issuer, NameOID.COMMON_NAME)
        or "Unknown CA"
    )
    serial_hex = format(cert.serial_number, "X")

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    now = datetime.datetime.now(datetime.timezone.utc)
    days_remaining = (not_after - now).days

    def fmt_gmt(dt: datetime.datetime) -> str:
        day_str = f"{dt.day:2d}"
        return dt.strftime(f"%b {day_str} %H:%M:%S %Y GMT")

    return jsonify(
        {
            "subject": subject,
            "organization": organization,
            "issuer": issuer,
            "serial_number": serial_hex,
            "valid_from": fmt_gmt(not_before),
            "valid_to": fmt_gmt(not_after),
            "days_remaining": days_remaining,
            "is_valid": verified and days_remaining > 0 and now >= not_before,
        }
    )


@app.route("/api/pdf/encrypt", methods=["POST"])
def api_pdf_encrypt():
    uploaded = request.files.get("file")
    password = request.form.get("password") or ""

    if not uploaded:
        return jsonify({"error": "No PDF file uploaded."}), 400
    if not password:
        return jsonify({"error": "Password is required."}), 400

    try:
        reader = PdfReader(io.BytesIO(uploaded.read()))
        writer = PdfWriter()
        for page in reader.pages:
            writer.add_page(page)
        if reader.metadata:
            writer.add_metadata(reader.metadata)
        writer.encrypt(password, algorithm="AES-256")

        out = io.BytesIO()
        writer.write(out)
        out.seek(0)
        return send_file(
            out,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"protected_{uploaded.filename or 'document.pdf'}",
        )
    except Exception as exc:
        return jsonify({"error": f"Failed to encrypt PDF: {exc}"}), 400


@app.route("/api/pdf/compress", methods=["POST"])
def api_pdf_compress():
    uploaded = request.files.get("file")
    if not uploaded:
        return jsonify({"error": "No PDF file uploaded."}), 400

    try:
        reader = PdfReader(io.BytesIO(uploaded.read()))
        writer = PdfWriter()
        for page in reader.pages:
            writer.add_page(page)
        for page in writer.pages:
            try:
                page.compress_content_streams()
            except Exception:
                pass
        try:
            writer.compress_identical_objects(remove_identicals=True, remove_orphans=True)
        except Exception:
            pass

        out = io.BytesIO()
        writer.write(out)
        out.seek(0)
        return send_file(
            out,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"compressed_{uploaded.filename or 'document.pdf'}",
        )
    except Exception as exc:
        return jsonify({"error": f"Failed to compress PDF: {exc}"}), 400


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=True)
