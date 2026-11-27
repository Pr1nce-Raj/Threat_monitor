import collections
import json
import logging
import logging.handlers
import os
import secrets
import sqlite3
import sys
import threading
from datetime import datetime


HISTORY_MAX = 1440  # Keep last 24 hrs of per-minute snapshots

LEGACY_DIR = (
    os.path.dirname(os.path.abspath(sys.executable))
    if getattr(sys, "frozen", False)
    else os.path.dirname(os.path.abspath(__file__))
)


def _is_dir_writable(path):
    try:
        os.makedirs(path, exist_ok=True)
        probe = os.path.join(path, ".write_probe")
        with open(probe, "w", encoding="utf-8") as f:
            f.write("ok")
        os.remove(probe)
        return True
    except Exception:
        return False


def get_data_dir():
    override = os.environ.get("THREAT_MONITOR_DATA_DIR", "").strip()
    if override:
        os.makedirs(override, exist_ok=True)
        return override

    candidates = []
    if sys.platform == "win32":
        if os.environ.get("ProgramData"):
            candidates.append(os.path.join(os.environ["ProgramData"], "ThreatMonitor"))
        if os.environ.get("LOCALAPPDATA"):
            candidates.append(os.path.join(os.environ["LOCALAPPDATA"], "ThreatMonitor"))
    else:
        xdg = os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
        candidates.append(os.path.join(xdg, "ThreatMonitor"))

    candidates.append(os.path.join(os.path.expanduser("~"), ".threat_monitor"))
    for cand in candidates:
        if _is_dir_writable(cand):
            return cand
    return LEGACY_DIR


DATA_DIR = get_data_dir()
LOG_DIR = os.path.join(DATA_DIR, "logs")
os.makedirs(LOG_DIR, exist_ok=True)

SQLITE_DB_PATH = os.path.join(DATA_DIR, "threat_monitor.db")
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")
WIFI_LOG_PATH = os.path.join(LOG_DIR, "wifi_activity.log")
BT_LOG_PATH = os.path.join(LOG_DIR, "bluetooth_activity.log")

_db_lock = threading.RLock()
_log_lock = threading.RLock()
_config_lock = threading.RLock()
_conn = None
_initialized = False

_wifi_logger = None
_bt_logger = None


def _get_conn():
    global _conn
    if _conn is None:
        _conn = sqlite3.connect(SQLITE_DB_PATH, timeout=30.0, check_same_thread=False)
        _conn.row_factory = sqlite3.Row
        _conn.execute("PRAGMA journal_mode=WAL;")
        _conn.execute("PRAGMA synchronous=NORMAL;")
    return _conn


def _setup_loggers():
    global _wifi_logger, _bt_logger

    # Seed new rotated logs once from legacy logs if present
    legacy_pairs = [
        (WIFI_LOG_PATH, os.path.join(LEGACY_DIR, "activity_log.txt")),
        (BT_LOG_PATH, os.path.join(LEGACY_DIR, "bluetooth_activity_log.txt")),
    ]
    for new_path, old_path in legacy_pairs:
        if not os.path.exists(new_path) and os.path.exists(old_path):
            try:
                with open(old_path, "r", encoding="utf-8", errors="replace") as src:
                    tail = collections.deque(src, maxlen=500)
                with open(new_path, "w", encoding="utf-8") as dst:
                    dst.writelines(tail)
            except Exception:
                pass

    fmt = logging.Formatter("[%(asctime)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")

    def make_logger(name, filepath):
        logger = logging.getLogger(name)
        logger.setLevel(logging.INFO)
        logger.propagate = False
        if not logger.handlers:
            handler = logging.handlers.RotatingFileHandler(
                filepath,
                maxBytes=2 * 1024 * 1024,
                backupCount=5,
                encoding="utf-8",
            )
            handler.setFormatter(fmt)
            logger.addHandler(handler)
        return logger

    _wifi_logger = make_logger("threat_monitor.wifi", WIFI_LOG_PATH)
    _bt_logger = make_logger("threat_monitor.bluetooth", BT_LOG_PATH)


def _decode_signal(raw):
    if raw is None or raw == "" or raw == "N/A":
        return "N/A"
    s = str(raw).strip()
    if s.lstrip("-").isdigit():
        return int(s)
    try:
        val = float(s)
        return int(val) if val.is_integer() else val
    except ValueError:
        return s


def _safe_json_loads(text, default):
    if not text:
        return default
    try:
        return json.loads(text)
    except Exception:
        return default


def _migrate_legacy_json_if_needed(conn):
    # 1. Wi-Fi devices
    wifi_count = conn.execute("SELECT COUNT(*) FROM wifi_devices").fetchone()[0]
    legacy_wifi = os.path.join(LEGACY_DIR, "known_devices.json")
    if wifi_count == 0 and os.path.exists(legacy_wifi):
        try:
            with open(legacy_wifi, "r", encoding="utf-8") as f:
                raw = f.read().strip()
                data = json.loads(raw) if raw else {}
            if isinstance(data, dict):
                rows = []
                for mac, d in data.items():
                    if not isinstance(d, dict):
                        continue
                    norm_mac = str(mac).lower().replace("-", ":")
                    rows.append((
                        norm_mac,
                        str(d.get("ip", "")),
                        str(d.get("hostname", "Unnamed Device")),
                        str(d.get("vendor", "Unknown Manufacturer")),
                        str(d.get("status", "unknown")),
                        str(d.get("os", "Unknown")),
                        json.dumps(d.get("ports", [])),
                        json.dumps(d.get("history", [d.get("ip", "")])[-50:]),
                        str(d.get("first_seen", "")),
                        str(d.get("last_seen", "")),
                        str(d.get("nickname", "")),
                        str(d.get("friendly_name", "")),
                        str(d.get("device_type", "Generic Device")),
                    ))
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO wifi_devices
                    (mac, ip, hostname, vendor, status, os, ports_json, history_json,
                     first_seen, last_seen, nickname, friendly_name, device_type)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )
        except Exception:
            pass

    # 2. Bluetooth devices
    bt_count = conn.execute("SELECT COUNT(*) FROM bluetooth_devices").fetchone()[0]
    legacy_bt = os.path.join(LEGACY_DIR, "known_bluetooth_devices.json")
    if bt_count == 0 and os.path.exists(legacy_bt):
        try:
            with open(legacy_bt, "r", encoding="utf-8") as f:
                raw = f.read().strip()
                data = json.loads(raw) if raw else {}
            if isinstance(data, dict):
                rows = []
                for addr, d in data.items():
                    if not isinstance(d, dict):
                        continue
                    norm_addr = str(addr).upper().replace("-", ":")
                    rows.append((
                        norm_addr,
                        str(d.get("name", "Unknown/Hidden")),
                        str(d.get("nickname", "")),
                        str(d.get("status", "suspicious")),
                        str(d.get("first_seen", "")),
                        str(d.get("last_seen", "")),
                        str(d.get("signal", "N/A")),
                        json.dumps(d.get("history", [])[-20:]),
                    ))
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO bluetooth_devices
                    (address, name, nickname, status, first_seen, last_seen, signal, history_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows,
                )
        except Exception:
            pass

    # 3. Scan history
    hist_count = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
    legacy_hist = os.path.join(LEGACY_DIR, "scan_history.json")
    if hist_count == 0 and os.path.exists(legacy_hist):
        try:
            with open(legacy_hist, "r", encoding="utf-8") as f:
                raw = f.read().strip()
                data = json.loads(raw) if raw else []
            if isinstance(data, list):
                rows = [
                    (
                        str(item.get("time", "")),
                        int(item.get("total", 0)),
                        int(item.get("trusted", 0)),
                        int(item.get("unknown", 0)),
                        int(item.get("suspicious", 0)),
                    )
                    for item in data[-HISTORY_MAX:]
                    if isinstance(item, dict)
                ]
                conn.executemany(
                    """
                    INSERT INTO scan_history (time, total, trusted, unknown, suspicious)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    rows,
                )
        except Exception:
            pass


def init_storage():
    global _initialized
    with _db_lock:
        if _initialized:
            return
        _setup_loggers()
        conn = _get_conn()
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS wifi_devices (
                mac TEXT PRIMARY KEY,
                ip TEXT NOT NULL DEFAULT '',
                hostname TEXT NOT NULL DEFAULT 'Unnamed Device',
                vendor TEXT NOT NULL DEFAULT 'Unknown Manufacturer',
                status TEXT NOT NULL DEFAULT 'unknown',
                os TEXT NOT NULL DEFAULT 'Unknown',
                ports_json TEXT NOT NULL DEFAULT '[]',
                history_json TEXT NOT NULL DEFAULT '[]',
                first_seen TEXT NOT NULL DEFAULT '',
                last_seen TEXT NOT NULL DEFAULT '',
                nickname TEXT NOT NULL DEFAULT '',
                friendly_name TEXT NOT NULL DEFAULT '',
                device_type TEXT NOT NULL DEFAULT 'Generic Device'
            );

            CREATE TABLE IF NOT EXISTS bluetooth_devices (
                address TEXT PRIMARY KEY,
                name TEXT NOT NULL DEFAULT 'Unknown/Hidden',
                nickname TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'suspicious',
                first_seen TEXT NOT NULL DEFAULT '',
                last_seen TEXT NOT NULL DEFAULT '',
                signal TEXT NOT NULL DEFAULT 'N/A',
                history_json TEXT NOT NULL DEFAULT '[]'
            );

            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time TEXT NOT NULL,
                total INTEGER NOT NULL DEFAULT 0,
                trusted INTEGER NOT NULL DEFAULT 0,
                unknown INTEGER NOT NULL DEFAULT 0,
                suspicious INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        _migrate_legacy_json_if_needed(conn)
        conn.commit()
        _initialized = True


DEFAULT_ALERT_CONFIG = {
    "desktop_enabled": True,
    "discord_webhook": "",
    "slack_webhook": "",
    "telegram_bot_token": "",
    "telegram_chat_id": "",
    "custom_webhook": "",
    "rules": {
        "new_device": True,
        "dangerous_port": True,
        "arp_spoof": True,
        "high_upload": True,
    },
}


def _read_config_unlocked():
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                data = json.load(f)
                return data if isinstance(data, dict) else {}
        except Exception:
            pass
    return {}


def _write_config_unlocked(cfg):
    try:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        if sys.platform != "win32":
            os.chmod(CONFIG_PATH, 0o600)
        return True
    except Exception:
        return False


def get_or_create_auth_token():
    env_tok = os.environ.get("THREAT_MONITOR_TOKEN", "").strip()
    if env_tok:
        return env_tok

    with _config_lock:
        cfg = _read_config_unlocked()
        token = str(cfg.get("api_token", "")).strip()
        if not token:
            token = secrets.token_urlsafe(24)
            cfg["api_token"] = token
            _write_config_unlocked(cfg)
        return token


def rotate_auth_token():
    new_token = secrets.token_urlsafe(24)
    with _config_lock:
        cfg = _read_config_unlocked()
        cfg["api_token"] = new_token
        _write_config_unlocked(cfg)
    return new_token


def get_alert_config():
    with _config_lock:
        cfg = _read_config_unlocked()
        stored = cfg.get("alerts") if isinstance(cfg.get("alerts"), dict) else {}
        merged_rules = dict(DEFAULT_ALERT_CONFIG["rules"])
        if isinstance(stored.get("rules"), dict):
            for k in merged_rules:
                if k in stored["rules"]:
                    merged_rules[k] = bool(stored["rules"][k])
        return {
            "desktop_enabled": bool(stored.get("desktop_enabled", True)),
            "discord_webhook": str(stored.get("discord_webhook", "")).strip(),
            "slack_webhook": str(stored.get("slack_webhook", "")).strip(),
            "telegram_bot_token": str(stored.get("telegram_bot_token", "")).strip(),
            "telegram_chat_id": str(stored.get("telegram_chat_id", "")).strip(),
            "custom_webhook": str(stored.get("custom_webhook", "")).strip(),
            "rules": merged_rules,
        }


def save_alert_config(updates):
    if not isinstance(updates, dict):
        return get_alert_config()

    secret_fields = (
        "discord_webhook",
        "slack_webhook",
        "telegram_bot_token",
        "custom_webhook",
    )
    with _config_lock:
        cfg = _read_config_unlocked()
        current = get_alert_config()

        if "desktop_enabled" in updates:
            current["desktop_enabled"] = bool(updates["desktop_enabled"])

        for field in secret_fields:
            if field in updates:
                val = updates[field]
                if val is not None and val != "__KEEP__":
                    current[field] = str(val).strip()

        if "telegram_chat_id" in updates and updates["telegram_chat_id"] is not None:
            current["telegram_chat_id"] = str(updates["telegram_chat_id"]).strip()

        if isinstance(updates.get("rules"), dict):
            for k in current["rules"]:
                if k in updates["rules"]:
                    current["rules"][k] = bool(updates["rules"][k])

        cfg["alerts"] = current
        _write_config_unlocked(cfg)
        return current


def log_activity(message, log_type="wifi"):
    init_storage()
    clean_msg = str(message).replace("\r", " ").replace("\n", " ")
    with _log_lock:
        logger = _bt_logger if log_type == "bluetooth" else _wifi_logger
        if logger is not None:
            logger.info(clean_msg)


def read_logs(n=100, log_type="wifi"):
    init_storage()
    filepath = BT_LOG_PATH if log_type == "bluetooth" else WIFI_LOG_PATH
    with _log_lock:
        if not os.path.exists(filepath):
            return []
        try:
            with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                lines = list(collections.deque(f, maxlen=n))
        except Exception:
            return []

    result = []
    for line in reversed(lines):
        line = line.strip()
        if not line:
            continue
        if line.startswith("[") and len(line) >= 22 and line[20] == "]":
            ts = line[1:20]
            msg = line[22:]
        else:
            ts, msg = "", line
        severity = "ok"
        if any(x in msg for x in ["ALERT", "NEW DEVICE", "SUSPICIOUS BT"]):
            severity = "alert"
        elif any(x in msg for x in ["SUSPICIOUS", "Spoofing"]):
            severity = "warn"
        result.append({"time": ts, "msg": msg, "type": severity})
    return result


def load_scan_history():
    init_storage()
    with _db_lock:
        rows = _get_conn().execute(
            "SELECT time, total, trusted, unknown, suspicious FROM scan_history ORDER BY id ASC"
        ).fetchall()
    return [
        {
            "time": r["time"],
            "total": r["total"],
            "trusted": r["trusted"],
            "unknown": r["unknown"],
            "suspicious": r["suspicious"],
        }
        for r in rows
    ]


def append_scan_history(devices, history_max=HISTORY_MAX):
    init_storage()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total = len(devices)
    trusted = sum(1 for d in devices if d.get("status") in ("trusted", "self"))
    unknown = sum(1 for d in devices if d.get("status") == "unknown")
    suspicious = sum(1 for d in devices if d.get("status") == "suspicious")

    with _db_lock:
        try:
            conn = _get_conn()
            conn.execute(
                "INSERT INTO scan_history (time, total, trusted, unknown, suspicious) VALUES (?, ?, ?, ?, ?)",
                (now, total, trusted, unknown, suspicious),
            )
            conn.execute(
                """
                DELETE FROM scan_history
                WHERE id NOT IN (
                    SELECT id FROM scan_history ORDER BY id DESC LIMIT ?
                )
                """,
                (history_max,),
            )
            conn.commit()
        except Exception as e:
            log_activity(f"HISTORY DB ERROR: Could not write scan history — {e}")


def _wifi_row_to_dict(row):
    return {
        "ip": row["ip"],
        "hostname": row["hostname"],
        "vendor": row["vendor"],
        "status": row["status"],
        "os": row["os"],
        "ports": _safe_json_loads(row["ports_json"], []),
        "history": _safe_json_loads(row["history_json"], []),
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "nickname": row["nickname"],
        "friendly_name": row["friendly_name"],
        "device_type": row["device_type"],
    }


def _bt_row_to_dict(row):
    return {
        "address": row["address"],
        "name": row["name"],
        "nickname": row["nickname"],
        "status": row["status"],
        "first_seen": row["first_seen"],
        "last_seen": row["last_seen"],
        "signal": _decode_signal(row["signal"]),
        "history": _safe_json_loads(row["history_json"], []),
    }


def load_known_devices():
    init_storage()
    with _db_lock:
        rows = _get_conn().execute("SELECT * FROM wifi_devices").fetchall()
    return {r["mac"]: _wifi_row_to_dict(r) for r in rows}


def get_wifi_device(mac):
    init_storage()
    mac = str(mac).lower().replace("-", ":")
    with _db_lock:
        row = _get_conn().execute(
            "SELECT * FROM wifi_devices WHERE mac = ?", (mac,)
        ).fetchone()
    return _wifi_row_to_dict(row) if row else None


def save_wifi_device(mac, ip, hostname, vendor, ports, os_guess, friendly_name="", device_type="Generic Device"):
    """
    Insert or update a Wi-Fi device in SQLite.
    Returns (is_new, saved_entry_dict, ip_changed_while_blocked).
    """
    init_storage()
    mac = str(mac).lower().replace("-", ":")
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    is_new = False
    ip_changed_while_blocked = False

    with _db_lock:
        conn = _get_conn()
        row = conn.execute("SELECT * FROM wifi_devices WHERE mac = ?", (mac,)).fetchone()
        if row is None:
            is_new = True
            entry = {
                "ip": ip,
                "hostname": hostname,
                "vendor": vendor,
                "status": "unknown",
                "os": os_guess,
                "ports": list(ports or []),
                "history": [ip],
                "first_seen": now,
                "last_seen": now,
                "nickname": "",
                "friendly_name": friendly_name or "",
                "device_type": device_type or "Generic Device",
            }
            conn.execute(
                """
                INSERT INTO wifi_devices
                (mac, ip, hostname, vendor, status, os, ports_json, history_json,
                 first_seen, last_seen, nickname, friendly_name, device_type)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mac,
                    entry["ip"],
                    entry["hostname"],
                    entry["vendor"],
                    entry["status"],
                    entry["os"],
                    json.dumps(entry["ports"]),
                    json.dumps(entry["history"]),
                    entry["first_seen"],
                    entry["last_seen"],
                    entry["nickname"],
                    entry["friendly_name"],
                    entry["device_type"],
                ),
            )
            conn.commit()
            resolved_info = f" Name={friendly_name}, Type={device_type}" if friendly_name else ""
            log_activity(f"NEW DEVICE: Discovered {vendor} ({mac}) at {ip}{resolved_info}")
        else:
            entry = _wifi_row_to_dict(row)
            if entry["ip"] != ip:
                log_activity(f"INFO: Device {mac} changed IP from {entry['ip']} to {ip}")
                history = (entry.get("history") or []) + [ip]
                entry["history"] = history[-50:]
                if entry.get("status") == "blocked":
                    ip_changed_while_blocked = True

            updated_fields = []
            if friendly_name and entry.get("friendly_name") != friendly_name:
                entry["friendly_name"] = friendly_name
                updated_fields.append(f"Name={friendly_name}")
            if device_type and device_type != "Generic Device" and entry.get("device_type", "Generic Device") != device_type:
                entry["device_type"] = device_type
                updated_fields.append(f"Type={device_type}")
            if updated_fields:
                log_activity(f"ACTIVE DISCOVERY: Resolved details for {ip} ({mac}): {', '.join(updated_fields)}")

            new_hostname = hostname if hostname != "Unnamed Device" else entry.get("hostname", "Unnamed Device")
            new_vendor = vendor if vendor != "Unknown Manufacturer" else entry.get("vendor", "Unknown Manufacturer")

            entry["ip"] = ip
            entry["hostname"] = new_hostname
            entry["vendor"] = new_vendor
            entry["ports"] = list(ports or [])
            entry["os"] = os_guess
            entry["last_seen"] = now

            conn.execute(
                """
                UPDATE wifi_devices
                SET ip = ?, hostname = ?, vendor = ?, os = ?, ports_json = ?,
                    history_json = ?, last_seen = ?, friendly_name = ?, device_type = ?
                WHERE mac = ?
                """,
                (
                    entry["ip"],
                    entry["hostname"],
                    entry["vendor"],
                    entry["os"],
                    json.dumps(entry["ports"]),
                    json.dumps(entry["history"]),
                    entry["last_seen"],
                    entry["friendly_name"],
                    entry["device_type"],
                    mac,
                ),
            )
            conn.commit()

    return is_new, entry, ip_changed_while_blocked


def update_device_passive(mac, ip, friendly_name, device_type):
    if not mac or not ip:
        return
    init_storage()
    mac = str(mac).lower().replace("-", ":")
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with _db_lock:
        conn = _get_conn()
        row = conn.execute("SELECT * FROM wifi_devices WHERE mac = ?", (mac,)).fetchone()
        if row is not None:
            entry = _wifi_row_to_dict(row)
            updated = False
            if friendly_name and not entry.get("friendly_name"):
                entry["friendly_name"] = friendly_name
                updated = True
            if device_type and device_type != "Generic Device" and entry.get("device_type", "Generic Device") == "Generic Device":
                entry["device_type"] = device_type
                updated = True
            if entry.get("ip") != ip:
                entry["ip"] = ip
                updated = True
            if updated:
                entry["last_seen"] = now
                conn.execute(
                    """
                    UPDATE wifi_devices
                    SET ip = ?, friendly_name = ?, device_type = ?, last_seen = ?
                    WHERE mac = ?
                    """,
                    (entry["ip"], entry["friendly_name"], entry["device_type"], entry["last_seen"], mac),
                )
                conn.commit()
                log_activity(f"PASSIVE DISCOVERY: Resolved details for {ip} ({mac}): Name={friendly_name}, Type={device_type}")
        else:
            is_private_mac = False
            if len(mac) >= 2 and mac[1].lower() in ["2", "3", "6", "7", "a", "b", "e", "f"]:
                is_private_mac = True
            vendor = "Private MAC (Randomized)" if is_private_mac else "Unknown Manufacturer"
            final_type = "Smartphone / Tablet (Privacy)" if is_private_mac else (device_type or "Generic Device")
            conn.execute(
                """
                INSERT INTO wifi_devices
                (mac, ip, hostname, vendor, status, os, ports_json, history_json,
                 first_seen, last_seen, nickname, friendly_name, device_type)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mac,
                    ip,
                    "Unnamed Device",
                    vendor,
                    "unknown",
                    "Unknown",
                    "[]",
                    json.dumps([ip]),
                    now,
                    now,
                    "",
                    friendly_name or "",
                    final_type,
                ),
            )
            conn.commit()
            log_activity(f"PASSIVE DISCOVERY: Resolved details for {ip} ({mac}): Name={friendly_name}, Type={device_type}")


def set_wifi_status(mac, status):
    init_storage()
    mac = str(mac).lower().replace("-", ":")
    with _db_lock:
        conn = _get_conn()
        row = conn.execute("SELECT ip FROM wifi_devices WHERE mac = ?", (mac,)).fetchone()
        if row is None:
            return False, None
        conn.execute("UPDATE wifi_devices SET status = ? WHERE mac = ?", (status, mac))
        conn.commit()
        return True, row["ip"]


def set_wifi_nickname(mac, nickname):
    init_storage()
    mac = str(mac).lower().replace("-", ":")
    with _db_lock:
        conn = _get_conn()
        cur = conn.execute("UPDATE wifi_devices SET nickname = ? WHERE mac = ?", (nickname, mac))
        conn.commit()
        return cur.rowcount > 0


def load_known_bluetooth_devices():
    init_storage()
    with _db_lock:
        rows = _get_conn().execute("SELECT * FROM bluetooth_devices").fetchall()
    return {r["address"]: _bt_row_to_dict(r) for r in rows}


def save_bluetooth_device(address, name, signal, is_suspicious):
    init_storage()
    address = str(address).upper().replace("-", ":")
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sig_str = "N/A" if signal is None or signal == "N/A" else str(signal)

    with _db_lock:
        conn = _get_conn()
        row = conn.execute("SELECT * FROM bluetooth_devices WHERE address = ?", (address,)).fetchone()
        if row is None:
            history = [_decode_signal(sig_str)] if sig_str != "N/A" else []
            conn.execute(
                """
                INSERT INTO bluetooth_devices
                (address, name, nickname, status, first_seen, last_seen, signal, history_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    address,
                    name if name else "Unknown/Hidden",
                    "",
                    "suspicious" if is_suspicious else "trusted",
                    now_str,
                    now_str,
                    sig_str,
                    json.dumps(history),
                ),
            )
            conn.commit()
            log_activity(f"NEW BT DEVICE: Discovered {name if name else 'Unknown/Hidden'} ({address})", log_type="bluetooth")
            return True
        else:
            dev = _bt_row_to_dict(row)
            dev_name = dev.get("name", "Unknown/Hidden")
            if (dev_name == "Unknown/Hidden" or not dev_name) and name and name != "Unknown/Hidden":
                dev_name = name
            history = dev.get("history") or []
            if sig_str != "N/A":
                history = (history + [_decode_signal(sig_str)])[-20:]
            conn.execute(
                """
                UPDATE bluetooth_devices
                SET name = ?, last_seen = ?, signal = ?, history_json = ?
                WHERE address = ?
                """,
                (dev_name, now_str, sig_str, json.dumps(history), address),
            )
            conn.commit()
            return False


def set_bluetooth_nickname(mac, nickname):
    init_storage()
    mac = str(mac).upper().replace("-", ":")
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_lock:
        conn = _get_conn()
        row = conn.execute("SELECT 1 FROM bluetooth_devices WHERE address = ?", (mac,)).fetchone()
        if row is None:
            conn.execute(
                """
                INSERT INTO bluetooth_devices
                (address, name, nickname, status, first_seen, last_seen, signal, history_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (mac, "Unknown/Hidden", nickname, "trusted", now_str, now_str, "N/A", "[]"),
            )
        else:
            conn.execute("UPDATE bluetooth_devices SET nickname = ? WHERE address = ?", (nickname, mac))
        conn.commit()


def set_bluetooth_status(mac, status):
    init_storage()
    mac = str(mac).upper().replace("-", ":")
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_lock:
        conn = _get_conn()
        row = conn.execute("SELECT 1 FROM bluetooth_devices WHERE address = ?", (mac,)).fetchone()
        if row is None:
            conn.execute(
                """
                INSERT INTO bluetooth_devices
                (address, name, nickname, status, first_seen, last_seen, signal, history_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (mac, "Unknown/Hidden", "", status, now_str, now_str, "N/A", "[]"),
            )
        else:
            conn.execute("UPDATE bluetooth_devices SET status = ? WHERE address = ?", (status, mac))
        conn.commit()


init_storage()
