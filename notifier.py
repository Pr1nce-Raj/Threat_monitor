import json
import queue
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

try:
    from plyer import notification
except Exception:
    notification = None

import storage


_desktop_queue = queue.Queue(maxsize=100)
_webhook_queue = queue.Queue(maxsize=100)
_worker_lock = threading.Lock()
_workers_started = False

_dedup_lock = threading.Lock()
_recent_alerts = {}
COOLDOWN_SECONDS = 60.0


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def is_valid_webhook_url(url):
    try:
        parsed = urllib.parse.urlparse(str(url).strip())
        return parsed.scheme in ("http", "https") and bool(parsed.netloc)
    except Exception:
        return False


def _post_json(url, payload, timeout=5.0):
    if not is_valid_webhook_url(url):
        return False, "Invalid webhook URL"
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "User-Agent": "ThreatMonitor/1.0",
        },
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            return 200 <= resp.status < 300, f"HTTP {resp.status}"
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code}"
    except Exception as e:
        return False, str(e)


def _send_desktop_now(title, message):
    if notification is None:
        return False, "plyer unavailable"
    try:
        notification.notify(
            title=str(title)[:64],
            message=str(message)[:256],
            app_name="Threat Monitor",
            timeout=5,
        )
        return True, "ok"
    except Exception as e:
        return False, str(e)


def _dispatch_webhooks(title, message, category="general", severity="warn"):
    cfg = storage.get_alert_config()
    color_map = {"alert": 0xF05252, "warn": 0xF6A832, "info": 0x22C97A, "ok": 0x22C97A}
    color = color_map.get(severity, 0xF6A832)
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    results = {}

    discord_url = cfg.get("discord_webhook", "")
    if discord_url:
        ok, info = _post_json(
            discord_url,
            {
                "username": "Threat Monitor",
                "embeds": [
                    {
                        "title": title,
                        "description": message,
                        "color": color,
                        "footer": {"text": f"Threat Monitor | {category} | {ts}"},
                    }
                ],
            },
        )
        results["discord"] = {"ok": ok, "detail": info}

    slack_url = cfg.get("slack_webhook", "")
    if slack_url:
        ok, info = _post_json(
            slack_url,
            {"text": f"*[Threat Monitor — {severity.upper()}]* {title}\n{message}"},
        )
        results["slack"] = {"ok": ok, "detail": info}

    tg_token = cfg.get("telegram_bot_token", "")
    tg_chat = cfg.get("telegram_chat_id", "")
    if tg_token and tg_chat:
        tg_url = f"https://api.telegram.org/bot{urllib.parse.quote(tg_token, safe=':')}/sendMessage"
        ok, info = _post_json(
            tg_url,
            {"chat_id": tg_chat, "text": f"[Threat Monitor] {title}\n{message}"},
        )
        results["telegram"] = {"ok": ok, "detail": info}

    custom_url = cfg.get("custom_webhook", "")
    if custom_url:
        ok, info = _post_json(
            custom_url,
            {
                "app": "Threat Monitor",
                "category": category,
                "severity": severity,
                "title": title,
                "message": message,
                "timestamp": ts,
            },
        )
        results["custom"] = {"ok": ok, "detail": info}

    for ch, res in results.items():
        if not res["ok"]:
            storage.log_activity(f"WEBHOOK ERROR ({ch}): {res['detail']}")

    return results


def _desktop_worker():
    while True:
        try:
            item = _desktop_queue.get()
            if item is None:
                break
            title, message = item
            try:
                _send_desktop_now(title, message)
            finally:
                _desktop_queue.task_done()
            time.sleep(2.5)  # Rate-limit Windows balloon tips to prevent Shell_NotifyIconW errors
        except Exception:
            time.sleep(1.0)


def _webhook_worker():
    while True:
        try:
            item = _webhook_queue.get()
            if item is None:
                break
            title, message, category, severity = item
            try:
                _dispatch_webhooks(title, message, category=category, severity=severity)
            finally:
                _webhook_queue.task_done()
            time.sleep(1.0)
        except Exception:
            time.sleep(1.0)


def _ensure_workers():
    global _workers_started
    with _worker_lock:
        if not _workers_started:
            _workers_started = True
            threading.Thread(target=_desktop_worker, daemon=True, name="DesktopNotificationWorker").start()
            threading.Thread(target=_webhook_worker, daemon=True, name="WebhookAlertWorker").start()


def send_alert(title, message, category="general", severity="warn", dedup_key=None):
    cfg = storage.get_alert_config()
    rules = cfg.get("rules", {})
    if category in rules and not rules[category]:
        return False

    if dedup_key:
        now = time.monotonic()
        key = f"{category}:{dedup_key}"
        with _dedup_lock:
            last_ts = _recent_alerts.get(key, 0.0)
            if (now - last_ts) < COOLDOWN_SECONDS:
                return False
            _recent_alerts[key] = now
            if len(_recent_alerts) > 500:
                cutoff = now - COOLDOWN_SECONDS
                stale = [k for k, v in _recent_alerts.items() if v < cutoff]
                for k in stale:
                    del _recent_alerts[k]

    _ensure_workers()

    if cfg.get("desktop_enabled", True):
        try:
            _desktop_queue.put_nowait((title, message))
        except queue.Full:
            pass

    has_webhook = any([
        cfg.get("discord_webhook"),
        cfg.get("slack_webhook"),
        cfg.get("telegram_bot_token") and cfg.get("telegram_chat_id"),
        cfg.get("custom_webhook"),
    ])
    if has_webhook:
        try:
            _webhook_queue.put_nowait((title, message, category, severity))
        except queue.Full:
            pass

    return True


def send_test_alert():
    cfg = storage.get_alert_config()
    title = "Threat Monitor Test Alert"
    message = "Alert routing verification succeeded."
    channels = {}

    if cfg.get("desktop_enabled", True):
        ok, detail = _send_desktop_now(title, message)
        channels["desktop"] = {"ok": ok, "detail": detail}

    webhook_results = _dispatch_webhooks(title, message, category="test", severity="info")
    channels.update(webhook_results)
    return channels


def mask_alert_config(cfg):
    def preview(val):
        if not val:
            return ""
        return "..." + val[-6:] if len(val) > 6 else "***"

    return {
        "desktop_enabled": bool(cfg.get("desktop_enabled", True)),
        "discord_webhook_set": bool(cfg.get("discord_webhook")),
        "discord_webhook_preview": preview(cfg.get("discord_webhook", "")),
        "slack_webhook_set": bool(cfg.get("slack_webhook")),
        "slack_webhook_preview": preview(cfg.get("slack_webhook", "")),
        "telegram_bot_token_set": bool(cfg.get("telegram_bot_token")),
        "telegram_bot_token_preview": preview(cfg.get("telegram_bot_token", "")),
        "telegram_chat_id": cfg.get("telegram_chat_id", ""),
        "custom_webhook_set": bool(cfg.get("custom_webhook")),
        "custom_webhook_preview": preview(cfg.get("custom_webhook", "")),
        "rules": cfg.get("rules", {}),
    }
