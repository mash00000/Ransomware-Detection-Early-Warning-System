"""
Module 3: macOS notification and Touch ID bridge.
Communicates with the native Swift/SwiftUI RDEWSHelper.app (arm64) bundle.
- Supports both MenuBar/daemon polling mode (helper polls /api/helper/pending
  with authenticated Bearer token) and synchronous fallback trigger from the
  local persistence thread when the daemon is not actively polling.
- Sends native macOS notifications ONLY for High Risk alerts.
- Avoids duplicate notifications via cooldown + DB claim tracking.
- Never stores, collects, or transmits raw biometric data.
"""
import json
import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
HELPER_APP = _PROJECT_ROOT / "helpers" / "RDEWSHelper.app"
HELPER_BIN = HELPER_APP / "Contents" / "MacOS" / "RDEWSHelper"

_NOTIFICATION_COOLDOWN = 30.0
_last_notification_time: dict[int, float] = {}
_last_launch_attempt_mono: float = 0.0
_lock = threading.Lock()

# Runtime telemetry reported by RDEWSHelper.app daemon or --check-status
_helper_runtime = {
    "helper_running": False,
    "last_seen_mono": 0.0,
    "permission_status": "unknown",   # authorized | denied | not_determined | unknown
    "touchid_available": False,
    "last_error": None,
}


def helper_available() -> bool:
    return HELPER_BIN.exists() and HELPER_BIN.is_file() and HELPER_BIN.stat().st_size > 0


def update_daemon_status(permission_status: str, touchid_available: bool, helper_running: bool = True, error: Optional[str] = None):
    with _lock:
        _helper_runtime["helper_running"] = bool(helper_running)
        _helper_runtime["last_seen_mono"] = time.monotonic()
        _helper_runtime["permission_status"] = permission_status or "unknown"
        _helper_runtime["touchid_available"] = bool(touchid_available)
        _helper_runtime["last_error"] = error


def is_daemon_active(max_age_seconds: float = 10.0) -> bool:
    with _lock:
        if not _helper_runtime["helper_running"]:
            return False
        return (time.monotonic() - _helper_runtime["last_seen_mono"]) <= max_age_seconds


def get_helper_status(probe_if_stale: bool = False) -> dict:
    avail = helper_available()
    with _lock:
        daemon_alive = _helper_runtime["helper_running"] and (time.monotonic() - _helper_runtime["last_seen_mono"]) <= 10.0
        state = {
            "helper_available": avail,
            "helper_app_path": str(HELPER_APP),
            "helper_running": daemon_alive,
            "permission_status": _helper_runtime["permission_status"],
            "touchid_available": _helper_runtime["touchid_available"],
            "last_error": _helper_runtime["last_error"],
        }

    if avail and probe_if_stale and not daemon_alive:
        try:
            res = subprocess.run(
                [str(HELPER_BIN), "--check-status"],
                capture_output=True,
                text=True,
                timeout=3,
            )
            if res.stdout.strip():
                parsed = json.loads(res.stdout.strip().splitlines()[-1])
                perm = parsed.get("notification_status", "unknown")
                tid = bool(parsed.get("device_owner_available", False))
                with _lock:
                    _helper_runtime["permission_status"] = perm
                    _helper_runtime["touchid_available"] = tid
                state["permission_status"] = perm
                state["touchid_available"] = tid
                state["biometry"] = parsed.get("biometry", "none")
                state["detail"] = parsed.get("detail", "")
        except Exception as e:
            logger.debug("Helper status probe failed: %s", e)

    return state


def send_notification(title: str, body: str, alert_id: int) -> dict:
    """
    Invoke RDEWSHelper --notify for a specific High Risk alert.
    Returns {"sent": bool, "permission": str, "status": str, "reason": str}.
    """
    with _lock:
        now = time.monotonic()
        if alert_id in _last_notification_time:
            return {"sent": False, "permission": _helper_runtime["permission_status"], "status": "duplicate", "reason": "already_notified"}
        _last_notification_time[alert_id] = now
        if len(_last_notification_time) > 1000:
            oldest = next(iter(_last_notification_time))
            _last_notification_time.pop(oldest, None)

    if not helper_available():
        return {
            "sent": False,
            "permission": "unknown",
            "status": "helper_not_built",
            "reason": f"Helper not built at {HELPER_APP}. Run: cd helpers && ./build.sh",
        }

    try:
        proc = subprocess.run(
            [str(HELPER_BIN), "--notify", title, body, str(alert_id)],
            capture_output=True,
            text=True,
            timeout=6,
        )
        raw = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else "{}"
        parsed = json.loads(raw) if raw.startswith("{") else {}
        perm = parsed.get("permission", "unknown")
        sent = bool(parsed.get("sent", proc.returncode == 0))
        reason = parsed.get("reason", proc.stderr.strip() or ("delivered" if sent else "failed"))

        with _lock:
            _helper_runtime["permission_status"] = perm
            if not sent:
                _helper_runtime["last_error"] = reason

        if sent:
            return {"sent": True, "permission": perm, "status": "sent", "reason": reason}
        if perm == "denied":
            return {"sent": False, "permission": perm, "status": "denied", "reason": reason}
        if perm == "not_determined":
            return {
                "sent": False,
                "permission": perm,
                "status": "pending",
                "reason": "Notification permission not yet granted. Open helpers/RDEWSHelper.app to approve notifications.",
            }
        return {"sent": False, "permission": perm, "status": "error", "reason": reason}
    except subprocess.TimeoutExpired:
        return {"sent": False, "permission": "unknown", "status": "error", "reason": "notification_timeout"}
    except Exception as e:
        logger.error("send_notification error: %s", e)
        return {"sent": False, "permission": "unknown", "status": "error", "reason": str(e)}


def request_touch_id(reason: str) -> dict:
    """
    Invoke RDEWSHelper --touchid to perform Apple LocalAuthentication (LAContext).
    Never accesses or stores raw biometric data.
    Returns {"success": bool, "status": str, "reason": str, "biometry": str}.
    """
    if not helper_available():
        return {
            "success": False,
            "status": "unavailable",
            "biometry": "none",
            "reason": f"Native Touch ID helper not built at {HELPER_APP}. Run: cd helpers && ./build.sh",
        }

    try:
        proc = subprocess.run(
            [str(HELPER_BIN), "--touchid", reason],
            capture_output=True,
            text=True,
            timeout=45,
        )
        raw = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else "{}"
        parsed = json.loads(raw) if raw.startswith("{") else {}
        success = bool(parsed.get("success", False)) and proc.returncode == 0
        status = parsed.get("status", "acknowledged" if success else "failed")
        detail = parsed.get("reason") or proc.stderr.strip() or status
        biometry = parsed.get("biometry", "none")
        return {
            "success": success,
            "status": status if success else (status if status != "acknowledged" else "failed"),
            "biometry": biometry,
            "reason": detail,
        }
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "status": "cancelled",
            "biometry": "none",
            "reason": "Authentication prompt timed out or was cancelled",
        }
    except Exception as e:
        logger.error("request_touch_id error: %s", e)
        return {
            "success": False,
            "status": "unavailable",
            "biometry": "none",
            "reason": str(e),
        }


def launch_helper_app() -> bool:
    """
    Ensure RDEWSHelper.app is launched via macOS LaunchServices (`open -g -a`)
    when running locally outside pytest so UNUserNotificationCenter runs in a
    proper macOS GUI app session. Returns True if open command succeeded.
    """
    global _last_launch_attempt_mono
    if sys.platform != "darwin" or os.environ.get("PYTEST_CURRENT_TEST"):
        return False
    if not HELPER_APP.exists():
        return False
    with _lock:
        now = time.monotonic()
        if (now - _last_launch_attempt_mono) < 30.0:
            return False
        _last_launch_attempt_mono = now
    try:
        res = subprocess.run(
            ["/usr/bin/open", "-g", "-a", str(HELPER_APP)],
            capture_output=True,
            text=True,
            timeout=4,
        )
        return res.returncode == 0
    except Exception:
        return False


def dispatch_alert_notification(alert_id: int, level: str, score: int, reason: str) -> dict:
    """
    Called by persistence loop after a new Alert is persisted.
    Requirement B: Send a native macOS notification ONLY when a High Risk alert is generated.
    If the MenuBar helper daemon is actively polling, let it pull /api/helper/pending cleanly
    to avoid duplicate notifications; otherwise try launching RDEWSHelper.app via LaunchServices
    or fall back to synchronous --notify trigger.
    """
    if level != "High Risk":
        return {"sent": False, "status": "skipped_not_high_risk", "reason": "Only High Risk alerts trigger macOS desktop notifications."}

    if is_daemon_active():
        return {"sent": False, "status": "pending", "reason": "Queued for active RDEWSHelper daemon"}

    if launch_helper_app():
        return {
            "sent": False,
            "status": "pending",
            "reason": "Launched RDEWSHelper.app via LaunchServices; alert queued for native delivery.",
        }

    title = "RD-EWS: High Risk Activity Detected"
    snippet = reason[:120] + ("..." if len(reason) > 120 else "")
    body = f"Risk score {score}/100. {snippet}"
    return send_notification(title, body, alert_id)
