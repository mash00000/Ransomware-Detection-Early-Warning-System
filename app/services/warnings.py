"""
Module 3: Warning Adapters, Path Redaction, and Bulk Activity Inspection.
Reads existing Module 1/2 outputs cleanly without altering Module 1/2 thresholds or scoring.
"""
import re
from pathlib import PurePosixPath
from typing import Any, Optional

# Bulk modification / deletion rule prefixes emitted by Module 2 DetectionState
_BULK_MOD_RULES = ("modification_burst", "med_correlated_spread", "long_sustained_encryption")
_BULK_DEL_RULES = ("mass_deletion", "med_mass_deletion", "long_slow_wipe")


def redact_path(path: Optional[str], enabled: bool = True) -> Optional[str]:
    """
    Safely redact full local filesystem paths to avoid exposing local usernames
    or sensitive directory hierarchies in dashboards/APIs/reports.
    Preserves parent directory and filename (e.g. '.../demo_monitor/file.txt').
    When enabled=False, returns original path untouched.
    """
    if not path:
        return path
    if not enabled:
        return path

    s = str(path)
    # Normalize /Users/<username>/... to ~/... prefix before tail-redacting if deep
    s_norm = re.sub(r"^/Users/[^/]+", "~", s)
    parts = PurePosixPath(s_norm).parts
    if len(parts) <= 2:
        return s_norm
    if parts[0] == "~" and len(parts) <= 3:
        return s_norm
    return "…/" + "/".join(parts[-2:])


def redact_text_paths(text: str, enabled: bool = True) -> str:
    """Redact any embedded /Users/<name>/... paths inside alert reasons."""
    if not text or not enabled:
        return text
    return re.sub(r"/Users/[^/\s]+", "~", text)


def extract_bulk_burst_info(detection_detail: dict, latest_alert: Optional[dict] = None) -> dict:
    """
    Inspect Module 2's detection_detail WITHOUT modifying thresholds or scoring.
    Detects whether a configured bulk modification or deletion threshold was met,
    and returns structured fields required by Requirement C:
      event_count, time_window_seconds, risk_level, risk_score, burst_type, reason, alert_id.
    """
    if not detection_detail:
        return {"active": False}

    rules = detection_detail.get("triggered_rules") or []
    has_mod = any(any(r.startswith(p) for p in _BULK_MOD_RULES) for r in rules)
    has_del = any(any(r.startswith(p) for p in _BULK_DEL_RULES) for r in rules)

    if not (has_mod or has_del):
        return {"active": False}

    mod_count = int(detection_detail.get("modified_count", 0) or 0)
    del_count = int(detection_detail.get("deleted_count", 0) or 0)
    event_count = (mod_count if has_mod else 0) + (del_count if has_del else 0)
    if event_count == 0:
        event_count = int(detection_detail.get("total_accepted_ops", 0) or 0)

    if has_mod and has_del:
        burst_type = "modification_and_deletion"
    elif has_del:
        burst_type = "deletion"
    else:
        burst_type = "modification"

    window_sec = int(detection_detail.get("window_seconds", 10) or 10)
    score = int(detection_detail.get("score", 0) or 0)
    level = detection_detail.get("level", "Normal")
    reason = detection_detail.get("reason", "Bulk file activity threshold met.")

    alert_id = latest_alert.get("id") if latest_alert else None
    acknowledged = bool(latest_alert.get("acknowledged")) if latest_alert else False
    ack_status = latest_alert.get("ack_status", "unacknowledged") if latest_alert else "unacknowledged"

    return {
        "active": True,
        "burst_type": burst_type,
        "event_count": event_count,
        "modified_count": mod_count,
        "deleted_count": del_count,
        "time_window_seconds": window_sec,
        "risk_level": level,
        "risk_score": score,
        "reason": reason,
        "alert_id": alert_id,
        "acknowledged": acknowledged,
        "ack_status": ack_status,
        "post_detection_notice": (
            "Normal filesystem watcher telemetry reports activity after file changes occur. "
            "Touch ID acknowledges your awareness and does not block unrelated applications."
        ),
    }


def parse_date_param(raw: Optional[str], end_of_day: bool = False):
    """
    Strictly parse ISO date (YYYY-MM-DD) or ISO datetime string into naive UTC datetime.
    Returns (dt_or_none, error_message_or_none).
    If end_of_day=True and input is date-only (YYYY-MM-DD), expands to 23:59:59.999999.
    """
    from datetime import datetime, timezone
    if raw is None or not str(raw).strip():
        return None, None
    s = str(raw).strip()
    # Date-only YYYY-MM-DD
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        try:
            dt = datetime.strptime(s, "%Y-%m-%d")
            if end_of_day:
                dt = dt.replace(hour=23, minute=59, second=59, microsecond=999999)
            return dt, None
        except ValueError:
            return None, f"Invalid date value: {s}"
    # ISO-8601 datetime
    try:
        iso = s[:-1] + "+00:00" if s.endswith("Z") else s
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        return dt, None
    except ValueError:
        return None, f"Invalid date format '{s}'. Use YYYY-MM-DD or ISO-8601."


def parse_date_range(date_from_raw: Optional[str], date_to_raw: Optional[str]):
    """
    Parse and validate (date_from, date_to) query params.
    Returns (dt_from, dt_to, error_msg_or_none).
    """
    dt_from, err1 = parse_date_param(date_from_raw, end_of_day=False)
    if err1:
        return None, None, err1
    dt_to, err2 = parse_date_param(date_to_raw, end_of_day=True)
    if err2:
        return None, None, err2
    if dt_from and dt_to and dt_from > dt_to:
        return None, None, "date_from cannot be after date_to"
    return dt_from, dt_to, None


def compute_period_summary(FileEvent, Alert, dt_from=None, dt_to=None, session_id=None) -> dict:
    """Compute simple event & alert counts for the selected period/session."""
    eq = FileEvent.query
    aq = Alert.query
    if session_id is not None:
        eq = eq.filter(FileEvent.session_id == session_id)
        aq = aq.filter(Alert.session_id == session_id)
    if dt_from is not None:
        eq = eq.filter(FileEvent.timestamp >= dt_from)
        aq = aq.filter(Alert.timestamp >= dt_from)
    if dt_to is not None:
        eq = eq.filter(FileEvent.timestamp <= dt_to)
        aq = aq.filter(Alert.timestamp <= dt_to)

    total_events = eq.count()
    suspicious_events = eq.filter(FileEvent.level == "Suspicious").count()
    high_risk_events = eq.filter(FileEvent.level == "High Risk").count()
    total_alerts = aq.count()
    suspicious_alerts = aq.filter(Alert.level == "Suspicious").count()
    high_risk_alerts = aq.filter(Alert.level == "High Risk").count()
    acknowledged_alerts = aq.filter(Alert.acknowledged == True).count()

    return {
        "total_events": total_events,
        "suspicious_events": suspicious_events,
        "high_risk_events": high_risk_events,
        "alerts": total_alerts,
        "total_alerts": total_alerts,
        "suspicious_alerts": suspicious_alerts,
        "high_risk_alerts": high_risk_alerts,
        "acknowledged_alerts": acknowledged_alerts,
        "unacknowledged_alerts": max(0, total_alerts - acknowledged_alerts),
    }


def serialize_events_with_context(events: list, AlertModel, redact: bool = True) -> list[dict]:
    """
    Serialize FileEvent objects with optional path redaction and attach
    existing Alert detection reasons when available for Suspicious / High Risk events.
    """
    session_ids = {e.session_id for e in events if e.level in ("Suspicious", "High Risk")}
    alerts_by_session: dict[int, list] = {}
    if session_ids:
        alert_rows = (
            AlertModel.query
            .filter(AlertModel.session_id.in_(session_ids))
            .order_by(AlertModel.timestamp.desc())
            .all()
        )
        for al in alert_rows:
            alerts_by_session.setdefault(al.session_id, []).append(al)

    out = []
    for e in events:
        d = e.to_dict()
        d["path"] = redact_path(d.get("path"), enabled=redact)
        d["destination"] = redact_path(d.get("destination"), enabled=redact)
        d["reason"] = None
        if e.level in ("Suspicious", "High Risk"):
            candidates = alerts_by_session.get(e.session_id, [])
            matched = next((a for a in candidates if a.source_event_id == e.id), None)
            if not matched and e.timestamp is not None:
                matched = next(
                    (a for a in candidates if a.timestamp and abs((a.timestamp - e.timestamp).total_seconds()) <= 5.0),
                    None,
                )
            if not matched and candidates:
                matched = next((a for a in candidates if a.level == e.level), candidates[0])
            if matched:
                d["reason"] = redact_text_paths(matched.reason, enabled=redact)
        out.append(d)
    return out


def redact_monitoring_status(status_data: dict, detection_detail: dict, redact: bool = True) -> tuple[dict, dict]:
    """Return copies of monitoring status & detection_detail with paths redacted if configured."""
    if not redact:
        return status_data, detection_detail
    st = dict(status_data)
    if st.get("folder"):
        st["folder"] = redact_path(st["folder"], enabled=True)
    if st.get("target_path"):
        st["target_path"] = redact_path(st["target_path"], enabled=True)
    det = dict(detection_detail)
    if det.get("representative_paths"):
        det["representative_paths"] = [redact_path(p, enabled=True) for p in det["representative_paths"]]
    if det.get("reason"):
        det["reason"] = redact_text_paths(det["reason"], enabled=True)
    return st, det


def build_m3_status(
    AlertModel,
    detection_detail: dict,
    live_level: str,
    monitoring_status: Optional[dict] = None,
    instance_path: Optional[str] = None,
    redact: bool = True,
) -> dict:
    """
    Assemble Module 3 warning, bulk-burst, notification helper & ack state cleanly.
    Monitor-generated bulk Touch ID prompts are ONLY active when monitoring is active
    and are strictly scoped to the active session's alerts/target.
    """
    from app.services.notifications import get_helper_status
    from app.services.auth import get_device_label

    mon = monitoring_status or {}
    is_active = bool(mon.get("is_active"))
    active_sid = mon.get("session_id") if is_active else None

    unacked_total = AlertModel.query.filter_by(acknowledged=False).count()
    unacked_high = AlertModel.query.filter_by(acknowledged=False, level="High Risk").count()
    denied_notifs = AlertModel.query.filter_by(notification_status="denied").count()
    latest_unacked = (
        AlertModel.query
        .filter_by(acknowledged=False)
        .order_by(AlertModel.timestamp.desc())
        .first()
    )
    latest_unacked_dict = latest_unacked.to_dict() if latest_unacked else None
    if latest_unacked_dict and redact:
        latest_unacked_dict["reason"] = redact_text_paths(latest_unacked_dict.get("reason", ""), enabled=True)

    # Scope bulk_warning strictly to an active monitoring session
    if is_active and active_sid is not None:
        session_alert = (
            AlertModel.query
            .filter_by(session_id=active_sid)
            .order_by(AlertModel.timestamp.desc())
            .first()
        )
        session_alert_dict = session_alert.to_dict() if session_alert else None
        if session_alert_dict and redact:
            session_alert_dict["reason"] = redact_text_paths(session_alert_dict.get("reason", ""), enabled=True)

        bulk_warning = extract_bulk_burst_info(detection_detail, session_alert_dict)
        if bulk_warning.get("active") and redact and bulk_warning.get("reason"):
            bulk_warning["reason"] = redact_text_paths(bulk_warning["reason"], enabled=True)
    else:
        bulk_warning = {
            "active": False,
            "reason": "Monitoring is stopped; monitor-generated bulk Touch ID prompts are inactive.",
        }

    helper_st = get_helper_status(probe_if_stale=False)
    live_perm = helper_st.get("permission_status", "unknown")
    latest_high = (
        AlertModel.query
        .filter_by(level="High Risk")
        .order_by(AlertModel.timestamp.desc())
        .first()
    )
    if live_perm == "denied":
        perm_denied = True
    elif live_perm in ("authorized", "not_determined"):
        perm_denied = False
    else:
        perm_denied = bool(latest_high and latest_high.notification_status == "denied")

    return {
        "threshold_warning_active": (is_active and live_level in ("Suspicious", "High Risk")) or (unacked_total > 0),
        "live_level": live_level if is_active else "Normal",
        "monitoring_active": is_active,
        "active_session_id": active_sid,
        "unacknowledged_alerts_count": unacked_total,
        "unacknowledged_high_risk_count": unacked_high,
        "latest_unacknowledged_alert": latest_unacked_dict,
        "bulk_warning": bulk_warning,
        "notification_helper": helper_st,
        "notification_permission_denied": perm_denied,
        "denied_notifications_count": denied_notifs,
        "pre_op_touchid_history": get_pre_op_touchid_history(instance_path, redact=redact),
        "device_info": get_device_label(),
    }


def _bulk_log_path(instance_path: Optional[str]):
    if not instance_path:
        return None
    from pathlib import Path
    return Path(instance_path) / ".bulk_auth_log.json"


def record_pre_op_touchid_event(instance_path: Optional[str], entry: dict) -> dict:
    """Persist pre-operation Touch ID verification record (status, timestamp, operation, target)."""
    import json
    import os
    from datetime import datetime, timezone

    record = {
        "timestamp": entry.get("timestamp") or (datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")),
        "session_id": entry.get("session_id"),
        "operation": str(entry.get("operation") or "bulk_operation")[:80],
        "target_path": str(entry.get("target_path") or "")[:300],
        "success": bool(entry.get("success", False)),
        "status": str(entry.get("status") or ("acknowledged" if entry.get("success") else "failed"))[:40],
        "method": str(entry.get("method") or "touch_id")[:20],
        "detail": str(entry.get("detail") or "")[:250],
    }

    log_file = _bulk_log_path(instance_path)
    if log_file is None:
        return record

    items = []
    if log_file.exists():
        try:
            items = json.loads(log_file.read_text(encoding="utf-8"))
            if not isinstance(items, list):
                items = []
        except Exception:
            items = []

    items.insert(0, record)
    items = items[:50]
    log_file.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(log_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, json.dumps(items, indent=2).encode("utf-8"))
    finally:
        os.close(fd)
    return record


def get_pre_op_touchid_history(instance_path: Optional[str], limit: int = 15, redact: bool = True) -> list[dict]:
    """Read recent pre-operation Touch ID verification attempts with optional path redaction."""
    import json
    log_file = _bulk_log_path(instance_path)
    if log_file is None or not log_file.exists():
        return []
    try:
        items = json.loads(log_file.read_text(encoding="utf-8"))
        if not isinstance(items, list):
            return []
    except Exception:
        return []

    out = []
    for item in items[:limit]:
        copy = dict(item)
        if redact and copy.get("target_path"):
            copy["target_path"] = redact_path(copy["target_path"], enabled=True)
        out.append(copy)
    return out
