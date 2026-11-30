"""
Module 3 API routes — Warning, Alert History, Bulk Touch ID, Helper IPC, and PDF/CSV Reports.
Mounted at /api alongside existing Module 1/2 routes without modifying Module 1/2 logic.
"""
from datetime import datetime, timezone
from flask import Blueprint, Response, current_app, jsonify, request
from app import db, validate_csrf_token
from app.models import Alert, FileEvent, MonitoringSession
from app.services.auth import (
    get_device_label,
    helper_auth_required,
    is_authenticated,
)
from app.services import notifications as notif_svc
from app.services.report import (
    extract_configured_thresholds,
    generate_csv,
    generate_pdf_bytes,
)
from app.services.warnings import (
    build_m3_status,
    compute_period_summary,
    get_pre_op_touchid_history,
    parse_date_range,
    record_pre_op_touchid_event,
    redact_path,
    redact_text_paths,
    serialize_events_with_context,
)

m3_bp = Blueprint("module3", __name__, url_prefix="/api")

# In-memory log for pure modification bursts (score=25 < Suspicious=30) acknowledged via Touch ID
_bulk_ack_records: list[dict] = []


def _error(msg: str, code: int = 400):
    return jsonify({"error": msg}), code


@m3_bp.before_request
def enforce_m3_security():
    """
    Protect all user routes with authentication + strict CSRF validation.
    Helper IPC routes (/api/helper/*) use Bearer token auth instead of cookies.
    """
    is_helper_route = request.path.startswith("/api/helper/")
    if is_helper_route:
        return None  # Authenticated individually via @helper_auth_required

    if not is_authenticated():
        return _error("Authentication required", 401)

    if current_app.config.get("WTF_CSRF_ENABLED", True) and request.method in ("POST", "PUT", "DELETE", "PATCH"):
        origin = request.headers.get("Origin")
        if origin:
            from urllib.parse import urlparse
            parsed = urlparse(origin)
            host = request.host.split(":")[0]
            if parsed.hostname not in ("127.0.0.1", "localhost", host):
                return _error("Cross-origin request forbidden", 403)

        token = request.headers.get("X-CSRFToken")
        if not token and request.is_json:
            token = (request.get_json(silent=True) or {}).get("csrf_token")
        elif not token and request.form:
            token = request.form.get("csrf_token")

        if not validate_csrf_token(token, current_app.config["SECRET_KEY"]):
            return _error("Valid CSRF token required", 403)


def _record_touchid_outcome(alert_id: int | None, ok: bool, status: str, detail: str, method: str = "touch_id"):
    now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    if alert_id is not None:
        alert = db.session.get(Alert, alert_id)
        if alert is None:
            return None, "Alert not found"
        alert.acknowledged = bool(ok)
        alert.ack_status = "acknowledged" if ok else status
        alert.ack_timestamp = now_iso
        alert.ack_method = method
        alert.ack_detail = detail
        db.session.commit()
        return alert.to_dict(), None

    # Modification-only burst (score 25, Normal level — ERD prohibits saving Normal into alert table)
    rec = {
        "acknowledged": bool(ok),
        "ack_status": "acknowledged" if ok else status,
        "ack_timestamp": now_iso,
        "ack_method": method,
        "ack_detail": detail,
        "scope": "bulk_activity_below_alert_threshold",
    }
    _bulk_ack_records.append(rec)
    if len(_bulk_ack_records) > 200:
        del _bulk_ack_records[:-200]
    return rec, None


# ──────────────────────────────────────────────────────────────────────────────
# A: Enhanced Alert History with Filters & Period Summary
# ──────────────────────────────────────────────────────────────────────────────

@m3_bp.route("/alerts/history", methods=["GET"])
def alert_history():
    """
    Alert history with date-range, severity level, session, and acknowledgement filters.
    Also returns period summary counts (total events, suspicious, high-risk, alerts).
    """
    max_pp = current_app.config.get("MAX_PAGE_SIZE", 100)
    try:
        page = max(1, int(request.args.get("page", 1)))
        per_page = min(max(1, int(request.args.get("per_page", 20))), max_pp)
    except (ValueError, TypeError):
        return _error("Invalid pagination parameters", 400)

    dt_from, dt_to, date_err = parse_date_range(
        request.args.get("date_from"),
        request.args.get("date_to"),
    )
    if date_err:
        return _error(date_err, 400)

    q = Alert.query.order_by(Alert.timestamp.desc())

    sid_val = None
    session_id = request.args.get("session_id")
    if session_id:
        try:
            sid_val = int(session_id)
            q = q.filter(Alert.session_id == sid_val)
        except ValueError:
            return _error("Invalid session_id", 400)

    if dt_from is not None:
        q = q.filter(Alert.timestamp >= dt_from)
    if dt_to is not None:
        q = q.filter(Alert.timestamp <= dt_to)

    level = request.args.get("level")
    if level:
        if level not in ("Suspicious", "High Risk"):
            return _error("Invalid level filter", 400)
        q = q.filter(Alert.level == level)

    ack_filter = request.args.get("acknowledged")
    if ack_filter:
        if ack_filter == "true":
            q = q.filter(Alert.acknowledged == True)
        elif ack_filter == "false":
            q = q.filter(Alert.acknowledged == False)
        elif ack_filter in ("cancelled", "failed", "unavailable", "unacknowledged", "acknowledged"):
            q = q.filter(Alert.ack_status == ack_filter)
        else:
            return _error("Invalid acknowledged filter", 400)

    total = q.count()
    items = q.offset((page - 1) * per_page).limit(per_page).all()

    redact = bool(current_app.config.get("REDACT_PATHS", True))
    sess_ids = {a.session_id for a in items}
    sess_folders = {}
    if sess_ids:
        for s in MonitoringSession.query.filter(MonitoringSession.session_id.in_(sess_ids)).all():
            sess_folders[s.session_id] = redact_path(s.folder, enabled=redact)

    alerts_out = []
    default_dev = get_device_label()
    for a in items:
        d = a.to_dict()
        if redact:
            d["reason"] = redact_text_paths(d.get("reason", ""), enabled=True)
        d["device_info"] = d.get("device_info") or default_dev
        d["target_folder"] = sess_folders.get(a.session_id)
        alerts_out.append(d)

    summary = compute_period_summary(FileEvent, Alert, dt_from=dt_from, dt_to=dt_to, session_id=sid_val)

    return jsonify({
        "alerts": alerts_out,
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": max(1, (total + per_page - 1) // per_page),
        "summary": summary,
        "pre_op_verifications": get_pre_op_touchid_history(current_app.instance_path, redact=redact),
    })


# ──────────────────────────────────────────────────────────────────────────────
# B & C: Alert Acknowledgement + Touch ID Authentication
# ──────────────────────────────────────────────────────────────────────────────

@m3_bp.route("/alerts/<int:alert_id>/acknowledge", methods=["POST"])
def acknowledge_alert(alert_id: int):
    """
    Acknowledge an alert manually (or record touch_id ack).
    Idempotent across repeated requests.
    """
    alert = db.session.get(Alert, alert_id)
    if alert is None:
        return _error("Alert not found", 404)

    data = request.get_json(silent=True) or {}
    method = data.get("method", "manual")
    if method not in ("manual", "touch_id"):
        return _error("method must be 'manual' or 'touch_id'", 400)
    detail = str(data.get("detail") or "User manually confirmed awareness of alert activity")[:300]

    updated, err = _record_touchid_outcome(alert_id, ok=True, status="acknowledged", detail=detail, method=method)
    if err:
        return _error(err, 404)
    return jsonify(updated)


@m3_bp.route("/touch-id/prompt", methods=["POST"])
def touch_id_prompt():
    """
    Request Touch ID / device-owner authentication via RDEWSHelper.app (LAContext).
    Records the outcome (acknowledged, cancelled, failed, or unavailable) and timestamp.
    Never claims authentication succeeded when unavailable, unenrolled, cancelled, or failed.
    """
    data = request.get_json(silent=True) or {}
    raw_aid = data.get("alert_id")
    alert_id = None
    if raw_aid is not None and raw_aid != "":
        try:
            alert_id = int(raw_aid)
        except (ValueError, TypeError):
            return _error("Invalid alert_id", 400)
        if db.session.get(Alert, alert_id) is None:
            return _error("Alert not found", 404)
    else:
        from app.services.monitoring import get_status
        st = get_status()
        if not st.get("is_active"):
            return _error(
                "Monitoring is stopped; monitor-generated bulk Touch ID confirmation is only active during a monitoring session.",
                400,
            )

    reason = str(data.get("reason") or "Acknowledge suspicious file activity detected by RD-EWS")[:250]
    result = notif_svc.request_touch_id(reason)

    ok = bool(result.get("success", False))
    status = result.get("status", "acknowledged" if ok else "failed")
    detail = result.get("reason", "Unknown authentication result")

    try:
        record, rec_err = _record_touchid_outcome(alert_id, ok=ok, status=status, detail=detail, method="touch_id")
        if rec_err:
            return _error(rec_err, 404)
    except Exception as e:
        db.session.rollback()
        return _error(f"Database error: {e}", 500)

    return jsonify({
        "success": ok,
        "status": "acknowledged" if ok else status,
        "biometry": result.get("biometry", "none"),
        "reason": detail,
        "alert_id": alert_id,
        "record": record,
        "post_detection_notice": (
            "Post-detection acknowledgement only: this prompt verifies user awareness after "
            "the file watcher detected changes; it did not block external applications."
        ),
    })


@m3_bp.route("/bulk/acknowledge", methods=["POST"])
def acknowledge_bulk_activity():
    """Acknowledge an active bulk burst manually when below Alert score threshold (<30) or for latest alert."""
    data = request.get_json(silent=True) or {}
    raw_aid = data.get("alert_id")
    alert_id = None
    if raw_aid is not None and raw_aid != "":
        try:
            alert_id = int(raw_aid)
        except (ValueError, TypeError):
            return _error("Invalid alert_id", 400)

    detail = str(data.get("detail") or "User confirmed initiating observed bulk file activity")[:300]
    rec, err = _record_touchid_outcome(alert_id, ok=True, status="acknowledged", detail=detail, method="manual")
    if err:
        return _error(err, 404)
    return jsonify({"success": True, "record": rec})


@m3_bp.route("/notifications/status", methods=["GET"])
def notification_status():
    """Probe and return native macOS helper availability, permission status, and denied count."""
    st = notif_svc.get_helper_status(probe_if_stale=True)
    denied_count = Alert.query.filter_by(notification_status="denied").count()
    st["denied_alerts_count"] = denied_count
    st["permission_denied"] = (st.get("permission_status") == "denied") or (denied_count > 0)
    st["build_command"] = "cd helpers && ./build.sh"
    st["run_command"] = "open helpers/RDEWSHelper.app"
    return jsonify(st)


@m3_bp.route("/notifications/test", methods=["POST"])
def test_notification():
    """Safely test native macOS notification delivery without creating a fake security alert."""
    import time as _t
    test_id = -int(_t.time())
    res = notif_svc.send_notification(
        "RD-EWS: Notification Verification",
        "Native macOS desktop notification channel check from RD-EWS dashboard.",
        test_id,
    )
    return jsonify(res)


# ──────────────────────────────────────────────────────────────────────────────
# D: Generate Security Report (Summary + PDF + CSV)
# ──────────────────────────────────────────────────────────────────────────────

def _load_report_payload(dt_from, dt_to):
    redact = bool(current_app.config.get("REDACT_PATHS", True))

    eq = FileEvent.query.order_by(FileEvent.timestamp.asc())
    aq = Alert.query.order_by(Alert.timestamp.asc())

    if dt_from is not None:
        eq = eq.filter(FileEvent.timestamp >= dt_from)
        aq = aq.filter(Alert.timestamp >= dt_from)
    if dt_to is not None:
        eq = eq.filter(FileEvent.timestamp <= dt_to)
        aq = aq.filter(Alert.timestamp <= dt_to)

    event_rows = eq.all()
    alert_rows = aq.all()

    events = serialize_events_with_context(event_rows, Alert, redact=redact)
    alerts = []
    default_dev = get_device_label()
    for a in alert_rows:
        d = a.to_dict()
        d["device_info"] = d.get("device_info") or default_dev
        alerts.append(d)

    summary = compute_period_summary(FileEvent, Alert, dt_from=dt_from, dt_to=dt_to)
    summary["date_from"] = dt_from.strftime("%Y-%m-%d") if dt_from else "All time"
    summary["date_to"] = dt_to.strftime("%Y-%m-%d") if dt_to else "Now"
    thresholds = extract_configured_thresholds(current_app.config)
    return events, alerts, summary, thresholds, redact


@m3_bp.route("/report/summary", methods=["GET"])
def report_summary():
    """Return summary counts and active thresholds for the selected date range."""
    dt_from, dt_to, date_err = parse_date_range(
        request.args.get("date_from"),
        request.args.get("date_to"),
    )
    if date_err:
        return _error(date_err, 400)

    summary = compute_period_summary(FileEvent, Alert, dt_from=dt_from, dt_to=dt_to)
    summary["date_from"] = dt_from.strftime("%Y-%m-%d") if dt_from else None
    summary["date_to"] = dt_to.strftime("%Y-%m-%d") if dt_to else None
    summary["thresholds"] = [{"name": k, "value": v} for k, v in extract_configured_thresholds(current_app.config)]
    return jsonify(summary)


@m3_bp.route("/report/csv", methods=["GET"])
def download_csv():
    """Download CSV security report for the selected date range."""
    dt_from, dt_to, date_err = parse_date_range(
        request.args.get("date_from"),
        request.args.get("date_to"),
    )
    if date_err:
        return _error(date_err, 400)

    events, alerts, summary, thresholds, redact = _load_report_payload(dt_from, dt_to)
    csv_bytes = generate_csv(events, alerts, summary, thresholds=thresholds, redact=redact)
    filename = f"rdews_report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(
        csv_bytes,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@m3_bp.route("/report/pdf", methods=["GET"])
def download_pdf():
    """Download genuine PDF 1.4 security report for the selected date range."""
    dt_from, dt_to, date_err = parse_date_range(
        request.args.get("date_from"),
        request.args.get("date_to"),
    )
    if date_err:
        return _error(date_err, 400)

    events, alerts, summary, thresholds, redact = _load_report_payload(dt_from, dt_to)
    pdf_bytes = generate_pdf_bytes(events, alerts, summary, thresholds=thresholds, redact=redact)
    filename = f"rdews_report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.pdf"
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ──────────────────────────────────────────────────────────────────────────────
# Native macOS Helper IPC (Bearer token authenticated, local only)
# ──────────────────────────────────────────────────────────────────────────────

@m3_bp.route("/helper/status", methods=["POST"])
@helper_auth_required
def helper_status_heartbeat():
    data = request.get_json(silent=True) or {}
    perm = str(data.get("permission_status") or "unknown")[:30]
    tid = bool(data.get("touchid_available", False))
    running = bool(data.get("helper_running", True))
    err = data.get("error")
    notif_svc.update_daemon_status(perm, tid, running, str(err) if err else None)
    return jsonify({"ok": True})


@m3_bp.route("/helper/monitoring-scope", methods=["GET"])
@helper_auth_required
def helper_monitoring_scope():
    """Return canonical active target scope for local CLI/helper scope checks."""
    from app.services.monitoring import get_status
    st = get_status()
    return jsonify({
        "is_active": bool(st.get("is_active")),
        "session_id": st.get("session_id"),
        "target_path": st.get("target_path"),
        "target_type": st.get("target_type"),
        "health_status": st.get("health_status"),
    })


@m3_bp.route("/helper/bulk-operation-auth", methods=["POST"])
@helper_auth_required
def helper_record_bulk_operation_auth():
    """Record pre-operation Touch ID verification result & timestamp for RD-EWS bulk operations."""
    data = request.get_json(silent=True) or {}
    rec = record_pre_op_touchid_event(current_app.instance_path, data)
    return jsonify({"ok": True, "record": rec}), 201


@m3_bp.route("/helper/pending", methods=["GET"])
@helper_auth_required
def helper_pending_alerts():
    """
    Return pending High Risk notifications (notification_status='pending') and
    active-session-scoped bulk warning to RDEWSHelper.app.
    """
    from app.api import _get_live_score
    from app.services.monitoring import get_status
    from app.services.warnings import extract_bulk_burst_info

    mon = get_status()
    is_active = bool(mon.get("is_active"))
    active_sid = mon.get("session_id") if is_active else None

    pending_high = (
        Alert.query
        .filter(
            Alert.level == "High Risk",
            Alert.notification_sent == False,
            Alert.notification_status == "pending",
        )
        .order_by(Alert.timestamp.asc())
        .limit(20)
        .all()
    )

    live = _get_live_score()
    detail = live.get("detection_detail", {})
    redact = bool(current_app.config.get("REDACT_PATHS", True))

    alerts_payload = []
    for a in pending_high:
        d = a.to_dict()
        if redact:
            d["reason"] = redact_text_paths(d.get("reason", ""), enabled=True)
        alerts_payload.append(d)

    if is_active and active_sid is not None:
        session_alert = (
            Alert.query
            .filter_by(session_id=active_sid)
            .order_by(Alert.timestamp.desc())
            .first()
        )
        latest_dict = session_alert.to_dict() if session_alert else None
        bulk_warning = extract_bulk_burst_info(detail, latest_dict)
        if bulk_warning.get("active") and redact and bulk_warning.get("reason"):
            bulk_warning["reason"] = redact_text_paths(bulk_warning["reason"], enabled=True)
        latest_score = live["score"]
        latest_level = live["level"]
    else:
        bulk_warning = {"active": False, "reason": "Monitoring is stopped."}
        latest_score = 0
        latest_level = "Normal"

    return jsonify({
        "monitoring_active": is_active,
        "active_target": redact_path(mon.get("target_path"), enabled=redact) if is_active else None,
        "alerts": alerts_payload,
        "bulk_warning": bulk_warning,
        "latest_score": latest_score,
        "latest_level": latest_level,
    })


@m3_bp.route("/helper/alerts/<int:alert_id>/notified", methods=["POST"])
@helper_auth_required
def helper_mark_notified(alert_id: int):
    alert = db.session.get(Alert, alert_id)
    if alert is None:
        return _error("Alert not found", 404)

    data = request.get_json(silent=True) or {}
    sent = bool(data.get("sent", False))
    perm = str(data.get("permission_status") or "unknown")[:30]
    reason = str(data.get("reason") or "")[:300]

    notif_svc.update_daemon_status(perm, True, True, None if sent else reason)

    if alert.notification_sent and sent:
        return jsonify({"ok": True, "duplicate": True})

    alert.notification_sent = sent
    if sent:
        alert.notification_status = "sent"
        alert.notification_error = None
    else:
        alert.notification_status = "denied" if perm == "denied" else "error"
        alert.notification_error = reason or "Notification failed"

    db.session.commit()
    return jsonify({"ok": True, "alert": alert.to_dict()})


@m3_bp.route("/helper/alerts/<int:alert_id>/touchid-result", methods=["POST"])
@helper_auth_required
def helper_touchid_result(alert_id: int):
    data = request.get_json(silent=True) or {}
    ok = bool(data.get("success", False))
    status = str(data.get("status") or ("acknowledged" if ok else "failed"))[:30]
    detail = str(data.get("detail") or "")[:300]
    method = str(data.get("method") or "touch_id")[:20]
    if method not in ("touch_id", "manual"):
        method = "touch_id"

    rec, err = _record_touchid_outcome(alert_id, ok=ok, status=status, detail=detail, method=method)
    if err:
        return _error(err, 404)
    return jsonify({"ok": True, "alert": rec})
