from flask import Blueprint, jsonify, request, current_app, Response
from datetime import datetime, timezone
from pathlib import Path
from app import db, generate_csrf_token, validate_csrf_token
from app.models import MonitoringSession, FileEvent, Alert

api_bp = Blueprint("api", __name__, url_prefix="/api")

def _error(msg, code=400):
    return jsonify({"error": msg}), code

@api_bp.before_request
def check_auth_and_csrf():
    # Auth check (exempt CSRF token fetch endpoint)
    if request.endpoint != "api.get_csrf":
        from app.services.auth import is_authenticated
        if not is_authenticated():
            return _error("Authentication required", 401)

    if not current_app.config.get("WTF_CSRF_ENABLED", True):
        return None
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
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
            
        if token:
            if not validate_csrf_token(token, current_app.config["SECRET_KEY"]):
                return _error("Invalid CSRF token", 403)

@api_bp.route("/csrf-token", methods=["GET"])
def get_csrf():
    token = generate_csrf_token(current_app.config["SECRET_KEY"])
    return jsonify({"csrf_token": token})

def _get_live_score():
    """Get live decayed score from the running detection engine."""
    try:
        from app.services import _get_detection_state
        state = _get_detection_state()
        if state:
            return state.get_current_score()
    except Exception:
        pass
    return {
        "score": 0,
        "level": "Normal",
        "detection_detail": {
            "dominant_window": "short",
            "modified_count": 0,
            "deleted_count": 0,
            "renamed_count": 0,
            "suspicious_ext_count": 0,
            "total_accepted_ops": 0,
            "triggered_rules": [],
            "points_breakdown": [],
            "reason": "No active monitoring.",
            "window_seconds": 10,
            "windows": {},
            "coverage": {
                "status": "stopped",
                "elapsed_seconds": 0.0,
                "text": "No active coverage"
            },
            "representative_paths": [],
            "is_degraded": False,
        }
    }

@api_bp.route("/status", methods=["GET"])
def status():
    from app.services.monitoring import get_status
    from app.services.warnings import redact_monitoring_status, build_m3_status
    status_data = get_status()
    live = _get_live_score()
    redact = bool(current_app.config.get("REDACT_PATHS", True))
    safe_status, safe_detail = redact_monitoring_status(status_data, live.get("detection_detail", {}), redact=redact)
    m3_status = build_m3_status(
        Alert,
        live.get("detection_detail", {}),
        live["level"],
        monitoring_status=status_data,
        instance_path=current_app.instance_path,
        redact=redact,
    )
    
    return jsonify({
        "monitoring": safe_status,
        "live_score": live["score"],
        "live_level": live["level"],
        "detection_detail": safe_detail,
        "m3_status": m3_status,
        "timestamp": datetime.now(timezone.utc).isoformat() + "Z",
    })

@api_bp.route("/monitoring/start", methods=["POST"])
def start_monitoring():
    from app.services import monitoring as mon_svc
    from app.services import persistence as pers_svc
    from app.services.monitoring import get_queue
    
    data = request.get_json(silent=True) or {}
    folder_input = data.get("folder")
    if folder_input is None:
        folder_input = data.get("target")
    folder_str = str(folder_input).strip() if folder_input is not None else ""
    
    if not folder_str:
        return _error("folder is required", 400)
    
    # Validate and resolve candidate path with Feature A policy
    valid, target_path, target_type, err_msg, code = mon_svc.validate_and_resolve_target(
        folder_str, current_app.config
    )
    if not valid:
        return _error(err_msg, code)
    
    # Check if already monitoring
    current_status = mon_svc.get_status()
    if current_status["is_active"]:
        return _error("Monitoring is already active. Stop the current session first.", 409)
    
    # Create DB session (ERD monitoring_session table: session_id, folder)
    try:
        session = MonitoringSession(folder=str(target_path))
        db.session.add(session)
        db.session.commit()
        session_id = session.session_id
    except Exception as e:
        db.session.rollback()
        return _error(f"Database error: {e}", 500)
    
    # Exclude internal instance/db folder and application files
    instance_path = str(Path(current_app.instance_path).resolve())
    excluded = [instance_path]
    if target_type == "folder":
        excluded.append(str(target_path / "instance"))
    
    result = mon_svc.start_monitoring(
        folder=str(target_path),
        session_id_val=session_id,
        app_instance=current_app._get_current_object(),
        excluded_prefixes=excluded,
    )
    
    if not result["success"]:
        return _error(result["error"], result.get("code", 500))
    
    # Start background persistence queue processor
    pers_svc.start_processor(
        current_app._get_current_object(),
        get_queue()
    )
    
    return jsonify({
        "session_id": session_id,
        "folder": str(target_path),
        "target_path": str(target_path),
        "target_type": target_type,
        "health_status": result.get("health_status", "Active"),
        "message": f"Observation started for {target_type}",
    }), 201

@api_bp.route("/monitoring/stop", methods=["POST"])
def stop_monitoring():
    from app.services import monitoring as mon_svc
    from app.services import persistence as pers_svc
    
    current_status = mon_svc.get_status()
    if not current_status["is_active"]:
        return _error("No active monitoring session", 400)
    
    result = mon_svc.stop_monitoring()
    pers_svc.stop_processor()
    
    if not result["success"]:
        return _error(result["error"], result.get("code", 500))
    
    return jsonify({
        "message": "Observation stopped safely; telemetry preserved",
        "stopped_session_id": result.get("stopped_session_id"),
        "health_status": "Stopped"
    }), 200

@api_bp.route("/events", methods=["GET"])
def get_events():
    from app.services.warnings import (
        parse_date_range,
        compute_period_summary,
        serialize_events_with_context,
    )

    page = request.args.get("page", 1)
    per_page = request.args.get("per_page", current_app.config.get("DEFAULT_PAGE_SIZE", 20))
    max_pp = current_app.config.get("MAX_PAGE_SIZE", 100)
    
    try:
        page = max(1, int(page))
        per_page = min(max(1, int(per_page)), max_pp)
    except (ValueError, TypeError):
        return _error("Invalid pagination parameters", 400)

    dt_from, dt_to, date_err = parse_date_range(
        request.args.get("date_from"),
        request.args.get("date_to"),
    )
    if date_err:
        return _error(date_err, 400)
    
    q = FileEvent.query.order_by(FileEvent.timestamp.desc())
    
    sid_val = None
    session_id = request.args.get("session_id")
    if session_id:
        try:
            sid_val = int(session_id)
            q = q.filter(FileEvent.session_id == sid_val)
        except ValueError:
            return _error("Invalid session_id", 400)

    if dt_from is not None:
        q = q.filter(FileEvent.timestamp >= dt_from)
    if dt_to is not None:
        q = q.filter(FileEvent.timestamp <= dt_to)
    
    kind = request.args.get("kind")
    if kind:
        if kind not in ("created", "modified", "deleted", "moved"):
            return _error("Invalid kind filter", 400)
        q = q.filter(FileEvent.kind == kind)
    
    level = request.args.get("level")
    if level:
        if level not in ("Normal", "Suspicious", "High Risk"):
            return _error("Invalid level filter", 400)
        q = q.filter(FileEvent.level == level)
    
    path_search = request.args.get("path")
    if path_search:
        q = q.filter(FileEvent.path.contains(path_search))
    
    total = q.count()
    items = q.offset((page - 1) * per_page).limit(per_page).all()
    redact = bool(current_app.config.get("REDACT_PATHS", True))
    serialized = serialize_events_with_context(items, Alert, redact=redact)
    summary = compute_period_summary(FileEvent, Alert, dt_from=dt_from, dt_to=dt_to, session_id=sid_val)
    
    return jsonify({
        "events": serialized,
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": (total + per_page - 1) // per_page if per_page else 1,
        "summary": summary,
    })

@api_bp.route("/alerts", methods=["GET"])
def get_alerts():
    from app.services.warnings import parse_date_range, redact_text_paths

    page = request.args.get("page", 1)
    per_page = request.args.get("per_page", current_app.config.get("DEFAULT_PAGE_SIZE", 20))
    max_pp = current_app.config.get("MAX_PAGE_SIZE", 100)
    
    try:
        page = max(1, int(page))
        per_page = min(max(1, int(per_page)), max_pp)
    except (ValueError, TypeError):
        return _error("Invalid pagination parameters", 400)

    dt_from, dt_to, date_err = parse_date_range(
        request.args.get("date_from"),
        request.args.get("date_to"),
    )
    if date_err:
        return _error(date_err, 400)
    
    q = Alert.query.order_by(Alert.timestamp.desc())
    
    session_id = request.args.get("session_id")
    if session_id:
        try:
            q = q.filter(Alert.session_id == int(session_id))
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
        else:
            return _error("Invalid acknowledged filter (use 'true' or 'false')", 400)
    
    total = q.count()
    items = q.offset((page - 1) * per_page).limit(per_page).all()
    redact = bool(current_app.config.get("REDACT_PATHS", True))
    serialized_alerts = []
    for a in items:
        ad = a.to_dict()
        if redact:
            ad["reason"] = redact_text_paths(ad.get("reason", ""), enabled=True)
        serialized_alerts.append(ad)
    
    return jsonify({
        "alerts": serialized_alerts,
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": (total + per_page - 1) // per_page if per_page else 1,
    })

@api_bp.route("/sessions", methods=["GET"])
def get_sessions():
    from app.services.monitoring import get_status
    from app.services.warnings import redact_path
    
    page = request.args.get("page", 1)
    per_page = request.args.get("per_page", current_app.config.get("DEFAULT_PAGE_SIZE", 20))
    max_pp = current_app.config.get("MAX_PAGE_SIZE", 100)
    
    try:
        page = max(1, int(page))
        per_page = min(max(1, int(per_page)), max_pp)
    except (ValueError, TypeError):
        return _error("Invalid pagination parameters", 400)
    
    status_data = get_status()
    active_sid = status_data.get("session_id")
    
    q = MonitoringSession.query.order_by(MonitoringSession.session_id.desc())
    total = q.count()
    sessions = q.offset((page - 1) * per_page).limit(per_page).all()
    redact = bool(current_app.config.get("REDACT_PATHS", True))
    sess_list = []
    for s in sessions:
        sd = s.to_dict(active_session_id=active_sid)
        if redact:
            sd["folder"] = redact_path(sd.get("folder"), enabled=True)
        sess_list.append(sd)
    
    return jsonify({
        "sessions": sess_list,
        "total": total,
        "page": page,
        "per_page": per_page,
        "pages": (total + per_page - 1) // per_page if per_page else 1,
    })

@api_bp.route("/sessions/<int:session_id>", methods=["GET"])
def get_session(session_id):
    from app.services.monitoring import get_status
    from app.services.warnings import redact_path
    
    session = db.session.get(MonitoringSession, session_id)
    if session is None:
        return _error("Session not found", 404)
        
    status_data = get_status()
    active_sid = status_data.get("session_id")
    sd = session.to_dict(active_session_id=active_sid)
    if current_app.config.get("REDACT_PATHS", True):
        sd["folder"] = redact_path(sd.get("folder"), enabled=True)
    return jsonify(sd)

@api_bp.route("/stats", methods=["GET"])
def get_stats():
    from app.services.monitoring import get_status
    from app.services.warnings import (
        redact_monitoring_status,
        build_m3_status,
        parse_date_range,
        compute_period_summary,
    )

    dt_from, dt_to, date_err = parse_date_range(
        request.args.get("date_from"),
        request.args.get("date_to"),
    )
    if date_err:
        return _error(date_err, 400)
    
    status_data = get_status()
    active_sid = status_data.get("session_id")
    live = _get_live_score()
    redact = bool(current_app.config.get("REDACT_PATHS", True))
    safe_status, safe_detail = redact_monitoring_status(status_data, live.get("detection_detail", {}), redact=redact)
    m3_status = build_m3_status(
        Alert,
        live.get("detection_detail", {}),
        live["level"],
        monitoring_status=status_data,
        instance_path=current_app.instance_path,
        redact=redact,
    )
    period_summary = compute_period_summary(FileEvent, Alert, dt_from=dt_from, dt_to=dt_to)
    
    result = {
        "monitoring": safe_status,
        "live_score": live["score"],
        "live_level": live["level"],
        "detection_detail": safe_detail,
        "m3_status": m3_status,
        "period_summary": period_summary,
    }
    
    if active_sid:
        q = FileEvent.query.filter_by(session_id=active_sid)
        event_count = q.count()
        alert_count = Alert.query.filter_by(session_id=active_sid).count()
        
        kind_counts = {}
        for kind in ("created", "modified", "deleted", "moved"):
            kind_counts[kind] = q.filter_by(kind=kind).count()
        
        result.update({
            "session_id": active_sid,
            "event_count": event_count,
            "alert_count": alert_count,
            "kind_counts": kind_counts,
        })
    else:
        result.update({
            "session_id": None,
            "event_count": 0,
            "alert_count": 0,
            "kind_counts": {"created": 0, "modified": 0, "deleted": 0, "moved": 0},
        })
    
    return jsonify(result)
