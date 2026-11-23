import time
import threading
import queue
import logging
from datetime import datetime, timezone
from typing import Optional
from flask import Flask

logger = logging.getLogger(__name__)

_processor_thread: Optional[threading.Thread] = None
_stop_event = threading.Event()

def _make_config_dict(app: Flask) -> dict:
    return {
        "DETECTION_WINDOW_SECONDS": app.config.get("DETECTION_WINDOW_SECONDS", 10),
        "WINDOW_SHORT_SECONDS": app.config.get("WINDOW_SHORT_SECONDS", app.config.get("DETECTION_WINDOW_SECONDS", 10)),
        "WINDOW_MEDIUM_SECONDS": app.config.get("WINDOW_MEDIUM_SECONDS", 300),
        "WINDOW_LONG_SECONDS": app.config.get("WINDOW_LONG_SECONDS", 1800),
        "DEBOUNCE_SECONDS": app.config.get("DEBOUNCE_SECONDS", 1.0),
        "ALERT_COOLDOWN_SECONDS": app.config.get("ALERT_COOLDOWN_SECONDS", 30),
        "SCORE_MODIFIED_THRESHOLD": app.config.get("SCORE_MODIFIED_THRESHOLD", 20),
        "SCORE_MODIFIED_POINTS": app.config.get("SCORE_MODIFIED_POINTS", 25),
        "SCORE_DELETED_THRESHOLD": app.config.get("SCORE_DELETED_THRESHOLD", 10),
        "SCORE_DELETED_POINTS": app.config.get("SCORE_DELETED_POINTS", 30),
        "SCORE_MOVED_THRESHOLD": app.config.get("SCORE_MOVED_THRESHOLD", 10),
        "SCORE_MOVED_POINTS": app.config.get("SCORE_MOVED_POINTS", 20),
        "SCORE_EXT_THRESHOLD": app.config.get("SCORE_EXT_THRESHOLD", 5),
        "SCORE_EXT_POINTS": app.config.get("SCORE_EXT_POINTS", 30),
        "SCORE_TOTAL_THRESHOLD": app.config.get("SCORE_TOTAL_THRESHOLD", 40),
        "SCORE_TOTAL_POINTS": app.config.get("SCORE_TOTAL_POINTS", 15),
        "MED_SCORE_EXT_THRESHOLD": app.config.get("MED_SCORE_EXT_THRESHOLD", 5),
        "MED_SCORE_EXT_POINTS": app.config.get("MED_SCORE_EXT_POINTS", 30),
        "MED_SCORE_CORRELATED_MOD_THRESHOLD": app.config.get("MED_SCORE_CORRELATED_MOD_THRESHOLD", 15),
        "MED_SCORE_CORRELATED_POINTS": app.config.get("MED_SCORE_CORRELATED_POINTS", 30),
        "MED_SCORE_MASS_DELETION_THRESHOLD": app.config.get("MED_SCORE_MASS_DELETION_THRESHOLD", 15),
        "MED_SCORE_MASS_DELETION_POINTS": app.config.get("MED_SCORE_MASS_DELETION_POINTS", 30),
        "MED_SCORE_HIGH_RISK_EXT_THRESHOLD": app.config.get("MED_SCORE_HIGH_RISK_EXT_THRESHOLD", 10),
        "MED_SCORE_HIGH_RISK_POINTS": app.config.get("MED_SCORE_HIGH_RISK_POINTS", 60),
        "LONG_SCORE_EXT_THRESHOLD": app.config.get("LONG_SCORE_EXT_THRESHOLD", 8),
        "LONG_SCORE_EXT_POINTS": app.config.get("LONG_SCORE_EXT_POINTS", 35),
        "LONG_SCORE_SUSTAINED_MOD_EXT_MOD": app.config.get("LONG_SCORE_SUSTAINED_MOD_EXT_MOD", 25),
        "LONG_SCORE_SUSTAINED_MOD_EXT_EXT": app.config.get("LONG_SCORE_SUSTAINED_MOD_EXT_EXT", 5),
        "LONG_SCORE_SUSTAINED_MOD_EXT_POINTS": app.config.get("LONG_SCORE_SUSTAINED_MOD_EXT_POINTS", 60),
        "LONG_SCORE_SLOW_WIPE_DEL": app.config.get("LONG_SCORE_SLOW_WIPE_DEL", 20),
        "LONG_SCORE_SLOW_WIPE_MOD": app.config.get("LONG_SCORE_SLOW_WIPE_MOD", 10),
        "LONG_SCORE_SLOW_WIPE_POINTS": app.config.get("LONG_SCORE_SLOW_WIPE_POINTS", 40),
        "LONG_SCORE_HIGH_RISK_EXT_THRESHOLD": app.config.get("LONG_SCORE_HIGH_RISK_EXT_THRESHOLD", 15),
        "LONG_SCORE_HIGH_RISK_POINTS": app.config.get("LONG_SCORE_HIGH_RISK_POINTS", 65),
        "MAX_WINDOW_EVENTS": app.config.get("MAX_WINDOW_EVENTS", 10000),
        "MAX_RENAME_CHAINS": app.config.get("MAX_RENAME_CHAINS", 5000),
        "SUSPICIOUS_EXTENSIONS": app.config.get("SUSPICIOUS_EXTENSIONS", [
            ".locked", ".encrypted", ".enc", ".crypt", ".crypto", ".crypted", ".rnsmwr"
        ]),
        "LEVEL_NORMAL_MAX": app.config.get("LEVEL_NORMAL_MAX", 29),
        "LEVEL_SUSPICIOUS_MAX": app.config.get("LEVEL_SUSPICIOUS_MAX", 59),
    }

def start_processor(app: Flask, event_queue: queue.Queue):
    global _processor_thread, _stop_event
    
    if _processor_thread and _processor_thread.is_alive():
        return
        
    _stop_event.clear()
    _processor_thread = threading.Thread(
        target=_process_loop,
        args=(app, event_queue, _stop_event),
        daemon=True,
        name="EventProcessor"
    )
    _processor_thread.start()

def stop_processor():
    global _stop_event, _processor_thread
    _stop_event.set()
    if _processor_thread and _processor_thread.is_alive():
        _processor_thread.join(timeout=5)
    _processor_thread = None

def _process_loop(app: Flask, event_queue: queue.Queue, stop_event: threading.Event):
    from app import db
    from app.models import FileEvent, Alert
    from app.services.detection import DetectionState
    from app.services.monitoring import get_status, set_health
    from app.services import _set_detection_state
    
    config_dict = _make_config_dict(app)
    detection = DetectionState(config_dict)
    _set_detection_state(detection)
    current_session_id = None
    consecutive_db_errors = 0
    
    try:
        with app.app_context():
            while not stop_event.is_set():
                status = get_status()
                new_sid = status.get("session_id")
                if new_sid != current_session_id:
                    detection.reset()
                    current_session_id = new_sid
                
                try:
                    kind, path, destination = event_queue.get(timeout=0.5)
                except queue.Empty:
                    continue
                
                if current_session_id is None:
                    continue
                
                mono_now = time.monotonic()
                result = detection.process_event(kind, path, destination, mono_now)
                
                score = result["score"]
                level = result["level"]
                
                # Persist event to DB
                try:
                    evt = FileEvent(
                        timestamp=datetime.now(timezone.utc),
                        kind=kind,
                        path=path,
                        destination=destination,
                        session_id=current_session_id,
                        score=score,
                        level=level,
                    )
                    db.session.add(evt)
                    db.session.commit()
                    consecutive_db_errors = 0
                except Exception as e:
                    consecutive_db_errors += 1
                    logger.error(f"Error saving event: {e}")
                    db.session.rollback()
                    if consecutive_db_errors >= 3:
                        set_health("Degraded", f"Database persistence failure: {e}")
                
                # Persist alert if triggered
                alert_data = result.get("alert")
                if alert_data:
                    try:
                        reason = detection.build_reason()
                        alert = Alert(
                            timestamp=datetime.now(timezone.utc),
                            score=alert_data["score"],
                            level=alert_data["level"],
                            reason=reason,
                            session_id=current_session_id,
                        )
                        db.session.add(alert)
                        db.session.commit()
                    except Exception as e:
                        logger.error(f"Error saving alert: {e}")
                        db.session.rollback()
    finally:
        _set_detection_state(None)
