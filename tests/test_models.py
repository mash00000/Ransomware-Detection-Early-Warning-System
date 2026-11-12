import pytest
from datetime import datetime, timezone
from sqlalchemy.exc import IntegrityError
from app.models import MonitoringSession, FileEvent, Alert

def test_monitoring_session_crud(app, db):
    session = MonitoringSession(folder="/tmp/test_monitor")
    db.session.add(session)
    db.session.commit()
    
    assert session.session_id is not None
    assert session.folder == "/tmp/test_monitor"
    
    d = session.to_dict(active_session_id=session.session_id)
    assert d["session_id"] == session.session_id
    assert d["folder"] == "/tmp/test_monitor"
    assert d["is_active"] is True
    assert d["event_count"] == 0
    assert d["alert_count"] == 0
    assert d["max_score"] == 0

def test_file_event_creation_and_relationship(app, db):
    session = MonitoringSession(folder="/tmp/test_monitor")
    db.session.add(session)
    db.session.commit()
    
    now = datetime.now(timezone.utc)
    event = FileEvent(
        timestamp=now,
        kind="modified",
        path="/tmp/test_monitor/file.txt",
        destination=None,
        session_id=session.session_id,
        score=25,
        level="Normal",
    )
    db.session.add(event)
    db.session.commit()
    
    assert event.id is not None
    assert event.session == session
    assert session.events.count() == 1
    
    d = event.to_dict()
    assert d["kind"] == "modified"
    assert d["score"] == 25
    assert d["level"] == "Normal"
    assert d["destination"] is None
    assert d["session_id"] == session.session_id

def test_moved_file_event(app, db):
    session = MonitoringSession(folder="/tmp/test_monitor")
    db.session.add(session)
    db.session.commit()
    
    event = FileEvent(
        timestamp=datetime.now(timezone.utc),
        kind="moved",
        path="/tmp/test_monitor/old_name.txt",
        destination="/tmp/test_monitor/new_name.locked",
        session_id=session.session_id,
        score=45,
        level="Suspicious",
    )
    db.session.add(event)
    db.session.commit()
    
    assert event.destination == "/tmp/test_monitor/new_name.locked"
    d = event.to_dict()
    assert d["destination"] == "/tmp/test_monitor/new_name.locked"

def test_alert_creation_and_relationship(app, db):
    session = MonitoringSession(folder="/tmp/test_monitor")
    db.session.add(session)
    db.session.commit()
    
    alert = Alert(
        timestamp=datetime.now(timezone.utc),
        score=75,
        level="High Risk",
        reason="Detected: 22 files modified, 10 files deleted within 10 seconds.",
        session_id=session.session_id,
    )
    db.session.add(alert)
    db.session.commit()
    
    assert alert.id is not None
    assert alert.session == session
    assert session.alerts.count() == 1
    
    d = alert.to_dict()
    assert d["score"] == 75
    assert d["level"] == "High Risk"
    assert "22 files modified" in d["reason"]

def test_cascade_deletion(app, db):
    session = MonitoringSession(folder="/tmp/test_monitor")
    db.session.add(session)
    db.session.commit()
    
    evt = FileEvent(
        timestamp=datetime.now(timezone.utc),
        kind="created",
        path="/tmp/test_monitor/a.txt",
        destination=None,
        session_id=session.session_id,
        score=0,
        level="Normal",
    )
    alt = Alert(
        timestamp=datetime.now(timezone.utc),
        score=65,
        level="High Risk",
        reason="High risk burst",
        session_id=session.session_id,
    )
    db.session.add_all([evt, alt])
    db.session.commit()
    
    # Delete session
    db.session.delete(session)
    db.session.commit()
    
    assert db.session.query(FileEvent).count() == 0
    assert db.session.query(Alert).count() == 0

def test_foreign_key_enforcement(app, db):
    # Attempt to insert event with non-existent session_id
    evt = FileEvent(
        timestamp=datetime.now(timezone.utc),
        kind="created",
        path="/tmp/test_monitor/orphan.txt",
        destination=None,
        session_id=9999,
        score=0,
        level="Normal",
    )
    db.session.add(evt)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()
    
    # Attempt to insert alert with non-existent session_id
    alt = Alert(
        timestamp=datetime.now(timezone.utc),
        score=50,
        level="Suspicious",
        reason="Orphan alert",
        session_id=9999,
    )
    db.session.add(alt)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()

def test_file_event_constraints(app, db):
    session = MonitoringSession(folder="/tmp/test_monitor")
    db.session.add(session)
    db.session.commit()
    
    # Score out of bounds (> 100)
    evt_invalid_score = FileEvent(
        timestamp=datetime.now(timezone.utc),
        kind="created",
        path="/tmp/test_monitor/bad.txt",
        session_id=session.session_id,
        score=105,
        level="Normal",
    )
    db.session.add(evt_invalid_score)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()
    
    # Invalid kind
    evt_invalid_kind = FileEvent(
        timestamp=datetime.now(timezone.utc),
        kind="renamed_invalid",
        path="/tmp/test_monitor/bad.txt",
        session_id=session.session_id,
        score=10,
        level="Normal",
    )
    db.session.add(evt_invalid_kind)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()
    
    # Invalid level
    evt_invalid_level = FileEvent(
        timestamp=datetime.now(timezone.utc),
        kind="modified",
        path="/tmp/test_monitor/bad.txt",
        session_id=session.session_id,
        score=10,
        level="Fatal",
    )
    db.session.add(evt_invalid_level)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()

def test_alert_constraints(app, db):
    session = MonitoringSession(folder="/tmp/test_monitor")
    db.session.add(session)
    db.session.commit()
    
    # Alert with 'Normal' level is prohibited by check constraint
    alt_normal = Alert(
        timestamp=datetime.now(timezone.utc),
        score=15,
        level="Normal",
        reason="Should not alert on normal",
        session_id=session.session_id,
    )
    db.session.add(alt_normal)
    with pytest.raises(IntegrityError):
        db.session.commit()
    db.session.rollback()
