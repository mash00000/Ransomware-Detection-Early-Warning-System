import pytest
from pathlib import Path
from datetime import datetime, timezone
from app.models import MonitoringSession, FileEvent, Alert

def test_api_status(client):
    res = client.get("/api/status")
    assert res.status_code == 200
    data = res.get_json()
    assert "monitoring" in data
    assert "live_score" in data
    assert "live_level" in data
    assert data["live_level"] == "Normal"
    assert data["live_score"] == 0

def test_monitoring_start_validation(client, tmp_dir):
    # Missing folder
    res = client.post("/api/monitoring/start", json={})
    assert res.status_code == 400
    assert "required" in res.get_json()["error"]
    
    # Nonexistent folder
    res = client.post("/api/monitoring/start", json={"folder": "/tmp/nonexistent_dir_12345"})
    assert res.status_code == 400
    assert "does not exist" in res.get_json()["error"]
    
    # Folder outside allowed root (/var or /etc when allowed root is /tmp)
    res = client.post("/api/monitoring/start", json={"folder": "/usr"})
    assert res.status_code == 403
    assert "allowed monitoring root" in res.get_json()["error"]

def test_monitoring_lifecycle(client, tmp_dir):
    # Clean active state before test
    client.post("/api/monitoring/stop")
    
    # Start monitoring on valid tmp_dir
    res = client.post("/api/monitoring/start", json={"folder": str(tmp_dir)})
    assert res.status_code == 201
    start_data = res.get_json()
    assert "session_id" in start_data
    session_id = start_data["session_id"]
    
    # Verify status reflects active monitoring
    res_status = client.get("/api/status")
    status_data = res_status.get_json()["monitoring"]
    assert status_data["is_active"] is True
    assert status_data["session_id"] == session_id
    assert status_data["folder"] == str(tmp_dir)
    
    # Attempting duplicate start returns 409 Conflict
    res_dup = client.post("/api/monitoring/start", json={"folder": str(tmp_dir)})
    assert res_dup.status_code == 409
    
    # Stop monitoring
    res_stop = client.post("/api/monitoring/stop")
    assert res_stop.status_code == 200
    stop_data = res_stop.get_json()
    assert stop_data["stopped_session_id"] == session_id
    
    # Attempting to stop again returns 400 Bad Request
    res_stop_again = client.post("/api/monitoring/stop")
    assert res_stop_again.status_code == 400

def test_get_events_api(client, db):
    sess = MonitoringSession(folder="/tmp/demo")
    db.session.add(sess)
    db.session.commit()
    
    # Add sample events
    e1 = FileEvent(
        timestamp=datetime.now(timezone.utc),
        kind="created",
        path="/tmp/demo/file1.txt",
        session_id=sess.session_id,
        score=0,
        level="Normal",
    )
    e2 = FileEvent(
        timestamp=datetime.now(timezone.utc),
        kind="modified",
        path="/tmp/demo/file2.txt",
        session_id=sess.session_id,
        score=35,
        level="Suspicious",
    )
    db.session.add_all([e1, e2])
    db.session.commit()
    
    # Query all events
    res = client.get("/api/events")
    assert res.status_code == 200
    data = res.get_json()
    assert data["total"] == 2
    assert len(data["events"]) == 2
    
    # Filter by kind
    res_kind = client.get("/api/events?kind=created")
    assert res_kind.get_json()["total"] == 1
    assert res_kind.get_json()["events"][0]["kind"] == "created"
    
    # Filter by level
    res_level = client.get("/api/events?level=Suspicious")
    assert res_level.get_json()["total"] == 1
    assert res_level.get_json()["events"][0]["level"] == "Suspicious"
    
    # Filter by path
    res_path = client.get("/api/events?path=file2")
    assert res_path.get_json()["total"] == 1
    assert "file2.txt" in res_path.get_json()["events"][0]["path"]

def test_get_alerts_api(client, db):
    sess = MonitoringSession(folder="/tmp/demo")
    db.session.add(sess)
    db.session.commit()
    
    a1 = Alert(
        timestamp=datetime.now(timezone.utc),
        score=40,
        level="Suspicious",
        reason="Suspicious extension change",
        session_id=sess.session_id,
    )
    a2 = Alert(
        timestamp=datetime.now(timezone.utc),
        score=75,
        level="High Risk",
        reason="High risk mass modifications",
        session_id=sess.session_id,
    )
    db.session.add_all([a1, a2])
    db.session.commit()
    
    res = client.get("/api/alerts")
    assert res.status_code == 200
    data = res.get_json()
    assert data["total"] == 2
    
    # Filter by level
    res_high = client.get("/api/alerts?level=High Risk")
    assert res_high.get_json()["total"] == 1
    assert res_high.get_json()["alerts"][0]["level"] == "High Risk"

def test_get_sessions_api(client, db):
    s1 = MonitoringSession(folder="/tmp/session_1")
    s2 = MonitoringSession(folder="/tmp/session_2")
    db.session.add_all([s1, s2])
    db.session.commit()
    
    res = client.get("/api/sessions")
    assert res.status_code == 200
    data = res.get_json()
    assert data["total"] == 2
    
    # Get specific session
    res_single = client.get(f"/api/sessions/{s1.session_id}")
    assert res_single.status_code == 200
    assert res_single.get_json()["session_id"] == s1.session_id
    
    # Nonexistent session
    res_404 = client.get("/api/sessions/99999")
    assert res_404.status_code == 404

def test_get_stats_api(client, db):
    sess = MonitoringSession(folder="/tmp/demo")
    db.session.add(sess)
    db.session.commit()
    
    # When inactive
    res = client.get("/api/stats")
    assert res.status_code == 200
    data = res.get_json()
    assert data["session_id"] is None
    assert data["event_count"] == 0
    assert data["alert_count"] == 0

def test_csrf_protection(app, client):
    # Test CSRF cross-origin rejection when CSRF enabled
    app.config["WTF_CSRF_ENABLED"] = True
    
    # Cross-origin request from malicious site should be rejected with 403
    res = client.post(
        "/api/monitoring/start",
        json={"folder": "/tmp"},
        headers={"Origin": "https://malicious-site.com"}
    )
    assert res.status_code == 403
    assert "Cross-origin request forbidden" in res.get_json()["error"]
    
    app.config["WTF_CSRF_ENABLED"] = False
