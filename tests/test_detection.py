import pytest
from app.services.detection import DetectionState

def test_score_cap(detection_config):
    state = DetectionState(detection_config)
    mono = 1000.0
    # Add enough events to exceed 100 points
    for i in range(25):
        state.process_event("modified", f"/tmp/file_{i}.txt", None, mono)
    for i in range(15):
        state.process_event("deleted", f"/tmp/del_{i}.txt", None, mono)
    for i in range(12):
        state.process_event("moved", f"/tmp/src_{i}.txt", f"/tmp/dst_{i}.locked", mono)
    
    result = state.get_current_score(mono)
    assert result["score"] <= 100
    assert result["score"] == 100
    assert result["level"] == "High Risk"

def test_window_expiry(detection_config):
    state = DetectionState(detection_config)
    mono = 1000.0
    # Add events at mono=1000
    for i in range(25):
        state.process_event("modified", f"/tmp/f_{i}.txt", None, mono)
    r1 = state.get_current_score(mono)
    assert r1["score"] > 0
    
    # Advance time past 10s window (mono=1015)
    mono_later = mono + 15.0
    r2 = state.get_current_score(mono_later)
    assert r2["score"] == 0
    assert r2["level"] == "Normal"

def test_debouncing(detection_config):
    state = DetectionState(detection_config)
    mono = 1000.0
    # 25 rapid modifications to the EXACT SAME file path
    for i in range(25):
        state.process_event("modified", "/tmp/single_target.txt", None, mono + (i * 0.01))
    
    # Since debounce is 1.0s and all occurred within 0.25s, only 1 unique modified path is in window
    # SCORE_MODIFIED_THRESHOLD requires 20 unique modified paths, so score must remain 0
    curr = state.get_current_score(mono + 0.3)
    assert curr["score"] == 0
    assert curr["level"] == "Normal"

def test_alert_cooldown(detection_config):
    state = DetectionState(detection_config)
    mono = 1000.0
    
    # Trigger suspicious (+30 via 6 extension changes; threshold is 5)
    alerts = []
    for i in range(6):
        res = state.process_event("moved", f"/tmp/doc_{i}.pdf", f"/tmp/doc_{i}.locked", mono)
        if res.get("alert"):
            alerts.append(res["alert"])
    
    # Exactly one alert generated when crossing threshold into Suspicious
    assert len(alerts) == 1
    assert alerts[0]["level"] == "Suspicious"
    
    # Additional event 5 seconds later (within 30s cooldown)
    res2 = state.process_event("moved", "/tmp/doc_extra.pdf", "/tmp/doc_extra.locked", mono + 5.0)
    assert res2["level"] == "Suspicious"
    assert res2["alert"] is None  # Suppressed by cooldown

def test_alert_escalation(detection_config):
    state = DetectionState(detection_config)
    mono = 1000.0
    
    # Step 1: Reach Suspicious (+30 via 6 extension changes)
    suspicious_alerts = []
    for i in range(6):
        r1 = state.process_event("moved", f"/tmp/doc_{i}.pdf", f"/tmp/doc_{i}.locked", mono)
        if r1.get("alert"):
            suspicious_alerts.append(r1["alert"])
    assert len(suspicious_alerts) == 1
    assert suspicious_alerts[0]["level"] == "Suspicious"
    
    # Step 2: Immediately escalate to High Risk by triggering mass deletions (+30) and modifications (+25)
    high_risk_alerts = []
    for i in range(12):
        r = state.process_event("deleted", f"/tmp/del_{i}.txt", None, mono + 0.5)
        if r.get("alert") and r["alert"]["level"] == "High Risk":
            high_risk_alerts.append(r["alert"])
    for i in range(22):
        r = state.process_event("modified", f"/tmp/mod_{i}.txt", None, mono + 0.5)
        if r.get("alert") and r["alert"]["level"] == "High Risk":
            high_risk_alerts.append(r["alert"])
        
    final = state.get_current_score(mono + 0.5)
    assert final["level"] == "High Risk"
    # Escalation from Suspicious to High Risk must NOT be suppressed by cooldown
    assert len(high_risk_alerts) == 1
    assert high_risk_alerts[0]["level"] == "High Risk"

def test_alert_reset_on_normal(detection_config):
    state = DetectionState(detection_config)
    mono = 1000.0
    
    # Trigger Suspicious
    alerts_round1 = []
    for i in range(6):
        r = state.process_event("moved", f"/tmp/f_{i}.txt", f"/tmp/f_{i}.locked", mono)
        if r.get("alert"):
            alerts_round1.append(r["alert"])
    assert len(alerts_round1) == 1
    
    # Advance time 15 seconds: score decays to Normal
    r_decay = state.get_current_score(mono + 15.0)
    assert r_decay["level"] == "Normal"
    
    # Now trigger Suspicious again after decaying to Normal
    alerts_round2 = []
    for i in range(6):
        r = state.process_event("moved", f"/tmp/f2_{i}.txt", f"/tmp/f2_{i}.locked", mono + 16.0)
        if r.get("alert"):
            alerts_round2.append(r["alert"])
    
    # A new alert should be allowed since it previously returned to Normal
    assert len(alerts_round2) == 1
    assert alerts_round2[0]["level"] == "Suspicious"

def test_suspicious_extension_rule(detection_config):
    state = DetectionState(detection_config)
    mono = 1000.0
    
    # Move with same extension (not suspicious)
    for i in range(6):
        state.process_event("moved", f"/tmp/plain_{i}.txt", f"/tmp/plain_{i}_copy.txt", mono)
    score1, level1 = state._compute_score()
    assert score1 == 0  # not enough moved paths for move rule (requires 10), and not suspicious ext
    
    # Move with suspicious extension (.encrypted)
    for i in range(5):
        state.process_event("moved", f"/tmp/user_{i}.docx", f"/tmp/user_{i}.encrypted", mono)
    score2, level2 = state._compute_score()
    assert score2 >= 30  # +30 for >= 5 suspicious extension changes
    assert level2 == "Suspicious"

def test_boundary_scoring(detection_config):
    state = DetectionState(detection_config)
    assert state._score_to_level(0) == "Normal"
    assert state._score_to_level(29) == "Normal"
    assert state._score_to_level(30) == "Suspicious"
    assert state._score_to_level(59) == "Suspicious"
    assert state._score_to_level(60) == "High Risk"
    assert state._score_to_level(100) == "High Risk"

def test_build_reason(detection_config):
    state = DetectionState(detection_config)
    mono = 1000.0
    for i in range(22):
        state.process_event("modified", f"/tmp/mod_{i}.txt", None, mono)
    for i in range(12):
        state.process_event("deleted", f"/tmp/del_{i}.txt", None, mono)
    
    reason = state.build_reason()
    assert "22 file(s) modified" in reason
    assert "12 file(s) deleted" in reason
    assert "10 seconds" in reason
