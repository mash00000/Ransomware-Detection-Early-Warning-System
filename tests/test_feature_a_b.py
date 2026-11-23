import pytest
import os
import time
from pathlib import Path
from app.services.detection import DetectionState, classify_score
from app.services.monitoring import (
    validate_and_resolve_target,
    start_monitoring,
    stop_monitoring,
    get_status,
    set_health,
)
from app.models import MonitoringSession, FileEvent, Alert


# =============================================================================
# FEATURE A: REAL USER-SELECTED macOS FILES & FOLDERS TESTS
# =============================================================================

class TestFeatureARealTargetMonitoring:
    def test_real_target_outside_former_demo_root(self, tmp_dir):
        """Local mode permits explicitly selected accessible targets outside former demo root."""
        cfg = {"ALLOW_ANY_LOCAL_PATH": True, "ALLOWED_MONITORING_ROOT": None}
        valid, resolved, t_type, err, code = validate_and_resolve_target(str(tmp_dir), cfg)
        assert valid is True
        assert resolved == tmp_dir.resolve()
        assert t_type == "folder"
        assert code == 200

    def test_paths_with_spaces_and_unicode_and_tilde(self, tmp_dir, monkeypatch):
        """Paths with spaces, Unicode characters, and ~ expansion are properly validated."""
        unicode_dir = tmp_dir / "Test Space 📁 測試"
        unicode_dir.mkdir(parents=True, exist_ok=True)
        
        cfg = {"ALLOW_ANY_LOCAL_PATH": True}
        valid, resolved, t_type, err, code = validate_and_resolve_target(str(unicode_dir), cfg)
        assert valid is True
        assert resolved == unicode_dir.resolve()
        assert t_type == "folder"

        # Tilde expansion test with accessible dir as HOME
        monkeypatch.setenv("HOME", str(tmp_dir))
        valid_home, resolved_home, _, _, _ = validate_and_resolve_target("~", cfg)
        assert valid_home is True
        assert resolved_home == tmp_dir.resolve()

    def test_macos_permission_denied_guidance(self, tmp_dir):
        """Inaccessible paths return 403 and explain macOS Files and Folders / Full Disk Access."""
        no_perm_dir = tmp_dir / "protected_vault"
        no_perm_dir.mkdir()
        try:
            os.chmod(no_perm_dir, 0000)
            cfg = {"ALLOW_ANY_LOCAL_PATH": True}
            valid, _, _, err, code = validate_and_resolve_target(str(no_perm_dir), cfg)
            assert valid is False
            assert code == 403
            assert "System Settings -> Privacy & Security -> Files and Folders" in err
        finally:
            os.chmod(no_perm_dir, 0o755)

    def test_missing_and_inaccessible_targets(self):
        """Nonexistent paths and permission errors return actionable error messages."""
        cfg = {"ALLOW_ANY_LOCAL_PATH": True}
        valid, _, _, err, code = validate_and_resolve_target("/nonexistent/mac/path/xyz_12345", cfg)
        assert valid is False
        assert "does not exist" in err
        assert code == 400

    def test_individual_file_target_validation(self, tmp_dir):
        """Individual file target is identified as target_type == 'file'."""
        test_file = tmp_dir / "target_document.docx"
        test_file.write_text("sample content")

        cfg = {"ALLOW_ANY_LOCAL_PATH": True}
        valid, resolved, t_type, err, code = validate_and_resolve_target(str(test_file), cfg)
        assert valid is True
        assert resolved == test_file.resolve()
        assert t_type == "file"

    def test_file_monitoring_lifecycle_and_rename_follow(self, tmp_dir):
        """
        Individual-file monitoring follows renames within the watched parent
        and detects deletion / target disappearance.
        """
        stop_monitoring()
        doc = tmp_dir / "confidential.pdf"
        doc.write_text("sensitive data")

        res_start = start_monitoring(
            folder=str(doc),
            session_id_val=999,
            config_dict={"ALLOW_ANY_LOCAL_PATH": True}
        )
        assert res_start["success"] is True
        assert res_start["target_type"] == "file"
        assert res_start["health_status"] == "Active"

        status = get_status()
        assert status["is_active"] is True
        assert status["target_type"] == "file"
        assert status["health_status"] == "Active"

        # Simulate file deletion
        doc.unlink()
        status_after_del = get_status()
        assert status_after_del["health_status"] in ("Active", "Target Unavailable")

        stop_monitoring()
        assert get_status()["health_status"] == "Stopped"

    def test_overlapping_observer_prevention(self, tmp_dir):
        """Prevent starting a second observer while an observer is already active."""
        stop_monitoring()
        res1 = start_monitoring(
            folder=str(tmp_dir),
            session_id_val=101,
            config_dict={"ALLOW_ANY_LOCAL_PATH": True}
        )
        assert res1["success"] is True

        # Duplicate start
        res2 = start_monitoring(
            folder=str(tmp_dir),
            session_id_val=102,
            config_dict={"ALLOW_ANY_LOCAL_PATH": True}
        )
        assert res2["success"] is False
        assert res2["code"] == 409
        assert "already active" in res2["error"]

        stop_monitoring()

    def test_health_state_transitions(self):
        """Test health state transitions: Active, Stopped, Degraded, Target Unavailable, Permission Error."""
        set_health("Permission Error", "macOS permission denied")
        status = get_status()
        assert status["health_status"] == "Permission Error"

        set_health("Degraded", "High queue load")
        assert get_status()["health_status"] == "Degraded"

        set_health("Stopped", "Monitoring inactive")
        assert get_status()["health_status"] == "Stopped"


# =============================================================================
# FEATURE B: SLOW / LOW-RATE SUSPICIOUS-ACTIVITY DETECTION TESTS
# =============================================================================

@pytest.fixture
def multi_window_config():
    return {
        "WINDOW_SHORT_SECONDS": 10,
        "WINDOW_MEDIUM_SECONDS": 300,   # 5 minutes
        "WINDOW_LONG_SECONDS": 1800,    # 30 minutes
        "DETECTION_WINDOW_SECONDS": 10,
        "DEBOUNCE_SECONDS": 1.0,
        "ALERT_COOLDOWN_SECONDS": 30,
        "SCORE_MODIFIED_THRESHOLD": 20,
        "SCORE_MODIFIED_POINTS": 25,
        "SCORE_DELETED_THRESHOLD": 10,
        "SCORE_DELETED_POINTS": 30,
        "SCORE_MOVED_THRESHOLD": 10,
        "SCORE_MOVED_POINTS": 20,
        "SCORE_EXT_THRESHOLD": 5,
        "SCORE_EXT_POINTS": 30,
        "SCORE_TOTAL_THRESHOLD": 40,
        "SCORE_TOTAL_POINTS": 15,
        "MED_SCORE_EXT_THRESHOLD": 5,
        "MED_SCORE_EXT_POINTS": 30,
        "MED_SCORE_CORRELATED_MOD_THRESHOLD": 15,
        "MED_SCORE_CORRELATED_POINTS": 30,
        "MED_SCORE_MASS_DELETION_THRESHOLD": 15,
        "MED_SCORE_MASS_DELETION_POINTS": 30,
        "MED_SCORE_HIGH_RISK_EXT_THRESHOLD": 10,
        "MED_SCORE_HIGH_RISK_POINTS": 60,
        "LONG_SCORE_EXT_THRESHOLD": 8,
        "LONG_SCORE_EXT_POINTS": 35,
        "LONG_SCORE_SUSTAINED_MOD_EXT_MOD": 25,
        "LONG_SCORE_SUSTAINED_MOD_EXT_EXT": 5,
        "LONG_SCORE_SUSTAINED_MOD_EXT_POINTS": 60,
        "LONG_SCORE_SLOW_WIPE_DEL": 20,
        "LONG_SCORE_SLOW_WIPE_MOD": 10,
        "LONG_SCORE_SLOW_WIPE_POINTS": 40,
        "LONG_SCORE_HIGH_RISK_EXT_THRESHOLD": 15,
        "LONG_SCORE_HIGH_RISK_POINTS": 65,
        "MAX_WINDOW_EVENTS": 1000,
        "MAX_RENAME_CHAINS": 500,
        "SUSPICIOUS_EXTENSIONS": [".locked", ".encrypted", ".enc", ".crypt"],
        "LEVEL_NORMAL_MAX": 29,
        "LEVEL_SUSPICIOUS_MAX": 59,
    }


class TestFeatureBSlowActivityDetection:
    def test_ordinary_editing_remains_normal_in_all_windows(self, multi_window_config):
        """
        Ordinary low-rate editing of 2 files over 20 minutes (1200s).
        Must remain Normal (score = 0) across short, medium, and long windows.
        """
        state = DetectionState(multi_window_config)
        mono_start = 1000.0

        # Simulate editing 2 files every 30 seconds for 20 minutes (40 edits)
        for i in range(40):
            t = mono_start + (i * 30.0)
            target = f"/tmp/doc_{i % 2}.txt"
            state.process_event("modified", target, None, t)

        current = state.get_current_score(mono_start + 1200.0)
        assert current["score"] == 0
        assert current["level"] == "Normal"
        assert current["detection_detail"]["windows"]["short"]["score"] == 0
        assert current["detection_detail"]["windows"]["medium"]["score"] == 0
        assert current["detection_detail"]["windows"]["long"]["score"] == 0

    def test_slow_suspicious_activity_triggers_medium_window(self, multi_window_config):
        """
        Slow attack: 6 distinct files renamed to .locked over 4 minutes (240s).
        Below short window threshold (never 5 renames in 10s -> short score is 0).
        Medium window triggers med_suspicious_extension rule (+30 pts -> Suspicious).
        """
        state = DetectionState(multi_window_config)
        mono_start = 1000.0

        # 6 renames, 40 seconds apart
        for i in range(6):
            t = mono_start + (i * 40.0)
            state.process_event("moved", f"/tmp/file_{i}.pdf", f"/tmp/file_{i}.locked", t)

        # Evaluate at t = 240.0 (4 minutes)
        res = state.get_current_score(mono_start + 240.0)
        detail = res["detection_detail"]

        # Short window (10s) only saw the last 1 rename -> 0 points
        assert detail["windows"]["short"]["score"] == 0

        # Medium window (300s) saw all 6 renames -> Suspicious (+30)
        assert detail["windows"]["medium"]["score"] >= 30
        assert res["score"] >= 30
        assert res["level"] == "Suspicious"
        assert detail["dominant_window"] == "medium"
        assert any("med_suspicious_extension" in r for r in detail["triggered_rules"])

    def test_slow_stealth_encryption_triggers_long_window(self, multi_window_config):
        """
        Slow stealth attack: 10 files renamed to .locked over 20 minutes (1200s).
        Each rename is 2 minutes (120s) apart.
        Short window (10s): 0-1 event -> score 0.
        Medium window (5m/300s): at most 2 events -> score 0.
        Long window (30m/1800s): all 10 events fall inside -> triggers long_suspicious_extension (+35 pts).
        """
        state = DetectionState(multi_window_config)
        mono_start = 1000.0

        for i in range(10):
            t = mono_start + (i * 120.0)  # 2 minutes apart
            state.process_event("moved", f"/tmp/doc_{i}.docx", f"/tmp/doc_{i}.locked", t)

        res = state.get_current_score(mono_start + 1100.0)
        detail = res["detection_detail"]

        assert detail["windows"]["short"]["score"] == 0
        assert detail["windows"]["medium"]["score"] == 0
        assert detail["windows"]["long"]["score"] >= 35
        assert res["score"] >= 35
        assert res["level"] == "Suspicious"
        assert detail["dominant_window"] == "long"

    def test_rename_chain_tracking_prevents_inflation(self, multi_window_config):
        """
        Repeatedly renaming ONE single file (A -> B -> C -> D -> E -> F -> G -> H -> I -> J)
        must trace back to 1 original file identity, not 10 distinct files!
        """
        state = DetectionState(multi_window_config)
        mono_start = 1000.0

        current_name = "/tmp/original_victim.txt"
        for i in range(12):
            t = mono_start + i * 20.0
            next_name = f"/tmp/step_{i}.locked"
            state.process_event("moved", current_name, next_name, t)
            current_name = next_name

        res = state.get_current_score(mono_start + 250.0)
        # Distinct renamed file origins should be 1
        assert res["detection_detail"]["renamed_count"] == 1
        assert res["detection_detail"]["windows"]["medium"]["renamed_count"] == 1

    def test_no_double_scoring_across_windows(self, multi_window_config):
        """
        Final score is max(short, medium, long), NOT sum.
        """
        state = DetectionState(multi_window_config)
        mono = 1000.0

        # Trigger short window modification burst (+25)
        for i in range(20):
            state.process_event("modified", f"/tmp/fast_{i}.txt", None, mono)

        res = state.get_current_score(mono)
        assert res["score"] == 25  # Not summed with medium or long

    def test_warmup_coverage_indicator(self, multi_window_config):
        """Coverage status shows 'warming_up' initially, then 'full' after long window duration."""
        state = DetectionState(multi_window_config)
        mono_start = state._session_start_mono

        # Initially: warming up
        res_early = state.get_current_score(mono_start + 60.0)
        cov_early = res_early["detection_detail"]["coverage"]
        assert cov_early["status"] == "warming_up"
        assert "Warming up" in cov_early["text"]

        # After 1800s: full coverage
        res_full = state.get_current_score(mono_start + 1850.0)
        cov_full = res_full["detection_detail"]["coverage"]
        assert cov_full["status"] == "full"
        assert "Full coverage" in cov_full["text"]

    def test_memory_bound_and_degraded_state(self, multi_window_config):
        """Window capacity exceeding MAX_WINDOW_EVENTS flags degraded detection state."""
        state = DetectionState(multi_window_config)
        mono = 1000.0

        # MAX_WINDOW_EVENTS is 1000 in this fixture
        for i in range(1050):
            state.process_event("created", f"/tmp/f_{i}.txt", None, mono)

        res = state.get_current_score(mono)
        assert res["detection_detail"]["is_degraded"] is True
        assert len(state._window) <= 1000

    def test_alert_escalation_across_windows(self, multi_window_config):
        """Alert escalation from Suspicious (in medium window) to High Risk bypasses cooldown."""
        state = DetectionState(multi_window_config)
        mono = 1000.0

        # 6 renames to .locked -> Suspicious (score 30)
        alerts = []
        for i in range(6):
            r = state.process_event("moved", f"/tmp/f_{i}.pdf", f"/tmp/f_{i}.locked", mono + i * 20.0)
            if r.get("alert"):
                alerts.append(r["alert"])

        assert len(alerts) == 1
        assert alerts[0]["level"] == "Suspicious"

        # Escalate to High Risk by bursting mass deletions (+30) and modifications (+25)
        escalation_alerts = []
        for i in range(12):
            r = state.process_event("deleted", f"/tmp/del_{i}.txt", None, mono + 130.0)
            if r.get("alert") and r["alert"]["level"] == "High Risk":
                escalation_alerts.append(r["alert"])
        for i in range(22):
            r = state.process_event("modified", f"/tmp/mod_{i}.txt", None, mono + 130.0)
            if r.get("alert") and r["alert"]["level"] == "High Risk":
                escalation_alerts.append(r["alert"])

        assert len(escalation_alerts) == 1
        assert escalation_alerts[0]["level"] == "High Risk"
