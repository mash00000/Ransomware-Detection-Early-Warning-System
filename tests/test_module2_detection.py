"""
Module 2 Detection Tests — Ransomware Detection & Early Warning System
SE331 Group 06 — Fall 2026

Tests cover:
- Req 1 (Abir): Modification burst detection
- Req 2 (Mashrafe): Rename/extension pattern detection
- Req 3 (Abir): Risk score calculation
- Req 4 (Mashrafe): Risk classification
- System: Alert lifecycle, config validation, and concurrency
"""
import pytest
import math
import threading
from app.services.detection import DetectionState, classify_score, validate_config


# =============================================================================
# REQ 4 (Mashrafe): classify_score() — Central classification function
# =============================================================================

class TestClassifyScore:
    def test_boundary_normal_min(self):
        assert classify_score(0) == "Normal"

    def test_boundary_normal_max(self):
        assert classify_score(29) == "Normal"

    def test_boundary_suspicious_min(self):
        assert classify_score(30) == "Suspicious"

    def test_boundary_suspicious_max(self):
        assert classify_score(59) == "Suspicious"

    def test_boundary_high_risk_min(self):
        assert classify_score(60) == "High Risk"

    def test_boundary_high_risk_max(self):
        assert classify_score(100) == "High Risk"

    def test_custom_boundaries(self):
        assert classify_score(15, normal_max=20, suspicious_max=50) == "Normal"
        assert classify_score(30, normal_max=20, suspicious_max=50) == "Suspicious"
        assert classify_score(75, normal_max=20, suspicious_max=50) == "High Risk"

    def test_invalid_score_negative(self):
        with pytest.raises(ValueError):
            classify_score(-1)

    def test_invalid_score_over_100(self):
        with pytest.raises(ValueError):
            classify_score(101)

    def test_invalid_score_inf(self):
        with pytest.raises(ValueError):
            classify_score(math.inf)

    def test_invalid_score_nan(self):
        with pytest.raises(ValueError):
            classify_score(math.nan)

    def test_invalid_score_string(self):
        with pytest.raises((ValueError, TypeError)):
            classify_score("high")

    def test_invalid_score_boolean(self):
        with pytest.raises(ValueError):
            classify_score(True)

    def test_invalid_boundaries(self):
        with pytest.raises(ValueError):
            classify_score(50, normal_max=60, suspicious_max=50)

    def test_invalid_boundary_suspicious_eq_100(self):
        with pytest.raises(ValueError):
            classify_score(50, normal_max=29, suspicious_max=100)


# =============================================================================
# Config validation
# =============================================================================

class TestValidateConfig:
    def test_valid_config_passes(self, detection_config):
        errors = validate_config(detection_config)
        assert errors == []

    def test_negative_window_fails(self):
        cfg = {"DETECTION_WINDOW_SECONDS": -1}
        errors = validate_config(cfg)
        assert any("DETECTION_WINDOW_SECONDS" in e for e in errors)

    def test_zero_threshold_fails(self):
        cfg = {"SCORE_MODIFIED_THRESHOLD": 0}
        errors = validate_config(cfg)
        assert any("SCORE_MODIFIED_THRESHOLD" in e for e in errors)

    def test_negative_points_fails(self):
        cfg = {"SCORE_MODIFIED_POINTS": -5}
        errors = validate_config(cfg)
        assert any("SCORE_MODIFIED_POINTS" in e for e in errors)

    def test_invalid_level_boundaries(self):
        cfg = {"LEVEL_NORMAL_MAX": 70, "LEVEL_SUSPICIOUS_MAX": 50}
        errors = validate_config(cfg)
        assert any("LEVEL" in e for e in errors)

    def test_zero_debounce_allowed(self):
        cfg = {"DEBOUNCE_SECONDS": 0}
        errors = validate_config(cfg)
        assert errors == []


# =============================================================================
# REQ 1 (Abir): Modification burst detection
# =============================================================================

class TestModificationBurstDetection:
    def test_below_threshold_no_score(self, detection_config):
        """19 unique modified files: does not trigger modification rule (threshold=20)."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(19):
            state.process_event("modified", f"/tmp/file_{i}.txt", None, mono)
        result = state.get_current_score(mono)
        assert result["score"] == 0
        assert result["level"] == "Normal"

    def test_at_threshold_triggers(self, detection_config):
        """20 unique modified files: triggers modification rule."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(20):
            state.process_event("modified", f"/tmp/file_{i}.txt", None, mono)
        result = state.get_current_score(mono)
        assert result["score"] == 25
        assert "modification_burst" in str(result["detection_detail"]["triggered_rules"])

    def test_above_threshold(self, detection_config):
        """25 unique modified files: still adds +25."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(25):
            state.process_event("modified", f"/tmp/f_{i}.txt", None, mono)
        result = state.get_current_score(mono)
        assert result["score"] == 25

    def test_debounce_same_file(self, detection_config):
        """
        25 rapid modifications to the SAME file within debounce window.
        Only 1 unique modified path -> below threshold -> score = 0.
        """
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(25):
            state.process_event("modified", "/tmp/same_file.txt", None, mono + i * 0.01)
        result = state.get_current_score(mono + 0.3)
        assert result["score"] == 0
        assert result["detection_detail"]["modified_count"] <= 1

    def test_debounce_different_files_count_separately(self, detection_config):
        """25 modifications to 25 distinct files: all count."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(25):
            state.process_event("modified", f"/tmp/distinct_{i}.txt", None, mono)
        result = state.get_current_score(mono)
        assert result["detection_detail"]["modified_count"] == 25
        assert result["score"] >= 25

    def test_debounce_clears_after_interval(self, detection_config):
        """
        Modify same file twice with > 1 second gap.
        Both should be accepted (debounce expired).
        """
        state = DetectionState(detection_config)
        mono = 1000.0
        state.process_event("modified", "/tmp/file.txt", None, mono)
        result2 = state.process_event("modified", "/tmp/file.txt", None, mono + 2.0)
        assert result2["debounced"] is False

    def test_window_expiry_resets_score(self, detection_config):
        """Events expire after DETECTION_WINDOW_SECONDS."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(25):
            state.process_event("modified", f"/tmp/f_{i}.txt", None, mono)
        r1 = state.get_current_score(mono)
        assert r1["score"] > 0
        r2 = state.get_current_score(mono + 15.0)
        assert r2["score"] == 0
        assert r2["level"] == "Normal"

    def test_idle_score_decay(self, detection_config):
        """Live score decays to Normal when no new events arrive and window expires."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(25):
            state.process_event("modified", f"/tmp/idle_{i}.txt", None, mono)
        assert state.get_current_score(mono)["score"] > 0
        assert state.get_current_score(mono + 11.0)["score"] == 0


# =============================================================================
# REQ 2 (Mashrafe): Rename and extension pattern detection
# =============================================================================

class TestRenameExtensionDetection:
    def test_ordinary_rename_no_trigger(self, detection_config):
        """Single rename: does not trigger rename rule (threshold=10)."""
        state = DetectionState(detection_config)
        mono = 1000.0
        state.process_event("moved", "/tmp/a.txt", "/tmp/b.txt", mono)
        result = state.get_current_score(mono)
        assert result["detection_detail"]["renamed_count"] == 1
        assert "rename_burst" not in str(result["detection_detail"]["triggered_rules"])

    def test_directory_only_move_not_counted_as_rename(self, detection_config):
        """
        Directory-only move: same filename, different directory.
        Must NOT count as a filename rename.
        """
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(15):
            state.process_event("moved", f"/tmp/dir_a/file_{i}.txt", f"/tmp/dir_b/file_{i}.txt", mono)
        result = state.get_current_score(mono)
        assert result["detection_detail"]["renamed_count"] == 0
        assert "rename_burst" not in str(result["detection_detail"]["triggered_rules"])

    def test_benign_extension_change_no_suspicious_trigger(self, detection_config):
        """
        Rename .txt -> .bak: not a suspicious extension.
        Extension rule should NOT trigger.
        """
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(6):
            state.process_event("moved", f"/tmp/file_{i}.txt", f"/tmp/file_{i}.bak", mono)
        result = state.get_current_score(mono)
        assert result["detection_detail"]["suspicious_ext_count"] == 0
        assert "suspicious_extension" not in str(result["detection_detail"]["triggered_rules"])

    def test_suspicious_extension_trigger(self, detection_config):
        """5 files renamed to .locked: triggers suspicious_extension rule (+30)."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(5):
            state.process_event("moved", f"/tmp/doc_{i}.pdf", f"/tmp/doc_{i}.locked", mono)
        result = state.get_current_score(mono)
        assert result["detection_detail"]["suspicious_ext_count"] == 5
        assert "suspicious_extension" in str(result["detection_detail"]["triggered_rules"])
        assert result["score"] >= 30

    def test_case_insensitive_extension(self, detection_config):
        """Extension comparison must be case-insensitive: .LOCKED same as .locked."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(5):
            state.process_event("moved", f"/tmp/doc_{i}.pdf", f"/tmp/doc_{i}.LOCKED", mono)
        result = state.get_current_score(mono)
        assert result["detection_detail"]["suspicious_ext_count"] == 5
        assert "suspicious_extension" in str(result["detection_detail"]["triggered_rules"])

    def test_appended_extension_detected(self, detection_config):
        """
        Appended extension: report.pdf -> report.pdf.locked
        The final extension changes from .pdf to .locked -> suspicious.
        """
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(5):
            state.process_event(
                "moved",
                f"/tmp/report_{i}.pdf",
                f"/tmp/report_{i}.pdf.locked",
                mono
            )
        result = state.get_current_score(mono)
        assert result["detection_detail"]["suspicious_ext_count"] >= 5
        assert "suspicious_extension" in str(result["detection_detail"]["triggered_rules"])

    def test_repeated_rename_one_file_counts_once(self, detection_config):
        """
        Rename the same file 15 times: distinct affected files = 1.
        Should NOT trigger rename_burst (threshold=10 distinct files).
        """
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(15):
            state.process_event("moved", "/tmp/victim.txt", f"/tmp/victim_{i}.locked", mono + i * 0.01)
        result = state.get_current_score(mono + 0.2)
        assert result["detection_detail"]["renamed_count"] <= 1
        assert "rename_burst" not in str(result["detection_detail"]["triggered_rules"])

    def test_missing_destination_no_crash(self, detection_config):
        """Missing destination must not crash processing."""
        state = DetectionState(detection_config)
        mono = 1000.0
        result = state.process_event("moved", "/tmp/file.txt", None, mono)
        assert "score" in result
        assert result["detection_detail"]["renamed_count"] == 0

    def test_rename_burst_trigger(self, detection_config):
        """10 distinct files renamed: triggers rename_burst rule (+20)."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(10):
            state.process_event("moved", f"/tmp/src_{i}.txt", f"/tmp/dst_{i}.bak", mono)
        result = state.get_current_score(mono)
        assert result["detection_detail"]["renamed_count"] == 10
        assert "rename_burst" in str(result["detection_detail"]["triggered_rules"])
        assert result["score"] >= 20


# =============================================================================
# REQ 3 (Abir): Risk score calculation
# =============================================================================

class TestRiskScoreCalculation:
    def test_each_rule_scores_once(self, detection_config):
        """Each rule contributes its points exactly once, not repeatedly."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(20):
            state.process_event("modified", f"/tmp/m_{i}.txt", None, mono)
        r1 = state.get_current_score(mono)
        for i in range(20, 40):
            state.process_event("modified", f"/tmp/m_{i}.txt", None, mono)
        r2 = state.get_current_score(mono)
        assert r2["score"] - r1["score"] >= 0
        mod_rule_points = sum(
            p["points"] for p in r2["detection_detail"]["points_breakdown"]
            if p["rule"] == "modification_burst"
        )
        assert mod_rule_points == 25

    def test_score_cap_at_100(self, detection_config):
        """Score capped at 100 even when all rules exceed maximum."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(25):
            state.process_event("modified", f"/tmp/m_{i}.txt", None, mono)
        for i in range(15):
            state.process_event("deleted", f"/tmp/d_{i}.txt", None, mono)
        for i in range(12):
            state.process_event("moved", f"/tmp/s_{i}.txt", f"/tmp/d_{i}.locked", mono)
        for i in range(5):
            state.process_event("moved", f"/tmp/ex_{i}.docx", f"/tmp/ex_{i}.encrypted", mono)
        result = state.get_current_score(mono)
        assert result["score"] == 100
        assert result["level"] == "High Risk"

    def test_combined_rules_add_correctly(self, detection_config):
        """Multiple rules combine correctly: 25+30=55 Suspicious."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(20):
            state.process_event("modified", f"/tmp/m_{i}.txt", None, mono)
        for i in range(10):
            state.process_event("deleted", f"/tmp/d_{i}.txt", None, mono)
        result = state.get_current_score(mono)
        assert result["score"] == 55
        assert result["level"] == "Suspicious"

    def test_total_ops_rule(self, detection_config):
        """40 total accepted ops triggers high_volume rule (+15)."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(40):
            state.process_event("created", f"/tmp/c_{i}.txt", None, mono)
        result = state.get_current_score(mono)
        assert result["detection_detail"]["total_accepted_ops"] == 40
        assert "high_volume" in str(result["detection_detail"]["triggered_rules"])
        assert result["score"] >= 15

    def test_detection_detail_contains_counts(self, detection_config):
        """Detection detail includes all counts and triggered rules."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(5):
            state.process_event("moved", f"/tmp/f_{i}.pdf", f"/tmp/f_{i}.locked", mono)
        result = state.get_current_score(mono)
        detail = result["detection_detail"]
        assert "modified_count" in detail
        assert "deleted_count" in detail
        assert "renamed_count" in detail
        assert "suspicious_ext_count" in detail
        assert "total_accepted_ops" in detail
        assert "triggered_rules" in detail
        assert "points_breakdown" in detail
        assert "reason" in detail
        assert "window_seconds" in detail

    def test_reason_mentions_triggered_rule(self, detection_config):
        """Reason string describes triggered rules."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(5):
            state.process_event("moved", f"/tmp/f_{i}.pdf", f"/tmp/f_{i}.locked", mono)
        result = state.get_current_score(mono)
        reason = result["detection_detail"]["reason"]
        assert "suspicious extension" in reason.lower()

    def test_points_breakdown_structure(self, detection_config):
        """Points breakdown list elements have all expected keys."""
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(20):
            state.process_event("modified", f"/tmp/m_{i}.txt", None, mono)
        result = state.get_current_score(mono)
        breakdown = result["detection_detail"]["points_breakdown"]
        assert len(breakdown) >= 1
        item = breakdown[0]
        assert "rule" in item
        assert "points" in item
        assert "count" in item
        assert "threshold" in item
        assert item["points"] == 25

    def test_idle_reason_no_rules(self, detection_config):
        """Idle state with zero operations produces informative reason."""
        state = DetectionState(detection_config)
        mono = 1000.0
        result = state.get_current_score(mono)
        reason = result["detection_detail"]["reason"]
        assert "no thresholds exceeded" in reason.lower() or "0" in reason


# =============================================================================
# Alert Lifecycle, Cooldown & Escalation
# =============================================================================

class TestAlertLifecycle:
    def test_normal_produces_no_alert(self, detection_config):
        state = DetectionState(detection_config)
        mono = 1000.0
        res = state.process_event("created", "/tmp/file.txt", None, mono)
        assert res["alert"] is None

    def test_suspicious_triggers_alert(self, detection_config):
        state = DetectionState(detection_config)
        mono = 1000.0
        alerts = []
        for i in range(5):
            res = state.process_event("moved", f"/tmp/f_{i}.pdf", f"/tmp/f_{i}.locked", mono)
            if res.get("alert"):
                alerts.append(res["alert"])
        assert len(alerts) == 1
        assert alerts[0]["level"] == "Suspicious"
        assert alerts[0]["score"] == 30

    def test_cooldown_suppresses_same_level(self, detection_config):
        state = DetectionState(detection_config)
        mono = 1000.0
        for i in range(5):
            state.process_event("moved", f"/tmp/f_{i}.pdf", f"/tmp/f_{i}.locked", mono)
        # Another event 5 seconds later (within 30s cooldown)
        res = state.process_event("moved", "/tmp/extra.pdf", "/tmp/extra.locked", mono + 5.0)
        assert res["level"] == "Suspicious"
        assert res["alert"] is None

    def test_escalation_bypasses_cooldown(self, detection_config):
        state = DetectionState(detection_config)
        mono = 1000.0
        # Trigger Suspicious
        for i in range(5):
            state.process_event("moved", f"/tmp/f_{i}.pdf", f"/tmp/f_{i}.locked", mono)
        # Immediately escalate to High Risk with deletions (+30) and modifications (+25)
        escalation_alerts = []
        for i in range(10):
            r = state.process_event("deleted", f"/tmp/d_{i}.txt", None, mono + 1.0)
            if r.get("alert") and r["alert"]["level"] == "High Risk":
                escalation_alerts.append(r["alert"])
        for i in range(20):
            r = state.process_event("modified", f"/tmp/m_{i}.txt", None, mono + 1.0)
            if r.get("alert") and r["alert"]["level"] == "High Risk":
                escalation_alerts.append(r["alert"])
        assert len(escalation_alerts) == 1
        assert escalation_alerts[0]["level"] == "High Risk"

    def test_deescalation_no_alert(self, detection_config):
        state = DetectionState(detection_config)
        mono = 1000.0
        # First reach High Risk
        for i in range(25):
            state.process_event("modified", f"/tmp/m_{i}.txt", None, mono)
        for i in range(15):
            state.process_event("deleted", f"/tmp/d_{i}.txt", None, mono)
        res = state.get_current_score(mono)
        assert res["level"] == "High Risk"

        # Manually verify that de-escalation returns None
        alert = state._check_alert(40, "Suspicious", mono + 5.0)
        assert alert is None

    def test_reset_on_normal(self, detection_config):
        state = DetectionState(detection_config)
        mono = 1000.0
        # Trigger Suspicious
        alerts_round1 = []
        for i in range(5):
            r = state.process_event("moved", f"/tmp/f_{i}.pdf", f"/tmp/f_{i}.locked", mono)
            if r.get("alert"):
                alerts_round1.append(r["alert"])
        assert len(alerts_round1) == 1

        # Score decays to Normal
        r_decay = state.get_current_score(mono + 15.0)
        assert r_decay["level"] == "Normal"

        # Trigger again after return to Normal
        alerts_round2 = []
        for i in range(5):
            r = state.process_event("moved", f"/tmp/f2_{i}.pdf", f"/tmp/f2_{i}.locked", mono + 16.0)
            if r.get("alert"):
                alerts_round2.append(r["alert"])
        assert len(alerts_round2) == 1


# =============================================================================
# Thread Safety / Concurrency
# =============================================================================

class TestConcurrency:
    def test_concurrent_event_processing(self, detection_config):
        state = DetectionState(detection_config)
        mono = 1000.0
        errors = []

        def worker(thread_id: int):
            try:
                for i in range(50):
                    kind = ["modified", "deleted", "moved", "created"][i % 4]
                    path = f"/tmp/t_{thread_id}_f_{i}.txt"
                    dest = f"/tmp/t_{thread_id}_f_{i}.locked" if kind == "moved" else None
                    state.process_event(kind, path, dest, mono)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert errors == []
        curr = state.get_current_score(mono)
        assert curr["score"] > 0
