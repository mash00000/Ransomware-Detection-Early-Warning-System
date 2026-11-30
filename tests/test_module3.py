"""
Module 3 Automated Tests — Warning, Dashboard, Auth, Notifications, Touch ID, PDF/CSV Reports.
Preserves Module 1 and Module 2 tests completely untouched.
"""
import json
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest

from app import generate_csrf_token
from app.models import Alert, FileEvent, MonitoringSession
from app.services import notifications as notif_svc
from app.services.auth import ensure_helper_token, reset_local_password
from app.services.persistence import create_alert_idempotent
from app.services.warnings import extract_bulk_burst_info, redact_path


# =============================================================================
# 1. Authentication, Helper Bearer Auth & CSRF Protection
# =============================================================================

class TestModule3AuthAndSecurity:
    def test_auth_protects_pages_and_api_routes(self, app, client, tmp_dir):
        app.config["AUTH_ENABLED"] = True
        app.config["WTF_CSRF_ENABLED"] = False
        pw = reset_local_password(app.instance_path, "admin", new_password="SecretTestPass!123")

        try:
            # Unauthenticated HTML routes redirect to /login
            for route in ("/", "/events", "/alerts", "/sessions", "/report"):
                res = client.get(route)
                assert res.status_code == 302
                assert "/login" in res.headers["Location"]

            # Public /about and /login remain accessible
            assert client.get("/login").status_code == 200
            assert client.get("/about").status_code == 200

            # Unauthenticated API routes return 401
            for api_route in ("/api/status", "/api/events", "/api/alerts/history", "/api/report/csv", "/api/report/pdf"):
                assert client.get(api_route).status_code == 401
            assert client.post("/api/monitoring/start", json={"folder": str(tmp_dir)}).status_code == 401

            # Wrong password fails cleanly
            bad_login = client.post("/login", data={"username": "admin", "password": "wrong"})
            assert bad_login.status_code == 200
            assert b"Invalid username or password" in bad_login.data

            # Valid login grants session access
            ok_login = client.post("/login", data={"username": "admin", "password": pw}, follow_redirects=False)
            assert ok_login.status_code == 302
            assert client.get("/").status_code == 200
            assert client.get("/api/events").status_code == 200
            assert client.get("/report").status_code == 200

            # Logout revokes session access
            client.post("/logout")
            assert client.get("/api/events").status_code == 401
        finally:
            app.config["AUTH_ENABLED"] = False

    def test_helper_bearer_auth_least_privilege(self, app, client):
        app.config["AUTH_ENABLED"] = True
        try:
            tok = ensure_helper_token(app.instance_path)

            # Without token -> 401
            assert client.get("/api/helper/pending").status_code == 401
            assert client.post("/api/helper/status", json={"permission_status": "authorized"}).status_code == 401

            # Wrong token -> 401
            assert client.get("/api/helper/pending", headers={"Authorization": "Bearer wrong"}).status_code == 401

            # Valid token works for helper IPC
            res_ok = client.get("/api/helper/pending", headers={"Authorization": f"Bearer {tok}"})
            assert res_ok.status_code == 200

            # Helper Bearer token cannot access report/dashboard user endpoints
            assert client.get("/api/report/csv", headers={"Authorization": f"Bearer {tok}"}).status_code == 401
        finally:
            app.config["AUTH_ENABLED"] = False

    def test_m3_state_changing_routes_require_csrf(self, app, client, db):
        sess = MonitoringSession(folder="/tmp/m3_csrf")
        db.session.add(sess)
        db.session.commit()
        alert = Alert(score=45, level="Suspicious", reason="Test CSRF", session_id=sess.session_id)
        db.session.add(alert)
        db.session.commit()

        app.config["WTF_CSRF_ENABLED"] = True
        try:
            # Missing CSRF token -> 403
            res_no_tok = client.post(f"/api/alerts/{alert.id}/acknowledge", json={"method": "manual"})
            assert res_no_tok.status_code == 403

            res_tid_no_tok = client.post("/api/touch-id/prompt", json={"alert_id": alert.id})
            assert res_tid_no_tok.status_code == 403

            # Valid CSRF token -> 200
            tok = generate_csrf_token(app.config["SECRET_KEY"])
            res_ok = client.post(
                f"/api/alerts/{alert.id}/acknowledge",
                json={"method": "manual"},
                headers={"X-CSRFToken": tok},
            )
            assert res_ok.status_code == 200
            assert res_ok.get_json()["acknowledged"] is True
        finally:
            app.config["WTF_CSRF_ENABLED"] = False


# =============================================================================
# 2. Dashboard / Events / Alerts Filters, Summary & Path Redaction
# =============================================================================

class TestModule3FiltersAndRedaction:
    def test_path_redaction(self):
        assert redact_path("/Users/alice/Documents/secret/payroll.xlsx", enabled=True) == "…/secret/payroll.xlsx"
        assert redact_path("/Users/alice/Desktop/notes.txt", enabled=True) == "~/Desktop/notes.txt"
        assert redact_path("/Users/alice/Desktop/notes.txt", enabled=False) == "/Users/alice/Desktop/notes.txt"

    def test_events_date_range_summary_and_redaction(self, app, client, db):
        app.config["REDACT_PATHS"] = True
        try:
            sess = MonitoringSession(folder="/Users/alice/Documents/work_project")
            db.session.add(sess)
            db.session.commit()

            t_old = datetime(2026, 11, 1, 10, 0, 0)
            t_new = datetime(2026, 11, 20, 15, 30, 0)

            e_old = FileEvent(
                timestamp=t_old, kind="created",
                path="/Users/alice/Documents/work_project/a.txt",
                session_id=sess.session_id, score=0, level="Normal",
            )
            e_new = FileEvent(
                timestamp=t_new, kind="moved",
                path="/Users/alice/Documents/work_project/tax.pdf",
                destination="/Users/alice/Documents/work_project/tax.pdf.locked",
                session_id=sess.session_id, score=65, level="High Risk",
            )
            al = Alert(
                timestamp=t_new, score=65, level="High Risk",
                reason="Detected suspicious extension in /Users/alice/Documents/work_project",
                session_id=sess.session_id,
            )
            db.session.add_all([e_old, e_new, al])
            db.session.commit()

            # Filter to Nov 20 only
            res = client.get("/api/events?date_from=2026-11-20&date_to=2026-11-20")
            assert res.status_code == 200
            data = res.get_json()
            assert data["total"] == 1
            ev = data["events"][0]
            assert "alice" not in ev["path"]
            assert ev["path"].endswith("work_project/tax.pdf")
            assert "alice" not in (ev["reason"] or "")
            assert "Detected suspicious extension" in (ev["reason"] or "")
            assert data["summary"]["total_events"] == 1
            assert data["summary"]["high_risk_events"] == 1
            assert data["summary"]["alerts"] == 1

            # Invalid date range rejected with 400
            assert client.get("/api/events?date_from=bad-date").status_code == 400
            assert client.get("/api/events?date_from=2026-11-25&date_to=2026-11-20").status_code == 400
        finally:
            app.config["REDACT_PATHS"] = False

    def test_alert_history_filters_and_validation(self, client, db):
        sess = MonitoringSession(folder="/tmp/m3_alerts")
        db.session.add(sess)
        db.session.commit()

        a1 = Alert(score=35, level="Suspicious", reason="Burst 1", session_id=sess.session_id, acknowledged=True, ack_status="acknowledged", ack_method="manual")
        a2 = Alert(score=75, level="High Risk", reason="Burst 2", session_id=sess.session_id, acknowledged=False, ack_status="cancelled")
        db.session.add_all([a1, a2])
        db.session.commit()

        res = client.get("/api/alerts/history?acknowledged=false")
        assert res.status_code == 200
        d = res.get_json()
        assert d["total"] == 1
        assert d["alerts"][0]["id"] == a2.id
        assert d["alerts"][0]["ack_status"] == "cancelled"

        assert client.get("/api/alerts/history?acknowledged=bogus").status_code == 400
        assert client.get("/api/alerts/history?page=notanumber").status_code == 400


# =============================================================================
# 3. Idempotent Alerts, Notifications & Bulk Touch ID Flows
# =============================================================================

class TestModule3NotificationsAndTouchID:
    def test_alert_creation_is_idempotent_per_event(self, app, db):
        sess = MonitoringSession(folder="/tmp/m3_idem")
        db.session.add(sess)
        db.session.commit()

        evt = FileEvent(kind="deleted", path="/tmp/m3_idem/x.txt", session_id=sess.session_id, score=65, level="High Risk")
        db.session.add(evt)
        db.session.commit()

        al1, created1 = create_alert_idempotent(db.session, sess.session_id, 65, "High Risk", "Mass deletion", source_event_id=evt.id)
        al2, created2 = create_alert_idempotent(db.session, sess.session_id, 65, "High Risk", "Mass deletion", source_event_id=evt.id)

        assert created1 is True
        assert created2 is False
        assert al1.id == al2.id
        assert Alert.query.filter_by(source_event_id=evt.id).count() == 1

    def test_high_risk_only_notification_and_denied_handling(self, app, client, db, monkeypatch):
        notif_svc._last_notification_time.clear()
        notif_svc.update_daemon_status("unknown", False, helper_running=False)

        # Suspicious alert must NOT invoke macOS desktop notification
        called = []
        monkeypatch.setattr(notif_svc, "send_notification", lambda t, b, aid: called.append(aid) or {"sent": True, "status": "sent", "permission": "authorized", "reason": "ok"})
        res_sus = notif_svc.dispatch_alert_notification(101, "Suspicious", 35, "Moderate renames")
        assert res_sus["sent"] is False
        assert res_sus["status"] == "skipped_not_high_risk"
        assert called == []

        # High Risk alert invokes native notification once
        res_hr = notif_svc.dispatch_alert_notification(102, "High Risk", 80, "High risk surge")
        assert res_hr["sent"] is True
        assert called == [102]

        # Permission denied surfaces cleanly in /api/status and /api/notifications/status
        sess = MonitoringSession(folder="/tmp/m3_denied")
        db.session.add(sess)
        db.session.commit()
        denied_alert = Alert(
            score=70, level="High Risk", reason="Denied test", session_id=sess.session_id,
            notification_sent=False, notification_status="denied", notification_error="Permission denied",
        )
        db.session.add(denied_alert)
        db.session.commit()

        notif_svc.update_daemon_status("denied", False, helper_running=True, error="Permission denied")
        st = client.get("/api/status").get_json()
        assert st["m3_status"]["notification_permission_denied"] is True

    def test_bulk_burst_extraction_and_touchid_outcomes(self, app, client, db, monkeypatch):
        sess = MonitoringSession(folder="/tmp/m3_tid")
        db.session.add(sess)
        db.session.commit()
        al = Alert(score=65, level="High Risk", reason="Mass deletion burst", session_id=sess.session_id)
        db.session.add(al)
        db.session.commit()

        detail = {
            "triggered_rules": ["mass_deletion (>=10 files in 10s)"],
            "modified_count": 3,
            "deleted_count": 12,
            "window_seconds": 10,
            "score": 65,
            "level": "High Risk",
            "reason": "12 files deleted",
        }
        bulk = extract_bulk_burst_info(detail, al.to_dict())
        assert bulk["active"] is True
        assert bulk["event_count"] == 12
        assert bulk["time_window_seconds"] == 10
        assert bulk["risk_level"] == "High Risk"

        # Cancelled Touch ID must NOT mark acknowledged=True
        monkeypatch.setattr(
            "app.services.notifications.request_touch_id",
            lambda r: {"success": False, "status": "cancelled", "biometry": "touchID", "reason": "User cancelled"},
        )
        res_cancel = client.post("/api/touch-id/prompt", json={"alert_id": al.id})
        assert res_cancel.status_code == 200
        dc = res_cancel.get_json()
        assert dc["success"] is False
        assert dc["status"] == "cancelled"
        db.session.refresh(al)
        assert al.acknowledged is False
        assert al.ack_status == "cancelled"
        assert al.ack_timestamp is not None

        # Successful Touch ID marks acknowledged=True + method='touch_id'
        monkeypatch.setattr(
            "app.services.notifications.request_touch_id",
            lambda r: {"success": True, "status": "acknowledged", "biometry": "touchID", "reason": "Touch ID succeeded"},
        )
        res_ok = client.post("/api/touch-id/prompt", json={"alert_id": al.id})
        assert res_ok.status_code == 200
        assert res_ok.get_json()["success"] is True
        db.session.refresh(al)
        assert al.acknowledged is True
        assert al.ack_status == "acknowledged"
        assert al.ack_method == "touch_id"


# =============================================================================
# 4. Security Reports (Real PDF Binary & Hardened CSV)
# =============================================================================

class TestModule3Reports:
    def test_generate_pdf_and_csv_reports(self, app, client, db):
        app.config["REDACT_PATHS"] = True
        try:
            sess = MonitoringSession(folder="/Users/alice/Documents/vault")
            db.session.add(sess)
            db.session.commit()

            evt = FileEvent(
                kind="moved",
                path="/Users/alice/Documents/vault/=CMD|secret.docx",
                destination="/Users/alice/Documents/vault/=CMD|secret.docx.locked",
                session_id=sess.session_id, score=65, level="High Risk",
            )
            al = Alert(
                score=65, level="High Risk",
                reason="=CMD|' /C calc'!A0 in /Users/alice/Documents/vault",
                session_id=sess.session_id,
                acknowledged=True, ack_status="acknowledged", ack_method="touch_id",
                ack_timestamp="2026-11-30T08:00:00Z",
            )
            db.session.add_all([evt, al])
            db.session.commit()

            # Invalid date range returns 400
            assert client.get("/api/report/pdf?date_from=2026-12-01&date_to=2026-11-01").status_code == 400
            assert client.get("/api/report/csv?date_from=invalid").status_code == 400

            # Real PDF binary check
            res_pdf = client.get("/api/report/pdf")
            assert res_pdf.status_code == 200
            assert res_pdf.mimetype == "application/pdf"
            assert res_pdf.data.startswith(b"%PDF-1.4")
            assert b"%%EOF" in res_pdf.data
            assert b"does NOT prove ransomware" in res_pdf.data
            assert b"Configured Detection Thresholds" in res_pdf.data
            assert b"Modification Burst Threshold" in res_pdf.data
            assert b"alice" not in res_pdf.data  # Path redacted

            # CSV check + formula injection defense
            res_csv = client.get("/api/report/csv")
            assert res_csv.status_code == 200
            csv_text = res_csv.data.decode("utf-8-sig")
            assert "do NOT prove ransomware infection" in csv_text
            assert "Modification Burst Threshold" in csv_text
            assert "PRACTICAL RECOMMENDATIONS" in csv_text
            assert "alice" not in csv_text
            assert "'=CMD" in csv_text  # Formula injection prefixed safely
        finally:
            app.config["REDACT_PATHS"] = False


# =============================================================================
# 5. Native Apple Silicon Helper Bundle Verification
# =============================================================================

class TestModule3MacHelper:
    def test_compiled_arm64_helper_exists_and_reports_status(self):
        helper_bin = Path(__file__).resolve().parent.parent / "helpers" / "RDEWSHelper.app" / "Contents" / "MacOS" / "RDEWSHelper"
        assert helper_bin.exists(), "Run `cd helpers && ./build.sh` to build RDEWSHelper.app"

        arch_out = subprocess.run(["file", str(helper_bin)], capture_output=True, text=True, check=True)
        assert "arm64" in arch_out.stdout

        st_out = subprocess.run([str(helper_bin), "--check-status"], capture_output=True, text=True, timeout=5)
        assert st_out.returncode == 0
        parsed = json.loads(st_out.stdout.strip())
        assert parsed["bundle_id"] == "com.se331.rdews.helper"
        assert "notification_status" in parsed
        assert "touchid_available" in parsed


# =============================================================================
# 6. Targeted Verification Cases (Bugs 1, 2, 3, 4: Cases A - G)
# =============================================================================

class TestModule3BugFixesVerification:
    def test_case_a_stopped_monitoring_never_triggers_touchid(self, app, client, tmp_dir, monkeypatch):
        """Case A: Monitoring stopped -> no monitor bulk Touch ID warning, simulator refuses without Touch ID."""
        from app.services import monitoring as mon_svc
        import scripts.simulate_activity as sim

        mon_svc.stop_monitoring()
        assert mon_svc.get_status()["is_active"] is False

        # Status & helper pending show bulk_warning inactive even if stale rules exist
        st = client.get("/api/status").get_json()
        assert st["m3_status"]["monitoring_active"] is False
        assert st["m3_status"]["bulk_warning"]["active"] is False

        tok = ensure_helper_token(app.instance_path)
        pending = client.get("/api/helper/pending", headers={"Authorization": f"Bearer {tok}"}).get_json()
        assert pending["monitoring_active"] is False
        assert pending["bulk_warning"]["active"] is False

        # Direct monitor-bulk Touch ID endpoint rejects when monitoring stopped
        res_prompt = client.post("/api/touch-id/prompt", json={})
        assert res_prompt.status_code == 400
        assert "stopped" in res_prompt.get_json()["error"].lower()

        # Simulator preflight refuses WITHOUT calling request_touch_id
        touchid_calls = []
        monkeypatch.setattr(notif_svc, "request_touch_id", lambda r: touchid_calls.append(r) or {"success": True})
        monkeypatch.setattr(sim, "fetch_monitoring_scope", lambda url, t: ({"is_active": False}, None))

        ok, msg = sim.run_bulk_preflight("high_risk", tmp_dir, "http://127.0.0.1:5050", tok)
        assert ok is False
        assert "STOPPED" in msg
        assert touchid_calls == []

    def test_case_b_unrelated_folder_and_symlink_excluded_from_touchid_scope(self, app, tmp_dir, monkeypatch):
        """Case B: Monitoring active on folder A -> burst attempt on folder B refuses; symlink outside A excluded."""
        from app.services.monitoring import _RansomwareEventHandler
        import scripts.simulate_activity as sim
        import queue

        folder_a = (tmp_dir / "folder_A").resolve()
        folder_b = (tmp_dir / "folder_B").resolve()
        folder_a.mkdir()
        folder_b.mkdir()
        secret_b = folder_b / "outside.txt"
        secret_b.write_text("unrelated")

        # Symlink inside folder_A pointing to folder_B/outside.txt must be excluded
        symlink_escape = folder_a / "escape_link.txt"
        symlink_escape.symlink_to(secret_b)
        q = queue.Queue()
        handler = _RansomwareEventHandler(str(folder_a), q, target_type="folder")
        assert handler._is_excluded(str(symlink_escape)) is True

        # Simulator targeting folder_B while folder_A is active refuses WITHOUT requesting Touch ID
        touchid_calls = []
        monkeypatch.setattr(notif_svc, "request_touch_id", lambda r: touchid_calls.append(r) or {"success": True})
        monkeypatch.setattr(
            sim,
            "fetch_monitoring_scope",
            lambda url, t: ({"is_active": True, "session_id": 1, "target_path": str(folder_a), "target_type": "folder"}, None),
        )

        ok, msg = sim.run_bulk_preflight("suspicious", folder_b, "http://127.0.0.1:5050", "tok")
        assert ok is False
        assert "mismatch" in msg.lower()
        assert touchid_calls == []

    def test_case_c_active_session_scopes_bulk_warning_only_to_current_session(self, app, db):
        """Case C: Active session only links alerts from active_session_id, ignoring stale sessions."""
        from app.services.warnings import build_m3_status

        s_old = MonitoringSession(folder="/tmp/old_folder_x")
        s_active = MonitoringSession(folder="/tmp/active_folder_a")
        db.session.add_all([s_old, s_active])
        db.session.commit()

        al_old = Alert(score=75, level="High Risk", reason="Old alert in X", session_id=s_old.session_id)
        db.session.add(al_old)
        db.session.commit()

        detail = {
            "triggered_rules": ["modification_burst (>=20 files in 10s)"],
            "modified_count": 22,
            "deleted_count": 0,
            "window_seconds": 10,
            "score": 25,
            "level": "Normal",
            "reason": "22 modified in active folder A",
        }
        m3 = build_m3_status(
            Alert,
            detail,
            "Normal",
            monitoring_status={"is_active": True, "session_id": s_active.session_id},
            redact=False,
        )
        assert m3["bulk_warning"]["active"] is True
        assert m3["bulk_warning"]["event_count"] == 22
        # Must NOT bind al_old from s_old to active session A's bulk warning
        assert m3["bulk_warning"]["alert_id"] is None

    def test_case_d_and_e_simulator_preop_touchid_gates_files_and_records_result(self, app, client, tmp_dir, monkeypatch):
        """Cases D & E: Pre-op Touch ID fail/cancel aborts with 0 file changes and records attempt; success records & proceeds."""
        import scripts.simulate_activity as sim

        tok = ensure_helper_token(app.instance_path)
        folder_a = (tmp_dir / "folder A spaces").resolve()
        folder_a.mkdir()

        monkeypatch.setattr(
            sim,
            "fetch_monitoring_scope",
            lambda url, t: ({"is_active": True, "session_id": 7, "target_path": str(folder_a), "target_type": "folder"}, None),
        )
        recorded = []
        monkeypatch.setattr(sim, "record_bulk_auth_result", lambda url, t, payload: recorded.append(payload))

        # Case E: Cancel Touch ID -> aborts, 0 files created in folder_a
        monkeypatch.setattr(
            notif_svc,
            "request_touch_id",
            lambda r: {"success": False, "status": "cancelled", "biometry": "touchID", "reason": "User cancelled"},
        )
        ok_cancel, _ = sim.run_bulk_preflight("high_risk", folder_a, "http://127.0.0.1:5050", tok)
        assert ok_cancel is False
        assert list(folder_a.iterdir()) == []
        assert len(recorded) == 1 and recorded[0]["status"] == "cancelled" and recorded[0]["success"] is False

        # Record persisted via API & returned in alerts history
        res_post = client.post(
            "/api/helper/bulk-operation-auth",
            json=recorded[0],
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert res_post.status_code == 201
        hist = client.get("/api/alerts/history").get_json()
        assert len(hist["pre_op_verifications"]) >= 1
        assert hist["pre_op_verifications"][0]["status"] == "cancelled"

        # Case D: Succeed Touch ID -> verified & recorded
        monkeypatch.setattr(
            notif_svc,
            "request_touch_id",
            lambda r: {"success": True, "status": "acknowledged", "biometry": "touchID", "reason": "Touch ID authentication succeeded"},
        )
        ok_pass, _ = sim.run_bulk_preflight("high_risk", folder_a, "http://127.0.0.1:5050", tok)
        assert ok_pass is True
        assert recorded[-1]["success"] is True and recorded[-1]["status"] == "acknowledged"

    def test_case_f_and_g_helper_notification_once_and_denied_handling(self, app, client, db):
        """Cases F & G: Pending high-risk alerts delivered once; denied alerts stay visible & stop looping."""
        from app.services import monitoring as mon_svc

        mon_svc.stop_monitoring()
        tok = ensure_helper_token(app.instance_path)
        sess = MonitoringSession(folder="/tmp/m3_notify_flow")
        db.session.add(sess)
        db.session.commit()

        a_high = Alert(score=80, level="High Risk", reason="High risk surge", session_id=sess.session_id, notification_status="pending")
        db.session.add(a_high)
        db.session.commit()

        # First poll sees pending alert
        p1 = client.get("/api/helper/pending", headers={"Authorization": f"Bearer {tok}"}).get_json()
        assert any(a["id"] == a_high.id for a in p1["alerts"])

        # Mark delivered -> disappears from pending (no duplicate notifications)
        res_mark = client.post(
            f"/api/helper/alerts/{a_high.id}/notified",
            json={"sent": True, "permission_status": "authorized", "reason": "delivered"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert res_mark.status_code == 200
        p2 = client.get("/api/helper/pending", headers={"Authorization": f"Bearer {tok}"}).get_json()
        assert not any(a["id"] == a_high.id for a in p2["alerts"])

        # Case G: Denied permission alert stays visible in dashboard status and stops pending loop
        a_denied = Alert(score=85, level="High Risk", reason="High risk while denied", session_id=sess.session_id, notification_status="pending")
        db.session.add(a_denied)
        db.session.commit()

        client.post(
            f"/api/helper/alerts/{a_denied.id}/notified",
            json={"sent": False, "permission_status": "denied", "reason": "Denied in System Settings"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        p3 = client.get("/api/helper/pending", headers={"Authorization": f"Bearer {tok}"}).get_json()
        assert not any(a["id"] == a_denied.id for a in p3["alerts"])

        st = client.get("/api/status").get_json()
        assert st["m3_status"]["notification_permission_denied"] is True
        assert st["m3_status"]["threshold_warning_active"] is True

        # Recovering permission in System Settings updates helper status and clears denied banner
        client.post(
            "/api/helper/status",
            json={"permission_status": "authorized", "touchid_available": True, "helper_running": True},
            headers={"Authorization": f"Bearer {tok}"},
        )
        st_recovered = client.get("/api/status").get_json()
        assert st_recovered["m3_status"]["notification_permission_denied"] is False
