"""
Module 3: Security Report Generator (Real PDF + CSV).
Generates:
  1. Valid multi-page PDF 1.4 binary using pure Python (zero external dependencies).
  2. UTF-8 CSV with summary, configured thresholds, recommendations,
     alert history, and redacted file events (with CSV formula injection protection).

Safety & Disclaimer:
  Reports summarise observed suspicious-like filesystem activity.
  A rule match indicates anomalous behaviour, NOT definitive proof of ransomware.
  Reports never include file contents or full unredacted user paths.
"""
import csv
import io
import textwrap
from datetime import datetime, timezone
from typing import Any
from app.services.warnings import redact_path, redact_text_paths


# ──────────────────────────────────────────────────────────────────────────────
# Threshold extraction from existing Module 2 configuration
# ──────────────────────────────────────────────────────────────────────────────

def extract_configured_thresholds(config: dict) -> list[tuple[str, str]]:
    """Read actual active Module 2 thresholds from Flask app.config."""
    return [
        ("Short Window Duration", f"{config.get('WINDOW_SHORT_SECONDS', config.get('DETECTION_WINDOW_SECONDS', 10))}s"),
        ("Medium Window Duration", f"{config.get('WINDOW_MEDIUM_SECONDS', 300)}s"),
        ("Long Window Duration", f"{config.get('WINDOW_LONG_SECONDS', 1800)}s"),
        ("Modification Burst Threshold", f"{config.get('SCORE_MODIFIED_THRESHOLD', 20)} files (+{config.get('SCORE_MODIFIED_POINTS', 25)} pts)"),
        ("Mass Deletion Threshold", f"{config.get('SCORE_DELETED_THRESHOLD', 10)} files (+{config.get('SCORE_DELETED_POINTS', 30)} pts)"),
        ("Rename Burst Threshold", f"{config.get('SCORE_MOVED_THRESHOLD', 10)} renames (+{config.get('SCORE_MOVED_POINTS', 20)} pts)"),
        ("Suspicious Extension Threshold", f"{config.get('SCORE_EXT_THRESHOLD', 5)} files (+{config.get('SCORE_EXT_POINTS', 30)} pts)"),
        ("High Volume Velocity Threshold", f"{config.get('SCORE_TOTAL_THRESHOLD', 40)} ops (+{config.get('SCORE_TOTAL_POINTS', 15)} pts)"),
        ("Normal Risk Ceiling", f"0 - {config.get('LEVEL_NORMAL_MAX', 29)}"),
        ("Suspicious Risk Range", f"{int(config.get('LEVEL_NORMAL_MAX', 29)) + 1} - {config.get('LEVEL_SUSPICIOUS_MAX', 59)}"),
        ("High Risk Threshold", f"{int(config.get('LEVEL_SUSPICIOUS_MAX', 59)) + 1} - 100"),
        ("Debounce / Alert Cooldown", f"{config.get('DEBOUNCE_SECONDS', 1.0)}s / {config.get('ALERT_COOLDOWN_SECONDS', 30)}s"),
    ]


def build_recommendations_list(summary: dict) -> list[str]:
    """Generate practical, non-destructive user recommendations based on recorded alerts."""
    items: list[str] = []
    hr_alerts = int(summary.get("high_risk_alerts", 0) or 0)
    sus_alerts = int(summary.get("suspicious_alerts", 0) or 0)
    unacked = int(summary.get("unacknowledged_alerts", 0) or 0)

    if hr_alerts > 0:
        items.append(
            f"{hr_alerts} High Risk alert(s) were recorded. Manually inspect affected folders for unexpected "
            "extension changes (.locked, .encrypted, .enc) and confirm whether a backup tool or build script caused them."
        )
    if sus_alerts > 0:
        items.append(
            f"{sus_alerts} Suspicious alert(s) occurred. Review alert reasons and confirm affected files were user-initiated."
        )
    if unacked > 0:
        items.append(
            f"{unacked} alert(s) remain unacknowledged. Review them on the Alerts page and acknowledge via Touch ID or manual confirmation."
        )
    if hr_alerts > 0 or sus_alerts > 0:
        items.append(
            "Verify recent offline or Time Machine backups exist and test restore integrity if any activity appears unexpected."
        )
        items.append(
            "Inspect recently started applications or Terminal scripts via Activity Monitor if file bursts were not initiated by you."
        )
    else:
        items.append("No Suspicious or High Risk alerts were recorded in this period. Routine filesystem activity observed.")

    items.append(
        "Scope reminder: This prototype observes file metadata events only; it does not block processes, encrypt files, or prove malware infection."
    )
    return items


# ──────────────────────────────────────────────────────────────────────────────
# CSV Export (with Formula Injection Defense & Safe Path Redaction)
# ──────────────────────────────────────────────────────────────────────────────

def _csv_safe(val: Any) -> str:
    """Neutralize spreadsheet formula injection characters (=, +, -, @, tab, cr)."""
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def generate_csv(
    events: list[dict],
    alerts: list[dict],
    summary: dict,
    thresholds: list[tuple[str, str]] | None = None,
    redact: bool = True,
) -> bytes:
    """Return UTF-8 BOM CSV bytes containing summary, thresholds, alerts, and events."""
    buf = io.StringIO()
    w = csv.writer(buf)

    w.writerow(["=== RD-EWS SECURITY OBSERVATION REPORT ==="])
    w.writerow(["Generated (UTC)", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")])
    w.writerow(["Period From", _csv_safe(summary.get("date_from", "All time"))])
    w.writerow(["Period To", _csv_safe(summary.get("date_to", "Now"))])
    w.writerow([
        "IMPORTANT DISCLAIMER",
        "This report summarizes observed suspicious-like filesystem behavior. "
        "Rule matches do NOT prove ransomware infection or malicious intent.",
    ])
    w.writerow([])

    w.writerow(["=== SUMMARY METRICS ==="])
    w.writerow(["Total Events", summary.get("total_events", 0)])
    w.writerow(["Suspicious Events", summary.get("suspicious_events", 0)])
    w.writerow(["High Risk Events", summary.get("high_risk_events", 0)])
    w.writerow(["Total Alerts", summary.get("total_alerts", 0)])
    w.writerow(["Suspicious Alerts", summary.get("suspicious_alerts", 0)])
    w.writerow(["High Risk Alerts", summary.get("high_risk_alerts", 0)])
    w.writerow(["Acknowledged Alerts", summary.get("acknowledged_alerts", 0)])
    w.writerow([])

    if thresholds:
        w.writerow(["=== CONFIGURED DETECTION THRESHOLDS (MODULE 2) ==="])
        w.writerow(["Parameter", "Configured Value"])
        for k, v in thresholds:
            w.writerow([_csv_safe(k), _csv_safe(v)])
        w.writerow([])

    w.writerow(["=== PRACTICAL RECOMMENDATIONS ==="])
    for rec in build_recommendations_list(summary):
        w.writerow([_csv_safe(rec)])
    w.writerow([])

    w.writerow(["=== ALERT HISTORY ==="])
    w.writerow([
        "Alert ID", "Timestamp (UTC)", "Session ID", "Risk Level", "Risk Score",
        "Ack Status", "Ack Method", "Ack Timestamp", "Notification Status", "Device/Agent", "Detection Reason",
    ])
    for al in alerts:
        w.writerow([
            al.get("id"),
            _csv_safe(al.get("timestamp", "")),
            al.get("session_id", ""),
            _csv_safe(al.get("level", "")),
            al.get("score", 0),
            _csv_safe(al.get("ack_status", "acknowledged" if al.get("acknowledged") else "unacknowledged")),
            _csv_safe(al.get("ack_method") or ""),
            _csv_safe(al.get("ack_timestamp") or ""),
            _csv_safe(al.get("notification_status") or ("sent" if al.get("notification_sent") else "pending")),
            _csv_safe(al.get("device_info") or "Local Mac Watchdog Agent"),
            _csv_safe(redact_text_paths(al.get("reason", ""), enabled=redact)),
        ])
    w.writerow([])

    w.writerow(["=== OBSERVED FILE EVENTS ==="])
    w.writerow([
        "Event ID", "Timestamp (UTC)", "Session ID", "Event Type",
        "Risk Level", "Risk Score", "File Path", "Destination", "Detection Reason",
    ])
    for ev in events:
        w.writerow([
            ev.get("id"),
            _csv_safe(ev.get("timestamp", "")),
            ev.get("session_id", ""),
            _csv_safe(ev.get("kind", "")),
            _csv_safe(ev.get("level", "")),
            ev.get("score", 0),
            _csv_safe(redact_path(ev.get("path", ""), enabled=redact)),
            _csv_safe(redact_path(ev.get("destination") or "", enabled=redact)),
            _csv_safe(redact_text_paths(ev.get("reason") or "", enabled=redact)),
        ])

    return buf.getvalue().encode("utf-8-sig")


# ──────────────────────────────────────────────────────────────────────────────
# Pure-Python Valid Multi-Page PDF 1.4 Generator
# ──────────────────────────────────────────────────────────────────────────────

def _pdf_safe_text(s: str) -> str:
    """Convert string to clean printable ASCII for Type1 Helvetica/Courier PDF strings."""
    if not s:
        return ""
    replacements = {
        "\u2192": "->",
        "\u2026": "...",
        "\u2014": "--",
        "\u2013": "-",
        "\u2265": ">=",
        "\u2264": "<=",
        "\u2713": "[OK]",
        "\u2717": "[X]",
        "\u2019": "'",
        "\u2018": "'",
        "\u201c": '"',
        "\u201d": '"',
    }
    for k, v in replacements.items():
        s = s.replace(k, v)
    ascii_only = "".join(ch if 32 <= ord(ch) <= 126 else " " for ch in s)
    return ascii_only.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class _SimplePDFBuilder:
    """Builds a standards-compliant multi-page PDF 1.4 binary using built-in Type1 fonts."""

    def __init__(self):
        self.pages: list[list[str]] = []
        self._current_cmds: list[str] = []
        self.y = 750.0
        self.margin_left = 42.0
        self.bottom_margin = 52.0
        self._new_page()

    def _new_page(self):
        if self._current_cmds:
            self.pages.append(self._current_cmds)
        self._current_cmds = []
        self.y = 752.0

    def _ensure_space(self, needed: float):
        if self.y - needed < self.bottom_margin:
            self._new_page()

    def add_heading(self, text: str, size: float = 13.0, space_before: float = 10.0):
        self._ensure_space(size + space_before + 10)
        self.y -= space_before
        escaped = _pdf_safe_text(text)
        self._current_cmds.append(
            f"BT /F2 {size:.1f} Tf {self.margin_left:.1f} {self.y:.1f} Td ({escaped}) Tj ET"
        )
        self.y -= (size + 5.0)
        # Subtle divider line under headings
        self._current_cmds.append(
            f"0.75 w 0.75 0.78 0.82 RG {self.margin_left:.1f} {self.y + 3:.1f} m 570.0 {self.y + 3:.1f} l S 0 0 0 RG"
        )
        self.y -= 6.0

    def add_wrapped_text(self, text: str, font: str = "/F1", size: float = 9.5, wrap_chars: int = 94, indent: float = 0.0, color: str = "0.1 0.1 0.1"):
        lines = textwrap.wrap(text, width=wrap_chars) or [""]
        line_h = size + 3.5
        for line in lines:
            self._ensure_space(line_h + 2)
            escaped = _pdf_safe_text(line)
            x = self.margin_left + indent
            self._current_cmds.append(
                f"{color} rg BT {font} {size:.1f} Tf {x:.1f} {self.y:.1f} Td ({escaped}) Tj ET 0 0 0 rg"
            )
            self.y -= line_h

    def add_spacer(self, pts: float = 6.0):
        self.y -= pts

    def finalize_bytes(self) -> bytes:
        if self._current_cmds:
            self.pages.append(self._current_cmds)
            self._current_cmds = []

        # Object table:
        # 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold, 5: F3 Courier
        objects: list[bytes] = []
        objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

        # Placeholder for 2 (Pages) - filled after page IDs are computed
        objects.append(b"")
        objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
        objects.append(b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n")
        objects.append(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>\nendobj\n")

        page_obj_ids: list[int] = []
        next_id = 6
        total_pages = len(self.pages)

        for idx, cmds in enumerate(self.pages, start=1):
            footer = (
                f"0.45 0.45 0.45 rg BT /F1 8 Tf {self.margin_left:.1f} 28.0 Td "
                f"(RD-EWS SE331 Group 06 Educational Prototype - Page {idx} of {total_pages}) Tj ET 0 0 0 rg"
            )
            stream_data = ("\n".join(cmds + [footer])).encode("ascii", errors="replace")
            content_id = next_id
            page_id = next_id + 1
            next_id += 2

            content_obj = (
                f"{content_id} 0 obj\n<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
                + stream_data
                + b"\nendstream\nendobj\n"
            )
            page_obj = (
                f"{page_id} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {content_id} 0 R >>\nendobj\n"
            ).encode("ascii")
            objects.append(content_obj)
            objects.append(page_obj)
            page_obj_ids.append(page_id)

        kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
        objects[1] = f"2 0 obj\n<< /Type /Pages /Kids [ {kids_str} ] /Count {len(page_obj_ids)} >>\nendobj\n".encode("ascii")

        # Assemble PDF + byte-accurate xref table
        out = io.BytesIO()
        out.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for obj_bytes in objects:
            offsets.append(out.tell())
            out.write(obj_bytes)

        xref_start = out.tell()
        total_objs = len(objects) + 1
        out.write(f"xref\n0 {total_objs}\n".encode("ascii"))
        out.write(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.write(f"{off:010d} 00000 n \n".encode("ascii"))

        out.write(
            f"trailer\n<< /Size {total_objs} /Root 1 0 R >>\nstartxref\n{xref_start}\n%%EOF\n".encode("ascii")
        )
        return out.getvalue()


def generate_pdf_bytes(
    events: list[dict],
    alerts: list[dict],
    summary: dict,
    thresholds: list[tuple[str, str]] | None = None,
    redact: bool = True,
) -> bytes:
    """
    Generate a genuine downloadable PDF 1.4 binary containing summary,
    disclaimer, configured Module 2 thresholds, recommendations, alert history,
    and observed file events (with safe path redaction and no file contents).
    """
    pdf = _SimplePDFBuilder()
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    pdf.add_heading("Ransomware Detection & Early Warning System (RD-EWS)", size=15.0, space_before=0.0)
    pdf.add_wrapped_text(
        f"Security Observation Report  |  Generated: {now_str}  |  Period: {summary.get('date_from', 'All time')} to {summary.get('date_to', 'Now')}",
        size=9.0,
        color="0.3 0.3 0.35",
    )
    pdf.add_wrapped_text(
        "Course: SE331 Fall 2026 Group 06  |  Educational Behavioral Monitoring Prototype (macOS / Apple Silicon)",
        size=8.5,
        color="0.35 0.35 0.4",
    )
    pdf.add_spacer(4)

    pdf.add_heading("Important Scope & Disclaimer", size=11.0, space_before=6.0)
    pdf.add_wrapped_text(
        "DISCLAIMER: This report summarizes observed filesystem activity matching configured suspicious-behavior rules. "
        "A rule match indicates anomalous ransomware-like velocity or extension patterns; it does NOT prove ransomware "
        "infection or malicious intent. No file contents or raw biometric data are stored in this report.",
        size=9.2,
        color="0.55 0.25 0.0",
    )

    pdf.add_heading("Period Summary", size=11.0, space_before=8.0)
    pdf.add_wrapped_text(
        f"Total Events: {summary.get('total_events', 0)}   |   "
        f"Suspicious Events: {summary.get('suspicious_events', 0)}   |   "
        f"High-Risk Events: {summary.get('high_risk_events', 0)}",
        font="/F2",
        size=9.5,
    )
    pdf.add_wrapped_text(
        f"Total Alerts: {summary.get('total_alerts', 0)}   |   "
        f"Suspicious Alerts: {summary.get('suspicious_alerts', 0)}   |   "
        f"High-Risk Alerts: {summary.get('high_risk_alerts', 0)}   |   "
        f"Acknowledged: {summary.get('acknowledged_alerts', 0)}",
        font="/F2",
        size=9.5,
    )

    if thresholds:
        pdf.add_heading("Configured Detection Thresholds (Module 2)", size=11.0, space_before=8.0)
        for name, val in thresholds:
            pdf.add_wrapped_text(f"{name:<34} : {val}", font="/F3", size=8.5, wrap_chars=96, indent=4.0)

    pdf.add_heading("Practical User Recommendations", size=11.0, space_before=8.0)
    for rec in build_recommendations_list(summary):
        pdf.add_wrapped_text(f"- {rec}", size=9.0, wrap_chars=92, indent=4.0)

    pdf.add_heading(f"Alert History ({len(alerts)} record(s))", size=11.0, space_before=8.0)
    if not alerts:
        pdf.add_wrapped_text("No security alerts recorded during the selected period.", size=9.0, color="0.4 0.4 0.4")
    else:
        for al in alerts[:150]:
            ts = (al.get("timestamp") or "")[:19].replace("T", " ")
            ack_st = al.get("ack_status") or ("acknowledged" if al.get("acknowledged") else "unacknowledged")
            ack_m = f" ({al.get('ack_method')})" if al.get("ack_method") else ""
            notif_st = al.get("notification_status") or ("sent" if al.get("notification_sent") else "pending")
            dev = al.get("device_info") or "Local Mac Watchdog Agent"
            pdf.add_wrapped_text(
                f"#{al.get('id')} [{ts} UTC] {al.get('level')} (Score {al.get('score')}/100) | Ack: {ack_st}{ack_m} | Notify: {notif_st}",
                font="/F2",
                size=8.8,
                wrap_chars=95,
            )
            pdf.add_wrapped_text(
                f"Agent: {dev} | Reason: {redact_text_paths(al.get('reason', ''), enabled=redact)}",
                font="/F1",
                size=8.4,
                wrap_chars=94,
                indent=10.0,
                color="0.2 0.2 0.25",
            )
            pdf.add_spacer(2)

    pdf.add_heading(f"Recent Observed File Events ({len(events)} total; up to 250 shown)", size=11.0, space_before=8.0)
    if not events:
        pdf.add_wrapped_text("No filesystem events recorded during the selected period.", size=9.0, color="0.4 0.4 0.4")
    else:
        for ev in events[:250]:
            ts = (ev.get("timestamp") or "")[:19].replace("T", " ")
            p_redacted = redact_path(ev.get("path", ""), enabled=redact) or ""
            d_redacted = redact_path(ev.get("destination") or "", enabled=redact)
            path_part = f"{p_redacted} -> {d_redacted}" if d_redacted else p_redacted
            line = (
                f"#{ev.get('id')} {ts} | {ev.get('kind','').upper():<8} | "
                f"{ev.get('level',''):<10} ({ev.get('score',0):>3}) | {path_part}"
            )
            pdf.add_wrapped_text(line, font="/F3", size=8.0, wrap_chars=98)
            if ev.get("reason"):
                pdf.add_wrapped_text(
                    f"Reason: {redact_text_paths(ev['reason'], enabled=redact)}",
                    font="/F1",
                    size=7.8,
                    wrap_chars=94,
                    indent=12.0,
                    color="0.3 0.3 0.3",
                )

    return pdf.finalize_bytes()
