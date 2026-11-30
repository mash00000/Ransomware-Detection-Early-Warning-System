# Ransomware Detection & Early Warning System (RD-EWS)

[![Python](https://img.shields.io/badge/Python-3.13-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.0.3-green.svg)](https://flask.palletsprojects.com/)
[![Watchdog](https://img.shields.io/badge/Watchdog-5.0.3-orange.svg)](https://github.com/gorakhargosh/watchdog)
[![Tests](https://img.shields.io/badge/Tests-117%20Passed-brightgreen.svg)]()
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Apple%20Silicon%20(M1%2FM2%2FM3)-black.svg)]()

> A behavioral filesystem monitoring prototype and explainable intrusion detection system built as an academic software engineering university project.

---

## 1. Project Information

- **Course:** SE331 (Software Engineering)
- **Lab Section:** B1
- **Group:** 06
- **Semester:** Fall 2026
- **Project Contributors & Module 2 Ownership:**
  - **Md Mashrafe Mortoza Kaushik** — ID: `232-35-388`
    - *Assigned Features:* Suspicious file-renaming and extension patterns; Risk classification boundaries; Feature A (Real macOS target & individual file monitoring).
  - **MD. Abir Hossain** — ID: `232-35-688`
    - *Assigned Features:* Modification-burst detection; Central risk-score engine; Feature B (Multi-window slow activity detection).

---

## 2. Objective & System Boundaries

### Primary Objective
To observe explicitly user-selected macOS folders or individual files in real time, extract behavioral telemetry (burst velocity, file shredding, bulk renaming, appended extensions, and slow-rate stealth encryption), evaluate risk using multi-window sliding detection (Short 10s, Medium 5m, Long 30m), and deliver early-warning alerts on a live SOC dashboard.

### Academic & Safety Boundaries
- **Educational Prototype:** This system observes and warns; it **never** runs real ransomware, **never** encrypts or corrupts files, and **never** alters user content.
- **Passive Telemetry:** The application does not terminate OS processes, modify filesystem permissions, quarantine, or execute automatic file remediation.
- **Explainable Anomaly Detection:** Findings are classified strictly as *"potential ransomware-like activity"* or *"suspicious activity"*. A rule trigger indicates anomalous velocity, not definitive cryptographic proof of malicious intent.

---

## 3. Entity-Relationship Diagram (ERD)

The database schema adheres strictly to the 3-table specification, enforcing SQLite foreign key constraints (`PRAGMA foreign_keys = ON`) and schema check constraints:

```mermaid
erDiagram
    MONITORING_SESSION ||--o{ FILE_EVENT : "records"
    MONITORING_SESSION ||--o{ ALERT : "generates"

    MONITORING_SESSION {
        int session_id PK "Autoincrement Primary Key"
        text folder "Canonical Monitored Target Path"
    }

    FILE_EVENT {
        int id PK "Autoincrement Primary Key"
        datetime timestamp "UTC Timestamp"
        string kind "created | modified | deleted | moved"
        text path "Source Path"
        text destination "Destination Path (only for moved)"
        int session_id FK "References monitoring_session.session_id"
        int score "Risk Score (0 - 100)"
        string level "Normal | Suspicious | High Risk"
    }

    ALERT {
        int id PK "Autoincrement Primary Key"
        datetime timestamp "UTC Timestamp"
        int score "Risk Score (0 - 100)"
        string level "Suspicious | High Risk"
        text reason "Explainable Diagnostic Telemetry Summary"
        int session_id FK "References monitoring_session.session_id"
    }
```

*Note: As defined in the formal specification, there is no direct foreign key between `file_event` and `alert`.*

---

## 4. Module 2 Extensions Overview

### NEW-A: Real User-Selected macOS Target Monitoring
- **Flexible Path Selection:** Users can observe any explicitly selected folder or individual file on their Mac (`ALLOW_ANY_LOCAL_PATH=true`).
- **Path Normalization:** Expands `~`, handles spaces, Unicode characters, and resolves canonical paths without shell interpolation.
- **Individual-File Target:** Observes parent directory non-recursively, filters events strictly to the target file, follows renames within the parent, and flags when the file is moved outside coverage or deleted.
- **macOS Permissions Handling:** Clear actionable error messages guiding users to **System Settings -> Privacy & Security -> Files and Folders** (or **Full Disk Access**) if permissions are denied.
- **Health State Tracking:** Distinguishes `Active`, `Stopped`, `Permission Error`, `Target Unavailable`, and `Degraded`.
- **Target Disappearance Detection:** Immediately detects if a monitored directory or file is removed while monitoring.
- **Anti-Feedback Exclusions:** Excludes internal SQLite databases, WAL journals, logs, and virtual environments.

### NEW-B: Multi-Window Slow Suspicious-Activity Detection
- **3 Sliding Windows:**
  - **Short Window (10s):** Fast burst encryption and rapid file destruction.
  - **Medium Window (5m / 300s):** Sustained low-rate encryption and multi-signal spread across files.
  - **Long Window (30m / 1800s):** Slow stealth attacks (e.g. 1 file encrypted every 2 minutes).
- **Combination Formula:**
  $$\text{Final Score} = \min\left(100, \max(\text{score}_{\text{short}}, \text{score}_{\text{medium}}, \text{score}_{\text{long}})\right)$$
  Evaluates maximum risk across windows rather than summing duplicated evidence.
- **Rename Chain Tracking:** Traces $A \to B \to C$ back to original root $A$, preventing repeated renames of a single file from inflating distinct-file counts.
- **Coverage Warm-up Indicator:** Shows `warming_up` (e.g. `Coverage: 45s / 1800s (Warming up)`) until the long window has matured, avoiding false claims of full long-window coverage right after start.
- **Ordinary Editing Protection:** Regular editing of a few files over 30 minutes stays **Normal (0)** because thresholds require distinct multi-file spread and suspicious extensions or deletions.
- **Bounded Memory:** Enforces memory ceilings (`MAX_WINDOW_EVENTS=10000`, `MAX_RENAME_CHAINS=5000`) and reports `Degraded` if limits are exceeded.

---

## 5. Detection Rules & Risk Scoring

### Scoring Rules Across Windows

| Window | Rule Name | Threshold Condition | Points | Description |
| :--- | :--- | :--- | :--- | :--- |
| **Short (10s)** | `modification_burst` | $\ge 20$ unique modified files | **+25** | Rapid overwrite burst |
| **Short (10s)** | `mass_deletion` | $\ge 10$ unique deleted files | **+30** | Mass file shredding |
| **Short (10s)** | `rename_burst` | $\ge 10$ distinct renames | **+20** | Bulk obfuscation |
| **Short (10s)** | `suspicious_extension` | $\ge 5$ suspicious extensions | **+30** | E.g. `.locked`, `.encrypted` |
| **Short (10s)** | `high_volume` | $\ge 40$ accepted operations | **+15** | Heavy burst velocity |
| **Medium (5m)** | `med_suspicious_extension` | $\ge 5$ suspicious extensions | **+30** | Sustained low-rate renaming |
| **Medium (5m)** | `med_correlated_spread` | $\ge 15$ modified + deletions/renames | **+30** | Multi-signal file spread |
| **Medium (5m)** | `med_mass_deletion` | $\ge 15$ deleted files | **+30** | Sustained file wiping |
| **Medium (5m)** | `med_high_risk_ext` | $\ge 10$ suspicious extensions | **+60** | Medium window high risk |
| **Long (30m)** | `long_suspicious_extension`| $\ge 8$ suspicious extensions | **+35** | Slow stealth encryption |
| **Long (30m)** | `long_sustained_encryption`| $\ge 25$ modified + $\ge 5$ suspicious ext | **+60** | Long-term high risk |
| **Long (30m)** | `long_slow_wipe` | $\ge 20$ deleted + $\ge 10$ modified | **+40** | Slow data wiping |
| **Long (30m)** | `long_mass_encryption` | $\ge 15$ suspicious extensions | **+65** | Mass slow encryption |

### Threat Levels
- **Normal (`0 – 29`):** Routine operations. No alerts generated.
- **Suspicious (`30 – 59`):** Early anomaly warning triggered. Generates first-stage security alert.
- **High Risk (`60 – 100`):** Severe multi-vector surge matching ransomware behavior. High-priority alert.

---

## 6. MacBook Setup & Running Instructions

### 1. Prerequisites & Virtual Environment
Open your macOS Terminal and execute:
```bash
# Navigate to the project root
cd /Users/mashrafe/Desktop/try/ransomware-warning-system

# Create virtual environment
python3 -m venv .venv

# Activate virtual environment
source .venv/bin/activate

# Install verified dependencies
python -m pip install -r requirements.txt
```

### 2. Run Automated Test Suite (117 Tests)
Execute all Module 1, Module 2, and Module 3 tests:
```bash
pytest tests/ -v
```

### 3. Build & Run the Native macOS Helper (Apple Silicon arm64)
```bash
cd /Users/mashrafe/Desktop/try/ransomware-warning-system/helpers
./build.sh
open /Users/mashrafe/Desktop/try/ransomware-warning-system/helpers/RDEWSHelper.app
```

### 4. Apply Module 3 DB Migration & Start the Local Server
```bash
cd /Users/mashrafe/Desktop/try/ransomware-warning-system
source .venv/bin/activate
python scripts/migrate_module3.py
python run.py
```
On first run, `run.py` generates a random local password (storing only its salted hash in `instance/.auth_config.json`) and prints the username/password once in your terminal. You can also set `RD_ADMIN_PASSWORD` in `.env` or run:
```bash
python scripts/reset_password.py
```
Open your browser and navigate to:
```
http://127.0.0.1:5050
```

---

## 7. Demonstration Guide

### Option 1: Standalone Detection Engine Verification (No server needed)
Runs 7 comprehensive scenarios verifying input classification, debouncing, multi-window detection, and rename chains:
```bash
python scripts/demo_module2.py
```

### Option 2: Live Filesystem Demonstration on macOS
1. Start the server in **Terminal 1**:
   ```bash
   python run.py
   ```
2. Open `http://127.0.0.1:5050` in browser.
3. In the **Target Folder or Individual File Path** box, enter any folder (e.g. `~/Desktop/try/demo_monitor`).
4. Click **Start Monitoring**.
5. In **Terminal 2**, run safe simulated scenarios:
   ```bash
   # Scenario 1: Normal activity (Score 0, Normal)
   python scripts/simulate_activity.py normal

   # Scenario 2: Suspicious renaming burst (Score 30-59, Suspicious)
   python scripts/simulate_activity.py suspicious

   # Scenario 3: High Risk multi-vector surge (Score 60-100, High Risk)
   python scripts/simulate_activity.py high_risk

   # Cleanup synthetic demo files
   python scripts/simulate_activity.py cleanup
   ```

---

## 8. macOS Permission Troubleshooting

If the application displays a **Permission Error (HTTP 403)** when attempting to monitor a folder such as `~/Documents` or `~/Desktop`:

1. Open **System Settings** on your Mac.
2. Navigate to **Privacy & Security**.
3. Select **Files and Folders** (or **Full Disk Access**).
4. Locate your **Terminal** application (or **Python** executable).
5. Toggle the permission switch **ON** for the target locations.
6. Return to the dashboard and click **Start Monitoring**.

*Note: The application never requests `sudo` and adheres strictly to macOS user-space permissions.*

---

## 9. Verification & Screenshot Evidence Commands

### cURL Verification
```bash
# 1. Check live telemetry, health status, and multi-window breakdown
curl -s http://127.0.0.1:5050/api/status | python3 -m json.tool

# 2. Check active session aggregated counters and dominant window
curl -s http://127.0.0.1:5050/api/stats | python3 -m json.tool

# 3. Retrieve recent audit events
curl -s "http://127.0.0.1:5050/api/events?per_page=5" | python3 -m json.tool

# 4. Retrieve recent security alerts with explainable reasons
curl -s "http://127.0.0.1:5050/api/alerts?per_page=5" | python3 -m json.tool
```

### SQLite Database Verification
```bash
# Verify 3 core tables match the exact ERD specification
sqlite3 instance/ransomware_warning.db ".tables"

# Check recent recorded file events
sqlite3 instance/ransomware_warning.db \
  "SELECT id, timestamp, kind, score, level, substr(path, -30) FROM file_event ORDER BY id DESC LIMIT 5;"

# Check generated security alerts
sqlite3 instance/ransomware_warning.db \
  "SELECT id, timestamp, level, score, reason FROM alert ORDER BY id DESC LIMIT 5;"
```

---

## 10. REST API Documentation

| Method | Endpoint | Description | Status Codes |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/status` | Current monitoring status, live decayed risk score, and level | `200` |
| `POST` | `/api/monitoring/start` | Start monitoring target directory `{"folder": "..."}` | `201`, `400`, `403`, `409` |
| `POST` | `/api/monitoring/stop` | Stop active monitoring session | `200`, `400` |
| `GET` | `/api/events` | Paginated filesystem audit trail (`page`, `per_page`, filters) | `200`, `400` |
| `GET` | `/api/alerts` | Paginated security alerts (`level`, `session_id`) | `200`, `400` |
| `GET` | `/api/sessions` | Historical monitoring sessions list | `200`, `400` |
| `GET` | `/api/sessions/<id>` | Telemetry and peak metrics for specific session | `200`, `404` |
| `GET` | `/api/stats` | Aggregated counters and live telemetry for active session | `200` |
| `GET` | `/api/csrf-token` | Issue signed CSRF verification token | `200` |

---

## 11. Module 3: Warning, Dashboard, macOS Helper & Security Reports

### What Module 3 Added
1. **Enhanced Web Dashboard & Authentication:**
   - Salted password login (`/login`, `/logout`) with auto-generated first-run credentials (`instance/.auth_config.json`, `0600`) and CSRF protection across state-changing endpoints.
   - Period summary cards (**Total Events**, **Suspicious Events**, **High-Risk Events**, **Alerts**) and filters for **date range**, **event type**, **risk level**, and **acknowledgement status** on Dashboard, `/events`, and `/alerts`.
   - Configurable local path redaction (`REDACT_PATHS=true`) so full usernames/local filesystem roots are masked in dashboards, APIs, and exports.
2. **Visible Warnings & Native macOS Notifications:**
   - Persistent dashboard threshold warning banner whenever Module 2 output exceeds configured risk ceilings (`>= 30`).
   - Native macOS desktop notifications delivered via `helpers/RDEWSHelper.app` (`UNUserNotificationCenter`) **only** for `High Risk` alerts, with alert-ID deduplication (`notification_sent` / `notification_status`) and clear UI banners if macOS notification permission is denied.
   - Idempotent alert persistence keyed by `source_event_id` (`uq_alert_source_event_id`).
3. **Bulk Activity Warnings & Apple LocalAuthentication (Touch ID):**
   - Monitor-generated bulk-activity Touch ID prompts activate **only when monitoring is actively running** and are strictly scoped to the active session's selected target.
   - Pre-operation Touch ID verification is required **before** `scripts/simulate_activity.py` executes bulk rename/delete operations (`suspicious`, `high_risk`, `all`, `cleanup`), and only after verifying monitoring is active and the target path matches the monitored target.
   - Acknowledgement outcomes (`acknowledged`, `cancelled`, `failed`, `unavailable`) and UTC timestamps are recorded in alert history and the Pre-Operation Touch ID Verification Log.
   - Biometric matching is handled exclusively by macOS `LAContext`; RD-EWS never collects, stores, or transmits fingerprint images or raw biometric data.
4. **Downloadable PDF & CSV Security Reports (`/report`):**
   - Pure-Python PDF 1.4 binary (`/api/report/pdf`) and CSV export (`/api/report/csv` with formula-injection protection) for a validated date range.
   - Includes event/alert summaries, alert history, Module 2 detection reasons, **configured Module 2 thresholds**, practical user recommendations, redacted paths, zero file contents, and explicit disclaimer that rule matches do **not** prove ransomware infection.

---

## 12. Required macOS Permissions

1. **Files & Folders / Full Disk Access (Module 1/2 Watchdog):**
   - `System Settings -> Privacy & Security -> Files and Folders` (or `Full Disk Access`) for your **Terminal** / **Python** runtime if observing protected folders such as `~/Documents` or `~/Desktop`.
2. **Notifications (`RDEWSHelper.app`):**
   - `System Settings -> Notifications -> RD-EWS Helper` -> Enable **Allow Notifications**. If denied, desktop banners are suppressed by macOS and RD-EWS keeps all warnings visible in the web dashboard alongside an explicit permission-denied status notice.
3. **Touch ID (`LocalAuthentication`):**
   - Managed natively by macOS when Touch ID is enrolled on Apple Silicon Macs (or macOS password fallback via `deviceOwnerAuthentication`).

---

## 13. Deploying the Web Dashboard (Cloud vs. Local Monitoring)

The Flask web dashboard can be deployed to a cloud/remote host (e.g., behind Gunicorn + HTTPS reverse proxy + PostgreSQL, with `SECRET_KEY`, `RD_ADMIN_PASSWORD_HASH`, `RD_AUTH_ENABLED=true`, and `REDACT_PATHS=true` set via environment variables):

```bash
gunicorn -w 2 -b 0.0.0.0:8000 "app:create_app()"
```

> **CRITICAL ARCHITECTURE NOTE:** A cloud-hosted Flask dashboard **cannot** monitor local MacBook folders, send local Mac desktop notifications, or prompt Touch ID on a user's Mac. Cloud servers run on remote isolated machines without access to local macOS `FSEvents`, `UNUserNotificationCenter`, or `LAContext`. Local folder monitoring, notifications, and Touch ID **must** execute locally on the MacBook (`run.py` + `helpers/RDEWSHelper.app`).

---

## 14. Limitations & Boundaries

1. **Pre-Operation Blocking Scope (Important macOS Limitation):** Pre-operation Touch ID verification applies **only to RD-EWS-initiated bulk operations** (such as simulator bulk scenarios/cleanup). Standard user-space `Watchdog`/`FSEvents` observers receive file events *after* changes occur and **cannot** prevent or intercept Finder or unrelated third-party applications from modifying or deleting files. Blocking arbitrary unrelated external processes pre-operation on macOS would require an Apple **Endpoint Security (`EndpointSecurity.framework`) System Extension** (`ES_EVENT_TYPE_AUTH_*`), Apple-approved `com.apple.developer.endpoint-security.client` entitlements, Developer ID code signing, and System Extension approval—which is outside this educational prototype's scope.
2. **Post-Detection Touch ID Acknowledgement:** Post-detection Touch ID prompts confirm user awareness after suspicious bursts are observed; they do not retroactively undo or quarantine modified files.
3. **Benign Bulk Activity:** Legitimate batch operations (e.g., `git checkout`, npm/pip installs, build tools) can trigger burst thresholds and produce false positives.
4. **Ultra-Slow Attacks:** Ransomware throttling operations beyond 30 minutes (e.g., 1 file per day) evades sliding-window detection and requires long-term heuristic baselines.
5. **No Automatic Remediation:** This system is an early-warning intrusion detector; it does not encrypt, quarantine, delete, restore, or block user files by design.
