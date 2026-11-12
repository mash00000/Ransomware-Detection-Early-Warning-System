# Ransomware Detection & Early Warning System (RD-EWS)

[![Python](https://img.shields.io/badge/Python-3.13-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3.0.3-green.svg)](https://flask.palletsprojects.com/)
[![Watchdog](https://img.shields.io/badge/Watchdog-5.0.3-orange.svg)](https://github.com/gorakhargosh/watchdog)
[![Tests](https://img.shields.io/badge/Tests-32%20Passed-brightgreen.svg)]()
[![Platform](https://img.shields.io/badge/Platform-macOS%20%7C%20Apple%20Silicon%20(M1)-black.svg)]()

> A behavioral filesystem monitoring prototype and explainable intrusion detection system built as an academic software engineering university project.

---

## 1. Project Information

- **Course:** SE331 (Software Engineering)
- **Lab Section:** B1
- **Group:** 06
- **Semester:** Fall 2026
- **Project Contributors:**
  - **Md Mashrafe Mortoza Kaushik** — ID: `232-35-388`
  - **MD. Abir Hossain** — ID: `232-35-688`

---

## 2. Objective & System Boundaries

### Primary Objective
To observe user-selected directories in real time, extract behavioral telemetry (burst velocity, file shredding, bulk renaming, and suspicious extension appending), evaluate risk using a 10-second sliding-window scoring engine, and deliver immediate early-warning alerts on a live SOC dashboard.

### Academic & Safety Boundaries
- **Educational Prototype:** This system observes and warns; it **never** runs real ransomware, **never** encrypts or corrupts files, and **never** damages system data.
- **Passive Telemetry:** The application does not terminate OS processes, modify filesystem permissions, or execute automatic file remediation.
- **Explainable Anomaly Detection:** Findings are classified strictly as *"ransomware-like activity"* or *"suspicious activity"*. A rule trigger indicates anomalous velocity, not definitive cryptographic proof of malicious intent.

---

## 3. Entity-Relationship Diagram (ERD)

The database schema adheres strictly to the 3-table specification, enforcing SQLite foreign key constraints (`PRAGMA foreign_keys = ON`) and schema check constraints:

```mermaid
erDiagram
    MONITORING_SESSION ||--o{ FILE_EVENT : "records"
    MONITORING_SESSION ||--o{ ALERT : "generates"

    MONITORING_SESSION {
        int session_id PK "Autoincrement Primary Key"
        text folder "Canonical Monitored Directory Path"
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

## 4. Detection Rules & Risk Scoring

The detection engine evaluates file operations within a configurable **10-second sliding window** tracked via Python's monotonic clock (`time.monotonic()`):

| Anomaly Indicator | Threshold Condition | Score Impact | Behavioral Description |
| :--- | :--- | :--- | :--- |
| **Rapid Modifications** | $\ge 20$ unique modified paths | **+25 points** | In-place overwrite / payload encryption |
| **Mass Deletions** | $\ge 10$ unique deleted paths | **+30 points** | Shredding original plaintext documents |
| **Mass Renames** | $\ge 10$ unique moved source paths | **+20 points** | Obfuscating user files |
| **Suspicious Extensions** | $\ge 5$ distinct renames to `.locked`, `.encrypted`, `.enc`, etc. | **+30 points** | Characteristic ransomware extension appends |
| **Operation Velocity** | $\ge 40$ qualifying operations in window | **+15 points** | High-velocity operation burst |

### Threat Level Thresholds
- **Normal (`0 – 29`):** Benign routine operations. No alerts generated.
- **Suspicious (`30 – 59`):** Early anomaly warning triggered. Generates first-stage security alert.
- **High Risk (`60 – 100`):** Severe multi-vector surge matching ransomware behavior. High-priority alert.
- **Automatic Score Decay:** If file operations cease, older events age out of the 10-second window, and the live score decays back to **0 (Normal)**.
- **Cooldown & Escalation:** Suppresses duplicate alerts at the same level for 30 seconds, while permitting immediate escalation from Suspicious to High Risk without delay.

---

## 5. MacBook Air M1 Quickstart Guide

This project is tailored and tested on macOS Apple Silicon (M1/M2/M3) using Python 3.13.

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

### 2. Initialize Database
Initialize the SQLite database schema with foreign keys and check constraints:
```bash
python -c "from app import create_app, db; app = create_app(); app.app_context().push(); db.create_all(); print('Database initialized successfully')"
```

### 3. Run Automated Tests
Execute the full test suite (32 unit, integration, and simulation tests):
```bash
pytest tests/ -v
```

### 4. Start the Application Server
```bash
python run.py
```
Open your browser and navigate to:
```
http://127.0.0.1:5050
```

---

## 6. Safe Demonstration Walkthrough

To demonstrate the system safely without touching any personal files:

### Step 1: Start Observation in Dashboard
1. Go to `http://127.0.0.1:5050`.
2. In the **Target Folder Path** box, enter:
   ```
   /Users/mashrafe/Desktop/try/demo_monitor
   ```
3. Click **Start Monitoring**. The navbar status dot will turn glowing green.

### Step 2: Run Activity Scenarios (Terminal 2)
Open a second terminal window, activate the venv, and run any scenario:

```bash
cd /Users/mashrafe/Desktop/try/ransomware-warning-system
source .venv/bin/activate

# Scenario 1: Normal gradual activity (Score stays 0-29, no alerts)
python scripts/simulate_activity.py normal

# Scenario 2: Suspicious renaming burst (Score surges to 30-59, triggers alert)
python scripts/simulate_activity.py suspicious

# Scenario 3: High-risk multi-vector burst (Score reaches 60-100, High Risk alert)
python scripts/simulate_activity.py high_risk

# Run all scenarios sequentially
python scripts/simulate_activity.py all
```

### Step 3: Observe Live Score Decay
Stop running simulation scripts and watch the live threat meter on the dashboard. After **10 seconds**, the live risk score will naturally decay back to **0 (Normal)**.

### Step 4: Cleanup Synthetic Demo Files
```bash
python scripts/simulate_activity.py cleanup
```

---

## 7. REST API Documentation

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

## 8. Limitations & Future Cloud Scope

- **Benign Bulk Activity:** Legitimate high-volume operations (e.g. `git clone`, compiler builds) can trip rapid-rate thresholds, causing false positives.
- **Low-Frequency Attack Evasion:** Sophisticated ransomware intentionally throttling encryption over days or weeks would evade short 10-second sliding windows.
- **Observation vs. Cloud Hosting:** A cloud-hosted web server (e.g., AWS, Render) cannot monitor local MacBook disks without a native endpoint telemetry daemon. See [`docs/architecture.md`](docs/architecture.md) for production multi-tenant cloud architectures.
- **Viva Preparation:** See [`docs/demo_guide.md`](docs/demo_guide.md) for step-by-step presentation scripts and **Bangla viva preparation answers**.
