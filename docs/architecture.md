# System Architecture & Technical Specification

## Ransomware Detection & Early Warning System (RD-EWS)
**Course:** SE331 (Software Engineering) · **Semester:** Fall 2026 · **Group:** 06  
**Lab Section:** B1  
**Contributors:**
- Md Mashrafe Mortoza Kaushik (ID: 232-35-388)
- MD. Abir Hossain (ID: 232-35-688)

---

## 1. Architectural Philosophy & Objectives

The Ransomware Detection & Early Warning System is a host-based behavioral intrusion detection prototype designed to monitor local directory trees and surface rapid, explainable early warnings when file access patterns resemble ransomware operations.

### Key Tenets
1. **Explainable Telemetry:** Rather than acting as an opaque black box, every event and alert is tied to deterministic, rule-based criteria and human-readable reasons.
2. **Strict Academic & Safety Boundaries:** The system is purely an educational monitoring and early-warning prototype. It **never** executes ransomware payloads, **never** encrypts or modifies user files, and **never** performs destructive system actions (no kill signals, no quarantine, no file deletion).
3. **Decoupled Concurrency:** High-speed filesystem notifications are immediately enqueued in-memory to prevent disk I/O bottlenecks in OS event loops.

---

## 2. Telemetry Processing Pipeline

```
┌─────────────────────────┐
│ User-Monitored Folder   │
└────────────┬────────────┘
             │ OS Filesystem Events (FSEvents on macOS)
             ▼
┌─────────────────────────┐
│ Watchdog Observer       │ ◄─── Filters excluded files (.db, .venv, caches)
└────────────┬────────────┘
             │ Enqueues normalized event tuples
             ▼
┌─────────────────────────┐
│ Thread-Safe Event Queue │ (Python queue.Queue)
└────────────┬────────────┘
             │ Dequeues with 0.5s timeout
             ▼
┌─────────────────────────┐
│ EventProcessor Thread   │ ◄─── Manages independent SQLAlchemy session
└────────────┬────────────┘
             │ Process through sliding window
             ▼
┌─────────────────────────┐
│ Detection Engine        │ ◄─── Sliding window (10s) using time.monotonic()
└────────────┬────────────┘
             │
             ├──────────────────────────┐
             ▼                          ▼
┌─────────────────────────┐ ┌─────────────────────────┐
│ Store in file_event     │ │ Trigger alert in alert  │
└────────────┬────────────┘ └───────────┬─────────────┘
             │                          │
             └─────────────┬────────────┘
                           ▼
             ┌──────────────────────────┐
             │ SQLite Relational DB     │ (PRAGMA foreign_keys = ON)
             └─────────────┬────────────┘
                           │
                           ▼
             ┌──────────────────────────┐
             │ Flask REST API & Web UI  │ (Polling every 2s, safe DOM updates)
             └──────────────────────────┘
```

---

## 3. Database Schema & ERD

The database adheres strictly to the 3-table relational specification:

```mermaid
erDiagram
    MONITORING_SESSION ||--o{ FILE_EVENT : "records"
    MONITORING_SESSION ||--o{ ALERT : "generates"

    MONITORING_SESSION {
        int session_id PK
        text folder
    }

    FILE_EVENT {
        int id PK
        datetime timestamp
        string kind
        text path
        text destination
        int session_id FK
        int score
        string level
    }

    ALERT {
        int id PK
        datetime timestamp
        int score
        string level
        text reason
        int session_id FK
    }
```

### Table Specifications & Constraints
- **`monitoring_session`**:
  - `session_id` (INTEGER, Primary Key, Autoincrement)
  - `folder` (TEXT, Not Null): Canonical absolute path of the directory under observation.
- **`file_event`**:
  - `id` (INTEGER, Primary Key, Autoincrement)
  - `timestamp` (DATETIME, Not Null, UTC)
  - `kind` (VARCHAR(20), Not Null): Restricted by Check Constraint to `('created', 'modified', 'deleted', 'moved')`.
  - `path` (TEXT, Not Null): Source file path.
  - `destination` (TEXT, Nullable): Populated only for `moved` events; NULL for created/modified/deleted.
  - `session_id` (INTEGER, Foreign Key referencing `monitoring_session.session_id`, Not Null).
  - `score` (INTEGER, Not Null): Check Constraint `score >= 0 AND score <= 100`.
  - `level` (VARCHAR(20), Not Null): Check Constraint `level IN ('Normal', 'Suspicious', 'High Risk')`.
  - Composite indexes: `ix_file_event_session_id`, `ix_file_event_timestamp`.
- **`alert`**:
  - `id` (INTEGER, Primary Key, Autoincrement)
  - `timestamp` (DATETIME, Not Null, UTC)
  - `score` (INTEGER, Not Null): Check Constraint `score >= 0 AND score <= 100`.
  - `level` (VARCHAR(20), Not Null): Check Constraint `level IN ('Suspicious', 'High Risk')`.
  - `reason` (TEXT, Not Null): Explainable diagnostic justification.
  - `session_id` (INTEGER, Foreign Key referencing `monitoring_session.session_id`, Not Null).
  - Composite indexes: `ix_alert_session_id`, `ix_alert_timestamp`.

*Note: No direct foreign key exists between `file_event` and `alert` per the design specification.*

---

## 4. Concurrency & Thread Isolation

1. **Flask Main Thread (WSGI):** Handles HTTP client requests, renders Jinja templates, and serves JSON REST API endpoints.
2. **Watchdog Observer Thread:** Uses native OS filesystem monitoring APIs (`FSEvents` on macOS). Enqueues tuples `(kind, path, destination)` into `_event_queue` immediately without blocking on SQLite writes.
3. **EventProcessor Background Thread:** Runs as a daemon thread. It owns an isolated Flask application context (`with app.app_context():`) and independent SQLAlchemy database session, ensuring database transactions never block HTTP workers or filesystem event handlers.
4. **Thread-Safe Detection State:** Runtime state is guarded by `threading.Lock()` to prevent race conditions during window pruning and score calculations.

---

## 5. Detection Engine Mathematics & Rules

The detection engine evaluates events within a **sliding window of $W = 10$ seconds** tracked using Python's monotonic clock (`time.monotonic()`), making it immune to system wall-clock adjustments or daylight savings changes.

### Mathematical Scoring Function
At any given monotonic time $t$, let $E_t$ denote all events occurring in the interval $[t - W, t]$.

Let:
- $U_{\text{mod}}$ = Set of unique file paths modified in $E_t$.
- $U_{\text{del}}$ = Set of unique file paths deleted in $E_t$.
- $U_{\text{mov}}$ = Set of unique moved source paths in $E_t$.
- $U_{\text{ext}}$ = Set of unique files moved from a non-suspicious suffix to a suspicious extension $\in \{\text{.locked, .encrypted, .enc, .crypt, .crypto, .crypted, .rnsmwr}\}$.
- $N_{\text{total}}$ = Total qualifying file operations in $E_t$.

The raw risk score $S(t)$ is calculated as:

$$S(t) = \min\left(100, \sum_{i=1}^{5} P_i\right)$$

Where points $P_i$ are assigned according to configurable thresholds:

| Condition | Threshold | Points Assigned | Behavioral Justification |
| :--- | :--- | :--- | :--- |
| $|U_{\text{mod}}| \ge 20$ | 20 unique modified paths | $+25$ | Mass file overwrite / in-place encryption |
| $|U_{\text{del}}| \ge 10$ | 10 unique deleted paths | $+30$ | Shredding original unencrypted user documents |
| $|U_{\text{mov}}| \ge 10$ | 10 unique moved paths | $+20$ | Systematic file renaming / obfuscation |
| $|U_{\text{ext}}| \ge 5$ | 5 suspicious extension changes | $+30$ | Signature ransomware extension appending |
| $N_{\text{total}} \ge 40$ | 40 total operations in window | $+15$ | High-frequency operation burst |

### Threat Level Categorization
$$\text{Level}(S) = \begin{cases} 
\text{Normal} & 0 \le S \le 29 \\
\text{Suspicious} & 30 \le S \le 59 \\
\text{High Risk} & 60 \le S \le 100 
\end{cases}$$

### Automatic Decay & Expiry
If no new events occur, older events naturally age out of the $[t - 10, t]$ window. When all events expire, $S(t) = 0$ and the live level smoothly returns to **Normal**.

### Alert Cooldown & Escalation Semantics
- **Suppression:** Once an alert at level $L$ is generated, subsequent events that maintain level $L$ are suppressed for a 30-second cooldown window (`ALERT_COOLDOWN_SECONDS = 30`).
- **Immediate Escalation:** If activity escalates from `Suspicious` to `High Risk`, the cooldown is bypassed immediately to ensure critical threats are surfaced without delay.
- **De-escalation:** Drops from `High Risk` to `Suspicious` do not generate redundant intermediate alerts.
- **Reset on Normal:** When live risk decays back to `Normal`, alert suppression resets so future activity surges trigger fresh warnings.

---

## 6. Security & Anti-Feedback Safeguards

1. **Anti-Feedback Exclusion:** The observer ignores changes within `instance/`, `*.db`, `*.db-wal`, `*.db-shm`, `.venv/`, `__pycache__/`, and `.git/`. This prevents the application from reacting to its own SQLite writes and spiraling into an infinite event loop.
2. **Monitoring Root Restriction (`ALLOWED_MONITORING_ROOT`):** To prevent arbitrary filesystem probing, the target directory must resolve within a configured root directory (defaults to `~/Desktop/try`).
3. **Cross-Origin & CSRF Defense:** State-changing requests (`POST /api/monitoring/start`, `POST /api/monitoring/stop`) enforce same-origin verification and validate `X-CSRFToken` signatures generated via `itsdangerous`.
4. **DOM Injection Protection:** Dashboard UI relies strictly on `textContent` and `document.createElement`, eliminating Cross-Site Scripting (XSS) vectors from untrusted file path inputs.

---

## 7. Limitations & Production Cloud Architecture

### Local Prototype vs. Cloud Hosting
A common misconception is that a Flask web dashboard deployed to a remote cloud provider (e.g. Render, AWS, Heroku) could directly observe folders on a user's local MacBook. Because cloud web servers run in isolated virtual machines or containers thousands of miles away, they have **no direct access to local host hardware or OS events**.

### Production Enterprise Architecture
To scale RD-EWS into a multi-tenant enterprise solution:

```
┌─────────────────────────────────┐
│ Local Host Machine (MacBook)    │
│  - Lightweight Python Agent /   │
│    Native Endpoint Daemon       │
│  - Local Watchdog / eBPF Probe  │
│  - TLS Event Publisher          │
└───────────────┬─────────────────┘
                │ Authenticated HTTPS (mTLS / API Key)
                ▼
┌─────────────────────────────────┐
│ Cloud Telemetry Gateway         │
│  - Rate Limiter / WAF           │
│  - Ingestion API (FastAPI/Go)   │
└───────────────┬─────────────────┘
                │ Event Stream (Kafka / RabbitMQ)
                ▼
┌─────────────────────────────────┐
│ Scalable Detection Service      │
│  - Sliding Window State Store   │
│    (Redis TimeSeries / Flink)   │
│  - Alert Notification Dispatch  │
└───────────────┬─────────────────┘
                │
                ▼
┌─────────────────────────────────┐
│ Central SOC Dashboard           │
│  - Multi-tenant Flask / React   │
│  - Managed PostgreSQL Storage   │
└─────────────────────────────────┘
```
