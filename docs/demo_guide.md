# University Project Demo & Viva Preparation Guide

## Ransomware Detection & Early Warning System (RD-EWS)
**Course:** SE331 (Software Engineering) · **Semester:** Fall 2026  
**Group:** 06 · **Lab Section:** B1  
**Students:**
- **Md Mashrafe Mortoza Kaushik** — ID: 232-35-388
- **MD. Abir Hossain** — ID: 232-35-688

---

## 1. Quick Demonstration Walkthrough (5 Minutes)

Follow these exact steps during your lab presentation or final viva:

### Step 1: Launch Application
Open **Terminal 1** and start the local Flask server:
```bash
cd /Users/mashrafe/Desktop/try/ransomware-warning-system
source .venv/bin/activate
python run.py
```
*Expected Output:* Server begins listening on `http://127.0.0.1:5050`.

### Step 2: Open Dashboard & Start Observation
1. Open your web browser and navigate to:
   ```
   http://127.0.0.1:5050
   ```
2. Verify that the **Status Dot** in the navbar shows `Offline` (gray dot).
3. In the **Target Folder Path** input box, enter:
   ```
   /Users/mashrafe/Desktop/try/demo_monitor
   ```
4. Click **Start Monitoring**.
5. Observe the UI:
   - Green pulsing status indicator appears in the navbar.
   - Session badge indicates `Session #1 Active`.
   - "Currently Observing" shows `/Users/mashrafe/Desktop/try/demo_monitor`.

---

### Step 3: Run Safe Simulator Scenarios
Open **Terminal 2** to simulate realistic filesystem activity without any real malware:

#### Scenario A: Normal Activity
```bash
cd /Users/mashrafe/Desktop/try/ransomware-warning-system
source .venv/bin/activate
python scripts/simulate_activity.py normal
```
- **What happens:** Creates 3 documents and modifies them gradually with 1.5s pauses.
- **Expected Dashboard Result:**
  - Events counter increments in real time.
  - Live Threat Level stays in **Normal (0 - 29)** range.
  - **Zero security alerts** generated.

#### Scenario B: Suspicious Activity (Ransomware Extension Renaming)
```bash
python scripts/simulate_activity.py suspicious
```
- **What happens:** Creates 8 files and renames 6 of them to `.locked`.
- **Expected Dashboard Result:**
  - Renames trigger the `SCORE_EXT_POINTS` rule (+30 points).
  - Threat level surges to **Suspicious (30 - 59)** (amber badge).
  - An early warning alert appears in the **Security Alerts feed**:
    `"Detected: 6 file(s) moved/renamed, 6 suspicious extension change(s) within 10 seconds."`

#### Scenario C: High Risk Activity (Multi-Vector Ransomware Surge)
```bash
python scripts/simulate_activity.py high_risk
```
- **What happens:** Simulates high-velocity burst: 50 file creations, 25 rapid content overwrites, 10 renames to `.encrypted`, and 15 mass deletions.
- **Expected Dashboard Result:**
  - Multi-rule conditions trigger simultaneously:
    - Rapid modifications (+25)
    - Mass deletions (+30)
    - Mass renames (+20)
    - Suspicious extensions (+30)
    - Velocity burst (+15)
  - Score reaches **High Risk (60 - 100)** (red badge, score capped at 100).
  - Immediate high-priority alert appears with clear diagnostic justification.

---

### Step 4: Demonstrate Live Score Decay
1. Stop running commands in Terminal 2 and observe the dashboard without touching any files.
2. After **10 seconds** (the sliding window duration), notice that:
   - The live score smoothly decays back down to **0**.
   - The live badge returns to **Normal** (green).
   - Historical records in the **Recent Events** table and **Alerts** feed remain preserved!

---

### Step 5: Stop Monitoring & Verify Persistence
1. Click **Stop Monitoring** on the dashboard.
2. Navigate to:
   - `/events` — Search and filter through all recorded operations.
   - `/alerts` — Review explainable diagnostic reasons.
   - `/sessions` — Confirm Session #1 is marked as closed, retaining peak score, event count, and alert count.
3. Clean up simulator files:
   ```bash
   python scripts/simulate_activity.py cleanup
   ```

---

