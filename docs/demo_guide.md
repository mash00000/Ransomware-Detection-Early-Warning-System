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

## 2. Viva Preparation: Bangla Module Explanations (ভাইভা প্রস্তুতি)

Below are concise, clear explanations in Bangla designed to help you confidently answer questions from examiners during viva defense:

### ১. Detection Engine (`app/services/detection.py`)
> **প্রশ্ন: ডিটেকশন ইঞ্জিন কীভাবে কাজ করে এবং কেন স্লাইডিং উইন্ডো ব্যবহার করেছেন?**  
> **উত্তর (Bangla):**  
> "আমাদের ডিটেকশন ইঞ্জিনটি রিয়েল-টাইম রুল-বেসড (Rule-Based) সিস্টেম। এটি একটি ১০ সেকেন্ডের **স্লাইডিং উইন্ডো (Sliding Window)** ব্যবহার করে। 
> সিস্টেমের ওয়াল-ক্লকের (Wall Clock) পরিবর্তন এড়াতে আমরা পাইথনের **মোনোটোনিক ক্লক (`time.monotonic()`)** ব্যবহার করেছি। 
> যখনই ফাইল তৈরি, পরিবর্ধন (modification), ডিলিট বা এক্সটেনশন পরিবর্তনের মতো অ্যাক্টিভিটি ঘটে, ইঞ্জিনটি প্রতিটি ক্যাটাগরির জন্য পয়েন্ট যোগ করে (যেমন: ২০টি ইউনিক ফাইল মোডিফাই হলে +২৫, ১০টি ডিলিট হলে +৩০, ৫টি সন্দেহজনক এক্সটেনশন হলে +৩০)। 
> মোট স্কোর ০ থেকে ১০০ এর মধ্যে ক্যাপ (Cap) করা হয়:
> - ০–২৯: Normal
> - ৩০–৫৯: Suspicious
> - ৬০–১০০: High Risk  
> যদি ১০ সেকেন্ডের মধ্যে নতুন কোনো আক্রমণাত্মক ফাইল অপারেশন না ঘটে, তবে আগের ইভেন্টগুলো উইন্ডো থেকে এক্সপায়ার হয়ে যায় এবং স্কোর নিজে থেকেই নরমালে ফিরে আসে।"

### ২. Watchdog Monitoring Service (`app/services/monitoring.py`)
> **প্রশ্ন: ফাইল মনিটরিং কীভাবে হচ্ছে? ব্যাকএন্ড ব্লক হয় না কেন?**  
> **উত্তর (Bangla):**  
> "আমরা পাইথনের **Watchdog** লাইব্রেরি ব্যবহার করেছি যা ম্যাকওএস (macOS)-এর নেটিভ `FSEvents` এপিআই-এর মাধ্যমে ফোল্ডারের ফাইল ইভেন্টগুলো পর্যবেক্ষণ করে। 
> ফাইল সিস্টেম ইভেন্ট হ্যান্ডলার সরাসরি ডাটাবেজে রাইট করে না, বরং ইভেন্টগুলোকে দ্রুত একটি থ্রেড-সেফ ইন-মেমোরি কিউতে (`queue.Queue`) পুশ করে দেয়। 
> ফলে হাই-ভলিউম ফাইল অপারেশনের সময়ও কোনো ইভেন্ট মিস হয় না এবং ফ্লাস্ক সার্ভারের পারফরম্যান্স ক্ষতিগ্রস্ত হয় না।"

### ৩. Background Persistence Thread (`app/services/persistence.py`)
> **প্রশ্ন: ব্যাকগ্রাউন্ড প্রসেসর থ্রেড কেন দরকার এবং ডাটাবেজ সেশন কীভাবে হ্যান্ডেল করেছেন?**  
> **উত্তর (Bangla):**  
> "আমরা মাল্টিথ্রেডিং আর্কিটেকচার অনুসরণ করেছি। `persistence.py`-তে একটি ডেমন থ্রেড (`EventProcessor`) ব্যাকগ্রাউন্ডে চলে যা ইভেন্ট কিউ থেকে ডেটা তুলে এনে ডিটেকশন ইঞ্জিনে প্রসেস করে এবং ডাটাবেজে সংরক্ষণ করে। 
> থ্রেড কনফ্লিক্ট বা মেমোরি শেয়ারিং সমস্যা এড়াতে ব্যাকগ্রাউন্ড থ্রেডটি নিজস্ব স্বতন্ত্র **SQLAlchemy Database Session** ব্যবহার করে।"

### ৪. Database Schema & Integrity (`app/models.py`)
> **প্রশ্ন: ইআরডি (ERD) ডিজাইন এবং ডাটাবেজের কনস্ট্রেইন্টগুলো কী কী?**  
> **উত্তর (Bangla):**  
> "আমাদের সিস্টেমে ৩টি টেবিল রয়েছে: `monitoring_session`, `file_event` এবং `alert`।
> - `monitoring_session`-এর সাথে `file_event` এবং `alert`-এর ওয়ান-টু-মেনি (One-to-Many) সম্পর্ক রয়েছে।
> - `file_event` এবং `alert`-এর মধ্যে কোনো সরাসরি ফরেন কি নেই।
> - SQLite-এ ডিফল্টভাবে ফরেন কি ডিসেবল থাকে, তাই আমরা SQLAlchemy কানেকশন লিসেনারের মাধ্যমে `PRAGMA foreign_keys = ON` বাধ্যতামূলক করেছি।
> - স্কোরে ০–১০০ এবং লেভেলে শুধু অনুমোদিত মান রাখার জন্য ডাটাবেজ লেভেলে **CheckConstraint** ও পারফরম্যান্সের জন্য **Indexes** যুক্ত করা হয়েছে।"

### ৫. Safe Activity Simulator (`scripts/simulate_activity.py`)
> **প্রশ্ন: ডেমো টেস্ট করার জন্য কি কোনো রিয়েল র্যানসমওয়্যার ব্যবহার করা হয়েছে?**  
> **উত্তর (Bangla):**  
> "না, একদমই না। আমাদের প্রজেক্টটি একটি এডুকেশনাল আর্লি-ওয়ার্নিং প্রোটোটাইপ। এটি সম্পূর্ণরূপে সেফ (Safe)। 
> `simulate_activity.py` স্ক্রিপ্টটি শুধুমাত্র একটি নির্ধারিত সেফ টেস্ট ডিরেক্টরিতে কৃত্রিম ডামি ফাইল তৈরি করে, নাম পরিবর্তন করে এবং ডিলিট করে র্যানসমওয়্যারের আচরণের অনুকরণ করে। 
> এটি কখনো রিয়েল ইউজারের ফাইল পরিবর্তন বা এনক্রিপ্ট করে না এবং সিস্টেমের কোনো ফাইল নষ্ট করে না।"

---

## 3. Potential Viva Questions & Key Answers

1. **Why not block the process or delete the ransomware automatically?**
   - *Answer:* Automatic remediation in an educational prototype risks catastrophic data loss through false positives (e.g., terminating a legitimate compiler or backup script). Our system focuses on early detection, telemetry visualization, and explainability.

2. **What causes false positives in your system?**
   - *Answer:* Bulk legitimate operations such as `git checkout`, npm dependency installations, or large video renders alter hundreds of files within seconds, crossing burst-rate thresholds.

3. **Why did you use SQLite and not MongoDB / PostgreSQL?**
   - *Answer:* SQLite requires zero external services or daemon configuration, runs cross-platform without network dependencies, and supports full ACID transactions and foreign key constraints on embedded devices like Apple Silicon Macs.
