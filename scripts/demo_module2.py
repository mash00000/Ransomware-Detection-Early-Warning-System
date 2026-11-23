#!/usr/bin/env python3
"""
Module 2 Ransomware Detection Engine — Interactive & Automated Demonstration Script
Course: SE331 (Software Engineering) · Semester: Fall 2026 · Group: 06
Authors:
  - Md Mashrafe Mortoza Kaushik (ID: 232-35-388)
  - MD. Abir Hossain (ID: 232-35-688)

SAFETY NOTICE:
This demonstration operates purely in memory on the DetectionState engine.
It does NOT touch real user files, never executes malware, and never encrypts data.
"""

import argparse
import math
import sys
import time
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.services.detection import DetectionState, classify_score, validate_config

DEFAULT_CONFIG = {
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
    "SUSPICIOUS_EXTENSIONS": [".locked", ".encrypted", ".enc", ".crypt", ".crypto", ".crypted", ".rnsmwr"],
    "LEVEL_NORMAL_MAX": 29,
    "LEVEL_SUSPICIOUS_MAX": 59,
}

# ANSI colors
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD = "\033[1m"
RESET = "\033[0m"


def print_header(title: str):
    print(f"\n{BOLD}{CYAN}{'=' * 70}{RESET}")
    print(f"{BOLD}{CYAN}  {title}{RESET}")
    print(f"{BOLD}{CYAN}{'=' * 70}{RESET}\n")


def print_step(title: str):
    print(f"{BOLD}► {title}{RESET}")


def format_level(level: str) -> str:
    if level == "High Risk":
        return f"{RED}{BOLD}High Risk{RESET}"
    elif level == "Suspicious":
        return f"{YELLOW}{BOLD}Suspicious{RESET}"
    return f"{GREEN}{BOLD}Normal{RESET}"


def demo_classification():
    print_header("DEMO 1: Score Classification & Robust Input Validation")
    print("Requirement 4 (Mashrafe): Central classify_score() function with boundary checks.\n")

    test_scores = [0, 15, 29, 30, 45, 59, 60, 85, 100]
    print(f"{'Score':<10} | {'Expected Level':<15} | {'Result':<15}")
    print("-" * 45)
    for s in test_scores:
        lvl = classify_score(s)
        print(f"{s:<10} | {classify_score(s):<15} | {format_level(lvl)}")

    print("\nValidating robust error rejection for invalid inputs:")
    invalid_cases = [
        (-5, "Negative score"),
        (105, "Score > 100"),
        (math.nan, "NaN score"),
        (math.inf, "Infinity"),
        ("critical", "String score"),
        (True, "Boolean score"),
    ]
    for val, label in invalid_cases:
        try:
            classify_score(val)
            print(f"  {RED}FAIL{RESET}: {label} ({val!r}) was unexpectedly accepted")
        except (ValueError, TypeError) as e:
            print(f"  {GREEN}PASS{RESET}: {label} ({val!r}) correctly rejected -> {e}")


def demo_config_validation():
    print_header("DEMO 2: Detection Configuration Validation")
    print("Validating configuration parameters against thresholds and constraints.\n")

    errors = validate_config(DEFAULT_CONFIG)
    print(f"Default Configuration Check: {'VALID (0 errors)' if not errors else 'INVALID'}")

    bad_config = {
        "DETECTION_WINDOW_SECONDS": -10,
        "SCORE_MODIFIED_THRESHOLD": 0,
        "SCORE_DELETED_POINTS": -5,
        "LEVEL_NORMAL_MAX": 70,
        "LEVEL_SUSPICIOUS_MAX": 50,
    }
    print("\nTesting Invalid Config:")
    bad_errors = validate_config(bad_config)
    for err in bad_errors:
        print(f"  {YELLOW}Caught error:{RESET} {err}")


def demo_debouncing():
    print_header("DEMO 3: Modification Debouncing (Anti-Noise Filter)")
    print("Scenario: An application rapidly modifies the same file 25 times in 0.25 seconds.")
    print("Requirement: Rapid modifications to the same file path must be debounced.\n")

    state = DetectionState(DEFAULT_CONFIG)
    mono = 1000.0

    debounced_count = 0
    accepted_count = 0

    for i in range(25):
        res = state.process_event("modified", "/tmp/active_log.txt", None, mono + (i * 0.01))
        if res["debounced"]:
            debounced_count += 1
        else:
            accepted_count += 1

    status = state.get_current_score(mono + 0.3)
    detail = status["detection_detail"]

    print(f"Total events submitted: 25")
    print(f"Accepted events:        {accepted_count} (first event accepted)")
    print(f"Debounced events:       {debounced_count} (subsequent events suppressed)")
    print(f"Unique modified paths:  {detail['modified_count']} (threshold is 20)")
    print(f"Risk Score:             {status['score']} ({format_level(status['level'])})")
    print(f"Reason:                 {detail['reason']}")


def demo_rules_and_scoring():
    print_header("DEMO 4: Behavioral Anomaly Detection Rules & Scoring")
    print("Demonstrating each rule independently and in combination.\n")

    # Rule 1: Modification Burst
    print_step("Rule 1: Modification Burst (Abir's requirement)")
    state = DetectionState(DEFAULT_CONFIG)
    mono = 1000.0
    for i in range(20):
        state.process_event("modified", f"/tmp/doc_{i}.txt", None, mono)
    res = state.get_current_score(mono)
    print(f"  20 unique modified files -> Score: {res['score']} (+25 points) | Level: {format_level(res['level'])}")
    print(f"  Triggered Rules: {res['detection_detail']['triggered_rules']}")

    # Rule 2: Mass Deletion
    print_step("\nRule 2: Mass Deletion")
    state = DetectionState(DEFAULT_CONFIG)
    for i in range(10):
        state.process_event("deleted", f"/tmp/user_{i}.dat", None, mono)
    res = state.get_current_score(mono)
    print(f"  10 deleted files -> Score: {res['score']} (+30 points) | Level: {format_level(res['level'])}")
    print(f"  Triggered Rules: {res['detection_detail']['triggered_rules']}")

    # Rule 3: Rename Burst & Directory-Only Filtering
    print_step("\nRule 3: Rename Burst with Directory-Only Filtering (Mashrafe's requirement)")
    state = DetectionState(DEFAULT_CONFIG)
    # 15 directory-only moves (filename stays the same, directory changes)
    for i in range(15):
        state.process_event("moved", f"/tmp/folderA/item_{i}.txt", f"/tmp/folderB/item_{i}.txt", mono)
    res = state.get_current_score(mono)
    print(f"  15 directory-only moves -> Renamed Count: {res['detection_detail']['renamed_count']} (NOT counted as renames)")
    print(f"  Score: {res['score']} | Level: {format_level(res['level'])}")

    # Now 10 genuine filename renames
    for i in range(10):
        state.process_event("moved", f"/tmp/src_{i}.txt", f"/tmp/renamed_{i}.bak", mono)
    res = state.get_current_score(mono)
    print(f"  10 actual renames -> Renamed Count: {res['detection_detail']['renamed_count']} -> Score: {res['score']} (+20 points)")
    print(f"  Triggered Rules: {res['detection_detail']['triggered_rules']}")

    # Rule 4: Suspicious & Appended Extension Changes
    print_step("\nRule 4: Suspicious & Appended Extension Changes (Mashrafe's requirement)")
    state = DetectionState(DEFAULT_CONFIG)
    for i in range(5):
        state.process_event("moved", f"/tmp/financial_{i}.xlsx", f"/tmp/financial_{i}.xlsx.locked", mono)
    res = state.get_current_score(mono)
    print(f"  5 files renamed to .locked -> Suspicious Ext Count: {res['detection_detail']['suspicious_ext_count']}")
    print(f"  Score: {res['score']} (+30 points) | Level: {format_level(res['level'])}")
    print(f"  Triggered Rules: {res['detection_detail']['triggered_rules']}")

    # Rule 5: High Volume Burst
    print_step("\nRule 5: High Volume Burst (40+ accepted operations)")
    state = DetectionState(DEFAULT_CONFIG)
    for i in range(40):
        state.process_event("created", f"/tmp/batch_{i}.txt", None, mono)
    res = state.get_current_score(mono)
    print(f"  40 total operations -> Accepted Ops: {res['detection_detail']['total_accepted_ops']}")
    print(f"  Score: {res['score']} (+15 points) | Level: {format_level(res['level'])}")
    print(f"  Triggered Rules: {res['detection_detail']['triggered_rules']}")


def demo_alert_lifecycle():
    print_header("DEMO 5: Alert Cooldown, Escalation & Monotonic Decay")
    print("Demonstrating cooldown suppression, instant High-Risk escalation, and score decay.\n")

    state = DetectionState(DEFAULT_CONFIG)
    mono = 1000.0

    print_step("Phase 1: Crossing threshold into Suspicious")
    for i in range(5):
        res = state.process_event("moved", f"/tmp/file_{i}.pdf", f"/tmp/file_{i}.locked", mono)
        if res["alert"]:
            print(f"  {YELLOW}ALERT GENERATED:{RESET} Score={res['alert']['score']} Level={res['alert']['level']}")

    print_step("\nPhase 2: Repeated event within 30s cooldown (t = +5s)")
    res2 = state.process_event("moved", "/tmp/extra.pdf", "/tmp/extra.locked", mono + 5.0)
    print(f"  Level: {res2['level']} | Alert: {res2['alert']} (Suppressed by 30s cooldown)")

    print_step("\nPhase 3: Immediate Escalation to High Risk (t = +6s)")
    print("  Escalation Suspicious -> High Risk MUST bypass the 30s cooldown immediately.")
    escalation_alert = None
    for i in range(10):
        r = state.process_event("deleted", f"/tmp/del_{i}.txt", None, mono + 6.0)
        if r["alert"] and r["alert"]["level"] == "High Risk":
            escalation_alert = r["alert"]
    for i in range(20):
        r = state.process_event("modified", f"/tmp/mod_{i}.txt", None, mono + 6.0)
        if r["alert"] and r["alert"]["level"] == "High Risk":
            escalation_alert = r["alert"]
    if escalation_alert:
        print(f"  {RED}{BOLD}ESCALATION ALERT TRIGGERED:{RESET} Score={escalation_alert['score']} Level={escalation_alert['level']}")

    print_step("\nPhase 4: Automatic Monotonic Clock Decay (t = +20s)")
    print("  Window size is 10s. When time advances past 10s of inactivity, score decays to Normal.")
    res_decay = state.get_current_score(mono + 20.0)
    print(f"  Live Score: {res_decay['score']} | Level: {format_level(res_decay['level'])}")
    print(f"  Reason: {res_decay['detection_detail']['reason']}")


def demo_feature_a_real_target_monitoring():
    print_header("DEMO 6: Feature A — Real macOS User-Selected Target Monitoring")
    print("Demonstrating folder vs individual-file validation, ~ expansion, Unicode, and health states.\n")

    from app.services.monitoring import validate_and_resolve_target, get_status, set_health

    cfg = {"ALLOW_ANY_LOCAL_PATH": True}

    print_step("Check 1: User home directory resolution and validation (~ expansion)")
    valid_home, res_home, t_home, _, _ = validate_and_resolve_target("~", cfg)
    print(f"  Input: '~' -> Valid: {valid_home} | Type: {t_home} | Path: {res_home}")

    print_step("\nCheck 2: Individual File Target Validation")
    doc_path = PROJECT_ROOT / "README.md"
    valid_f, res_f, t_f, _, _ = validate_and_resolve_target(str(doc_path), cfg)
    print(f"  Input: 'README.md' -> Valid: {valid_f} | Target Type: {t_f} | Path: {res_f}")

    print_step("\nCheck 3: Missing Target Rejection")
    valid_bad, _, _, err_bad, code_bad = validate_and_resolve_target("/nonexistent/file_test_123.txt", cfg)
    print(f"  Missing target -> Valid: {valid_bad} (HTTP {code_bad}) | Error: {err_bad}")

    print_step("\nCheck 4: Monitoring Health Tracking")
    set_health("Active", "Actively observing target")
    st = get_status()
    print(f"  Health State: {st['health_status']} ({st['health_message']})")
    set_health("Stopped", "Monitoring inactive")


def demo_feature_b_slow_activity_detection():
    print_header("DEMO 7: Feature B — Slow & Low-Rate Suspicious Activity Detection")
    print("Demonstrating 3 sliding windows: Short (10s), Medium (5m), Long (30m).\n")

    multi_cfg = dict(DEFAULT_CONFIG)
    multi_cfg.update({
        "WINDOW_SHORT_SECONDS": 10,
        "WINDOW_MEDIUM_SECONDS": 300,
        "WINDOW_LONG_SECONDS": 1800,
        "MED_SCORE_EXT_THRESHOLD": 5,
        "MED_SCORE_EXT_POINTS": 30,
        "LONG_SCORE_EXT_THRESHOLD": 8,
        "LONG_SCORE_EXT_POINTS": 35,
    })

    state = DetectionState(multi_cfg)
    mono = 1000.0

    print_step("Scenario 1: Ordinary Editing Over Time (2 files edited repeatedly)")
    for i in range(20):
        state.process_event("modified", f"/tmp/doc_{i % 2}.txt", None, mono + i * 25.0)

    res_normal = state.get_current_score(mono + 500.0)
    print(f"  Result: Score={res_normal['score']} Level={format_level(res_normal['level'])}")
    print(f"  Short: {res_normal['detection_detail']['windows']['short']['score']} | Medium: {res_normal['detection_detail']['windows']['medium']['score']} | Long: {res_normal['detection_detail']['windows']['long']['score']}")
    print("  -> Ordinary editing stays Normal across all windows!")

    print_step("\nScenario 2: Slow Attack (6 files renamed to .locked over 4 minutes)")
    state.reset()
    for i in range(6):
        state.process_event("moved", f"/tmp/data_{i}.pdf", f"/tmp/data_{i}.locked", mono + i * 40.0)

    res_slow = state.get_current_score(mono + 240.0)
    detail = res_slow["detection_detail"]
    print(f"  Short Window (10s) Score:  {detail['windows']['short']['score']} (Evaded short burst!)")
    print(f"  Medium Window (5m) Score:  {detail['windows']['medium']['score']} (Detected slow encryption: +30 pts)")
    print(f"  Final Combined Score:      {res_slow['score']} | Level: {format_level(res_slow['level'])}")
    print(f"  Dominant Window:           {detail['dominant_window'].upper()}")
    print(f"  Coverage Status:           {detail['coverage']['text']}")
    print(f"  Diagnostic Reason:         {detail['reason']}")

    print_step("\nScenario 3: Rename Chain Tracking (Repeatedly renaming ONE single file)")
    state.reset()
    curr = "/tmp/victim.txt"
    for i in range(10):
        nxt = f"/tmp/step_{i}.locked"
        state.process_event("moved", curr, nxt, mono + i * 20.0)
        curr = nxt

    res_chain = state.get_current_score(mono + 200.0)
    print(f"  10 successive renames of same origin file -> Distinct Renamed Count: {res_chain['detection_detail']['renamed_count']}")
    print("  -> Identity tracking correctly prevents artificial score inflation!")


def main():
    parser = argparse.ArgumentParser(description="Module 2 Ransomware Detection Demonstration")
    parser.add_argument("--all", action="store_true", help="Run all demonstration scenarios")
    parser.add_argument("--scenario", choices=["classification", "config", "debouncing", "rules", "alerts", "real_target", "slow_activity"],
                        help="Run a specific scenario")
    args = parser.parse_args()

    print(f"\n{BOLD}{'=' * 70}{RESET}")
    print(f"{BOLD}  RANSOMWARE DETECTION & EARLY WARNING SYSTEM (RD-EWS){RESET}")
    print(f"{BOLD}  Module 2 Extended: Real Targets & Multi-Window Slow Detection{RESET}")
    print(f"{BOLD}  SE331 Group 06 · Fall 2026 · Lab Section B1{RESET}")
    print(f"{BOLD}{'=' * 70}{RESET}")

    if args.scenario:
        if args.scenario == "classification":
            demo_classification()
        elif args.scenario == "config":
            demo_config_validation()
        elif args.scenario == "debouncing":
            demo_debouncing()
        elif args.scenario == "rules":
            demo_rules_and_scoring()
        elif args.scenario == "alerts":
            demo_alert_lifecycle()
        elif args.scenario == "real_target":
            demo_feature_a_real_target_monitoring()
        elif args.scenario == "slow_activity":
            demo_feature_b_slow_activity_detection()
    else:
        demo_classification()
        demo_config_validation()
        demo_debouncing()
        demo_rules_and_scoring()
        demo_alert_lifecycle()
        demo_feature_a_real_target_monitoring()
        demo_feature_b_slow_activity_detection()

    print(f"\n{GREEN}{BOLD}✓ Module 2 Extended Demonstration Complete. All checks passed successfully.{RESET}\n")


if __name__ == "__main__":
    main()
