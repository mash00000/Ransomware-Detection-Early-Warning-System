#!/usr/bin/env python3
"""
Safe activity simulator for Ransomware Detection & Early Warning System.
Creates and operates exclusively on synthetic files in a dedicated demo directory.
Never encrypts content. Never executes malware. Never touches real user files.
"""

import argparse
import json
import os
import sys
import time
import uuid
from pathlib import Path

DEMO_ROOT = Path.home() / "Desktop" / "try" / "demo_monitor"
SUSPICIOUS_EXTENSIONS = [".locked", ".encrypted", ".enc"]

def create_run_dir() -> Path:
    run_id = uuid.uuid4().hex[:8]
    run_dir = DEMO_ROOT / f"sim_run_{run_id}"
    run_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = run_dir / ".sim_manifest.json"
    manifest = {"run_id": run_id, "run_dir": str(run_dir), "files": []}
    manifest_path.write_text(json.dumps(manifest, indent=2))
    return run_dir

def create_file(path: Path, content: str = ""):
    path.write_text(content or f"Demo file created by simulator at {time.time()}\n")

def scenario_normal(run_dir: Path):
    print("\n=== SCENARIO 1: Normal Activity ===")
    print("Creating and modifying a few demo files gradually.")
    print("Expected result: Score stays in Normal range (0-29). No alerts.")
    print("-" * 50)
    
    for i in range(3):
        p = run_dir / f"document_{i}.txt"
        create_file(p, f"Normal document {i}\n")
        print(f"  Created: {p.name}")
        time.sleep(1.5)
        p.write_text(f"Modified document {i}\n")
        print(f"  Modified: {p.name}")
        time.sleep(1.5)
    
    print("\nNormal scenario complete. Check dashboard - score should be Normal.")

def scenario_suspicious(run_dir: Path):
    print("\n=== SCENARIO 2: Suspicious Activity ===")
    print("Creating files and renaming several to suspicious extensions.")
    print("Expected result: Score reaches Suspicious (30-59). Alert generated.")
    print("-" * 50)
    
    files = []
    for i in range(8):
        p = run_dir / f"work_file_{i}.docx"
        create_file(p)
        files.append(p)
        print(f"  Created: {p.name}")
    
    time.sleep(0.5)
    
    for i, p in enumerate(files[:6]):
        new_name = p.with_suffix(".locked")
        try:
            p.rename(new_name)
            print(f"  Renamed: {p.name} → {new_name.name}")
            time.sleep(0.1)
        except Exception as e:
            print(f"  Warning: {e}")
    
    print("\nSuspicious scenario complete. Check dashboard for alerts.")

def scenario_high_risk(run_dir: Path):
    print("\n=== SCENARIO 3: High Risk Activity ===")
    print("Burst of modifications, renames, and deletions.")
    print("Expected result: Score reaches High Risk (60-100). Alert generated.")
    print("-" * 50)
    
    # Create many files
    files = []
    for i in range(50):
        p = run_dir / f"target_file_{i}.txt"
        create_file(p, f"File {i} content\n")
        files.append(p)
    print(f"  Created {len(files)} files")
    time.sleep(0.5)
    
    # Burst modify many
    for p in files[:25]:
        try:
            p.write_text(f"Modified content {time.time()}\n")
        except Exception:
            pass
    print(f"  Modified 25 files rapidly")
    
    # Rename many to suspicious extension
    for p in files[25:35]:
        try:
            p.rename(p.with_suffix(".encrypted"))
        except Exception:
            pass
    print(f"  Renamed 10 files to .encrypted")
    
    # Delete many
    for p in files[35:50]:
        try:
            if p.exists():
                p.unlink()
        except Exception:
            pass
    print(f"  Deleted 15 files")
    
    print("\nHigh Risk scenario complete. Check dashboard for High Risk alert.")

def cleanup(run_dir: Path):
    print(f"\nCleaning up: {run_dir}")
    if not run_dir.exists():
        print("Directory not found, nothing to clean.")
        return
    # Verify it is strictly under DEMO_ROOT
    try:
        run_dir.resolve().relative_to(DEMO_ROOT.resolve())
    except ValueError:
        print("ERROR: Run directory is outside demo root. Refusing to delete.")
        sys.exit(1)
    
    for f in run_dir.rglob("*"):
        if f.is_file():
            f.unlink()
    for d in sorted(run_dir.rglob("*"), reverse=True):
        if d.is_dir():
            d.rmdir()
    run_dir.rmdir()
    print("Cleanup complete.")

def main():
    parser = argparse.ArgumentParser(description="Safe activity simulator")
    parser.add_argument("scenario", choices=["normal", "suspicious", "high_risk", "all", "cleanup"],
                       help="Scenario to run")
    parser.add_argument("--run-dir", help="Specific run dir for cleanup")
    args = parser.parse_args()
    
    if args.scenario == "cleanup":
        if args.run_dir:
            cleanup(Path(args.run_dir))
        else:
            # Clean all sim_run_* dirs
            if DEMO_ROOT.exists():
                for d in DEMO_ROOT.glob("sim_run_*"):
                    if d.is_dir():
                        cleanup(d)
            print("All simulator directories cleaned.")
        return
    
    print(f"\n{'='*60}")
    print("Ransomware Detection & Early Warning System - Simulator")
    print(f"{'='*60}")
    print(f"Demo root: {DEMO_ROOT}")
    print("SAFETY NOTICE: This simulator only creates/modifies/deletes")
    print("synthetic files in the demo directory. It never reads or")
    print("encrypts real files, never executes malware, and never")
    print("touches files outside its run directory.")
    print(f"{'='*60}\n")
    
    print("NOTE: Start monitoring the demo folder in the dashboard FIRST.")
    print(f"Monitor this folder: {DEMO_ROOT}")
    print("\nNote: Filesystem notifications may be coalesced by the OS.")
    print("Not every file operation is guaranteed to produce exactly one event.")
    
    DEMO_ROOT.mkdir(parents=True, exist_ok=True)
    run_dir = create_run_dir()
    print(f"\nCreated run directory: {run_dir}")
    
    if args.scenario == "normal":
        scenario_normal(run_dir)
    elif args.scenario == "suspicious":
        scenario_suspicious(run_dir)
    elif args.scenario == "high_risk":
        scenario_high_risk(run_dir)
    elif args.scenario == "all":
        scenario_normal(run_dir)
        time.sleep(2)
        scenario_suspicious(run_dir)
        time.sleep(2)
        scenario_high_risk(run_dir)
    
    print(f"\nRun directory: {run_dir}")
    print(f"To clean up: python scripts/simulate_activity.py cleanup --run-dir {run_dir}")

if __name__ == "__main__":
    main()
