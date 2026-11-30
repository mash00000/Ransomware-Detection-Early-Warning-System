#!/usr/bin/env python3
"""
Safe activity simulator for Ransomware Detection & Early Warning System.
Creates and operates exclusively on synthetic files in the selected demo directory.
Never encrypts content. Never executes malware. Never touches real user files.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_ROOT = Path.home() / "Desktop" / "try" / "demo_monitor"
SUSPICIOUS_EXTENSIONS = [".locked", ".encrypted", ".enc"]


def create_run_dir(target_root: Path | None = None) -> Path:
    root = (target_root or DEMO_ROOT).resolve()
    run_id = uuid.uuid4().hex[:8]
    run_dir = root / f"sim_run_{run_id}"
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
            print(f"  Renamed: {p.name} -> {new_name.name}")
            time.sleep(0.1)
        except Exception as e:
            print(f"  Warning: {e}")

    print("\nSuspicious scenario complete. Check dashboard for alerts.")


def scenario_high_risk(run_dir: Path):
    print("\n=== SCENARIO 3: High Risk Activity ===")
    print("Burst of modifications, renames, and deletions.")
    print("Expected result: Score reaches High Risk (60-100). Alert generated.")
    print("-" * 50)

    files = []
    for i in range(50):
        p = run_dir / f"target_file_{i}.txt"
        create_file(p, f"File {i} content\n")
        files.append(p)
    print(f"  Created {len(files)} files")
    time.sleep(0.5)

    for p in files[:25]:
        try:
            p.write_text(f"Modified content {time.time()}\n")
        except Exception:
            pass
    print("  Modified 25 files rapidly")

    for p in files[25:35]:
        try:
            p.rename(p.with_suffix(".encrypted"))
        except Exception:
            pass
    print("  Renamed 10 files to .encrypted")

    for p in files[35:50]:
        try:
            if p.exists():
                p.unlink()
        except Exception:
            pass
    print("  Deleted 15 files")

    print("\nHigh Risk scenario complete. Check dashboard for High Risk alert.")


def cleanup(run_dir: Path, target_root: Path | None = None):
    print(f"\nCleaning up: {run_dir}")
    if not run_dir.exists():
        print("Directory not found, nothing to clean.")
        return
    root = (target_root or DEMO_ROOT).resolve()
    try:
        run_dir.resolve().relative_to(root)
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


def resolve_target_path(raw_target: str | None) -> Path:
    raw = raw_target or str(DEMO_ROOT)
    return Path(os.path.expanduser(raw)).resolve()


def _load_backend_and_token(backend_url_arg: str | None) -> tuple[str, str]:
    url = backend_url_arg
    if not url:
        cfg_file = PROJECT_ROOT / "instance" / ".helper_config.json"
        if cfg_file.exists():
            try:
                url = json.loads(cfg_file.read_text(encoding="utf-8")).get("backend_url")
            except Exception:
                url = None
    if not url:
        port = os.environ.get("PORT", "5050")
        url = f"http://127.0.0.1:{port}"

    tok = os.environ.get("RD_HELPER_TOKEN", "").strip()
    if not tok:
        tok_file = PROJECT_ROOT / "instance" / ".helper_token"
        if tok_file.exists():
            tok = tok_file.read_text(encoding="utf-8").strip()
    return url.rstrip("/"), tok


def fetch_monitoring_scope(backend_url: str, token: str) -> tuple[dict | None, str | None]:
    """Query the local Flask backend for active monitoring state and canonical target."""
    req = urllib.request.Request(
        f"{backend_url}/api/helper/monitoring-scope",
        headers={"Authorization": f"Bearer {token}"} if token else {},
    )
    try:
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            return json.loads(resp.read().decode("utf-8")), None
    except urllib.error.HTTPError as e:
        return None, f"Backend returned HTTP {e.code} checking monitoring scope"
    except Exception as e:
        return None, f"Cannot reach local RD-EWS server at {backend_url} ({e})"


def verify_target_matches_scope(target_path: Path, scope: dict) -> tuple[bool, str]:
    """
    Verify monitoring is active and target_path matches / falls under active target.
    Handles ~, spaces, and symlinks consistently via Path.resolve().
    """
    if not scope or not scope.get("is_active"):
        return (
            False,
            "Monitoring is currently STOPPED. Start monitoring on your target folder first before running a simulator burst.",
        )

    active_raw = scope.get("target_path")
    target_type = scope.get("target_type", "folder")
    if not active_raw:
        return False, "Active monitoring target path is unavailable."

    active_resolved = Path(os.path.expanduser(active_raw)).resolve()
    sim_resolved = target_path.resolve()

    if target_type == "file":
        return (
            False,
            f"Active target is an individual file ({active_resolved}), not folder '{sim_resolved}'. "
            "Refusing directory burst scenario without requesting Touch ID.",
        )

    if not sim_resolved.is_relative_to(active_resolved):
        return (
            False,
            f"Target scope mismatch: monitoring is active on '{active_resolved}', "
            f"not '{sim_resolved}'. Refusing burst scenario without requesting Touch ID or modifying files.",
        )

    return True, "ok"


def record_bulk_auth_result(backend_url: str, token: str, payload: dict):
    """Record Touch ID pre-operation verification outcome & timestamp to backend history."""
    if not token:
        return
    req = urllib.request.Request(
        f"{backend_url}/api/helper/bulk-operation-auth",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=4.0):
            pass
    except Exception:
        pass


def run_bulk_preflight(
    scenario: str,
    target_path: Path,
    backend_url: str,
    token: str,
) -> tuple[bool, str]:
    """
    Preflight check for bulk simulator scenarios (suspicious, high_risk, all, cleanup):
    1. Ensure monitoring is active and target matches active session target.
       If stopped or mismatched, REFUSE cleanly WITHOUT requesting Touch ID.
    2. If active and scoped cleanly, require Touch ID BEFORE modifying/deleting/renaming any files.
    3. Record the result and timestamp cleanly.
    """
    scope, err = fetch_monitoring_scope(backend_url, token)
    if err:
        return False, f"{err}. Refusing '{scenario}' without requesting Touch ID or touching files."

    ok_scope, scope_msg = verify_target_matches_scope(target_path, scope)
    if not ok_scope:
        return False, scope_msg

    sys.path.insert(0, str(PROJECT_ROOT))
    from app.services.notifications import request_touch_id

    op_label = f"simulator '{scenario}' on {target_path.name}"
    print(f"\n[Touch ID Required] Authenticating before bulk operation: {op_label}...")
    res = request_touch_id(f"Authorize RD-EWS bulk operation: {op_label}")
    ts_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    record_bulk_auth_result(
        backend_url,
        token,
        {
            "timestamp": ts_iso,
            "session_id": scope.get("session_id"),
            "operation": f"simulator:{scenario}",
            "target_path": str(target_path),
            "success": bool(res.get("success", False)),
            "status": res.get("status", "failed"),
            "method": "touch_id",
            "detail": res.get("reason", ""),
        },
    )

    if not res.get("success"):
        return (
            False,
            f"Touch ID authentication did NOT succeed ({res.get('status')}): {res.get('reason')}. "
            "Operation aborted; no files were modified, renamed, or deleted.",
        )

    print(f"Touch ID verified ({res.get('biometry', 'device_owner')}). Proceeding with {op_label}.")
    return True, "ok"


def main():
    parser = argparse.ArgumentParser(description="Safe activity simulator")
    parser.add_argument(
        "scenario",
        choices=["normal", "suspicious", "high_risk", "all", "cleanup"],
        help="Scenario to run",
    )
    parser.add_argument("--run-dir", help="Specific run dir for cleanup")
    parser.add_argument(
        "--target",
        help=f"Target demo directory to run inside (default: {DEMO_ROOT})",
    )
    parser.add_argument(
        "--backend-url",
        help="Local RD-EWS backend URL (default: from instance/.helper_config.json or http://127.0.0.1:5050)",
    )
    args = parser.parse_args()

    target_root = resolve_target_path(args.target)
    backend_url, token = _load_backend_and_token(args.backend_url)

    if args.scenario in ("suspicious", "high_risk", "all", "cleanup"):
        ok, msg = run_bulk_preflight(args.scenario, target_root, backend_url, token)
        if not ok:
            print(f"\n[REFUSED] {msg}")
            sys.exit(1)

    if args.scenario == "cleanup":
        if args.run_dir:
            cleanup(Path(os.path.expanduser(args.run_dir)), target_root=target_root)
        else:
            if target_root.exists():
                for d in target_root.glob("sim_run_*"):
                    if d.is_dir():
                        cleanup(d, target_root=target_root)
            print("All simulator directories cleaned.")
        return

    print(f"\n{'='*60}")
    print("Ransomware Detection & Early Warning System - Simulator")
    print(f"{'='*60}")
    print(f"Target root: {target_root}")
    print("SAFETY NOTICE: This simulator only creates/modifies/deletes")
    print("synthetic files in the demo directory. It never reads or")
    print("encrypts real files, never executes malware, and never")
    print("touches files outside its run directory.")
    print(f"{'='*60}\n")

    target_root.mkdir(parents=True, exist_ok=True)
    run_dir = create_run_dir(target_root=target_root)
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
    print(f"To clean up: python scripts/simulate_activity.py cleanup --target \"{target_root}\" --run-dir \"{run_dir}\"")


if __name__ == "__main__":
    main()
