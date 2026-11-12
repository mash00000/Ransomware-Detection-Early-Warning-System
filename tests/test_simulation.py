import json
import pytest
from pathlib import Path
import scripts.simulate_activity as sim

def test_simulator_manifest_and_run_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(sim, "DEMO_ROOT", tmp_path)
    
    run_dir = sim.create_run_dir()
    assert run_dir.exists()
    assert run_dir.is_dir()
    
    manifest_path = run_dir / ".sim_manifest.json"
    assert manifest_path.exists()
    data = json.loads(manifest_path.read_text())
    assert "run_id" in data
    assert data["run_dir"] == str(run_dir)

def test_simulator_normal_scenario(tmp_path, monkeypatch):
    monkeypatch.setattr(sim, "DEMO_ROOT", tmp_path)
    # Patch sleep to keep tests fast
    monkeypatch.setattr(sim.time, "sleep", lambda s: None)
    
    run_dir = sim.create_run_dir()
    sim.scenario_normal(run_dir)
    
    # Check that 3 files were created and modified
    files = list(run_dir.glob("document_*.txt"))
    assert len(files) == 3
    for f in files:
        assert "Modified document" in f.read_text()

def test_simulator_suspicious_scenario(tmp_path, monkeypatch):
    monkeypatch.setattr(sim, "DEMO_ROOT", tmp_path)
    monkeypatch.setattr(sim.time, "sleep", lambda s: None)
    
    run_dir = sim.create_run_dir()
    sim.scenario_suspicious(run_dir)
    
    locked_files = list(run_dir.glob("*.locked"))
    assert len(locked_files) == 6

def test_simulator_high_risk_scenario(tmp_path, monkeypatch):
    monkeypatch.setattr(sim, "DEMO_ROOT", tmp_path)
    monkeypatch.setattr(sim.time, "sleep", lambda s: None)
    
    run_dir = sim.create_run_dir()
    sim.scenario_high_risk(run_dir)
    
    encrypted_files = list(run_dir.glob("*.encrypted"))
    assert len(encrypted_files) == 10
    
    # Check deletions: original 50 files created, 15 deleted, 10 renamed
    remaining = [f for f in run_dir.glob("*.txt") if f.is_file()]
    assert len(remaining) == 25

def test_simulator_containment_refuses_outside_root(tmp_path, monkeypatch):
    monkeypatch.setattr(sim, "DEMO_ROOT", tmp_path / "safe_demo")
    (tmp_path / "safe_demo").mkdir()
    
    outside_dir = tmp_path / "outside_danger"
    outside_dir.mkdir()
    
    # Attempting to clean up outside_dir must raise SystemExit(1)
    with pytest.raises(SystemExit) as exc:
        sim.cleanup(outside_dir)
    assert exc.value.code == 1
    assert outside_dir.exists()  # Did not delete outside dir

def test_simulator_cleanup(tmp_path, monkeypatch):
    monkeypatch.setattr(sim, "DEMO_ROOT", tmp_path)
    monkeypatch.setattr(sim.time, "sleep", lambda s: None)
    
    run_dir = sim.create_run_dir()
    sim.scenario_normal(run_dir)
    assert run_dir.exists()
    
    sim.cleanup(run_dir)
    assert not run_dir.exists()
