import time
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Any

class DetectionState:
    """Per-session detection state. All times use monotonic clock for expiry."""
    
    def __init__(self, config: Any):
        self._lock = threading.Lock()
        self.config = config
        self.reset()
    
    def _cfg(self, key: str, default: Any = None) -> Any:
        if isinstance(self.config, dict):
            return self.config.get(key, default)
        return getattr(self.config, key, default)
    
    def reset(self):
        with self._lock:
            self._window: list[dict] = []  # list of {mono_time, kind, path, destination}
            self._debounce: dict[str, float] = {}  # path -> last_mono_time
            self._last_alert_level: Optional[str] = None
            self._last_alert_mono: float = 0.0
    
    def _prune_window(self, now_mono: float):
        """Remove events older than the detection window."""
        window_seconds = self._cfg("DETECTION_WINDOW_SECONDS", 10)
        cutoff = now_mono - window_seconds
        self._window = [e for e in self._window if e["mono_time"] >= cutoff]
    
    def _prune_debounce(self, now_mono: float):
        debounce_seconds = self._cfg("DEBOUNCE_SECONDS", 1.0)
        expired = [p for p, t in self._debounce.items() if now_mono - t > debounce_seconds]
        for p in expired:
            del self._debounce[p]
    
    def process_event(self, kind: str, path: str, destination: Optional[str] = None, mono_time: Optional[float] = None) -> dict:
        """
        Process a raw event. Returns dict with score, level, alert (if any), and debounced flag.
        """
        if mono_time is None:
            mono_time = time.monotonic()
            
        with self._lock:
            self._prune_window(mono_time)
            self._prune_debounce(mono_time)
            
            debounce_seconds = self._cfg("DEBOUNCE_SECONDS", 1.0)
            
            # Debounce modifications for same path
            if kind == "modified":
                last = self._debounce.get(path)
                if last is not None and (mono_time - last) < debounce_seconds:
                    # Debounced: still compute current score but don't add duplicate
                    score, level = self._compute_score()
                    return {"score": score, "level": level, "alert": None, "debounced": True}
                self._debounce[path] = mono_time
            
            self._window.append({
                "mono_time": mono_time,
                "kind": kind,
                "path": path,
                "destination": destination,
            })
            
            score, level = self._compute_score()
            alert = self._check_alert(score, level, mono_time)
            
            return {"score": score, "level": level, "alert": alert, "debounced": False}
    
    def get_current_score(self, mono_time: Optional[float] = None) -> dict:
        """Get current score, pruning old events first."""
        if mono_time is None:
            mono_time = time.monotonic()
        with self._lock:
            self._prune_window(mono_time)
            score, level = self._compute_score()
            return {"score": score, "level": level}
    
    def _compute_score(self) -> tuple[int, str]:
        modified_paths = set()
        deleted_paths = set()
        moved_paths = set()
        ext_changes = set()
        total_ops = len(self._window)
        
        suspicious_exts = [ext.lower() for ext in self._cfg("SUSPICIOUS_EXTENSIONS", [])]
        
        for e in self._window:
            k = e["kind"]
            p = e["path"]
            if k == "modified":
                modified_paths.add(p)
            elif k == "deleted":
                deleted_paths.add(p)
            elif k == "moved":
                moved_paths.add(p)
                # Check extension change
                src_ext = Path(p).suffix.lower()
                dest = e.get("destination")
                dst_ext = Path(dest).suffix.lower() if dest else ""
                if src_ext != dst_ext and dst_ext in suspicious_exts:
                    ext_changes.add(p)
            elif k == "created":
                pass  # created counts toward total_ops
        
        score = 0
        if len(modified_paths) >= self._cfg("SCORE_MODIFIED_THRESHOLD", 20):
            score += self._cfg("SCORE_MODIFIED_POINTS", 25)
        if len(deleted_paths) >= self._cfg("SCORE_DELETED_THRESHOLD", 10):
            score += self._cfg("SCORE_DELETED_POINTS", 30)
        if len(moved_paths) >= self._cfg("SCORE_MOVED_THRESHOLD", 10):
            score += self._cfg("SCORE_MOVED_POINTS", 20)
        if len(ext_changes) >= self._cfg("SCORE_EXT_THRESHOLD", 5):
            score += self._cfg("SCORE_EXT_POINTS", 30)
        if total_ops >= self._cfg("SCORE_TOTAL_THRESHOLD", 40):
            score += self._cfg("SCORE_TOTAL_POINTS", 15)
        
        score = min(score, 100)
        level = self._score_to_level(score)
        return score, level
    
    def _score_to_level(self, score: int) -> str:
        normal_max = self._cfg("LEVEL_NORMAL_MAX", 29)
        suspicious_max = self._cfg("LEVEL_SUSPICIOUS_MAX", 59)
        if score <= normal_max:
            return "Normal"
        elif score <= suspicious_max:
            return "Suspicious"
        else:
            return "High Risk"
    
    def _check_alert(self, score: int, level: str, mono_time: float) -> Optional[dict]:
        if level == "Normal":
            # Allow resetting alert state so a future rise can trigger again
            if self._last_alert_level is not None:
                self._last_alert_level = None
                self._last_alert_mono = 0.0
            return None
        
        # Escalation: always allow Suspicious -> High Risk immediately
        escalating = (
            self._last_alert_level == "Suspicious" and level == "High Risk"
        )
        
        # De-escalation (High Risk -> Suspicious): do not re-alert
        if self._last_alert_level == "High Risk" and level == "Suspicious":
            return None
        
        cooldown = self._cfg("ALERT_COOLDOWN_SECONDS", 30)
        in_cooldown = (
            self._last_alert_level == level and
            (mono_time - self._last_alert_mono) < cooldown
        )
        
        if in_cooldown and not escalating:
            return None
        
        self._last_alert_level = level
        self._last_alert_mono = mono_time
        return {"score": score, "level": level}
    
    def build_reason(self) -> str:
        """Build human-readable reason string from current window."""
        with self._lock:
            modified_paths = set()
            deleted_paths = set()
            moved_paths = set()
            ext_changes = set()
            
            suspicious_exts = [ext.lower() for ext in self._cfg("SUSPICIOUS_EXTENSIONS", [])]
            
            for e in self._window:
                k = e["kind"]
                p = e["path"]
                if k == "modified":
                    modified_paths.add(p)
                elif k == "deleted":
                    deleted_paths.add(p)
                elif k == "moved":
                    moved_paths.add(p)
                    src_ext = Path(p).suffix.lower()
                    dest = e.get("destination")
                    dst_ext = Path(dest).suffix.lower() if dest else ""
                    if src_ext != dst_ext and dst_ext in suspicious_exts:
                        ext_changes.add(p)
            
            parts = []
            if modified_paths:
                parts.append(f"{len(modified_paths)} file(s) modified")
            if deleted_paths:
                parts.append(f"{len(deleted_paths)} file(s) deleted")
            if moved_paths:
                parts.append(f"{len(moved_paths)} file(s) moved/renamed")
            if ext_changes:
                parts.append(f"{len(ext_changes)} suspicious extension change(s)")
            
            window = self._cfg("DETECTION_WINDOW_SECONDS", 10)
            if parts:
                return f"Detected: {', '.join(parts)} within {window} seconds."
            return f"Suspicious activity detected within {window} seconds."
