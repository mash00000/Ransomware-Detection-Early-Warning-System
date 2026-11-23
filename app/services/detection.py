import time
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Any, List, Dict, Set


class ScoreResult:
    """
    Result of score computation.
    Supports 3-tuple unpacking `score, level, detail = _compute_score()`
    and 2-tuple unpacking `score, level = _compute_score()` for backward compatibility.
    """
    def __init__(self, score: int, level: str, detail: dict):
        self.score = score
        self.level = level
        self.detail = detail

    def __iter__(self):
        try:
            import inspect, dis
            frame = inspect.currentframe().f_back
            instructions = list(dis.get_instructions(frame.f_code))
            for instr in instructions:
                if instr.offset >= frame.f_lasti:
                    if instr.opname == "UNPACK_SEQUENCE":
                        if instr.argval == 2:
                            return iter((self.score, self.level))
                        elif instr.argval == 3:
                            return iter((self.score, self.level, self.detail))
                    break
        except Exception:
            pass
        return iter((self.score, self.level, self.detail))

    def __getitem__(self, idx):
        return (self.score, self.level, self.detail)[idx]

    def __len__(self):
        return 3

    def __repr__(self):
        return f"({self.score}, {self.level!r}, {self.detail!r})"

    def __eq__(self, other):
        if isinstance(other, (tuple, list)):
            if len(other) == 2:
                return (self.score, self.level) == tuple(other)
            elif len(other) == 3:
                return (self.score, self.level, self.detail) == tuple(other)
        return False


class DetectionState:
    """
    Multi-window sliding detection engine.
    Supports:
    - Short window (10s): Rapid bursts
    - Medium window (5m / 300s): Sustained low-rate suspicious activity
    - Long window (30m / 1800s): Slow stealth activity
    - Rename chain & identity tracking
    - Bounded memory with degraded detection status
    - Monotonic clock for live windows; UTC for persisted events
    """
    def __init__(self, config: Any):
        self._lock = threading.Lock()
        self.config = config
        self._session_start_mono: float = time.monotonic()
        self._last_event_mono: float = 0.0
        self.reset()

    def _cfg(self, key: str, default: Any = None) -> Any:
        if isinstance(self.config, dict):
            return self.config.get(key, default)
        return getattr(self.config, key, default)

    @property
    def window_short_seconds(self) -> int:
        return self._cfg("WINDOW_SHORT_SECONDS", self._cfg("DETECTION_WINDOW_SECONDS", 10))

    @property
    def window_medium_seconds(self) -> Optional[int]:
        return self._cfg("WINDOW_MEDIUM_SECONDS", None)

    @property
    def window_long_seconds(self) -> Optional[int]:
        return self._cfg("WINDOW_LONG_SECONDS", None)

    def reset(self):
        """Reset runtime detection state for a new session or target."""
        with self._lock:
            self._window: List[dict] = []
            self._debounce: Dict[str, float] = {}
            self._rename_origins: Dict[str, str] = {}
            self._last_alert_level: Optional[str] = None
            self._last_alert_mono: float = 0.0
            self._session_start_mono = time.monotonic()
            self._last_event_mono = 0.0
            self._is_degraded: bool = False
            self._degraded_reason: str = ""

    def _prune_window(self, now_mono: float):
        """Prune events older than the longest sliding window and bound memory."""
        longest = self.window_short_seconds
        if self.window_medium_seconds:
            longest = max(longest, self.window_medium_seconds)
        if self.window_long_seconds:
            longest = max(longest, self.window_long_seconds)

        cutoff = now_mono - longest
        self._window = [e for e in self._window if e["mono_time"] >= cutoff]

        # Bound memory
        max_events = self._cfg("MAX_WINDOW_EVENTS", 10000)
        if len(self._window) > max_events:
            self._is_degraded = True
            self._degraded_reason = f"Window capacity reached ({max_events} events); older events truncated"
            self._window = self._window[-max_events:]

        # Prune rename origins
        active_paths = set()
        for e in self._window:
            active_paths.add(e["path"])
            if e.get("destination"):
                active_paths.add(e["destination"])

        self._rename_origins = {
            k: v for k, v in self._rename_origins.items()
            if k in active_paths or v in active_paths
        }

        max_chains = self._cfg("MAX_RENAME_CHAINS", 5000)
        if len(self._rename_origins) > max_chains:
            keys = list(self._rename_origins.keys())[:len(self._rename_origins) - max_chains]
            for k in keys:
                self._rename_origins.pop(k, None)

    def _prune_debounce(self, now_mono: float):
        debounce_seconds = self._cfg("DEBOUNCE_SECONDS", 1.0)
        expired = [p for p, t in self._debounce.items() if now_mono - t > debounce_seconds]
        for p in expired:
            del self._debounce[p]

    def _get_rename_root(self, path: str) -> str:
        """Trace rename chain back to the original source path."""
        visited = set()
        curr = path
        while curr in self._rename_origins and curr not in visited:
            visited.add(curr)
            curr = self._rename_origins[curr]
        return curr

    def process_event(self, kind: str, path: str, destination: Optional[str] = None,
                      mono_time: Optional[float] = None) -> dict:
        """
        Process a raw filesystem event.
        Tracks rename chains and debounces modifications for scoring.
        Returns dict with score, level, alert (if any), debounced, and detection_detail.
        """
        if mono_time is None:
            mono_time = time.monotonic()

        with self._lock:
            self._last_event_mono = mono_time
            self._prune_window(mono_time)
            self._prune_debounce(mono_time)

            debounce_seconds = self._cfg("DEBOUNCE_SECONDS", 1.0)

            # Debounce modifications for same path (scoring only - raw event stored in DB)
            if kind == "modified":
                last = self._debounce.get(path)
                if last is not None and (mono_time - last) < debounce_seconds:
                    score, level, detail = self._compute_multi_window_score(mono_time)
                    return {
                        "score": score,
                        "level": level,
                        "alert": None,
                        "debounced": True,
                        "detection_detail": detail
                    }
                self._debounce[path] = mono_time

            # Track rename chains for moved events
            if kind == "moved" and destination:
                try:
                    src_name = Path(path).name
                    dst_name = Path(destination).name
                    if src_name != dst_name:
                        # Genuine filename change: map destination to original identity
                        root_src = self._get_rename_root(path)
                        self._rename_origins[destination] = root_src
                except Exception:
                    pass

            self._window.append({
                "mono_time": mono_time,
                "kind": kind,
                "path": path,
                "destination": destination,
            })

            score, level, detail = self._compute_multi_window_score(mono_time)
            alert = self._check_alert(score, level, mono_time)

            return {
                "score": score,
                "level": level,
                "alert": alert,
                "debounced": False,
                "detection_detail": detail
            }

    def get_current_score(self, mono_time: Optional[float] = None) -> dict:
        """
        Get current score and detection details, continuously evaluating
        idle decay across short, medium, and long sliding windows.
        """
        if mono_time is None:
            mono_time = time.monotonic()
        with self._lock:
            self._prune_window(mono_time)
            score, level, detail = self._compute_multi_window_score(mono_time)
            return {
                "score": score,
                "level": level,
                "detection_detail": detail
            }

    def _analyze_window_for_duration(self, window_seconds: int, now_mono: float) -> dict:
        """
        Analyze events within [now_mono - window_seconds, now_mono].
        Correlates rename chains so repeatedly renaming one file does not inflate distinct counts.
        """
        cutoff = now_mono - window_seconds
        suspicious_exts = {ext.lower() for ext in self._cfg("SUSPICIOUS_EXTENSIONS", [])}

        modified_paths: Set[str] = set()
        deleted_paths: Set[str] = set()
        renamed_origins: Set[str] = set()
        ext_changed_origins: Set[str] = set()
        suspicious_ext_origins: Set[str] = set()
        representative_paths: List[str] = []
        total_accepted_ops = 0

        for e in self._window:
            if e["mono_time"] < cutoff:
                continue

            k = e["kind"]
            p = e["path"]
            dest = e.get("destination")
            total_accepted_ops += 1

            if len(representative_paths) < 5 and p not in representative_paths:
                representative_paths.append(p)

            if k == "modified":
                modified_paths.add(p)
            elif k == "deleted":
                deleted_paths.add(p)
            elif k == "moved":
                if dest:
                    try:
                        src_name = Path(p).name
                        dst_name = Path(dest).name
                        if src_name != dst_name:
                            # Genuine filename change
                            root_id = self._get_rename_root(p)
                            renamed_origins.add(root_id)

                            src_ext = Path(p).suffix.lower()
                            dst_ext = Path(dest).suffix.lower()

                            if src_ext != dst_ext:
                                ext_changed_origins.add(root_id)
                                if dst_ext in suspicious_exts:
                                    suspicious_ext_origins.add(root_id)
                            else:
                                # Check appended suspicious extension: e.g. report.pdf -> report.pdf.locked
                                for sus_ext in suspicious_exts:
                                    if dst_name.lower().endswith(sus_ext):
                                        ext_changed_origins.add(root_id)
                                        suspicious_ext_origins.add(root_id)
                                        break
                    except Exception:
                        pass

        return {
            "window_seconds": window_seconds,
            "modified_paths": modified_paths,
            "deleted_paths": deleted_paths,
            "moved_paths": renamed_origins,
            "actual_renames": renamed_origins,
            "ext_changed_paths": ext_changed_origins,
            "suspicious_ext_paths": suspicious_ext_origins,
            "total_accepted_ops": total_accepted_ops,
            "representative_paths": representative_paths,
        }

    def _compute_score_for_analysis(self, analysis: dict, window_type: str) -> dict:
        """
        Evaluate configured rules for a specific window duration.
        """
        w_sec = analysis["window_seconds"]
        mod_count = len(analysis["modified_paths"])
        del_count = len(analysis["deleted_paths"])
        ren_count = len(analysis["moved_paths"])
        sus_count = len(analysis["suspicious_ext_paths"])
        total_ops = analysis["total_accepted_ops"]

        score = 0
        triggered_rules = []
        points_breakdown = []

        if window_type == "short":
            # Short Window Burst Rules
            mod_th = self._cfg("SCORE_MODIFIED_THRESHOLD", 20)
            mod_pts = self._cfg("SCORE_MODIFIED_POINTS", 25)
            if mod_count >= mod_th:
                score += mod_pts
                triggered_rules.append(f"modification_burst (>={mod_th} files in {w_sec}s)")
                points_breakdown.append({"rule": "modification_burst", "points": mod_pts, "count": mod_count, "threshold": mod_th})

            del_th = self._cfg("SCORE_DELETED_THRESHOLD", 10)
            del_pts = self._cfg("SCORE_DELETED_POINTS", 30)
            if del_count >= del_th:
                score += del_pts
                triggered_rules.append(f"mass_deletion (>={del_th} files in {w_sec}s)")
                points_breakdown.append({"rule": "mass_deletion", "points": del_pts, "count": del_count, "threshold": del_th})

            ren_th = self._cfg("SCORE_MOVED_THRESHOLD", 10)
            ren_pts = self._cfg("SCORE_MOVED_POINTS", 20)
            if ren_count >= ren_th:
                score += ren_pts
                triggered_rules.append(f"rename_burst (>={ren_th} renames in {w_sec}s)")
                points_breakdown.append({"rule": "rename_burst", "points": ren_pts, "count": ren_count, "threshold": ren_th})

            ext_th = self._cfg("SCORE_EXT_THRESHOLD", 5)
            ext_pts = self._cfg("SCORE_EXT_POINTS", 30)
            if sus_count >= ext_th:
                score += ext_pts
                triggered_rules.append(f"suspicious_extension (>={ext_th} suspicious exts in {w_sec}s)")
                points_breakdown.append({"rule": "suspicious_extension", "points": ext_pts, "count": sus_count, "threshold": ext_th})

            tot_th = self._cfg("SCORE_TOTAL_THRESHOLD", 40)
            tot_pts = self._cfg("SCORE_TOTAL_POINTS", 15)
            if total_ops >= tot_th:
                score += tot_pts
                triggered_rules.append(f"high_volume (>={tot_th} ops in {w_sec}s)")
                points_breakdown.append({"rule": "high_volume", "points": tot_pts, "count": total_ops, "threshold": tot_th})

        elif window_type == "medium":
            # Medium Window (5m) Sustained / Low-Rate Suspicious Rules
            m_ext_th = self._cfg("MED_SCORE_EXT_THRESHOLD", 5)
            m_ext_pts = self._cfg("MED_SCORE_EXT_POINTS", 30)
            if sus_count >= m_ext_th:
                score += m_ext_pts
                triggered_rules.append(f"med_suspicious_extension (>={m_ext_th} suspicious exts in {w_sec // 60}m)")
                points_breakdown.append({"rule": "med_suspicious_extension", "points": m_ext_pts, "count": sus_count, "threshold": m_ext_th})

            # Multi-signal correlation: modifications + deletions or renames
            m_corr_mod = self._cfg("MED_SCORE_CORRELATED_MOD_THRESHOLD", 15)
            m_corr_pts = self._cfg("MED_SCORE_CORRELATED_POINTS", 30)
            if mod_count >= m_corr_mod and (del_count >= 3 or ren_count >= 3 or sus_count >= 1):
                score += m_corr_pts
                triggered_rules.append(f"med_correlated_spread (>={m_corr_mod} modified + correlated changes in {w_sec // 60}m)")
                points_breakdown.append({"rule": "med_correlated_spread", "points": m_corr_pts, "count": mod_count, "threshold": m_corr_mod})

            m_del_th = self._cfg("MED_SCORE_MASS_DELETION_THRESHOLD", 15)
            m_del_pts = self._cfg("MED_SCORE_MASS_DELETION_POINTS", 30)
            if del_count >= m_del_th:
                score += m_del_pts
                triggered_rules.append(f"med_mass_deletion (>={m_del_th} deletions in {w_sec // 60}m)")
                points_breakdown.append({"rule": "med_mass_deletion", "points": m_del_pts, "count": del_count, "threshold": m_del_th})

            m_high_th = self._cfg("MED_SCORE_HIGH_RISK_EXT_THRESHOLD", 10)
            m_high_pts = self._cfg("MED_SCORE_HIGH_RISK_POINTS", 60)
            if sus_count >= m_high_th:
                score += m_high_pts
                triggered_rules.append(f"med_high_risk_ext (>={m_high_th} suspicious exts in {w_sec // 60}m)")
                points_breakdown.append({"rule": "med_high_risk_ext", "points": m_high_pts, "count": sus_count, "threshold": m_high_th})

        elif window_type == "long":
            # Long Window (30m) Slow Stealth Attack Rules
            l_ext_th = self._cfg("LONG_SCORE_EXT_THRESHOLD", 8)
            l_ext_pts = self._cfg("LONG_SCORE_EXT_POINTS", 35)
            if sus_count >= l_ext_th:
                score += l_ext_pts
                triggered_rules.append(f"long_suspicious_extension (>={l_ext_th} suspicious exts in {w_sec // 60}m)")
                points_breakdown.append({"rule": "long_suspicious_extension", "points": l_ext_pts, "count": sus_count, "threshold": l_ext_th})

            l_mod = self._cfg("LONG_SCORE_SUSTAINED_MOD_EXT_MOD", 25)
            l_sus = self._cfg("LONG_SCORE_SUSTAINED_MOD_EXT_EXT", 5)
            l_mod_pts = self._cfg("LONG_SCORE_SUSTAINED_MOD_EXT_POINTS", 60)
            if mod_count >= l_mod and sus_count >= l_sus:
                score += l_mod_pts
                triggered_rules.append(f"long_sustained_encryption (>={l_mod} modified + >={l_sus} suspicious exts in {w_sec // 60}m)")
                points_breakdown.append({"rule": "long_sustained_encryption", "points": l_mod_pts, "count": mod_count, "threshold": l_mod})

            l_wipe_del = self._cfg("LONG_SCORE_SLOW_WIPE_DEL", 20)
            l_wipe_mod = self._cfg("LONG_SCORE_SLOW_WIPE_MOD", 10)
            l_wipe_pts = self._cfg("LONG_SCORE_SLOW_WIPE_POINTS", 40)
            if del_count >= l_wipe_del and mod_count >= l_wipe_mod:
                score += l_wipe_pts
                triggered_rules.append(f"long_slow_wipe (>={l_wipe_del} deleted + >={l_wipe_mod} modified in {w_sec // 60}m)")
                points_breakdown.append({"rule": "long_slow_wipe", "points": l_wipe_pts, "count": del_count, "threshold": l_wipe_del})

            l_high_th = self._cfg("LONG_SCORE_HIGH_RISK_EXT_THRESHOLD", 15)
            l_high_pts = self._cfg("LONG_SCORE_HIGH_RISK_POINTS", 65)
            if sus_count >= l_high_th:
                score += l_high_pts
                triggered_rules.append(f"long_mass_encryption (>={l_high_th} suspicious exts in {w_sec // 60}m)")
                points_breakdown.append({"rule": "long_mass_encryption", "points": l_high_pts, "count": sus_count, "threshold": l_high_th})

        score = min(score, 100)
        level = classify_score(score, self._cfg("LEVEL_NORMAL_MAX", 29), self._cfg("LEVEL_SUSPICIOUS_MAX", 59))

        return {
            "window_type": window_type,
            "window_seconds": w_sec,
            "score": score,
            "level": level,
            "modified_count": mod_count,
            "deleted_count": del_count,
            "renamed_count": ren_count,
            "suspicious_ext_count": sus_count,
            "total_accepted_ops": total_ops,
            "triggered_rules": triggered_rules,
            "points_breakdown": points_breakdown,
            "representative_paths": analysis["representative_paths"],
        }

    def _compute_multi_window_score(self, now_mono: float) -> ScoreResult:
        """
        Evaluate short (10s), medium (5m), and long (30m) sliding windows.
        Combine using final_score = max(short, medium, long) (no double counting).
        """
        analysis_short = self._analyze_window_for_duration(self.window_short_seconds, now_mono)
        res_short = self._compute_score_for_analysis(analysis_short, "short")

        active_scores = [res_short["score"]]
        windows_dict = {"short": res_short}

        res_med = None
        if self.window_medium_seconds and self.window_medium_seconds > 0:
            analysis_med = self._analyze_window_for_duration(self.window_medium_seconds, now_mono)
            res_med = self._compute_score_for_analysis(analysis_med, "medium")
            active_scores.append(res_med["score"])
            windows_dict["medium"] = res_med

        res_long = None
        if self.window_long_seconds and self.window_long_seconds > 0:
            analysis_long = self._analyze_window_for_duration(self.window_long_seconds, now_mono)
            res_long = self._compute_score_for_analysis(analysis_long, "long")
            active_scores.append(res_long["score"])
            windows_dict["long"] = res_long

        final_score = max(active_scores)
        final_score = min(final_score, 100)
        final_level = classify_score(final_score, self._cfg("LEVEL_NORMAL_MAX", 29), self._cfg("LEVEL_SUSPICIOUS_MAX", 59))

        # Determine dominant window
        if final_score > 0:
            if res_short["score"] == final_score:
                dominant_window = "short"
                dominant_res = res_short
            elif res_med and res_med["score"] == final_score:
                dominant_window = "medium"
                dominant_res = res_med
            elif res_long and res_long["score"] == final_score:
                dominant_window = "long"
                dominant_res = res_long
            else:
                dominant_window = "short"
                dominant_res = res_short
        else:
            # When score is 0 (Normal), select the window that has recent operations
            if res_short["total_accepted_ops"] > 0:
                dominant_window = "short"
                dominant_res = res_short
            elif res_med and res_med["total_accepted_ops"] > 0:
                dominant_window = "medium"
                dominant_res = res_med
            elif res_long and res_long["total_accepted_ops"] > 0:
                dominant_window = "long"
                dominant_res = res_long
            else:
                dominant_window = "short"
                dominant_res = res_short

        # Warm-up / coverage indicator
        elapsed = max(0.0, now_mono - self._session_start_mono)
        long_win = self.window_long_seconds or self.window_short_seconds
        is_warmed_up = elapsed >= long_win
        coverage = {
            "status": "full" if is_warmed_up else "warming_up",
            "elapsed_seconds": round(elapsed, 1),
            "long_window_seconds": long_win,
            "text": (
                f"Full coverage ({long_win // 60}m window active)"
                if is_warmed_up and long_win >= 60 else
                f"Coverage: {int(elapsed)}s / {long_win}s ({'Full coverage' if is_warmed_up else 'Warming up'})"
            )
        }

        # Build diagnostic reason
        reason = self._build_combined_reason(dominant_window, dominant_res)

        # Collect representative paths
        all_rep_paths = list(dominant_res.get("representative_paths", []))
        if len(all_rep_paths) < 5 and res_med:
            for p in res_med.get("representative_paths", []):
                if p not in all_rep_paths:
                    all_rep_paths.append(p)
                if len(all_rep_paths) >= 5:
                    break

        detail = {
            "dominant_window": dominant_window,
            "score": final_score,
            "level": final_level,
            "reason": reason,
            "windows": windows_dict,
            "coverage": coverage,
            "representative_paths": all_rep_paths,
            # Preserved top-level keys for backward compatibility
            "modified_count": dominant_res["modified_count"],
            "deleted_count": dominant_res["deleted_count"],
            "renamed_count": dominant_res["renamed_count"],
            "suspicious_ext_count": dominant_res["suspicious_ext_count"],
            "total_accepted_ops": dominant_res["total_accepted_ops"],
            "triggered_rules": dominant_res["triggered_rules"],
            "points_breakdown": dominant_res["points_breakdown"],
            "window_seconds": dominant_res["window_seconds"],
            "is_degraded": self._is_degraded,
            "degraded_reason": self._degraded_reason,
        }

        return ScoreResult(final_score, final_level, detail)

    def _build_combined_reason(self, dominant_window: str, dominant_res: dict) -> str:
        """Construct an explainable diagnostic reason mentioning the dominant window and counts."""
        w_sec = dominant_res["window_seconds"]
        if dominant_res["score"] == 0:
            return f"Activity within {w_sec}s: {dominant_res['total_accepted_ops']} accepted operation(s), no thresholds exceeded."

        w_label = {
            "short": f"{w_sec}s ({w_sec} seconds)",
            "medium": f"{w_sec // 60}m ({w_sec} seconds)",
            "long": f"{w_sec // 60}m ({w_sec} seconds)",
        }.get(dominant_window, f"{w_sec}s")

        parts = []
        if dominant_res["modified_count"] > 0:
            parts.append(f"{dominant_res['modified_count']} file(s) modified")
        if dominant_res["deleted_count"] > 0:
            parts.append(f"{dominant_res['deleted_count']} file(s) deleted")
        if dominant_res["renamed_count"] > 0:
            parts.append(f"{dominant_res['renamed_count']} file(s) renamed")
        if dominant_res["suspicious_ext_count"] > 0:
            parts.append(f"{dominant_res['suspicious_ext_count']} suspicious extension change(s)")
        if dominant_res["total_accepted_ops"] >= self._cfg("SCORE_TOTAL_THRESHOLD", 40):
            parts.append(f"{dominant_res['total_accepted_ops']} total accepted operations [RULE]")

        details_str = f": {'; '.join(parts)}" if parts else ""
        return f"Detected within {w_label}{details_str}."

    def _compute_score(self) -> ScoreResult:
        """Backward compatibility helper evaluating at current state time."""
        now_mono = self._last_event_mono if (self._window and self._last_event_mono > 0) else time.monotonic()
        return self._compute_multi_window_score(now_mono)

    def _score_to_level(self, score: int) -> str:
        return classify_score(score, self._cfg("LEVEL_NORMAL_MAX", 29), self._cfg("LEVEL_SUSPICIOUS_MAX", 59))

    def _check_alert(self, score: int, level: str, mono_time: float) -> Optional[dict]:
        if level == "Normal":
            if self._last_alert_level is not None:
                self._last_alert_level = None
                self._last_alert_mono = 0.0
            return None

        # Escalation: Suspicious -> High Risk immediately bypasses cooldown
        escalating = (self._last_alert_level == "Suspicious" and level == "High Risk")

        # De-escalation (High Risk -> Suspicious): suppress alert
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
        """Build human-readable reason string from current state (called on alert)."""
        with self._lock:
            now_mono = self._last_event_mono if (self._window and self._last_event_mono > 0) else time.monotonic()
            res = self._compute_multi_window_score(now_mono)
            return res.detail.get("reason", "Suspicious filesystem activity detected.")


def classify_score(score: int, normal_max: int = 29, suspicious_max: int = 59) -> str:
    """
    Classify a risk score into Normal, Suspicious, or High Risk.
    Strictly validates bounds and numeric types.
    """
    import math

    if not (isinstance(normal_max, int) and isinstance(suspicious_max, int)):
        raise ValueError(f"Level boundaries must be integers, got normal_max={type(normal_max)}, suspicious_max={type(suspicious_max)}")
    if isinstance(normal_max, bool) or isinstance(suspicious_max, bool):
        raise ValueError("Level boundaries cannot be boolean")
    if not (0 <= normal_max < suspicious_max < 100):
        raise ValueError(f"Must satisfy 0 <= LEVEL_NORMAL_MAX ({normal_max}) < LEVEL_SUSPICIOUS_MAX ({suspicious_max}) < 100")

    if isinstance(score, bool) or not isinstance(score, (int, float)):
        raise ValueError(f"Score must be numeric, got {type(score)}")
    if not math.isfinite(score):
        raise ValueError(f"Score must be finite, got {score}")
    if not (0 <= score <= 100):
        raise ValueError(f"Score must be 0-100, got {score}")

    score = int(score)
    if score <= normal_max:
        return "Normal"
    elif score <= suspicious_max:
        return "Suspicious"
    else:
        return "High Risk"


def validate_config(config: dict) -> list[str]:
    """Validate detection configuration values."""
    errors = []

    for key in ("DETECTION_WINDOW_SECONDS", "WINDOW_SHORT_SECONDS", "WINDOW_MEDIUM_SECONDS",
                "WINDOW_LONG_SECONDS", "SCORE_MODIFIED_THRESHOLD", "SCORE_DELETED_THRESHOLD",
                "SCORE_MOVED_THRESHOLD", "SCORE_EXT_THRESHOLD", "SCORE_TOTAL_THRESHOLD"):
        val = config.get(key)
        if val is None:
            continue
        if isinstance(val, bool) or not isinstance(val, (int, float)) or val <= 0:
            errors.append(f"{key} must be a positive number, got {val!r}")

    for key in ("SCORE_MODIFIED_POINTS", "SCORE_DELETED_POINTS", "SCORE_MOVED_POINTS",
                "SCORE_EXT_POINTS", "SCORE_TOTAL_POINTS", "DEBOUNCE_SECONDS", "ALERT_COOLDOWN_SECONDS",
                "MED_SCORE_EXT_POINTS", "LONG_SCORE_EXT_POINTS"):
        val = config.get(key)
        if val is None:
            continue
        if isinstance(val, bool) or not isinstance(val, (int, float)) or val < 0:
            errors.append(f"{key} must be nonnegative, got {val!r}")

    normal_max = config.get("LEVEL_NORMAL_MAX", 29)
    suspicious_max = config.get("LEVEL_SUSPICIOUS_MAX", 59)
    if not (isinstance(normal_max, int) and isinstance(suspicious_max, int) and 0 <= normal_max < suspicious_max < 100):
        errors.append(f"Must satisfy 0 <= LEVEL_NORMAL_MAX ({normal_max}) < LEVEL_SUSPICIOUS_MAX ({suspicious_max}) < 100")

    return errors
