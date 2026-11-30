import os
import queue
import threading
import time
from pathlib import Path
from typing import Optional, List, Tuple
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Thread-safe in-memory monitoring state
_lock = threading.Lock()
_observer: Optional[Observer] = None
_session_id: Optional[int] = None
_event_queue: queue.Queue = queue.Queue()
_active_target: Optional[str] = None
_target_type: Optional[str] = None  # "folder" or "file"
_target_file_path: Optional[Path] = None  # for individual file target
_watched_parent: Optional[Path] = None    # parent dir watched for file target
_health_status: str = "Stopped"  # Active, Stopped, Permission Error, Target Unavailable, Degraded
_health_message: str = "Monitoring inactive"
_coverage_start_mono: float = 0.0
_excluded_prefixes: List[str] = []

EXCLUDED_NAMES = {
    ".venv", "venv", "__pycache__", ".git", ".mypy_cache",
    "instance", "node_modules", ".pytest_cache", ".DS_Store"
}
EXCLUDED_EXTENSIONS = {".db", ".db-journal", ".db-wal", ".db-shm", ".pyc", ".log"}
MAX_QUEUE_SIZE = 5000


def _should_exclude(path_str: str, monitored_root: Optional[str] = None) -> bool:
    try:
        p = Path(path_str).resolve()
        for part in p.parts:
            if part in EXCLUDED_NAMES:
                return True
        if p.suffix.lower() in EXCLUDED_EXTENSIONS:
            return True
        return False
    except Exception:
        return True


class _RansomwareEventHandler(FileSystemEventHandler):
    """
    Watchdog event handler supporting both recursive folder monitoring
    and single-file target monitoring.
    """
    def __init__(self, monitored_root: str, event_q: queue.Queue,
                 excluded_path_prefixes: Optional[List[str]] = None,
                 target_type: str = "folder",
                 target_file_path: Optional[Path] = None,
                 watched_parent: Optional[Path] = None):
        super().__init__()
        self.monitored_root = monitored_root
        self._resolved_root = Path(monitored_root).resolve()
        self.event_q = event_q
        self.excluded_prefixes = excluded_path_prefixes or []
        self.target_type = target_type
        self.target_file = target_file_path.resolve() if target_file_path else None
        self.watched_parent = watched_parent.resolve() if watched_parent else None

    def _is_excluded(self, path_str: str) -> bool:
        if _should_exclude(path_str, self.monitored_root):
            return True
        for prefix in self.excluded_prefixes:
            if prefix and path_str.startswith(prefix):
                return True
        if self.target_type == "folder":
            try:
                resolved = Path(path_str).resolve()
                if not resolved.is_relative_to(self._resolved_root):
                    return True
            except Exception:
                return True
        return False

    def _enqueue(self, item: tuple):
        global _health_status, _health_message
        if self.event_q.qsize() > MAX_QUEUE_SIZE:
            with _lock:
                _health_status = "Degraded"
                _health_message = f"Event queue high water mark exceeded ({MAX_QUEUE_SIZE}); processing under heavy load"
        self.event_q.put(item)

    def on_created(self, event):
        if event.is_directory:
            return
        if self._is_excluded(event.src_path):
            return

        if self.target_type == "file":
            try:
                ev_path = Path(event.src_path).resolve()
                if self.target_file and ev_path == self.target_file:
                    self._enqueue(("created", event.src_path, None))
            except Exception:
                pass
        else:
            self._enqueue(("created", event.src_path, None))

    def on_modified(self, event):
        if event.is_directory:
            return
        if self._is_excluded(event.src_path):
            return

        if self.target_type == "file":
            try:
                ev_path = Path(event.src_path).resolve()
                if self.target_file and ev_path == self.target_file:
                    self._enqueue(("modified", event.src_path, None))
            except Exception:
                pass
        else:
            self._enqueue(("modified", event.src_path, None))

    def on_deleted(self, event):
        global _health_status, _health_message
        if event.is_directory:
            return
        if self._is_excluded(event.src_path):
            return

        if self.target_type == "file":
            try:
                ev_path = Path(event.src_path).resolve()
                if self.target_file and ev_path == self.target_file:
                    self._enqueue(("deleted", event.src_path, None))
                    with _lock:
                        _health_status = "Target Unavailable"
                        _health_message = f"Monitored file was deleted: {self.target_file.name}"
            except Exception:
                pass
        else:
            try:
                ev_path = Path(event.src_path).resolve()
                if str(ev_path) == self.monitored_root:
                    with _lock:
                        _health_status = "Target Unavailable"
                        _health_message = "Monitored directory was deleted from the filesystem"
            except Exception:
                pass
            self._enqueue(("deleted", event.src_path, None))

    def on_moved(self, event):
        global _health_status, _health_message, _active_target
        if event.is_directory:
            return
        if self._is_excluded(event.src_path) and self._is_excluded(event.dest_path):
            return

        if self.target_type == "file":
            try:
                src_p = Path(event.src_path).resolve()
                if self.target_file and src_p == self.target_file:
                    dest_p = Path(event.dest_path).resolve()
                    # Check if renamed within watched parent directory
                    if self.watched_parent and dest_p.parent == self.watched_parent:
                        # Follow rename within parent
                        self.target_file = dest_p
                        with _lock:
                            _active_target = str(dest_p)
                        self._enqueue(("moved", event.src_path, event.dest_path))
                    else:
                        # File moved outside coverage
                        self._enqueue(("moved", event.src_path, event.dest_path))
                        with _lock:
                            _health_status = "Target Unavailable"
                            _health_message = f"Monitored file moved outside coverage: {dest_p}"
            except Exception:
                pass
        else:
            self._enqueue(("moved", event.src_path, event.dest_path))


def validate_and_resolve_target(path_input: str, config_obj: dict) -> Tuple[bool, Optional[Path], Optional[str], Optional[str], int]:
    """
    Normalize, expand "~", support spaces/Unicode, and validate target existence,
    type (folder or file), and access permissions.
    
    Returns: (is_valid, resolved_path, target_type, error_message, http_status_code)
    """
    if not path_input or not path_input.strip():
        return False, None, None, "Target path is required.", 400

    clean_str = path_input.strip()
    expanded_str = os.path.expanduser(clean_str)

    try:
        candidate_path = Path(expanded_str).resolve()
    except Exception as e:
        return False, None, None, f"Invalid path specification: {e}", 400

    # Existence check
    if not candidate_path.exists():
        return False, None, None, f"Target does not exist: {candidate_path}", 400

    # Type check: folder or file
    if candidate_path.is_dir():
        target_type = "folder"
    elif candidate_path.is_file():
        target_type = "file"
    else:
        return False, None, None, "Target must be a regular folder or file.", 400

    # Permission check: read and search access
    if not os.access(candidate_path, os.R_OK):
        return (
            False, None, None,
            f"Permission denied accessing '{candidate_path}'. macOS requires permission to access this location. "
            f"Please check System Settings -> Privacy & Security -> Files and Folders (or Full Disk Access) for your application/terminal.",
            403
        )

    if target_type == "folder" and not os.access(candidate_path, os.X_OK):
        return (
            False, None, None,
            f"Search/traversal permission denied on folder '{candidate_path}'. "
            f"Please check macOS Privacy & Security permissions.",
            403
        )

    # Configurable root policy:
    allow_any = config_obj.get("ALLOW_ANY_LOCAL_PATH", True)
    allowed_root = config_obj.get("ALLOWED_MONITORING_ROOT")

    if not allow_any and allowed_root:
        allowed_root_path = Path(allowed_root).resolve()
        try:
            candidate_path.relative_to(allowed_root_path)
        except ValueError:
            return (
                False, None, None,
                f"Target must be within the allowed monitoring root: {allowed_root_path}. "
                f"To monitor other folders, enable Local Mode (ALLOW_ANY_LOCAL_PATH=true) in configuration.",
                403
            )

    return True, candidate_path, target_type, None, 200


def set_health(status: str, message: str):
    """Update health status thread-safely."""
    global _health_status, _health_message
    with _lock:
        _health_status = status
        _health_message = message


def start_monitoring(folder: Optional[str] = None, session_id_val: int = 0, app_instance=None,
                     excluded_prefixes: Optional[List[str]] = None,
                     config_dict: Optional[dict] = None,
                     target: Optional[str] = None) -> dict:
    """
    Start observing an explicitly selected Mac folder or individual file.
    Accepts folder or target for backward compatibility.
    """
    global _observer, _session_id, _active_target, _target_type
    global _target_file_path, _watched_parent, _health_status
    global _health_message, _coverage_start_mono, _excluded_prefixes

    target_str = folder if folder is not None else target

    with _lock:
        if _observer is not None and _observer.is_alive():
            return {
                "success": False,
                "error": "Monitoring already active. Stop current session first.",
                "code": 409
            }

        cfg = config_dict or {}
        if app_instance and not cfg:
            cfg = app_instance.config

        valid, target_path, t_type, err_msg, code = validate_and_resolve_target(target_str, cfg)
        if not valid:
            _health_status = "Permission Error" if code == 403 else "Target Unavailable"
            _health_message = err_msg
            return {"success": False, "error": err_msg, "code": code}

        # Clear queue
        while not _event_queue.empty():
            try:
                _event_queue.get_nowait()
            except queue.Empty:
                break

        _session_id = session_id_val
        _active_target = str(target_path)
        _target_type = t_type
        _coverage_start_mono = time.monotonic()
        _excluded_prefixes = excluded_prefixes or []

        try:
            if t_type == "file":
                _target_file_path = target_path
                _watched_parent = target_path.parent
                watch_dir = str(_watched_parent)
                is_recursive = False
            else:
                _target_file_path = None
                _watched_parent = None
                watch_dir = str(target_path)
                is_recursive = True

            handler = _RansomwareEventHandler(
                monitored_root=watch_dir,
                event_q=_event_queue,
                excluded_path_prefixes=_excluded_prefixes,
                target_type=t_type,
                target_file_path=_target_file_path,
                watched_parent=_watched_parent
            )

            _observer = Observer()
            _observer.schedule(handler, watch_dir, recursive=is_recursive)
            _observer.start()

            _health_status = "Active"
            _health_message = f"Actively monitoring {t_type}: {target_path}"

            return {
                "success": True,
                "session_id": session_id_val,
                "folder": str(target_path),
                "target_type": t_type,
                "health_status": _health_status,
                "health_message": _health_message
            }

        except PermissionError:
            _health_status = "Permission Error"
            _health_message = (
                f"macOS denied observer permission on '{watch_dir}'. "
                f"Please grant Files and Folders or Full Disk Access permission to Python / terminal in System Settings."
            )
            return {"success": False, "error": _health_message, "code": 403}
        except Exception as e:
            _health_status = "Degraded"
            _health_message = f"Failed to start filesystem observer: {e}"
            return {"success": False, "error": _health_message, "code": 500}


def stop_monitoring() -> dict:
    """Stop active observer and preserve historical telemetry."""
    global _observer, _session_id, _active_target, _target_type
    global _target_file_path, _watched_parent, _health_status, _health_message

    with _lock:
        if _observer is None or not _observer.is_alive():
            _health_status = "Stopped"
            _health_message = "Monitoring inactive"
            return {"success": False, "error": "No active monitoring session", "code": 400}

        obs = _observer
        sid = _session_id
        target = _active_target
        _observer = None
        _health_status = "Stopped"
        _health_message = "Observation stopped safely; telemetry preserved"

    try:
        obs.stop()
        obs.join(timeout=5)
    except Exception:
        pass

    return {
        "success": True,
        "stopped_session_id": sid,
        "target": target,
        "health_status": "Stopped"
    }


def get_status() -> dict:
    """Return live in-memory monitoring and health telemetry."""
    global _health_status, _health_message

    with _lock:
        is_alive = _observer is not None and _observer.is_alive()

        # Check for target disappearance while supposedly active
        if is_alive and _active_target:
            try:
                p = Path(_active_target)
                if not p.exists():
                    _health_status = "Target Unavailable"
                    _health_message = f"Monitored target disappeared: {_active_target}"
            except Exception:
                pass

        is_active = is_alive and _health_status in ("Active", "Degraded")

        return {
            "is_active": is_active,
            "session_id": _session_id if is_active else None,
            "folder": _active_target if is_active else None,
            "target_path": _active_target,
            "target_type": _target_type,
            "health_status": _health_status,
            "health_message": _health_message,
            "coverage_start_mono": _coverage_start_mono,
            "exclusions": {
                "names": sorted(list(EXCLUDED_NAMES)),
                "extensions": sorted(list(EXCLUDED_EXTENSIONS)),
                "prefixes": list(_excluded_prefixes),
            }
        }


def get_queue() -> queue.Queue:
    return _event_queue
