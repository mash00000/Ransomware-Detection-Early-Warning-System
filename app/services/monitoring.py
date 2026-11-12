import os
import queue
import threading
from pathlib import Path
from typing import Optional, List
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Shared state
_lock = threading.Lock()
_observer: Optional[Observer] = None
_session_id: Optional[int] = None
_event_queue: queue.Queue = queue.Queue()
_active_folder: Optional[str] = None

EXCLUDED_NAMES = {
    ".venv", "venv", "__pycache__", ".git", ".mypy_cache",
    "instance", "node_modules", ".pytest_cache", ".DS_Store"
}
EXCLUDED_EXTENSIONS = {".db", ".db-journal", ".db-wal", ".db-shm", ".pyc", ".log"}

def _should_exclude(path_str: str, monitored_root: str) -> bool:
    try:
        p = Path(path_str).resolve()
        # Check excluded directory names in path parts
        for part in p.parts:
            if part in EXCLUDED_NAMES:
                return True
        # Check extensions
        if p.suffix.lower() in EXCLUDED_EXTENSIONS:
            return True
        return False
    except Exception:
        return True

class _RansomwareEventHandler(FileSystemEventHandler):
    def __init__(self, monitored_root: str, event_q: queue.Queue, excluded_path_prefixes: Optional[List[str]] = None):
        super().__init__()
        self.monitored_root = monitored_root
        self.event_q = event_q
        self.excluded_prefixes = excluded_path_prefixes or []
    
    def _is_excluded(self, path_str: str) -> bool:
        if _should_exclude(path_str, self.monitored_root):
            return True
        for prefix in self.excluded_prefixes:
            if prefix and path_str.startswith(prefix):
                return True
        return False
    
    def on_created(self, event):
        if event.is_directory:
            return
        if self._is_excluded(event.src_path):
            return
        self.event_q.put(("created", event.src_path, None))
    
    def on_modified(self, event):
        if event.is_directory:
            return
        if self._is_excluded(event.src_path):
            return
        self.event_q.put(("modified", event.src_path, None))
    
    def on_deleted(self, event):
        if event.is_directory:
            return
        if self._is_excluded(event.src_path):
            return
        self.event_q.put(("deleted", event.src_path, None))
    
    def on_moved(self, event):
        if event.is_directory:
            return
        if self._is_excluded(event.src_path):
            return
        self.event_q.put(("moved", event.src_path, event.dest_path))


def start_monitoring(folder: str, session_id_val: int, app_instance=None, excluded_prefixes: Optional[List[str]] = None) -> dict:
    global _observer, _session_id, _active_folder
    
    with _lock:
        if _observer is not None and _observer.is_alive():
            return {"success": False, "error": "Monitoring already active", "code": 409}
        
        try:
            folder_path = Path(folder).resolve()
        except Exception as e:
            return {"success": False, "error": f"Invalid folder path: {e}", "code": 400}
            
        if not folder_path.exists():
            return {"success": False, "error": "Folder does not exist", "code": 400}
        if not folder_path.is_dir():
            return {"success": False, "error": "Path is not a directory", "code": 400}
        
        # Clear queue of any stale items
        while not _event_queue.empty():
            try:
                _event_queue.get_nowait()
            except queue.Empty:
                break
        
        _session_id = session_id_val
        _active_folder = str(folder_path)
        
        handler = _RansomwareEventHandler(
            monitored_root=str(folder_path),
            event_q=_event_queue,
            excluded_path_prefixes=excluded_prefixes or [],
        )
        
        _observer = Observer()
        _observer.schedule(handler, str(folder_path), recursive=True)
        _observer.start()
        
        return {"success": True, "session_id": session_id_val, "folder": str(folder_path)}


def stop_monitoring() -> dict:
    global _observer, _session_id, _active_folder
    
    with _lock:
        if _observer is None or not _observer.is_alive():
            _observer = None
            _session_id = None
            _active_folder = None
            return {"success": False, "error": "No active monitoring", "code": 400}
        
        obs = _observer
        sid = _session_id
        _observer = None
        _session_id = None
        _active_folder = None
    
    try:
        obs.stop()
        obs.join(timeout=5)
    except Exception:
        pass
        
    return {"success": True, "stopped_session_id": sid}


def get_status() -> dict:
    with _lock:
        is_active = _observer is not None and _observer.is_alive()
        return {
            "is_active": is_active,
            "session_id": _session_id if is_active else None,
            "folder": _active_folder if is_active else None,
        }


def get_queue() -> queue.Queue:
    return _event_queue
