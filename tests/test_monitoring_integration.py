import time
import pytest
from pathlib import Path
from app.services import monitoring as mon_svc
from app.services import persistence as pers_svc
from app.models import MonitoringSession, FileEvent

def test_watchdog_live_filesystem_integration(app, db, tmp_dir):
    """Test actual live filesystem monitoring and event persistence via Watchdog."""
    # Ensure any active monitoring is stopped
    mon_svc.stop_monitoring()
    pers_svc.stop_processor()
    
    with app.app_context():
        # Create session
        session = MonitoringSession(folder=str(tmp_dir))
        db.session.add(session)
        db.session.commit()
        session_id = session.session_id
        
        # Start monitoring
        result = mon_svc.start_monitoring(
            folder=str(tmp_dir),
            session_id_val=session_id,
            app_instance=app,
        )
        assert result["success"] is True
        
        # Start persistence processor
        pers_svc.start_processor(app, mon_svc.get_queue())
        
        try:
            # Create a file in monitored folder
            test_file = tmp_dir / "sample_watched.txt"
            test_file.write_text("Initial content\n")
            
            # Wait bounded time (max 3 seconds) for Watchdog to observe and queue to persist
            found = False
            for _ in range(30):
                time.sleep(0.1)
                evt = FileEvent.query.filter_by(session_id=session_id).first()
                if evt:
                    found = True
                    break
            
            assert found is True
            assert "sample_watched.txt" in evt.path
            
        finally:
            mon_svc.stop_monitoring()
            pers_svc.stop_processor()
