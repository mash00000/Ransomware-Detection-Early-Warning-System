from datetime import datetime, timezone
from app import db
from sqlalchemy import Index, CheckConstraint

class MonitoringSession(db.Model):
    __tablename__ = "monitoring_session"
    
    session_id = db.Column(db.Integer, primary_key=True)
    folder = db.Column(db.Text, nullable=False)
    
    events = db.relationship("FileEvent", back_populates="session", cascade="all, delete-orphan", lazy="dynamic")
    alerts = db.relationship("Alert", back_populates="session", cascade="all, delete-orphan", lazy="dynamic")
    
    def to_dict(self, active_session_id=None):
        event_count = self.events.count()
        alert_count = self.alerts.count()
        max_score_row = db.session.query(db.func.max(FileEvent.score)).filter(
            FileEvent.session_id == self.session_id
        ).scalar()
        return {
            "session_id": self.session_id,
            "folder": self.folder,
            "event_count": event_count,
            "alert_count": alert_count,
            "max_score": max_score_row or 0,
            "is_active": self.session_id == active_session_id,
        }

class FileEvent(db.Model):
    __tablename__ = "file_event"
    __table_args__ = (
        CheckConstraint("score >= 0 AND score <= 100", name="ck_file_event_score"),
        CheckConstraint("kind IN ('created','modified','deleted','moved')", name="ck_file_event_kind"),
        CheckConstraint("level IN ('Normal','Suspicious','High Risk')", name="ck_file_event_level"),
        Index("ix_file_event_session_id", "session_id"),
        Index("ix_file_event_timestamp", "timestamp"),
    )
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    kind = db.Column(db.String(20), nullable=False)
    path = db.Column(db.Text, nullable=False)
    destination = db.Column(db.Text, nullable=True)
    session_id = db.Column(db.Integer, db.ForeignKey("monitoring_session.session_id"), nullable=False)
    score = db.Column(db.Integer, nullable=False)
    level = db.Column(db.String(20), nullable=False)
    
    session = db.relationship("MonitoringSession", back_populates="events")
    
    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() + "Z" if self.timestamp else None,
            "kind": self.kind,
            "path": self.path,
            "destination": self.destination,
            "session_id": self.session_id,
            "score": self.score,
            "level": self.level,
        }

class Alert(db.Model):
    __tablename__ = "alert"
    __table_args__ = (
        CheckConstraint("score >= 0 AND score <= 100", name="ck_alert_score"),
        CheckConstraint("level IN ('Suspicious','High Risk')", name="ck_alert_level"),
        Index("ix_alert_session_id", "session_id"),
        Index("ix_alert_timestamp", "timestamp"),
    )
    
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    score = db.Column(db.Integer, nullable=False)
    level = db.Column(db.String(20), nullable=False)
    reason = db.Column(db.Text, nullable=False)
    session_id = db.Column(db.Integer, db.ForeignKey("monitoring_session.session_id"), nullable=False)

    # Module 3: acknowledgement, notification tracking, idempotency & device info
    acknowledged = db.Column(db.Boolean, nullable=False, default=False)
    ack_status = db.Column(db.String(30), nullable=False, default="unacknowledged")
    ack_timestamp = db.Column(db.Text, nullable=True)   # ISO-8601 UTC string
    ack_method = db.Column(db.String(20), nullable=True)  # 'touch_id' | 'manual' | None
    ack_detail = db.Column(db.Text, nullable=True)
    notification_sent = db.Column(db.Boolean, nullable=False, default=False)
    notification_status = db.Column(db.String(30), nullable=False, default="pending")
    notification_error = db.Column(db.Text, nullable=True)
    source_event_id = db.Column(db.Integer, nullable=True, unique=True)
    device_info = db.Column(db.Text, nullable=True)
    
    session = db.relationship("MonitoringSession", back_populates="alerts")
    
    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() + "Z" if self.timestamp else None,
            "score": self.score,
            "level": self.level,
            "reason": self.reason,
            "session_id": self.session_id,
            # Module 3 fields
            "acknowledged": bool(self.acknowledged),
            "ack_status": self.ack_status or ("acknowledged" if self.acknowledged else "unacknowledged"),
            "ack_timestamp": self.ack_timestamp,
            "ack_method": self.ack_method,
            "ack_detail": self.ack_detail,
            "notification_sent": bool(self.notification_sent),
            "notification_status": self.notification_status or ("sent" if self.notification_sent else "pending"),
            "notification_error": self.notification_error,
            "source_event_id": self.source_event_id,
            "device_info": self.device_info,
        }
