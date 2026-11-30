from typing import List
from datetime import datetime
from db.mockdb import MockDB
from models.schemas import AuditLog


class AuditService:
    def __init__(self, db: MockDB):
        self.db = db

    def log_event(self, user_id: int, event: str) -> AuditLog:
        log = AuditLog(id=0, user_id=user_id, event=event, timestamp=datetime.utcnow())
        self.db.create_audit_log(log)
        return log

    def get_logs(self, user_id: int) -> List[AuditLog]:
        return self.db.get_audit_logs(user_id)

    def verify_integrity(self, user_id: int) -> bool:
        return self.db.verify_audit_integrity(user_id)