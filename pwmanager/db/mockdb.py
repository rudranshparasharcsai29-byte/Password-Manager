import os
import json
import hashlib
import tempfile
import time
from pathlib import Path
from typing import Optional, List, Dict, Any
from datetime import datetime

from db.base import Repository
from models.schemas import User, Entry, AuditLog, EntryData


DATA_DIR = Path("data")
DATA_DIR.mkdir(exist_ok=True)

USERS_FILE = DATA_DIR / "users.json"
ENTRIES_FILE = DATA_DIR / "entries.json"
AUDIT_FILE = DATA_DIR / "audit.json"


class MockDB(Repository):
    def __init__(self):
        self._users: Dict[int, User] = {}
        self._entries: Dict[int, Entry] = {}
        self._audit_logs: List[AuditLog] = []
        self._user_index: Dict[str, int] = {}
        self._entry_index: Dict[int, List[int]] = {}
        self._next_user_id = 1
        self._next_entry_id = 1
        self._next_audit_id = 1
        self._load_all()

    def _acquire_lock(self, file_path: Path):
        lock_path = file_path.with_suffix(".lock")
        while True:
            try:
                fd = os.open(lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.close(fd)
                self._lock_path = lock_path
                return
            except FileExistsError:
                time.sleep(0.01)

    def _release_lock(self):
        if hasattr(self, '_lock_path') and self._lock_path.exists():
            self._lock_path.unlink()

    def _atomic_write(self, file_path: Path, data: Any):
        self._acquire_lock(file_path)
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", dir=file_path.parent, delete=False, suffix=".tmp"
            ) as tf:
                json.dump(data, tf, default=self._json_default, separators=(",", ":"))
                tf.flush()
                os.fsync(tf.fileno())
                temp_name = tf.name
            os.replace(temp_name, file_path)
        finally:
            self._release_lock()

    def _json_default(self, obj):
        if isinstance(obj, bytes):
            return obj.hex()
        if isinstance(obj, datetime):
            return obj.isoformat()
        raise TypeError(f"Object of type {type(obj).__name__} is not JSON serializable")

    def _load_json(self, file_path: Path) -> Any:
        if not file_path.exists():
            return None
        with open(file_path, "r") as f:
            return json.load(f)

    def _load_all(self):
        users_data = self._load_json(USERS_FILE)
        if users_data:
            for u in users_data:
                user = User(
                    id=u["id"],
                    username=u["username"],
                    salt=bytes.fromhex(u["salt"]),
                    argon2_params=u["argon2_params"],
                    verifier=bytes.fromhex(u["verifier"]),
                    failed_attempts=u.get("failed_attempts", 0),
                    locked_until=u.get("locked_until", 0.0),
                    created_at=datetime.fromisoformat(u["created_at"]),
                )
                self._users[user.id] = user
                self._user_index[user.username] = user.id
                self._next_user_id = max(self._next_user_id, user.id + 1)

        entries_data = self._load_json(ENTRIES_FILE)
        if entries_data:
            for e in entries_data:
                entry = Entry(
                    id=e["id"],
                    user_id=e["user_id"],
                    blob=bytes.fromhex(e["blob"]),
                    version=e.get("version", 1),
                    deleted=e.get("deleted", False),
                    created_at=datetime.fromisoformat(e["created_at"]),
                    updated_at=datetime.fromisoformat(e["updated_at"]),
                )
                self._entries[entry.id] = entry
                self._entry_index.setdefault(entry.user_id, []).append(entry.id)
                self._next_entry_id = max(self._next_entry_id, entry.id + 1)

        audit_data = self._load_json(AUDIT_FILE)
        if audit_data:
            for a in audit_data:
                log = AuditLog(
                    id=a["id"],
                    user_id=a["user_id"],
                    event=a["event"],
                    timestamp=datetime.fromisoformat(a["timestamp"]),
                    prev_hash=bytes.fromhex(a["prev_hash"]),
                    hash=bytes.fromhex(a["hash"]),
                )
                self._audit_logs.append(log)
                self._next_audit_id = max(self._next_audit_id, log.id + 1)

    def _save_users(self):
        data = [
            {
                "id": u.id,
                "username": u.username,
                "salt": u.salt.hex(),
                "argon2_params": u.argon2_params,
                "verifier": u.verifier.hex(),
                "failed_attempts": u.failed_attempts,
                "locked_until": u.locked_until,
                "created_at": u.created_at.isoformat(),
            }
            for u in self._users.values()
        ]
        self._atomic_write(USERS_FILE, data)

    def _save_entries(self):
        data = [
            {
                "id": e.id,
                "user_id": e.user_id,
                "blob": e.blob.hex(),
                "version": e.version,
                "deleted": e.deleted,
                "created_at": e.created_at.isoformat(),
                "updated_at": e.updated_at.isoformat(),
            }
            for e in self._entries.values()
        ]
        self._atomic_write(ENTRIES_FILE, data)

    def _save_audit(self):
        data = [
            {
                "id": a.id,
                "user_id": a.user_id,
                "event": a.event,
                "timestamp": a.timestamp.isoformat(),
                "prev_hash": a.prev_hash.hex(),
                "hash": a.hash.hex(),
            }
            for a in self._audit_logs
        ]
        self._atomic_write(AUDIT_FILE, data)

    def _compute_audit_hash(self, log: AuditLog, prev_hash: bytes) -> bytes:
        content = f"{log.id}:{log.user_id}:{log.event}:{log.timestamp.isoformat()}:{prev_hash.hex()}".encode()
        return hashlib.sha256(content).digest()

    def create_user(self, user: User) -> None:
        if user.username in self._user_index:
            raise ValueError("Username already exists")
        user.id = self._next_user_id
        self._next_user_id += 1
        self._users[user.id] = user
        self._user_index[user.username] = user.id
        self._save_users()

    def get_user_by_username(self, username: str) -> Optional[User]:
        uid = self._user_index.get(username)
        return self._users.get(uid) if uid else None

    def get_user_by_id(self, user_id: int) -> Optional[User]:
        return self._users.get(user_id)

    def update_user(self, user: User) -> None:
        if user.id not in self._users:
            raise ValueError("User not found")
        self._users[user.id] = user
        self._save_users()

    def create_entry(self, entry: Entry) -> None:
        entry.id = self._next_entry_id
        self._next_entry_id += 1
        self._entries[entry.id] = entry
        self._entry_index.setdefault(entry.user_id, []).append(entry.id)
        self._save_entries()

    def get_entry(self, entry_id: int, user_id: int) -> Optional[Entry]:
        entry = self._entries.get(entry_id)
        if entry and entry.user_id == user_id and not entry.deleted:
            return entry
        return None

    def get_entries_by_user(self, user_id: int) -> List[Entry]:
        entry_ids = self._entry_index.get(user_id, [])
        return [
            self._entries[eid]
            for eid in entry_ids
            if not self._entries[eid].deleted
        ]

    def update_entry(self, entry: Entry) -> None:
        if entry.id not in self._entries:
            raise ValueError("Entry not found")
        existing = self._entries[entry.id]
        if existing.user_id != entry.user_id:
            raise ValueError("User mismatch")
        entry.updated_at = datetime.utcnow()
        entry.version = existing.version + 1
        self._entries[entry.id] = entry
        self._save_entries()

    def delete_entry(self, entry_id: int, user_id: int) -> None:
        entry = self._entries.get(entry_id)
        if not entry or entry.user_id != user_id:
            raise ValueError("Entry not found")
        entry.deleted = True
        entry.updated_at = datetime.utcnow()
        self._save_entries()

    def create_audit_log(self, log: AuditLog) -> None:
        prev_hash = self.get_last_audit_hash(log.user_id)
        log.id = self._next_audit_id
        self._next_audit_id += 1
        log.prev_hash = prev_hash
        log.hash = self._compute_audit_hash(log, prev_hash)
        self._audit_logs.append(log)
        self._save_audit()

    def get_audit_logs(self, user_id: int) -> List[AuditLog]:
        return [a for a in self._audit_logs if a.user_id == user_id]

    def get_last_audit_hash(self, user_id: int) -> bytes:
        user_logs = [a for a in self._audit_logs if a.user_id == user_id]
        return user_logs[-1].hash if user_logs else b""

    def verify_audit_integrity(self, user_id: int) -> bool:
        user_logs = [a for a in self._audit_logs if a.user_id == user_id]
        prev_hash = b""
        for log in user_logs:
            expected = self._compute_audit_hash(log, prev_hash)
            if not log.hash == expected:
                return False
            prev_hash = log.hash
        return True

    def close(self) -> None:
        pass