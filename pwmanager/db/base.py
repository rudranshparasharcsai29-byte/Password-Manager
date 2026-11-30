from abc import ABC, abstractmethod
from typing import Optional, List
from models.schemas import User, Entry, AuditLog, EntryData


class Repository(ABC):
    @abstractmethod
    def create_user(self, user: User) -> None:
        pass

    @abstractmethod
    def get_user_by_username(self, username: str) -> Optional[User]:
        pass

    @abstractmethod
    def get_user_by_id(self, user_id: int) -> Optional[User]:
        pass

    @abstractmethod
    def update_user(self, user: User) -> None:
        pass

    @abstractmethod
    def create_entry(self, entry: Entry) -> None:
        pass

    @abstractmethod
    def get_entry(self, entry_id: int, user_id: int) -> Optional[Entry]:
        pass

    @abstractmethod
    def get_entries_by_user(self, user_id: int) -> List[Entry]:
        pass

    @abstractmethod
    def update_entry(self, entry: Entry) -> None:
        pass

    @abstractmethod
    def delete_entry(self, entry_id: int, user_id: int) -> None:
        pass

    @abstractmethod
    def create_audit_log(self, log: AuditLog) -> None:
        pass

    @abstractmethod
    def get_audit_logs(self, user_id: int) -> List[AuditLog]:
        pass

    @abstractmethod
    def get_last_audit_hash(self, user_id: int) -> bytes:
        pass

    @abstractmethod
    def close(self) -> None:
        pass